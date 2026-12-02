package quic

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"math"
	mrand "math/rand"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// ============================================================================
// Audit Control & Boundary Tests:
//   1. TestBraid_Control_BBRCompNoFEC: isolates pure loss-tolerant BBRv3+compensation
//      (NO FEC) vs Plain BBRv3 vs Full Braid-QUIC across bulk throughput (with exact
//      full-transfer wire ratio) and interactive/video tail latency.
//   2. TestBraid_ShallowBufferAndAQM: evaluates the bandwidth-compensation neutral
//      fixed-point risk under a 10ms shallow tail-drop FIFO and a 5ms-target CoDel AQM
//      (both single-flow and 2-flow fairness vs Plain BBRv3).
//   3. TestBurst_RateCliffVoIP: verifies continuous wire overhead across T_debounce=8ms
//      for 7.5ms / 8.5ms / 10ms / 20ms / 150ms low-rate periodic streams.
// ============================================================================

// sharedAQM models a shared bottleneck link with either a finite tail-drop FIFO or
// a simplified CoDel-style AQM (drops at interval/sqrt(count) whenever queue sojourn
// remains above targetSojourn for at least codelInterval).
type sharedAQM struct {
	mu              sync.Mutex
	rateBytesPerSec float64
	maxQueueDelay   time.Duration
	codelTarget     time.Duration
	codelInterval   time.Duration

	nextTxTime   time.Time
	firstAboveAt time.Time
	dropping     bool
	dropNext     time.Time
	dropCount    int
	qDrops       atomic.Int64
	passedBytes  atomic.Int64
}

func newSharedCoDelAQM(mbps float64, maxQueue, target, interval time.Duration) *sharedAQM {
	return &sharedAQM{
		rateBytesPerSec: mbps * 1e6 / 8.0,
		maxQueueDelay:   maxQueue,
		codelTarget:     target,
		codelInterval:   interval,
	}
}

func (q *sharedAQM) controlLaw(t time.Time, count int) time.Time {
	return t.Add(time.Duration(float64(q.codelInterval) / math.Sqrt(float64(max(1, count)))))
}

func (q *sharedAQM) enqueue(now time.Time, pktLen int) (txDone time.Time, dropped bool) {
	serDur := time.Duration(float64(pktLen) / q.rateBytesPerSec * float64(time.Second))
	q.mu.Lock()
	defer q.mu.Unlock()

	var sojourn time.Duration
	if q.nextTxTime.After(now) {
		sojourn = q.nextTxTime.Sub(now)
	}
	if q.maxQueueDelay > 0 && sojourn+serDur > q.maxQueueDelay {
		q.qDrops.Add(1)
		return time.Time{}, true
	}

	if q.codelTarget > 0 {
		if sojourn < q.codelTarget {
			q.firstAboveAt = time.Time{}
			q.dropping = false
		} else {
			if q.firstAboveAt.IsZero() {
				q.firstAboveAt = now
			}
			if !q.dropping {
				if now.Sub(q.firstAboveAt) >= q.codelInterval {
					q.dropping = true
					q.dropCount = 1
					q.dropNext = q.controlLaw(now, q.dropCount)
					q.qDrops.Add(1)
					return time.Time{}, true
				}
			} else if !now.Before(q.dropNext) {
				q.dropCount++
				q.dropNext = q.controlLaw(q.dropNext, q.dropCount)
				q.qDrops.Add(1)
				return time.Time{}, true
			}
		}
	}

	if q.nextTxTime.Before(now) {
		q.nextTxTime = now.Add(serDur)
	} else {
		q.nextTxTime = q.nextTxTime.Add(serDur)
	}
	q.passedBytes.Add(int64(pktLen))
	return q.nextTxTime, false
}

type sharedAQMConn struct {
	net.PacketConn
	aqm         *sharedAQM
	mu          sync.Mutex
	rng         *mrand.Rand
	oneWayDelay time.Duration
	dropProb    float64
	skipInitial int
	sentPkts    atomic.Int64
	sentBytes   atomic.Int64
}

func newSharedAQMConn(t *testing.T, aqm *sharedAQM, oneWay time.Duration, dropProb float64, seed int64) *sharedAQMConn {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	return &sharedAQMConn{
		PacketConn:  pc,
		aqm:         aqm,
		rng:         mrand.New(mrand.NewSource(seed)),
		oneWayDelay: oneWay,
		dropProb:    dropProb,
		skipInitial: 12,
	}
}

func (c *sharedAQMConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n := c.sentPkts.Add(1)
	c.sentBytes.Add(int64(len(p)))
	now := time.Now()
	txDone, qDrop := c.aqm.enqueue(now, len(p))
	if qDrop {
		return len(p), nil
	}
	if n > int64(c.skipInitial) && c.dropProb > 0 {
		c.mu.Lock()
		drop := c.rng.Float64() < c.dropProb
		c.mu.Unlock()
		if drop {
			return len(p), nil
		}
	}
	deliverAt := txDone.Add(c.oneWayDelay)
	wait := time.Until(deliverAt)
	cp := make([]byte, len(p))
	copy(cp, p)
	if wait <= 0 {
		_, _ = c.PacketConn.WriteTo(cp, addr)
	} else {
		time.AfterFunc(wait, func() {
			_, _ = c.PacketConn.WriteTo(cp, addr)
		})
	}
	return len(p), nil
}

func getFECBenchTLSConfigs(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	return generateTestTLSConfig(t), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}
}

type controlBulkRes struct {
	goodputMbps   float64
	shannonPct    float64
	winWireRatio  float64
	fullWireRatio float64
	totalAppMB    float64
	fecRec        uint64
	retxSaved     uint64
}

// runControlBulk measures 2s warmup + 5s steady bulk goodput AND exact full-transfer
// wire ratio (totalWireBytes / totalAppBytes across the entire transfer, eliminating
// timed-window pipe-boundary skew).
func runControlBulk(
	t *testing.T,
	linkMbps float64,
	oneWay time.Duration,
	fwdLoss float64,
	enableFEC bool,
	lossTolerantBBR bool,
	seed int64,
) controlBulkRes {
	t.Helper()
	srvTLS, cliTLS := getFECBenchTLSConfigs(t)
	srvLink := newFlexibleLinkConn(t, linkMbps, oneWay, seed+1)
	defer srvLink.Close()
	cliLink := newFlexibleLinkConn(t, linkMbps, oneWay, seed)
	cliLink.dropProb = fwdLoss
	defer cliLink.Close()

	srvTr := &Transport{Conn: srvLink}
	defer srvTr.Close()
	cliTr := &Transport{Conn: cliLink}
	defer cliTr.Close()

	qCfg := &Config{
		InitialPacketSize:              1400,
		DisablePathMTUDiscovery:        true,
		EnableFEC:                      enableFEC,
		EnableBBRv3:                    true,
		InitialStreamReceiveWindow:     32 << 20,
		MaxStreamReceiveWindow:         64 << 20,
		InitialConnectionReceiveWindow: 48 << 20,
		MaxConnectionReceiveWindow:     96 << 20,
		MaxIdleTimeout:                 15 * time.Second,
	}
	ln, err := srvTr.Listen(srvTLS, qCfg)
	require.NoError(t, err)
	defer ln.Close()

	var totalAppBytes atomic.Int64
	var measureAppBytes atomic.Int64
	var measuring atomic.Bool
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		c, err := ln.Accept(ctx)
		if err != nil {
			return
		}
		defer c.CloseWithError(0, "done")
		st, err := c.AcceptStream(ctx)
		if err != nil {
			return
		}
		buf := make([]byte, 128*1024)
		for {
			n, rerr := st.Read(buf)
			if n > 0 {
				totalAppBytes.Add(int64(n))
				if measuring.Load() {
					measureAppBytes.Add(int64(n))
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, err := cliTr.Dial(ctx, srvLink.LocalAddr(), cliTLS, qCfg)
	require.NoError(t, err)
	defer conn.CloseWithError(0, "done")
	if !enableFEC && lossTolerantBBR {
		conn.UseBBRv3(true)
	}

	st, err := conn.OpenStreamSync(ctx)
	require.NoError(t, err)

	stopSend := make(chan struct{})
	var sendErr error
	sendDone := make(chan struct{})
	go func() {
		defer close(sendDone)
		chunk := make([]byte, 64*1024)
		for i := range chunk {
			chunk[i] = byte(i)
		}
		for {
			select {
			case <-stopSend:
				_ = st.Close()
				return
			default:
				if _, werr := st.Write(chunk); werr != nil {
					sendErr = werr
					return
				}
			}
		}
	}()

	time.Sleep(2 * time.Second)
	wireBefore := cliLink.sentBytes.Load()
	measuring.Store(true)
	t0 := time.Now()
	time.Sleep(5 * time.Second)
	measuring.Store(false)
	elapsed := time.Since(t0).Seconds()
	wireAfter := cliLink.sentBytes.Load()
	close(stopSend)
	<-sendDone
	// Wait for receiver to finish draining FIN so fullWireRatio has zero boundary skew.
	select {
	case <-srvDone:
	case <-time.After(5 * time.Second):
	}
	require.NoError(t, sendErr)

	stats := conn.ConnectionStats()
	appWin := float64(measureAppBytes.Load())
	wireWin := float64(wireAfter - wireBefore)
	appTot := float64(totalAppBytes.Load())
	wireTot := float64(cliLink.sentBytes.Load())

	goodput := appWin * 8.0 / elapsed / 1e6
	shannon := linkMbps * (1.0 - fwdLoss)
	return controlBulkRes{
		goodputMbps:   goodput,
		shannonPct:    goodput / shannon * 100.0,
		winWireRatio:  wireWin / max(appWin, 1),
		fullWireRatio: wireTot / max(appTot, 1),
		totalAppMB:    appTot / (1024 * 1024),
		fecRec:        stats.FECRecoveredPackets,
		retxSaved:     stats.FECRetransmissionsSaved,
	}
}

func runControlVideo60fps(
	t *testing.T,
	linkMbps float64,
	oneWay time.Duration,
	fwdLoss float64,
	enableFEC bool,
	lossTolerantBBR bool,
	seed int64,
) (p50, p95, p99 float64) {
	t.Helper()
	srvTLS, cliTLS := getFECBenchTLSConfigs(t)
	srvLink := newFlexibleLinkConn(t, linkMbps, oneWay, seed+1)
	defer srvLink.Close()
	cliLink := newFlexibleLinkConn(t, linkMbps, oneWay, seed)
	cliLink.dropProb = fwdLoss
	defer cliLink.Close()

	srvTr := &Transport{Conn: srvLink}
	defer srvTr.Close()
	cliTr := &Transport{Conn: cliLink}
	defer cliTr.Close()

	qCfg := &Config{
		InitialPacketSize:              1400,
		DisablePathMTUDiscovery:        true,
		EnableFEC:                      enableFEC,
		EnableBBRv3:                    true,
		InitialStreamReceiveWindow:     32 << 20,
		MaxStreamReceiveWindow:         64 << 20,
		InitialConnectionReceiveWindow: 48 << 20,
		MaxConnectionReceiveWindow:     96 << 20,
		MaxIdleTimeout:                 15 * time.Second,
	}
	ln, err := srvTr.Listen(srvTLS, qCfg)
	require.NoError(t, err)
	defer ln.Close()

	const (
		warmupFrames = 40
		totalFrames  = 240
		frameSize    = 4096
		frameGap     = 16667 * time.Microsecond
	)
	lats := make([]float64, 0, totalFrames-warmupFrames)
	srvDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		c, err := ln.Accept(ctx)
		if err != nil {
			srvDone <- err
			return
		}
		defer c.CloseWithError(0, "done")
		st, err := c.AcceptStream(ctx)
		if err != nil {
			srvDone <- err
			return
		}
		buf := make([]byte, frameSize)
		for i := range totalFrames {
			if _, err := io.ReadFull(st, buf); err != nil {
				srvDone <- err
				return
			}
			sentNs := int64(binary.BigEndian.Uint64(buf[:8]))
			if i >= warmupFrames {
				lats = append(lats, float64(time.Now().UnixNano()-sentNs)/1e6)
			}
		}
		srvDone <- nil
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, err := cliTr.Dial(ctx, srvLink.LocalAddr(), cliTLS, qCfg)
	require.NoError(t, err)
	defer conn.CloseWithError(0, "done")
	if !enableFEC && lossTolerantBBR {
		conn.UseBBRv3(true)
	}
	st, err := conn.OpenStreamSync(ctx)
	require.NoError(t, err)

	frame := make([]byte, frameSize)
	for range totalFrames {
		binary.BigEndian.PutUint64(frame[:8], uint64(time.Now().UnixNano()))
		_, err := st.Write(frame)
		require.NoError(t, err)
		time.Sleep(frameGap)
	}
	require.NoError(t, st.Close())
	require.NoError(t, <-srvDone)

	slices.Sort(lats)
	pct := func(q float64) float64 {
		idx := min(len(lats)-1, int(float64(len(lats)-1)*q))
		return lats[idx]
	}
	return pct(0.50), pct(0.95), pct(0.99)
}

func TestBraid_Control_BBRCompNoFEC(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping control baseline benchmark in -short mode")
	}
	const (
		linkMbps = 250.0
		oneWay   = 100 * time.Millisecond
	)
	for idx, loss := range []float64{0.10, 0.20, 0.40} {
		seed := int64(7100 + idx*100)
		plain := runControlBulk(t, linkMbps, oneWay, loss, false, false, seed)
		compNoFEC := runControlBulk(t, linkMbps, oneWay, loss, false, true, seed+10)
		fullBraid := runControlBulk(t, linkMbps, oneWay, loss, true, true, seed+20)
		t.Logf("[CONTROL-BULK %.0f%%] PlainBBRv3=%.2fM (%.1f%%Sh, FullWire=%.2fx) | BBRv3+Comp(NoFEC)=%.2fM (%.1f%%Sh, FullWire=%.2fx) | Braid-QUIC=%.2fM (%.1f%%Sh, WinWire=%.2fx, FullWire=%.2fx, Saved=%d)",
			loss*100,
			plain.goodputMbps, plain.shannonPct, plain.fullWireRatio,
			compNoFEC.goodputMbps, compNoFEC.shannonPct, compNoFEC.fullWireRatio,
			fullBraid.goodputMbps, fullBraid.shannonPct, fullBraid.winWireRatio, fullBraid.fullWireRatio, fullBraid.retxSaved,
		)
		require.Greater(t, fullBraid.shannonPct, 72.0)

		p50A, p95A, p99A := runControlVideo60fps(t, linkMbps, oneWay, loss, false, false, seed+30)
		p50B, p95B, p99B := runControlVideo60fps(t, linkMbps, oneWay, loss, false, true, seed+40)
		p50C, p95C, p99C := runControlVideo60fps(t, linkMbps, oneWay, loss, true, true, seed+50)
		t.Logf("[CONTROL-VIDEO60 %.0f%%] PlainBBRv3 P50=%.1f P95=%.1f P99=%.1fms | BBRv3+Comp(NoFEC) P50=%.1f P95=%.1f P99=%.1fms | Braid-QUIC P50=%.1f P95=%.1f P99=%.1fms (%.1fx vs CompNoFEC)",
			loss*100,
			p50A, p95A, p99A,
			p50B, p95B, p99B,
			p50C, p95C, p99C,
			p99B/max(p99C, 1),
		)
	}
}

func runSharedAQMTwoFlow(
	t *testing.T,
	label string,
	aqm *sharedAQM,
	oneWay time.Duration,
	fecA, fecB bool,
	seed int64,
) (mbpsA, mbpsB, jain, wireA, wireB, winWireA, winWireB float64, qDrops int64) {
	t.Helper()
	srvTLS, cliTLS := getFECBenchTLSConfigs(t)

	// Capture outputs via shared struct pointers.
	type flowRes struct {
		mbps    float64
		wire    float64
		winWire float64
	}
	resA, resB := &flowRes{}, &flowRes{}
	launch := func(enableFEC bool, s int64, dst *flowRes, startCh chan struct{}) chan struct{} {
		srvLink := newFlexibleLinkConn(t, 250, oneWay, s+1)
		cliLink := newSharedAQMConn(t, aqm, oneWay, 0, s)
		srvTr := &Transport{Conn: srvLink}
		cliTr := &Transport{Conn: cliLink}
		qCfg := &Config{
			EnableFEC:                      enableFEC,
			EnableBBRv3:                    true,
			InitialStreamReceiveWindow:     32 << 20,
			MaxStreamReceiveWindow:         64 << 20,
			InitialConnectionReceiveWindow: 48 << 20,
			MaxConnectionReceiveWindow:     96 << 20,
			MaxIdleTimeout:                 15 * time.Second,
		}
		ln, err := srvTr.Listen(srvTLS, qCfg)
		require.NoError(t, err)
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer ln.Close()
			defer srvTr.Close()
			defer cliTr.Close()
			defer srvLink.Close()
			defer cliLink.Close()

			var totalApp, winApp atomic.Int64
			var measuring atomic.Bool
			srvFin := make(chan struct{})
			go func() {
				defer close(srvFin)
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				c, err := ln.Accept(ctx)
				if err != nil {
					return
				}
				defer c.CloseWithError(0, "done")
				st, err := c.AcceptStream(ctx)
				if err != nil {
					return
				}
				buf := make([]byte, 128*1024)
				for {
					n, rerr := st.Read(buf)
					if n > 0 {
						totalApp.Add(int64(n))
						if measuring.Load() {
							winApp.Add(int64(n))
						}
					}
					if rerr != nil {
						return
					}
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			conn, err := cliTr.Dial(ctx, srvLink.LocalAddr(), cliTLS, qCfg)
			if err != nil {
				return
			}
			defer conn.CloseWithError(0, "done")
			st, err := conn.OpenStreamSync(ctx)
			if err != nil {
				return
			}
			<-startCh
			stop := make(chan struct{})
			go func() {
				chunk := make([]byte, 64*1024)
				for {
					select {
					case <-stop:
						_ = st.Close()
						return
					default:
						if _, werr := st.Write(chunk); werr != nil {
							return
						}
					}
				}
			}()
			time.Sleep(2 * time.Second)
			wireBefore := cliLink.sentBytes.Load()
			measuring.Store(true)
			t0 := time.Now()
			time.Sleep(5 * time.Second)
			measuring.Store(false)
			el := time.Since(t0).Seconds()
			wireAfter := cliLink.sentBytes.Load()
			close(stop)
			select {
			case <-srvFin:
			case <-time.After(3 * time.Second):
			}
			dst.mbps = float64(winApp.Load()) * 8.0 / el / 1e6
			dst.wire = float64(cliLink.sentBytes.Load()) / max(float64(totalApp.Load()), 1)
			dst.winWire = float64(wireAfter-wireBefore) / max(float64(winApp.Load()), 1)
		}()
		return done
	}
	startCh := make(chan struct{})
	doneA := launch(fecA, seed, resA, startCh)
	var doneB chan struct{}
	if label != "single" {
		doneB = launch(fecB, seed+100, resB, startCh)
	}
	time.Sleep(250 * time.Millisecond)
	close(startCh)
	<-doneA
	if doneB != nil {
		<-doneB
	}
	mbpsA, mbpsB = resA.mbps, resB.mbps
	wireA, wireB = resA.wire, resB.wire
	winWireA, winWireB = resA.winWire, resB.winWire
	if doneB != nil && (mbpsA+mbpsB) > 0 {
		s := mbpsA + mbpsB
		jain = (s * s) / (2.0 * (mbpsA*mbpsA + mbpsB*mbpsB))
	}
	return mbpsA, mbpsB, jain, wireA, wireB, winWireA, winWireB, aqm.qDrops.Load()
}

func TestBraid_ShallowBufferAndAQM(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping shallow buffer / AQM audit test in -short mode")
	}
	const oneWay = 100 * time.Millisecond

	// 1. 10ms Shallow Tail-Drop FIFO (250 Mbps / 200 ms RTT, 0% random loss)
	aqmShallow1 := newSharedCoDelAQM(250, 10*time.Millisecond, 0, 0)
	m1, _, _, w1, _, ww1, _, d1 := runSharedAQMTwoFlow(t, "single", aqmShallow1, oneWay, true, false, 8100)
	t.Logf("[SHALLOW-10ms-FIFO 1-Flow] Braid-QUIC=%.2fM FullWire=%.2fx SteadyWire=%.2fx qDrops=%d", m1, w1, ww1, d1)

	aqmShallow2 := newSharedCoDelAQM(250, 10*time.Millisecond, 0, 0)
	mA, mB, jS, wA, wB, wwA, wwB, dS := runSharedAQMTwoFlow(t, "pair", aqmShallow2, oneWay, true, false, 8200)
	t.Logf("[SHALLOW-10ms-FIFO 2-Flow Braid vs PlainBBRv3] Braid=%.2fM (Full=%.2fx Steady=%.2fx) Plain=%.2fM (Full=%.2fx Steady=%.2fx) Agg=%.2fM Jain=%.3f qDrops=%d",
		mA, wA, wwA, mB, wB, wwB, mA+mB, jS, dS)

	// 2. CoDel-style AQM (5ms target, 100ms interval, 50ms hard cap, 250 Mbps / 200 ms RTT, 0% random loss)
	aqmCodel1 := newSharedCoDelAQM(250, 50*time.Millisecond, 5*time.Millisecond, 100*time.Millisecond)
	c1, _, _, cw1, _, cww1, _, cd1 := runSharedAQMTwoFlow(t, "single", aqmCodel1, oneWay, true, false, 8300)
	t.Logf("[CODEL-5ms-AQM 1-Flow] Braid-QUIC=%.2fM FullWire=%.2fx SteadyWire=%.2fx qDrops=%d", c1, cw1, cww1, cd1)

	aqmCodel2 := newSharedCoDelAQM(250, 50*time.Millisecond, 5*time.Millisecond, 100*time.Millisecond)
	cA, cB, jC, cwA, cwB, cwwA, cwwB, cd2 := runSharedAQMTwoFlow(t, "pair", aqmCodel2, oneWay, true, false, 8400)
	t.Logf("[CODEL-5ms-AQM 2-Flow Braid vs PlainBBRv3] Braid=%.2fM (Full=%.2fx Steady=%.2fx) Plain=%.2fM (Full=%.2fx Steady=%.2fx) Agg=%.2fM Jain=%.3f qDrops=%d",
		cA, cwA, cwwA, cB, cwB, cwwB, cA+cB, jC, cd2)
}

func TestBurst_RateCliffVoIP(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping VoIP rate cliff audit test in -short mode")
	}
	const (
		linkMbps = 250.0
		oneWay   = 100 * time.Millisecond
		fwdLoss  = 0.20
		msgBytes = 200
	)
	spacings := []struct {
		name string
		gap  time.Duration
		msgs int
	}{
		{"7.5ms (just below T_deb=8ms)", 7500 * time.Microsecond, 240},
		{"8.5ms (just above T_deb=8ms)", 8500 * time.Microsecond, 240},
		{"10ms (100pps VoIP)", 10 * time.Millisecond, 220},
		{"20ms (50pps VoIP)", 20 * time.Millisecond, 160},
		{"150ms (isolated 1-pkt RPC)", 150 * time.Millisecond, 40},
	}

	var prevRatio float64
	for i, sp := range spacings {
		srvTLS, cliTLS := getFECBenchTLSConfigs(t)
		srvLink := newFlexibleLinkConn(t, linkMbps, oneWay, int64(9100+i*10+1))
		cliLink := newFlexibleLinkConn(t, linkMbps, oneWay, int64(9100+i*10))
		cliLink.dropProb = fwdLoss

		srvTr := &Transport{Conn: srvLink}
		cliTr := &Transport{Conn: cliLink}
		qCfg := &Config{
			EnableFEC:                      true,
			EnableBBRv3:                    true,
			InitialStreamReceiveWindow:     16 << 20,
			MaxStreamReceiveWindow:         32 << 20,
			InitialConnectionReceiveWindow: 24 << 20,
			MaxConnectionReceiveWindow:     48 << 20,
			MaxIdleTimeout:                 15 * time.Second,
		}
		ln, err := srvTr.Listen(srvTLS, qCfg)
		require.NoError(t, err)

		warmup := min(30, sp.msgs/4)
		lats := make([]float64, 0, sp.msgs-warmup)
		srvDone := make(chan error, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			c, err := ln.Accept(ctx)
			if err != nil {
				srvDone <- err
				return
			}
			defer c.CloseWithError(0, "done")
			st, err := c.AcceptStream(ctx)
			if err != nil {
				srvDone <- err
				return
			}
			buf := make([]byte, msgBytes)
			for m := range sp.msgs {
				if _, err := io.ReadFull(st, buf); err != nil {
					srvDone <- err
					return
				}
				sentNs := int64(binary.BigEndian.Uint64(buf[:8]))
				if m >= warmup {
					lats = append(lats, float64(time.Now().UnixNano()-sentNs)/1e6)
				}
			}
			srvDone <- nil
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		conn, err := cliTr.Dial(ctx, srvLink.LocalAddr(), cliTLS, qCfg)
		require.NoError(t, err)
		st, err := conn.OpenStreamSync(ctx)
		require.NoError(t, err)

		wireBefore := cliLink.sentBytes.Load()
		pkt := make([]byte, msgBytes)
		for m := range sp.msgs {
			if m == warmup {
				wireBefore = cliLink.sentBytes.Load()
			}
			binary.BigEndian.PutUint64(pkt[:8], uint64(time.Now().UnixNano()))
			_, err := st.Write(pkt)
			require.NoError(t, err)
			time.Sleep(sp.gap)
		}
		require.NoError(t, st.Close())
		require.NoError(t, <-srvDone)
		wireUsed := cliLink.sentBytes.Load() - wireBefore
		appUsed := int64((sp.msgs - warmup) * msgBytes)
		wireRatio := float64(wireUsed) / float64(appUsed)
		stats := conn.ConnectionStats()

		conn.CloseWithError(0, "done")
		cancel()
		ln.Close()
		srvTr.Close()
		cliTr.Close()
		srvLink.Close()
		cliLink.Close()

		slices.Sort(lats)
		p50 := lats[int(float64(len(lats)-1)*0.50)]
		p99 := lats[int(float64(len(lats)-1)*0.99)]
		t.Logf("[VOIP-CLIFF %-28s] WireRatio=%.2fx (200B pkt incl. QUIC hdr) P50=%.1fms P99=%.1fms RepairsSent=%d FECRec=%d",
			sp.name, wireRatio, p50, p99, stats.FECRepairsSent, stats.FECRecoveredPackets)
		if i == 1 {
			// Verify no order-of-magnitude rate cliff crossing 7.5ms -> 8.5ms!
			require.Less(t, wireRatio/max(prevRatio, 0.1), 1.6, "rate cliff across T_debounce=8ms: 7.5ms=%.2fx vs 8.5ms=%.2fx", prevRatio, wireRatio)
		}
		prevRatio = wireRatio
	}
}
