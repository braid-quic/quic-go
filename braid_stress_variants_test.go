package quic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"io"
	mrand "math/rand"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// ============================================================================
// Braid-QUIC Extended End-to-End Stress Variants
// Covers:
//   V1: Full-duplex bidirectional bulk + datagrams under asymmetric loss & reordering
//   V2: Shared 250 Mbps / 50 ms tail-drop FIFO bottleneck competing flows & fairness
//   V3: Dynamic mid-stream bandwidth + RTT + loss handover (Wi-Fi -> 4G/LEO -> Wi-Fi)
//   V4: Active QUIC path migration (AddPath -> Probe -> Switch) under FEC & loss
//   V5: High-rate variable-size DATAGRAM storm + concurrent STREAM (0 duplicates)
//   V6: Token-bucket policer + micro-blackouts + 60-stream cancel/reset chaos
// ============================================================================

// sharedFIFO models a single physical bottleneck link (serialization rate + finite
// tail-drop queue) shared concurrently by multiple competing QUIC flows.
type sharedFIFO struct {
	mu              sync.Mutex
	rateBytesPerSec float64
	maxQueueDelay   time.Duration
	nextTxTime      time.Time
	qDrops          atomic.Int64
	passedBytes     atomic.Int64
}

func newSharedFIFO(mbps float64, maxQueueDelay time.Duration) *sharedFIFO {
	return &sharedFIFO{
		rateBytesPerSec: mbps * 1e6 / 8.0,
		maxQueueDelay:   maxQueueDelay,
	}
}

func (q *sharedFIFO) enqueue(now time.Time, pktLen int) (txDone time.Time, dropped bool) {
	serDur := time.Duration(float64(pktLen) / q.rateBytesPerSec * float64(time.Second))
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.nextTxTime.Before(now) {
		q.nextTxTime = now.Add(serDur)
		q.passedBytes.Add(int64(pktLen))
		return q.nextTxTime, false
	}
	if q.maxQueueDelay > 0 && q.nextTxTime.Sub(now)+serDur > q.maxQueueDelay {
		q.qDrops.Add(1)
		return time.Time{}, true
	}
	q.nextTxTime = q.nextTxTime.Add(serDur)
	q.passedBytes.Add(int64(pktLen))
	return q.nextTxTime, false
}

type sharedBottleneckConn struct {
	net.PacketConn
	fifo        *sharedFIFO
	mu          sync.Mutex
	rng         *mrand.Rand
	oneWayDelay time.Duration
	dropProb    float64
	skipInitial int
	sentPkts    atomic.Int64
	sentBytes   atomic.Int64
}

func newSharedBottleneckConn(t *testing.T, fifo *sharedFIFO, oneWay time.Duration, dropProb float64, seed int64) *sharedBottleneckConn {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	return &sharedBottleneckConn{
		PacketConn:  pc,
		fifo:        fifo,
		rng:         mrand.New(mrand.NewSource(seed)),
		oneWayDelay: oneWay,
		dropProb:    dropProb,
		skipInitial: 12,
	}
}

func (c *sharedBottleneckConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n := c.sentPkts.Add(1)
	c.sentBytes.Add(int64(len(p)))
	now := time.Now()
	txDone, qDrop := c.fifo.enqueue(now, len(p))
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

// dynamicProfileConn supports live changes to bandwidth, one-way RTT, random loss,
// and temporary blackouts mid-connection (simulating cellular/LEO handovers).
type linkProfile struct {
	mbps       float64
	oneWay     time.Duration
	dropProb   float64
	maxQueue   time.Duration
	blackoutOn bool
}

type dynamicProfileConn struct {
	net.PacketConn
	mu          sync.Mutex
	rng         *mrand.Rand
	profileFn   func(elapsed time.Duration) linkProfile
	startTime   time.Time
	skipInitial int
	nextTxTime  time.Time
	sentPkts    atomic.Int64
	sentBytes   atomic.Int64
	droppedPkts atomic.Int64
}

func newDynamicProfileConn(t *testing.T, seed int64, fn func(elapsed time.Duration) linkProfile) *dynamicProfileConn {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	return &dynamicProfileConn{
		PacketConn:  pc,
		rng:         mrand.New(mrand.NewSource(seed)),
		profileFn:   fn,
		startTime:   time.Now(),
		skipInitial: 12,
	}
}

func (c *dynamicProfileConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n := c.sentPkts.Add(1)
	c.sentBytes.Add(int64(len(p)))

	c.mu.Lock()
	now := time.Now()
	prof := c.profileFn(now.Sub(c.startTime))
	if n > int64(c.skipInitial) && (prof.blackoutOn || (prof.dropProb > 0 && c.rng.Float64() < prof.dropProb)) {
		c.mu.Unlock()
		c.droppedPkts.Add(1)
		return len(p), nil
	}
	rateBps := prof.mbps * 1e6 / 8.0
	if rateBps <= 0 {
		rateBps = 1e6
	}
	serDur := time.Duration(float64(len(p)) / rateBps * float64(time.Second))
	var txDone time.Time
	if c.nextTxTime.Before(now) {
		c.nextTxTime = now.Add(serDur)
		txDone = c.nextTxTime
	} else if prof.maxQueue > 0 && c.nextTxTime.Sub(now)+serDur > prof.maxQueue {
		c.mu.Unlock()
		c.droppedPkts.Add(1)
		return len(p), nil
	} else {
		c.nextTxTime = c.nextTxTime.Add(serDur)
		txDone = c.nextTxTime
	}
	c.mu.Unlock()

	wait := time.Until(txDone.Add(prof.oneWay))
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

func makeDeterministicData(seed byte, n int) ([]byte, [32]byte) {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte((i*131 + int(seed)*17 + (i >> 8)) & 0xFF)
	}
	return b, sha256.Sum256(b)
}

// ============================================================================
// V1: Simultaneous Full-Duplex Bidirectional Heavy Load (Streams + Datagrams)
//     under Asymmetric Loss (20% fwd / 15% rev) + Reordering (8% / 5%)
// ============================================================================
func TestStressVar_1_FullDuplexBidirectional_AsymLossAndReorder(t *testing.T) {
	if testing.Short() {
		t.Skip("long stress variant skipped with -short")
	}

	const streamBytes = 6 * 1024 * 1024 // 6 MB each direction simultaneously
	const numDgrams = 200

	cliPayload, cliHash := makeDeterministicData(1, streamBytes)
	srvPayload, srvHash := makeDeterministicData(2, streamBytes)

	srvLink := newFlexibleLinkConn(t, 120.0, 50*time.Millisecond, 9501)
	srvLink.dropProb = 0.15
	srvLink.reorderProb = 0.05
	srvLink.reorderMax = 25 * time.Millisecond
	defer srvLink.Close()

	cliLink := newFlexibleLinkConn(t, 120.0, 50*time.Millisecond, 9502)
	cliLink.dropProb = 0.20
	cliLink.reorderProb = 0.08
	cliLink.reorderMax = 30 * time.Millisecond
	defer cliLink.Close()

	srvTr := &Transport{Conn: srvLink}
	defer srvTr.Close()
	cliTr := &Transport{Conn: cliLink}
	defer cliTr.Close()

	cfg := &Config{
		InitialPacketSize:              1350,
		InitialStreamReceiveWindow:     16 << 20,
		MaxStreamReceiveWindow:         32 << 20,
		InitialConnectionReceiveWindow: 24 << 20,
		MaxConnectionReceiveWindow:     48 << 20,
		EnableBBRv2:                    true,
		EnableFEC:                      true,
		EnableDatagrams:                true,
		DisablePathMTUDiscovery:        true,
	}

	ln, err := srvTr.Listen(generateTestTLSConfig(t), cfg)
	require.NoError(t, err)
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var srvRxHash [32]byte
	var srvDgramDups, srvDgramRecv atomic.Int64
	var srvErr atomic.Value
	srvStreamDone := make(chan struct{})
	srvDone := make(chan struct{})

	go func() {
		defer close(srvDone)
		conn, err := ln.Accept(ctx)
		if err != nil {
			srvErr.Store(err)
			close(srvStreamDone)
			return
		}
		var wg sync.WaitGroup
		// Server receives client's datagrams and checks uniqueness.
		wg.Add(1)
		go func() {
			defer wg.Done()
			seen := make(map[uint32]bool, numDgrams)
			for {
				dg, err := conn.ReceiveDatagram(ctx)
				if err != nil {
					return
				}
				if len(dg) < 4 {
					continue
				}
				id := binary.BigEndian.Uint32(dg[:4])
				if seen[id] {
					srvDgramDups.Add(1)
				} else {
					seen[id] = true
					srvDgramRecv.Add(1)
				}
			}
		}()
		// Server opens reverse stream and blasts srvPayload while sending datagrams.
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, err := conn.OpenUniStreamSync(ctx)
			if err != nil {
				srvErr.Store(err)
				return
			}
			if _, err := st.Write(srvPayload); err != nil {
				srvErr.Store(err)
				return
			}
			_ = st.Close()
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < numDgrams; i++ {
				msg := make([]byte, 80+(i%400))
				binary.BigEndian.PutUint32(msg[:4], uint32(i))
				_ = conn.SendDatagram(msg)
				if i%10 == 9 {
					time.Sleep(5 * time.Millisecond)
				}
			}
		}()
		// Server reads client's unidirectional stream.
		st, err := conn.AcceptUniStream(ctx)
		if err != nil {
			srvErr.Store(err)
			close(srvStreamDone)
			return
		}
		got, err := io.ReadAll(st)
		if err != nil {
			srvErr.Store(err)
			close(srvStreamDone)
			return
		}
		srvRxHash = sha256.Sum256(got)
		close(srvStreamDone)
		<-ctx.Done()
		wg.Wait()
	}()

	start := time.Now()
	cliConn, err := cliTr.Dial(ctx, srvLink.LocalAddr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}, cfg)
	require.NoError(t, err)
	defer cliConn.CloseWithError(0, "done")

	var cliRxHash [32]byte
	var cliDgramDups, cliDgramRecv atomic.Int64
	var cliWG sync.WaitGroup

	cliWG.Add(1)
	go func() {
		defer cliWG.Done()
		seen := make(map[uint32]bool, numDgrams)
		for {
			dg, err := cliConn.ReceiveDatagram(ctx)
			if err != nil {
				return
			}
			if len(dg) < 4 {
				continue
			}
			id := binary.BigEndian.Uint32(dg[:4])
			if seen[id] {
				cliDgramDups.Add(1)
			} else {
				seen[id] = true
				cliDgramRecv.Add(1)
			}
		}
	}()

	var revDone sync.WaitGroup
	revDone.Add(1)
	var revErr error
	go func() {
		defer revDone.Done()
		st, err := cliConn.AcceptUniStream(ctx)
		if err != nil {
			revErr = err
			return
		}
		got, err := io.ReadAll(st)
		if err != nil {
			revErr = err
			return
		}
		cliRxHash = sha256.Sum256(got)
	}()

	var fwdDone sync.WaitGroup
	fwdDone.Add(1)
	var fwdErr error
	go func() {
		defer fwdDone.Done()
		st, err := cliConn.OpenUniStreamSync(ctx)
		if err != nil {
			fwdErr = err
			return
		}
		if _, err := st.Write(cliPayload); err != nil {
			fwdErr = err
			return
		}
		fwdErr = st.Close()
	}()

	for i := 0; i < numDgrams; i++ {
		msg := make([]byte, 80+(i%400))
		binary.BigEndian.PutUint32(msg[:4], uint32(i))
		_ = cliConn.SendDatagram(msg)
		if i%10 == 9 {
			time.Sleep(5 * time.Millisecond)
		}
	}

	fwdDone.Wait()
	revDone.Wait()
	<-srvStreamDone
	elapsed := time.Since(start)
	require.NoError(t, fwdErr)
	require.NoError(t, revErr)

	// Allow trailing datagrams (and their 1-RTT FEC repairs) to finish arriving before closing.
	time.Sleep(250 * time.Millisecond)

	cancel()
	cliConn.CloseWithError(0, "done")
	<-srvDone
	cliWG.Wait()

	if v := srvErr.Load(); v != nil {
		t.Fatalf("server error: %v", v)
	}
	require.Equal(t, cliHash, srvRxHash)
	require.Equal(t, srvHash, cliRxHash)
	require.Zero(t, srvDgramDups.Load(), "server observed duplicate FEC datagrams")
	require.Zero(t, cliDgramDups.Load(), "client observed duplicate FEC datagrams")
	require.Greater(t, srvDgramRecv.Load(), int64(numDgrams*75/100))
	require.Greater(t, cliDgramRecv.Load(), int64(numDgrams*75/100))

	st := cliConn.ConnectionStats()
	totalMbps := float64(2*streamBytes*8) / (elapsed.Seconds() * 1e6)
	t.Logf("V1 Full-Duplex (120M/100ms, 20%%/15%% loss + 8%%/5%% reorder): 12MB bi-dir in %v (agg %.1f Mbps) | dgrams srv=%d/%d cli=%d/%d (0 dups) | cliFEC rec=%d saved=%d",
		elapsed.Round(time.Millisecond), totalMbps, srvDgramRecv.Load(), numDgrams, cliDgramRecv.Load(), numDgrams, st.FECRecoveredPackets, st.FECRetransmissionsSaved)
}

// ============================================================================
// V2: Shared 250 Mbps / 50 ms Tail-Drop FIFO Bottleneck — Competing Flows & Fairness
// ============================================================================
func TestStressVar_2_SharedBottleneck_CompetingFlows(t *testing.T) {
	if testing.Short() {
		t.Skip("long stress variant skipped with -short")
	}

	runCompetition := func(name string, dropProb float64, fecA, fecB bool) {
		t.Run(name, func(t *testing.T) {
			fifo := newSharedFIFO(250.0, 50*time.Millisecond)
			const oneWay = 50 * time.Millisecond // 100 ms RTT
			const warmup = 1500 * time.Millisecond
			const measure = 4 * time.Second

			startFlow := func(enableFEC bool, seed int64) (getRx func() int64, getWire func() int64, stop func()) {
				srvLink := newFlexibleLinkConn(t, 250.0, oneWay, seed+100)
				cliLink := newSharedBottleneckConn(t, fifo, oneWay, dropProb, seed)
				srvTr := &Transport{Conn: srvLink}
				cliTr := &Transport{Conn: cliLink}

				cfg := &Config{
					InitialPacketSize:              1400,
					InitialStreamReceiveWindow:     24 << 20,
					MaxStreamReceiveWindow:         48 << 20,
					InitialConnectionReceiveWindow: 36 << 20,
					MaxConnectionReceiveWindow:     72 << 20,
					EnableBBRv2:                    true,
					EnableFEC:                      enableFEC,
					DisablePathMTUDiscovery:        true,
				}
				ln, err := srvTr.Listen(generateTestTLSConfig(t), cfg)
				require.NoError(t, err)
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)

				var rx atomic.Int64
				var wg sync.WaitGroup
				wg.Add(1)
				go func() {
					defer wg.Done()
					c, err := ln.Accept(ctx)
					if err != nil {
						return
					}
					st, err := c.AcceptStream(ctx)
					if err != nil {
						return
					}
					buf := make([]byte, 64*1024)
					for {
						n, err := st.Read(buf)
						if n > 0 {
							rx.Add(int64(n))
						}
						if err != nil {
							return
						}
					}
				}()

				cliConn, err := cliTr.Dial(ctx, srvLink.LocalAddr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}, cfg)
				require.NoError(t, err)
				st, err := cliConn.OpenStreamSync(ctx)
				require.NoError(t, err)

				stopWrite := make(chan struct{})
				wg.Add(1)
				go func() {
					defer wg.Done()
					chunk := make([]byte, 64*1024)
					for {
						select {
						case <-stopWrite:
							_ = st.Close()
							return
						default:
							if _, err := st.Write(chunk); err != nil {
								return
							}
						}
					}
				}()

				return rx.Load, cliLink.sentBytes.Load, func() {
					close(stopWrite)
					cancel()
					cliConn.CloseWithError(0, "done")
					ln.Close()
					cliTr.Close()
					srvTr.Close()
					cliLink.Close()
					srvLink.Close()
					wg.Wait()
				}
			}

			rxA, wireA, stopA := startFlow(fecA, 9601)
			defer stopA()
			rxB, wireB, stopB := startFlow(fecB, 9602)
			defer stopB()

			time.Sleep(warmup)
			t0 := time.Now()
			a0, b0 := rxA(), rxB()
			wa0, wb0 := wireA(), wireB()
			time.Sleep(measure)
			dt := time.Since(t0).Seconds()
			da, db := rxA()-a0, rxB()-b0
			dwa, dwb := wireA()-wa0, wireB()-wb0

			mbpsA := float64(da*8) / (dt * 1e6)
			mbpsB := float64(db*8) / (dt * 1e6)
			agg := mbpsA + mbpsB
			jain := 0.0
			if mbpsA > 0 || mbpsB > 0 {
				jain = (agg * agg) / (2.0 * (mbpsA*mbpsA + mbpsB*mbpsB))
			}
			wireRatio := float64(dwa+dwb) / float64(max(1, da+db))
			t.Logf("  %s: FlowA=%.1f Mbps FlowB=%.1f Mbps | Agg=%.1f Mbps | Jain=%.3f | WireRatio=%.2fx | QDrops=%d",
				name, mbpsA, mbpsB, agg, jain, wireRatio, fifo.qDrops.Load())

			require.Greater(t, mbpsA, 25.0, "Flow A starved")
			require.Greater(t, mbpsB, 25.0, "Flow B starved")
			require.Greater(t, agg, 140.0, "aggregate bottleneck utilization collapsed")
		})
	}

	runCompetition("2xAutoFEC_0pctLoss_50msFIFO", 0.0, true, true)
	runCompetition("2xAutoFEC_15pctLoss_50msFIFO", 0.15, true, true)
	runCompetition("AutoFEC_vs_PlainBBRv2_0pctLoss_50msFIFO", 0.0, true, false)
}

// ============================================================================
// V3: Dynamic Mid-Stream Bandwidth + RTT + Loss Handover
//     Phase 1 (0..2.5s): 250 Mbps / 100 ms RTT / 2% loss
//     Phase 2 (2.5..5.5s): 50 Mbps / 240 ms RTT / 15% loss (sudden degradation!)
//     Phase 3 (5.5..8.5s): 200 Mbps / 80 ms RTT / 1% loss (recovery!)
// ============================================================================
func TestStressVar_3_DynamicBandwidthAndRTTShift_Handover(t *testing.T) {
	if testing.Short() {
		t.Skip("long stress variant skipped with -short")
	}

	handover := func(el time.Duration) linkProfile {
		switch {
		case el < 2500*time.Millisecond:
			return linkProfile{mbps: 250, oneWay: 50 * time.Millisecond, dropProb: 0.02, maxQueue: 60 * time.Millisecond}
		case el < 5500*time.Millisecond:
			return linkProfile{mbps: 50, oneWay: 120 * time.Millisecond, dropProb: 0.15, maxQueue: 80 * time.Millisecond}
		default:
			return linkProfile{mbps: 200, oneWay: 40 * time.Millisecond, dropProb: 0.01, maxQueue: 60 * time.Millisecond}
		}
	}

	cliLink := newDynamicProfileConn(t, 9701, handover)
	defer cliLink.Close()
	srvLink := newDynamicProfileConn(t, 9702, func(el time.Duration) linkProfile {
		p := handover(el)
		p.dropProb = 0.02
		return p
	})
	defer srvLink.Close()

	srvTr := &Transport{Conn: srvLink}
	defer srvTr.Close()
	cliTr := &Transport{Conn: cliLink}
	defer cliTr.Close()

	cfg := &Config{
		InitialPacketSize:              1350,
		InitialStreamReceiveWindow:     24 << 20,
		MaxStreamReceiveWindow:         48 << 20,
		InitialConnectionReceiveWindow: 36 << 20,
		MaxConnectionReceiveWindow:     72 << 20,
		EnableBBRv2:                    true,
		EnableFEC:                      true,
		DisablePathMTUDiscovery:        true,
	}

	ln, err := srvTr.Listen(generateTestTLSConfig(t), cfg)
	require.NoError(t, err)
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	var totalRx atomic.Int64
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		conn, err := ln.Accept(ctx)
		if err != nil {
			return
		}
		st, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		buf := make([]byte, 64*1024)
		for {
			n, err := st.Read(buf)
			if n > 0 {
				totalRx.Add(int64(n))
			}
			if err != nil {
				return
			}
		}
	}()

	cliConn, err := cliTr.Dial(ctx, srvLink.LocalAddr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}, cfg)
	require.NoError(t, err)
	defer cliConn.CloseWithError(0, "done")
	st, err := cliConn.OpenStreamSync(ctx)
	require.NoError(t, err)

	stopWrite := make(chan struct{})
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		chunk := make([]byte, 64*1024)
		for {
			select {
			case <-stopWrite:
				_ = st.Close()
				return
			default:
				if _, err := st.Write(chunk); err != nil {
					return
				}
			}
		}
	}()

	// Measure each handover phase independently!
	time.Sleep(1 * time.Second) // initial startup
	p1Start := totalRx.Load()
	time.Sleep(1500 * time.Millisecond)
	p1Bytes := totalRx.Load() - p1Start

	p2Start := totalRx.Load()
	time.Sleep(3 * time.Second)
	p2Bytes := totalRx.Load() - p2Start

	p3Start := totalRx.Load()
	time.Sleep(3 * time.Second)
	p3Bytes := totalRx.Load() - p3Start

	close(stopWrite)
	cliConn.CloseWithError(0, "done")
	<-writerDone
	cancel()
	<-srvDone

	p1Mbps := float64(p1Bytes*8) / (1.5 * 1e6)
	p2Mbps := float64(p2Bytes*8) / (3.0 * 1e6)
	p3Mbps := float64(p3Bytes*8) / (3.0 * 1e6)
	t.Logf("V3 Handover Phases: P1(250M/100ms/2%%)=%.1f Mbps | P2(50M/240ms/15%%)=%.1f Mbps | P3(200M/80ms/1%%)=%.1f Mbps",
		p1Mbps, p2Mbps, p3Mbps)

	require.Greater(t, p1Mbps, 80.0, "Phase 1 throughput too low")
	require.Greater(t, p2Mbps, 15.0, "Phase 2 stalled after BW/RTT/loss handover")
	require.Greater(t, p3Mbps, 70.0, "Phase 3 failed to recover bandwidth after handover back to fast link")
}

// ============================================================================
// V4: Active QUIC Path Migration (AddPath -> Probe -> Switch) under FEC & Loss
//     Path 1 (20% loss) -> Path 2 (0% loss) -> Path 3 (15% loss, higher RTT)
// ============================================================================
func TestStressVar_4_ActivePathMigration_UnderFECAndLoss(t *testing.T) {
	if testing.Short() {
		t.Skip("long stress variant skipped with -short")
	}

	const totalBytes = 6 * 1024 * 1024
	payload, wantHash := makeDeterministicData(4, totalBytes)

	srvLink := newFlexibleLinkConn(t, 120.0, 20*time.Millisecond, 9800)
	srvLink.dropProb = 0.05
	defer srvLink.Close()

	path1 := newFlexibleLinkConn(t, 120.0, 20*time.Millisecond, 9801)
	path1.dropProb = 0.20
	defer path1.Close()

	path2 := newFlexibleLinkConn(t, 150.0, 15*time.Millisecond, 9802)
	path2.dropProb = 0.00
	defer path2.Close()

	path3 := newFlexibleLinkConn(t, 120.0, 45*time.Millisecond, 9803)
	path3.dropProb = 0.15
	defer path3.Close()

	srvTr := &Transport{Conn: srvLink}
	defer srvTr.Close()
	tr1 := &Transport{Conn: path1}
	defer tr1.Close()
	tr2 := &Transport{Conn: path2}
	defer tr2.Close()
	tr3 := &Transport{Conn: path3}
	defer tr3.Close()

	cfg := &Config{
		InitialPacketSize:              1300,
		InitialStreamReceiveWindow:     16 << 20,
		MaxStreamReceiveWindow:         32 << 20,
		InitialConnectionReceiveWindow: 24 << 20,
		MaxConnectionReceiveWindow:     48 << 20,
		EnableBBRv2:                    true,
		EnableFEC:                      true,
		DisablePathMTUDiscovery:        true,
	}

	ln, err := srvTr.Listen(generateTestTLSConfig(t), cfg)
	require.NoError(t, err)
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var gotHash [32]byte
	var srvRx atomic.Int64
	var srvErr atomic.Value
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		conn, err := ln.Accept(ctx)
		if err != nil {
			srvErr.Store(err)
			return
		}
		st, err := conn.AcceptStream(ctx)
		if err != nil {
			srvErr.Store(err)
			return
		}
		h := sha256.New()
		buf := make([]byte, 32*1024)
		for {
			n, err := st.Read(buf)
			if n > 0 {
				h.Write(buf[:n])
				srvRx.Add(int64(n))
			}
			if err == io.EOF {
				copy(gotHash[:], h.Sum(nil))
				return
			}
			if err != nil {
				srvErr.Store(err)
				return
			}
		}
	}()

	cliConn, err := tr1.Dial(ctx, srvLink.LocalAddr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}, cfg)
	require.NoError(t, err)
	defer cliConn.CloseWithError(0, "done")
	require.True(t, cliConn.ConnectionState().SupportsFEC.Remote)

	st, err := cliConn.OpenStreamSync(ctx)
	require.NoError(t, err)

	// Stream in paced chunks while triggering TWO active path migrations mid-transfer.
	migrated2 := false
	migrated3 := false
	const chunkSz = 32 * 1024
	for off := 0; off < len(payload); off += chunkSz {
		end := min(off+chunkSz, len(payload))
		_, err := st.Write(payload[off:end])
		require.NoError(t, err)

		if !migrated2 && off >= totalBytes/3 {
			migrated2 = true
			p2, err := cliConn.AddPath(tr2)
			require.NoError(t, err)
			require.NoError(t, p2.Probe(ctx))
			require.NoError(t, p2.Switch())
			require.True(t, cliConn.sentPacketHandler.(interface{ CongestionFECMode() bool }).CongestionFECMode(),
				"BBRv2 FEC mode must survive path migration")
		}
		if !migrated3 && off >= 2*totalBytes/3 {
			migrated3 = true
			p3, err := cliConn.AddPath(tr3)
			require.NoError(t, err)
			require.NoError(t, p3.Probe(ctx))
			require.NoError(t, p3.Switch())
			require.True(t, cliConn.sentPacketHandler.(interface{ CongestionFECMode() bool }).CongestionFECMode(),
				"BBRv2 FEC mode must survive second path migration")
		}
	}
	require.NoError(t, st.Close())
	<-srvDone

	if v := srvErr.Load(); v != nil {
		t.Fatalf("server error during path migrations: %v", v)
	}
	require.Equal(t, int64(totalBytes), srvRx.Load())
	require.Equal(t, wantHash, gotHash, "SHA-256 mismatch across active FEC path migrations")
	require.Greater(t, path1.sentPkts.Load(), int64(50))
	require.Greater(t, path2.sentPkts.Load(), int64(50))
	require.Greater(t, path3.sentPkts.Load(), int64(50))
	t.Logf("V4 Active Migration (20%% -> 0%% -> 15%%): 6 MB SHA-256 exact | pathPkts=(%d, %d, %d) | FECRepairsSent=%d Saved=%d",
		path1.sentPkts.Load(), path2.sentPkts.Load(), path3.sentPkts.Load(),
		cliConn.ConnectionStats().FECRepairsSent, cliConn.ConnectionStats().FECRetransmissionsSaved)
}

// ============================================================================
// V5: High-Rate Variable-Size DATAGRAM Storm + Concurrent STREAM under
//     GE Burst Loss (20%) + Heavy Reordering (15%) — Zero Duplicates Assertion
// ============================================================================
func TestStressVar_5_DatagramStorm_BurstLossAndReorder_ZeroDup(t *testing.T) {
	if testing.Short() {
		t.Skip("long stress variant skipped with -short")
	}

	const numDgrams = 1200
	const streamBytes = 2 * 1024 * 1024
	streamData, wantHash := makeDeterministicData(5, streamBytes)

	runMode := func(enableFEC bool) (delivered, dups, corrupt int, recPkts uint64) {
		srvLink := newFlexibleLinkConn(t, 120.0, 40*time.Millisecond, 9901)
		defer srvLink.Close()

		cliLink := newFlexibleLinkConn(t, 120.0, 40*time.Millisecond, 9902)
		cliLink.useGE = true
		cliLink.pG2B = 0.03
		cliLink.pB2G = 0.18
		cliLink.epsG = 0.06
		cliLink.epsB = 0.65
		cliLink.reorderProb = 0.15
		cliLink.reorderMax = 40 * time.Millisecond
		defer cliLink.Close()

		srvTr := &Transport{Conn: srvLink}
		defer srvTr.Close()
		cliTr := &Transport{Conn: cliLink}
		defer cliTr.Close()

		cfg := &Config{
			InitialPacketSize:              1280,
			InitialStreamReceiveWindow:     8 << 20,
			MaxStreamReceiveWindow:         16 << 20,
			InitialConnectionReceiveWindow: 12 << 20,
			MaxConnectionReceiveWindow:     24 << 20,
			EnableBBRv2:                    true,
			EnableFEC:                      enableFEC,
			EnableDatagrams:                true,
			DisablePathMTUDiscovery:        true,
		}
		ln, err := srvTr.Listen(generateTestTLSConfig(t), cfg)
		require.NoError(t, err)
		defer ln.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		var gotHash [32]byte
		var dDelivered, dDups, dCorrupt atomic.Int64
		var srvConn *Conn
		streamDone := make(chan struct{})
		dgDone := make(chan struct{})
		go func() {
			defer close(dgDone)
			c, err := ln.Accept(ctx)
			if err != nil {
				close(streamDone)
				return
			}
			srvConn = c
			go func() {
				defer close(streamDone)
				st, err := c.AcceptStream(ctx)
				if err != nil {
					return
				}
				got, err := io.ReadAll(st)
				if err == nil {
					gotHash = sha256.Sum256(got)
				}
			}()
			seen := make(map[uint32]bool, numDgrams)
			for {
				dg, err := c.ReceiveDatagram(ctx)
				if err != nil {
					return
				}
				if len(dg) < 8 {
					dCorrupt.Add(1)
					continue
				}
				id := binary.BigEndian.Uint32(dg[:4])
				wantLen := int(binary.BigEndian.Uint32(dg[4:8]))
				if len(dg) != wantLen {
					dCorrupt.Add(1)
					continue
				}
				for j := 8; j < len(dg); j++ {
					if dg[j] != byte((int(id)*37+j)&0xFF) {
						dCorrupt.Add(1)
						break
					}
				}
				if seen[id] {
					dDups.Add(1)
				} else {
					seen[id] = true
					dDelivered.Add(1)
				}
			}
		}()

		cliConn, err := cliTr.Dial(ctx, srvLink.LocalAddr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}, cfg)
		require.NoError(t, err)
		defer cliConn.CloseWithError(0, "done")

		var tooLarge *DatagramTooLargeError
		require.ErrorAs(t, cliConn.SendDatagram(make([]byte, 5000)), &tooLarge)
		maxDG := int(tooLarge.MaxDatagramPayloadSize)

		// Background concurrent stream
		st, err := cliConn.OpenStreamSync(ctx)
		require.NoError(t, err)
		writerDone := make(chan struct{})
		go func() {
			defer close(writerDone)
			_, _ = st.Write(streamData)
			_ = st.Close()
		}()

		// Variable-size datagram storm from 16 B right up to maxDG!
		sizes := []int{16, 33, 64, 128, 257, 512, 900, maxDG - 1, maxDG}
		for i := 0; i < numDgrams; i++ {
			sz := sizes[i%len(sizes)]
			msg := make([]byte, sz)
			binary.BigEndian.PutUint32(msg[:4], uint32(i))
			binary.BigEndian.PutUint32(msg[4:8], uint32(sz))
			for j := 8; j < sz; j++ {
				msg[j] = byte((i*37 + j) & 0xFF)
			}
			require.NoError(t, cliConn.SendDatagram(msg))
			if i%25 == 24 {
				time.Sleep(4 * time.Millisecond)
			}
		}

		<-writerDone
		<-streamDone
		time.Sleep(350 * time.Millisecond)
		cancel()
		cliConn.CloseWithError(0, "done")
		<-dgDone

		require.Equal(t, wantHash, gotHash, "concurrent stream corrupted during datagram storm")
		var rec uint64
		if srvConn != nil {
			rec = srvConn.ConnectionStats().FECRecoveredPackets
		}
		return int(dDelivered.Load()), int(dDups.Load()), int(dCorrupt.Load()), rec
	}

	delNoFEC, dupNoFEC, corNoFEC, _ := runMode(false)
	delFEC, dupFEC, corFEC, recFEC := runMode(true)
	t.Logf("V5 Datagram Storm (GE ~15%% burst + 15%% reorder, 16B..maxMTU): NoFEC=%d/%d (dups=%d cor=%d) | BraidFEC=%d/%d (dups=%d cor=%d FECRec=%d)",
		delNoFEC, numDgrams, dupNoFEC, corNoFEC, delFEC, numDgrams, dupFEC, corFEC, recFEC)

	require.Zero(t, dupFEC, "FEC must never deliver duplicate datagrams even under 15%% reordering")
	require.Zero(t, corFEC, "FEC must never corrupt datagram payloads")
	require.Greater(t, delFEC, delNoFEC, "FEC should recover significantly more datagrams than plain QUIC")
	require.Greater(t, delFEC, numDgrams*90/100, "FEC datagram delivery rate should exceed 90%%")
}

// ============================================================================
// V6: Token-Bucket Policer + Periodic 120 ms Micro-Blackouts + 60-Stream
//     Concurrent Reset/Cancel Chaos
// ============================================================================
func TestStressVar_6_PolicerAndStreamChurnChaos(t *testing.T) {
	if testing.Short() {
		t.Skip("long stress variant skipped with -short")
	}

	const numStreams = 60

	cliLink := newFlexibleLinkConn(t, 150.0, 35*time.Millisecond, 10001)
	cliLink.policerBurst = 160 * 1024 // 160 KB token-bucket policer (0 ms queue!)
	cliLink.dynamicDropFn = func(el time.Duration) float64 {
		// 120 ms complete blackout every 1.2 seconds + 8% baseline random loss
		ms := el.Milliseconds() % 1200
		if ms >= 500 && ms < 620 {
			return 1.0
		}
		return 0.08
	}
	defer cliLink.Close()

	srvLink := newFlexibleLinkConn(t, 150.0, 35*time.Millisecond, 10002)
	srvLink.dropProb = 0.08
	defer srvLink.Close()

	srvTr := &Transport{Conn: srvLink}
	defer srvTr.Close()
	cliTr := &Transport{Conn: cliLink}
	defer cliTr.Close()

	cfg := &Config{
		InitialPacketSize:              1300,
		InitialStreamReceiveWindow:     4 << 20,
		MaxStreamReceiveWindow:         8 << 20,
		InitialConnectionReceiveWindow: 16 << 20,
		MaxConnectionReceiveWindow:     32 << 20,
		MaxIncomingStreams:             128,
		EnableBBRv2:                    true,
		EnableFEC:                      true,
		DisablePathMTUDiscovery:        true,
	}

	ln, err := srvTr.Listen(generateTestTLSConfig(t), cfg)
	require.NoError(t, err)
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	var srvCompleted, srvReset atomic.Int64
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		conn, err := ln.Accept(ctx)
		if err != nil {
			return
		}
		var wg sync.WaitGroup
		for {
			st, err := conn.AcceptStream(ctx)
			if err != nil {
				break
			}
			wg.Add(1)
			go func(s *Stream) {
				defer wg.Done()
				var hdr [8]byte
				if _, err := io.ReadFull(s, hdr[:]); err != nil {
					srvReset.Add(1)
					return
				}
				id := binary.BigEndian.Uint32(hdr[:4])
				wantLen := int(binary.BigEndian.Uint32(hdr[4:8]))
				if id%4 == 3 {
					// Server aborts read (STOP_SENDING) on every 4th stream!
					s.CancelRead(0x42)
					srvReset.Add(1)
					return
				}
				body, err := io.ReadAll(s)
				if err != nil || len(body) != wantLen {
					srvReset.Add(1)
					return
				}
				sum := sha256.Sum256(body)
				_, _ = s.Write(sum[:])
				_ = s.Close()
				srvCompleted.Add(1)
			}(st)
		}
		wg.Wait()
	}()

	cliConn, err := cliTr.Dial(ctx, srvLink.LocalAddr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}, cfg)
	require.NoError(t, err)
	defer cliConn.CloseWithError(0, "done")

	var cliWG sync.WaitGroup
	var completedOK atomic.Int64
	errCh := make(chan error, numStreams)
	sem := make(chan struct{}, 12) // up to 12 concurrent streams in flight

	for i := 0; i < numStreams; i++ {
		sem <- struct{}{}
		cliWG.Add(1)
		go func(id int) {
			defer cliWG.Done()
			defer func() { <-sem }()

			st, err := cliConn.OpenStreamSync(ctx)
			if err != nil {
				errCh <- err
				return
			}
			bodyLen := 4*1024 + (id%10)*12*1024
			body, wantSum := makeDeterministicData(byte(id), bodyLen)
			var hdr [8]byte
			binary.BigEndian.PutUint32(hdr[:4], uint32(id))
			binary.BigEndian.PutUint32(hdr[4:8], uint32(bodyLen))

			if _, err := st.Write(hdr[:]); err != nil {
				return
			}
			if id%4 == 2 {
				// Client writes half and abruptly resets (RESET_STREAM)!
				_, _ = st.Write(body[:bodyLen/2])
				st.CancelWrite(0x99)
				return
			}
			if id%4 == 3 {
				// Server will CancelRead (STOP_SENDING); write until error or done.
				_, _ = st.Write(body)
				_ = st.Close()
				return
			}
			if _, err := st.Write(body); err != nil {
				errCh <- err
				return
			}
			if err := st.Close(); err != nil {
				errCh <- err
				return
			}
			var gotSum [32]byte
			if _, err := io.ReadFull(st, gotSum[:]); err != nil {
				errCh <- err
				return
			}
			if !bytes.Equal(gotSum[:], wantSum[:]) {
				errCh <- io.ErrUnexpectedEOF
				return
			}
			completedOK.Add(1)
		}(i)
	}

	cliWG.Wait()
	close(errCh)
	for err := range errCh {
		require.NoError(t, err)
	}

	wantComplete := int64(numStreams / 2) // id%4 == 0 or 1
	require.Equal(t, wantComplete, completedOK.Load())
	cancel()
	cliConn.CloseWithError(0, "done")
	<-srvDone

	cs := cliConn.ConnectionStats()
	t.Logf("V6 Policer+Blackout+StreamChurn: completed=%d/%d reset=%d | policerDrops=%d | FECRepairsSent=%d RetxSaved=%d",
		completedOK.Load(), wantComplete, srvReset.Load(), cliLink.qDrops.Load(), cs.FECRepairsSent, cs.FECRetransmissionsSaved)
}
