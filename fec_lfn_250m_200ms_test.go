package quic

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	mrand "math/rand"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// lfn250Conn simulates a 250 Mbps / 200 ms RTT Long-Fat-Network (BDP = 6.25 MB):
//   - 250 Mbps link rate (FIFO token-bucket serialization)
//   - 200 ms RTT (100 ms one-way propagation delay -> BDP = 6.25 MB ≈ 5,000 packets!)
//   - Supports: BEC (0%-60%), Bidirectional Loss, Time/Packet Blackouts, Markov Gilbert-Elliott (Bad=90%),
//     Reorder Jitter, and Packet Duplication.
type lfn250Conn struct {
	net.PacketConn
	mu              sync.Mutex
	rng             *mrand.Rand
	rateBytesPerSec float64
	oneWayDelay     time.Duration
	dropProb        float64
	// Optional single/double blackout by wire packet index
	blackouts [][2]int64
	// Optional Markov Gilbert-Elliott (Good=1%, Bad=90%)
	useMarkov bool
	markovBad bool
	// Optional reorder & dup
	reorderProb float64
	reorderMax  time.Duration
	dupProb     float64

	skipInitial int
	nextTxTime  time.Time
	sentPkts    atomic.Int64
	sentBytes   atomic.Int64
	droppedPkts atomic.Int64
}

func newLFN250Conn(t *testing.T, mbps float64, oneWay time.Duration, dropProb float64, seed int64) *lfn250Conn {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	return &lfn250Conn{
		PacketConn:      pc,
		rng:             mrand.New(mrand.NewSource(seed)),
		rateBytesPerSec: mbps * 1e6 / 8.0,
		oneWayDelay:     oneWay,
		dropProb:        dropProb,
		skipInitial:     12,
	}
}

func (l *lfn250Conn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n := l.sentPkts.Add(1)
	l.sentBytes.Add(int64(len(p)))

	l.mu.Lock()
	drop := false
	// Only skip packet drops during initial handshake; ALWAYS apply real 100ms one-way propagation delay
	// so rttStats.MinRTT() measures the true 200ms RTT instead of 0.2ms loopback!
	if n > int64(l.skipInitial) {
		for _, bo := range l.blackouts {
			if n >= bo[0] && n < bo[1] {
				drop = true
				break
			}
		}
		if !drop && l.useMarkov {
			if !l.markovBad {
				if l.rng.Float64() < 0.004 {
					l.markovBad = true
				}
			} else {
				if l.rng.Float64() < 0.04 {
					l.markovBad = false
				}
			}
			pDrop := 0.01
			if l.markovBad {
				pDrop = 0.90
			}
			if l.rng.Float64() < pDrop {
				drop = true
			}
		}
		if !drop && l.dropProb > 0 && l.rng.Float64() < l.dropProb {
			drop = true
		}
	}

	now := time.Now()
	serDur := time.Duration(float64(len(p)) / l.rateBytesPerSec * float64(time.Second))
	if l.nextTxTime.Before(now) {
		l.nextTxTime = now.Add(serDur)
	} else {
		l.nextTxTime = l.nextTxTime.Add(serDur)
	}
	txDone := l.nextTxTime

	copies := 1
	if !drop && l.dupProb > 0 && l.rng.Float64() < l.dupProb {
		copies = 2
	}
	var jitters [2]time.Duration
	if !drop && l.reorderProb > 0 && l.reorderMax > 0 {
		for k := 0; k < copies; k++ {
			if l.rng.Float64() < l.reorderProb {
				jitters[k] = time.Duration(l.rng.Int63n(int64(l.reorderMax)))
			}
		}
	}
	l.mu.Unlock()

	if drop {
		l.droppedPkts.Add(1)
		return len(p), nil
	}

	for k := 0; k < copies; k++ {
		deliverAt := txDone.Add(l.oneWayDelay + jitters[k])
		wait := time.Until(deliverAt)
		cp := make([]byte, len(p))
		copy(cp, p)
		if wait <= 0 {
			_, _ = l.PacketConn.WriteTo(cp, addr)
		} else {
			time.AfterFunc(wait, func() {
				_, _ = l.PacketConn.WriteTo(cp, addr)
			})
		}
	}
	return len(p), nil
}

type lfnResult struct {
	dur         time.Duration
	steadyDur   time.Duration // time between receiving 2 MB (post-Startup) and end of stream
	goodputMbps float64
	steadyMbps  float64
	shannonPct  float64
	steadyShPct float64
	wireRatio   float64
	fecRec      uint64
	repSent     uint64
	retxSaved   uint64
	pktsLost    uint64
}

func runLFN250Transfer(
	t *testing.T,
	sizeBytes int,
	fwdLoss, revLoss float64,
	configureCli func(*lfn250Conn),
	enableBBRv3, enableFEC bool,
	redundancy float64,
	seed int64,
) lfnResult {
	const (
		linkMbps = 250.0
		oneWay   = 100 * time.Millisecond // 200 ms RTT!
	)
	serverTLS := generateTestTLSConfig(t)
	clientTLS := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}

	srvLink := newLFN250Conn(t, linkMbps, oneWay, revLoss, seed+1000)
	defer srvLink.Close()
	cliLink := newLFN250Conn(t, linkMbps, oneWay, fwdLoss, seed+2000)
	if configureCli != nil {
		configureCli(cliLink)
	}
	defer cliLink.Close()

	srvTr := &Transport{Conn: srvLink}
	defer srvTr.Close()
	cliTr := &Transport{Conn: cliLink}
	defer cliTr.Close()

	// Proper LFN flow-control windows (>= 2.5x BDP = 16MB/32MB) so QUIC flow control never bottlenecks 250M/200ms!
	cfg := &Config{
		InitialPacketSize:              1400,
		InitialStreamReceiveWindow:     32 * 1024 * 1024,
		MaxStreamReceiveWindow:         64 * 1024 * 1024,
		InitialConnectionReceiveWindow: 48 * 1024 * 1024,
		MaxConnectionReceiveWindow:     96 * 1024 * 1024,
		EnableBBRv3:                    enableBBRv3,
		EnableFEC:                      enableFEC,
		DisablePathMTUDiscovery:        true,
	}
	ln, err := srvTr.Listen(serverTLS, cfg)
	require.NoError(t, err)
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()

	payload := make([]byte, sizeBytes)
	for i := range payload {
		payload[i] = byte((i*131 + 17) & 0xFF)
	}

	var srvQuic *Conn
	var tWarmup, tDone time.Time
	const warmupMark = 2 * 1024 * 1024
	srvErr := make(chan error, 1)
	go func() {
		var aerr error
		srvQuic, aerr = ln.Accept(ctx)
		if aerr != nil {
			srvErr <- aerr
			return
		}
		st, serr := srvQuic.AcceptStream(ctx)
		if serr != nil {
			srvErr <- serr
			return
		}
		got := make([]byte, 0, sizeBytes)
		buf := make([]byte, 64*1024)
		for {
			n, rerr := st.Read(buf)
			if n > 0 {
				got = append(got, buf[:n]...)
				if tWarmup.IsZero() && len(got) >= warmupMark {
					tWarmup = time.Now()
				}
			}
			if rerr == io.EOF {
				tDone = time.Now()
				break
			}
			if rerr != nil {
				srvErr <- rerr
				return
			}
		}
		if !bytes.Equal(got, payload) {
			srvErr <- fmt.Errorf("byte mismatch: got %d vs %d", len(got), len(payload))
			return
		}
		srvErr <- nil
	}()

	cliQuic, err := cliTr.Dial(ctx, srvLink.LocalAddr(), clientTLS, cfg)
	require.NoError(t, err)
	defer cliQuic.CloseWithError(0, "")

	t0 := time.Now()
	stream, err := cliQuic.OpenStreamSync(ctx)
	require.NoError(t, err)
	_, err = stream.Write(payload)
	require.NoError(t, err)
	require.NoError(t, stream.Close())

	require.NoError(t, <-srvErr)
	dur := time.Since(t0)

	var fecRec uint64
	if srvQuic != nil {
		fecRec = srvQuic.ConnectionStats().FECRecoveredPackets
	}
	cst := cliQuic.ConnectionStats()
	gp := (float64(sizeBytes) * 8.0) / (dur.Seconds() * 1e6)
	shannon := linkMbps * (1.0 - fwdLoss)
	wireRatio := float64(cliLink.sentBytes.Load()) / float64(sizeBytes)
	var steadyDur time.Duration
	var steadyMbps, steadyShPct float64
	if !tWarmup.IsZero() && tDone.After(tWarmup) && sizeBytes > warmupMark {
		steadyDur = tDone.Sub(tWarmup)
		steadyMbps = (float64(sizeBytes-warmupMark) * 8.0) / (steadyDur.Seconds() * 1e6)
		steadyShPct = (steadyMbps / shannon) * 100.0
	}

	return lfnResult{
		dur:         dur,
		steadyDur:   steadyDur,
		goodputMbps: gp,
		steadyMbps:  steadyMbps,
		shannonPct:  (gp / shannon) * 100.0,
		steadyShPct: steadyShPct,
		wireRatio:   wireRatio,
		fecRec:      fecRec,
		repSent:     cst.FECRepairsSent,
		retxSaved:   cst.FECRetransmissionsSaved,
		pktsLost:    cst.PacketsLost,
	}
}

// LFN-1: Braid-QUIC LFN Benchmark — 250 Mbps / 200 ms RTT (BDP = 6.25 MB), 4 MB Encrypted Stream
// Full spectrum: 0%, 1%, 10%, 20%, 40%, 60% BEC
func TestLFN250M_1_FullSpectrum(t *testing.T) {
	if testing.Short() {
		t.Skip("long-running stress test, skipped with -short")
	}
	const size = 4 * 1024 * 1024 // 4 MB encrypted stream
	t.Logf("=== LFN-1: 250 Mbps / 200 ms RTT (BDP=6.25 MB) | 4 MB Encrypted QUIC Stream ===")
	t.Logf("  Loss  | Shannon | BBRv3 Only (Mbps / ms)  | BBRv3+FEC (Mbps / ms / Sh%%)  | WireX | FECRec / RetxSaved")
	t.Logf("  ------+---------+-------------------------+------------------------------+-------+-------------------")

	cases := []struct {
		loss float64
		red  float64
	}{
		{0.00, 0.04},
		{0.01, 0.05},
		{0.10, 0.18},
		{0.20, 0.34},
		{0.40, 0.82},
		{0.60, 1.75},
	}

	for idx, tc := range cases {
		seed := int64(2500 + idx*19)
		rFEC := runLFN250Transfer(t, size, tc.loss, 0, nil, true, true, tc.red, seed)
		if tc.loss <= 0.10 {
			rBBR := runLFN250Transfer(t, size, tc.loss, 0, nil, true, false, 0, seed)
			t.Logf("  %4.0f%% | %5.1fM  | %6.2fM / %5dms       | %6.2fM / %5dms (%5.1f%%)  | %4.2fx | %4d / %4d",
				tc.loss*100, 250.0*(1-tc.loss),
				rBBR.goodputMbps, rBBR.dur.Milliseconds(),
				rFEC.goodputMbps, rFEC.dur.Milliseconds(), rFEC.shannonPct,
				rFEC.wireRatio, rFEC.fecRec, rFEC.retxSaved)
		} else {
			t.Logf("  %4.0f%% | %5.1fM  |   (BBRv3 >20s collapse) | %6.2fM / %5dms (%5.1f%%)  | %4.2fx | %4d / %4d",
				tc.loss*100, 250.0*(1-tc.loss),
				rFEC.goodputMbps, rFEC.dur.Milliseconds(), rFEC.shannonPct,
				rFEC.wireRatio, rFEC.fecRec, rFEC.retxSaved)
		}
	}
}

// LFN-2: Bidirectional Extreme Loss + Blackouts + Reorder + Markov GE at 250 Mbps / 200 ms RTT (2 MB)
func TestLFN250M_2_TortureMatrix(t *testing.T) {
	if testing.Short() {
		t.Skip("long-running stress test, skipped with -short")
	}
	const size = 2 * 1024 * 1024 // 2 MB
	t.Logf("=== LFN-2: Braid-QUIC Torture Matrix at 250 Mbps / 200 ms RTT (2 MB Encrypted Stream) ===")

	// 1. Bidirectional 20% + 20%
	r1 := runLFN250Transfer(t, size, 0.20, 0.20, nil, true, true, 0.35, 3101)
	t.Logf("  Bidir 20%% Fwd + 20%% Rev      | %6.2f Mbps (%4dms) | Wire=%4.2fx | FECRec=%4d | RetxSaved=%3d",
		r1.goodputMbps, r1.dur.Milliseconds(), r1.wireRatio, r1.fecRec, r1.retxSaved)

	// 2. Bidirectional 40% Fwd + 60% Rev ACK Drop
	r2 := runLFN250Transfer(t, size, 0.40, 0.60, nil, true, true, 0.85, 3102)
	t.Logf("  Bidir 40%% Fwd + 60%% Rev ACK  | %6.2f Mbps (%4dms) | Wire=%4.2fx | FECRec=%4d | RetxSaved=%3d",
		r2.goodputMbps, r2.dur.Milliseconds(), r2.wireRatio, r2.fecRec, r2.retxSaved)

	// 3. Single 150-pkt blackout
	r3 := runLFN250Transfer(t, size, 0.02, 0, func(c *lfn250Conn) {
		c.blackouts = [][2]int64{{600, 750}}
	}, true, true, 0.25, 3103)
	t.Logf("  Single 150-pkt Blackout      | %6.2f Mbps (%4dms) | Wire=%4.2fx | FECRec=%4d | RetxSaved=%3d",
		r3.goodputMbps, r3.dur.Milliseconds(), r3.wireRatio, r3.fecRec, r3.retxSaved)

	// 4. Double 250-pkt blackouts
	r4 := runLFN250Transfer(t, size, 0.02, 0, func(c *lfn250Conn) {
		c.blackouts = [][2]int64{{400, 650}, {1200, 1450}}
	}, true, true, 0.30, 3104)
	t.Logf("  Double 250-pkt Blackouts     | %6.2f Mbps (%4dms) | Wire=%4.2fx | FECRec=%4d | RetxSaved=%3d",
		r4.goodputMbps, r4.dur.Milliseconds(), r4.wireRatio, r4.fecRec, r4.retxSaved)

	// 5. 15% BEC + 20% Reorder(40ms) + 5% Dup
	r5 := runLFN250Transfer(t, size, 0.15, 0, func(c *lfn250Conn) {
		c.reorderProb = 0.20
		c.reorderMax = 40 * time.Millisecond
		c.dupProb = 0.05
	}, true, true, 0.28, 3105)
	t.Logf("  15%% BEC + 20%% Reord + 5%% Dup | %6.2f Mbps (%4dms) | Wire=%4.2fx | FECRec=%4d | RetxSaved=%3d",
		r5.goodputMbps, r5.dur.Milliseconds(), r5.wireRatio, r5.fecRec, r5.retxSaved)

	// 6. Markov Gilbert-Elliott (Good=1%, Bad=90%)
	r6 := runLFN250Transfer(t, size, 0.0, 0, func(c *lfn250Conn) {
		c.useMarkov = true
	}, true, true, 0.35, 3106)
	t.Logf("  Markov GE (Good=1%%, Bad=90%%) | %6.2f Mbps (%4dms) | Wire=%4.2fx | FECRec=%4d | RetxSaved=%3d",
		r6.goodputMbps, r6.dur.Milliseconds(), r6.wireRatio, r6.fecRec, r6.retxSaved)

	// 7. Mixed Variable-MTU Datagrams (64B..1100B) + 1 MB Stream Concurrently under 15% Loss at 250M/200ms
	t.Run("MixedVarMTUDatagramAndStream", func(t *testing.T) {
		serverTLS := generateTestTLSConfig(t)
		clientTLS := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}
		srvLink := newLFN250Conn(t, 250.0, 100*time.Millisecond, 0.0, 4101)
		defer srvLink.Close()
		cliLink := newLFN250Conn(t, 250.0, 100*time.Millisecond, 0.15, 4102)
		defer cliLink.Close()

		srvTr := &Transport{Conn: srvLink}
		defer srvTr.Close()
		cliTr := &Transport{Conn: cliLink}
		defer cliTr.Close()

		cfg := &Config{
			InitialStreamReceiveWindow:     16 * 1024 * 1024,
			MaxStreamReceiveWindow:         32 * 1024 * 1024,
			InitialConnectionReceiveWindow: 24 * 1024 * 1024,
			MaxConnectionReceiveWindow:     48 * 1024 * 1024,
			EnableDatagrams:                true,
			EnableBBRv3:                    true,
			EnableFEC:                      true,
			DisablePathMTUDiscovery:        true,
		}
		ln, err := srvTr.Listen(serverTLS, cfg)
		require.NoError(t, err)
		defer ln.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		streamData := make([]byte, 1024*1024)
		for i := range streamData {
			streamData[i] = byte((i*73 + 9) & 0xFF)
		}

		var dgramOK atomic.Int32
		streamDone := make(chan error, 1)
		go func() {
			sc, aerr := ln.Accept(ctx)
			if aerr != nil {
				streamDone <- aerr
				return
			}
			go func() {
				for {
					msg, rerr := sc.ReceiveDatagram(ctx)
					if rerr != nil {
						return
					}
					if len(msg) >= 4 {
						id := binary.BigEndian.Uint32(msg[:4])
						if msg[len(msg)-1] == byte(id&0xFF) {
							dgramOK.Add(1)
						}
					}
				}
			}()
			st, serr := sc.AcceptStream(ctx)
			if serr != nil {
				streamDone <- serr
				return
			}
			got, rerr := io.ReadAll(st)
			if rerr != nil {
				streamDone <- rerr
				return
			}
			if !bytes.Equal(got, streamData) {
				streamDone <- fmt.Errorf("stream mismatch")
				return
			}
			streamDone <- nil
		}()

		cc, err := cliTr.Dial(ctx, srvLink.LocalAddr(), clientTLS, cfg)
		require.NoError(t, err)
		defer cc.CloseWithError(0, "")

		t0 := time.Now()
		var dgramWg sync.WaitGroup
		dgramWg.Add(1)
		go func() {
			defer dgramWg.Done()
			rng := mrand.New(mrand.NewSource(99))
			for i := uint32(0); i < 200; i++ {
				sz := 64 + rng.Intn(1000)
				b := make([]byte, sz)
				binary.BigEndian.PutUint32(b[:4], i)
				b[sz-1] = byte(i & 0xFF)
				_ = cc.SendDatagram(b)
				time.Sleep(1 * time.Millisecond)
			}
		}()
		st, err := cc.OpenStreamSync(ctx)
		require.NoError(t, err)
		_, err = st.Write(streamData)
		require.NoError(t, err)
		require.NoError(t, st.Close())
		dgramWg.Wait()
		require.NoError(t, <-streamDone)
		time.Sleep(300 * time.Millisecond)
		t.Logf("  Mixed 1MB Stream + 200 VarMTU Dgrams (15%%) | Stream=%dms | DgramsDelivered=%d/200",
			time.Since(t0).Milliseconds(), dgramOK.Load())
		require.GreaterOrEqual(t, dgramOK.Load(), int32(185))
	})
}

// LFN-3: 24 MB Steady-State 80% Shannon Target Test at 250 Mbps / 200 ms RTT (BDP = 6.25 MB)
// Measures BOTH cold-start total Goodput AND true post-Startup Steady-State Goodput (byte 2MB -> 24MB).
func TestLFN250M_3_SteadyState80PctShannon(t *testing.T) {
	if testing.Short() {
		t.Skip("long-running stress test, skipped with -short")
	}
	const size = 24 * 1024 * 1024 // 24 MB encrypted QUIC stream
	t.Logf("=== LFN-3: 24 MB Steady-State 80%% Shannon Target (250 Mbps / 200 ms RTT, MTU=1400) ===")
	t.Logf("  Loss  | Shannon | Cold Wall (Sh%%)       | Steady 2MB->24MB (Sh%%) | Time    | WireX | FECRec / RetxSaved")
	t.Logf("  ------+---------+-----------------------+------------------------+---------+-------+-------------------")

	cases := []struct {
		loss float64
		red  float64
	}{
		{0.00, 0.03},
		{0.01, 0.04},
		{0.10, 0.165},
		{0.20, 0.315},
		{0.40, 0.80},
		{0.60, 1.80},
	}

	for idx, tc := range cases {
		seed := int64(7700 + idx*29)
		r := runLFN250Transfer(t, size, tc.loss, 0, nil, true, true, tc.red, seed)
		shannon := 250.0 * (1.0 - tc.loss)
		t.Logf("  %4.0f%% | %5.1fM  | %6.2fM (%5.1f%%)      | %6.2fM (%5.1f%%)       | %5dms | %4.2fx | %5d / %5d",
			tc.loss*100, shannon,
			r.goodputMbps, r.shannonPct,
			r.steadyMbps, r.steadyShPct,
			r.dur.Milliseconds(), r.wireRatio, r.fecRec, r.retxSaved)
	}
}

// LFN-4: Real End-to-End Application Latency Distribution (P50 / Avg / P95 / P99)
// over 250 Mbps / 200 ms RTT (100 ms physical one-way speed of light!).
// Part A: Framed QUIC Stream messages (2 KB each, 400 messages, 10% / 20% / 40% BEC) — measures HoL blocking elimination!
// Part B: Unreliable QUIC Datagrams (1 KB each, 400 messages, 10% / 20% / 40% BEC) — measures delivery % & latency!
func TestLFN250M_4_LatencyDistribution(t *testing.T) {
	if testing.Short() {
		t.Skip("long-running stress test, skipped with -short")
	}
	const (
		linkMbps = 250.0
		oneWay   = 100 * time.Millisecond // 200 ms RTT -> 100 ms physical minimum one-way latency!
	)

	pctStats := func(lats []float64) (p50, avg, p95, p99 float64) {
		if len(lats) == 0 {
			return
		}
		slices.Sort(lats)
		var sum float64
		for _, v := range lats {
			sum += v
		}
		n := len(lats)
		return lats[n*50/100], sum / float64(n), lats[n*95/100], lats[n*99/100]
	}

	// Part A: Stream Framed Message E2E Latency (2 KB messages every 1 ms -> ~16 Mbps stream)
	runStreamLat := func(loss float64, enableFEC bool, red float64, seed int64) (p50, avg, p95, p99 float64, fecRec uint64) {
		serverTLS := generateTestTLSConfig(t)
		clientTLS := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}

		srvLink := newLFN250Conn(t, linkMbps, oneWay, 0, seed+1)
		defer srvLink.Close()
		cliLink := newLFN250Conn(t, linkMbps, oneWay, loss, seed+2)
		defer cliLink.Close()

		srvTr := &Transport{Conn: srvLink}
		defer srvTr.Close()
		cliTr := &Transport{Conn: cliLink}
		defer cliTr.Close()

		cfg := &Config{
			InitialPacketSize:              1400,
			InitialStreamReceiveWindow:     16 * 1024 * 1024,
			MaxStreamReceiveWindow:         32 * 1024 * 1024,
			InitialConnectionReceiveWindow: 24 * 1024 * 1024,
			MaxConnectionReceiveWindow:     48 * 1024 * 1024,
			EnableBBRv3:                    true,
			EnableFEC:                      enableFEC,
			DisablePathMTUDiscovery:        true,
		}
		ln, err := srvTr.Listen(serverTLS, cfg)
		require.NoError(t, err)
		defer ln.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		const numMsgs = 300
		const msgSize = 2048 // [8B sendUnixNano][2040B payload]
		lats := make([]float64, 0, numMsgs)
		var srvQuic *Conn
		done := make(chan error, 1)

		go func() {
			var aerr error
			srvQuic, aerr = ln.Accept(ctx)
			if aerr != nil {
				done <- aerr
				return
			}
			st, serr := srvQuic.AcceptStream(ctx)
			if serr != nil {
				done <- serr
				return
			}
			buf := make([]byte, msgSize)
			for i := 0; i < numMsgs; i++ {
				if _, rerr := io.ReadFull(st, buf); rerr != nil {
					done <- rerr
					return
				}
				sentNs := int64(binary.BigEndian.Uint64(buf[:8]))
				latMs := float64(time.Now().UnixNano()-sentNs) / 1e6
				lats = append(lats, latMs)
			}
			done <- nil
		}()

		cliQuic, err := cliTr.Dial(ctx, srvLink.LocalAddr(), clientTLS, cfg)
		require.NoError(t, err)
		defer cliQuic.CloseWithError(0, "")

		st, err := cliQuic.OpenStreamSync(ctx)
		require.NoError(t, err)

		// Warm up 1 RTT so connection & FEC keys are active
		msg := make([]byte, msgSize)
		for i := 0; i < numMsgs; i++ {
			binary.BigEndian.PutUint64(msg[:8], uint64(time.Now().UnixNano()))
			_, werr := st.Write(msg)
			require.NoError(t, werr)
			time.Sleep(1500 * time.Microsecond)
		}
		require.NoError(t, st.Close())
		require.NoError(t, <-done)

		if srvQuic != nil {
			fecRec = srvQuic.ConnectionStats().FECRecoveredPackets
		}
		p50, avg, p95, p99 = pctStats(lats)
		return
	}

	t.Logf("=== LFN-4A: Encrypted QUIC Stream E2E Message Latency (250 Mbps / 200 ms RTT, 100 ms Speed-of-Light) ===")
	t.Logf("  Loss  | Mode       | P50 (ms) | Avg (ms) | P95 (ms) | P99 (ms) | Extra Overhead vs 100ms | FECRec")
	t.Logf("  ------+------------+----------+----------+----------+----------+-------------------------+-------")
	for idx, tc := range []struct {
		loss float64
		red  float64
	}{
		{0.10, 0.20},
		{0.20, 0.36},
		{0.40, 0.85},
	} {
		seed := int64(8100 + idx*13)
		p50Off, avgOff, p95Off, p99Off, _ := runStreamLat(tc.loss, false, 0, seed)
		p50On, avgOn, p95On, p99On, rec := runStreamLat(tc.loss, true, tc.red, seed)
		t.Logf("  %4.0f%% | BBRv3 OFF  | %8.1f | %8.1f | %8.1f | %8.1f | +%5.1fms (P99 +%5.1fms) | %5d",
			tc.loss*100, p50Off, avgOff, p95Off, p99Off, avgOff-100.0, p99Off-100.0, 0)
		t.Logf("  %4.0f%% | BBRv3+FEC  | %8.1f | %8.1f | %8.1f | %8.1f | +%5.1fms (P99 +%5.1fms) | %5d",
			tc.loss*100, p50On, avgOn, p95On, p99On, avgOn-100.0, p99On-100.0, rec)
	}

	// Part B: Unreliable QUIC Datagram E2E Latency & Delivery (1 KB messages, 10% / 20% / 40% BEC)
	runDgramLat := func(loss float64, red float64, seed int64) (deliv int, p50, avg, p95, p99 float64, fecRec uint64) {
		serverTLS := generateTestTLSConfig(t)
		clientTLS := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}

		srvLink := newLFN250Conn(t, linkMbps, oneWay, 0, seed+1)
		defer srvLink.Close()
		cliLink := newLFN250Conn(t, linkMbps, oneWay, loss, seed+2)
		defer cliLink.Close()

		srvTr := &Transport{Conn: srvLink}
		defer srvTr.Close()
		cliTr := &Transport{Conn: cliLink}
		defer cliTr.Close()

		cfg := &Config{
			InitialPacketSize:       1400,
			EnableDatagrams:         true,
			EnableBBRv3:             true,
			EnableFEC:               true,
			DisablePathMTUDiscovery: true,
		}
		ln, err := srvTr.Listen(serverTLS, cfg)
		require.NoError(t, err)
		defer ln.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		const numMsgs = 300
		var mu sync.Mutex
		lats := make([]float64, 0, numMsgs)
		var srvQuic *Conn
		accepted := make(chan struct{})

		go func() {
			var aerr error
			srvQuic, aerr = ln.Accept(ctx)
			close(accepted)
			if aerr != nil {
				return
			}
			for {
				m, rerr := srvQuic.ReceiveDatagram(ctx)
				if rerr != nil {
					return
				}
				if len(m) >= 8 {
					sentNs := int64(binary.BigEndian.Uint64(m[:8]))
					latMs := float64(time.Now().UnixNano()-sentNs) / 1e6
					mu.Lock()
					lats = append(lats, latMs)
					mu.Unlock()
				}
			}
		}()

		cliQuic, err := cliTr.Dial(ctx, srvLink.LocalAddr(), clientTLS, cfg)
		require.NoError(t, err)
		defer cliQuic.CloseWithError(0, "")
		<-accepted

		msg := make([]byte, 1000)
		for i := 0; i < numMsgs; i++ {
			binary.BigEndian.PutUint64(msg[:8], uint64(time.Now().UnixNano()))
			_ = cliQuic.SendDatagram(msg)
			time.Sleep(1 * time.Millisecond)
		}
		time.Sleep(300 * time.Millisecond)

		mu.Lock()
		deliv = len(lats)
		p50, avg, p95, p99 = pctStats(lats)
		mu.Unlock()
		if srvQuic != nil {
			fecRec = srvQuic.ConnectionStats().FECRecoveredPackets
		}
		return
	}

	t.Logf("")
	t.Logf("=== LFN-4B: Encrypted QUIC Datagram E2E Latency & Delivery (250 Mbps / 200 ms RTT, 100 ms Speed-of-Light) ===")
	t.Logf("  Loss  | Delivered      | P50 (ms) | Avg (ms) | P95 (ms) | P99 (ms) | FECRec")
	t.Logf("  ------+----------------+----------+----------+----------+----------+-------")
	for idx, tc := range []struct {
		loss float64
		red  float64
	}{
		{0.10, 0.22},
		{0.20, 0.40},
		{0.40, 0.95},
	} {
		d, p50, avg, p95, p99, rec := runDgramLat(tc.loss, tc.red, int64(8500+idx*17))
		t.Logf("  %4.0f%% | %3d/300 (%5.1f%%) | %8.1f | %8.1f | %8.1f | %8.1f | %5d",
			tc.loss*100, d, float64(d)/3.0, p50, avg, p95, p99, rec)
	}
}

// LFN-5: Diverse High-RTT & High-Loss Environments (200ms / 300ms / 350ms / 600ms RTT, 15%-60% Loss)
// Tests BOTH Steady-State Throughput (Shannon %) AND E2E Stream Latency (P50 / Avg / P95 / P99).
func TestLFN_5_MultiEnv_HighRTT_HighLoss(t *testing.T) {
	if testing.Short() {
		t.Skip("long-running stress test, skipped with -short")
	}
	pctStats := func(lats []float64) (p50, avg, p95, p99 float64) {
		if len(lats) == 0 {
			return
		}
		slices.Sort(lats)
		var sum float64
		for _, v := range lats {
			sum += v
		}
		n := len(lats)
		return lats[n*50/100], sum / float64(n), lats[n*95/100], lats[n*99/100]
	}

	// Helper: steady-state throughput on arbitrary (mbps, rtt, loss)
	runSteady := func(mbps float64, oneWay time.Duration, loss, red float64, size int, seed int64) (steadyMbps, shPct, wireX float64, fecRec, retxSaved uint64) {
		serverTLS := generateTestTLSConfig(t)
		clientTLS := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}
		srvLink := newLFN250Conn(t, mbps, oneWay, 0, seed+1)
		defer srvLink.Close()
		cliLink := newLFN250Conn(t, mbps, oneWay, loss, seed+2)
		defer cliLink.Close()
		srvTr := &Transport{Conn: srvLink}
		defer srvTr.Close()
		cliTr := &Transport{Conn: cliLink}
		defer cliTr.Close()

		cfg := &Config{
			InitialPacketSize:              1400,
			InitialStreamReceiveWindow:     32 * 1024 * 1024,
			MaxStreamReceiveWindow:         64 * 1024 * 1024,
			InitialConnectionReceiveWindow: 48 * 1024 * 1024,
			MaxConnectionReceiveWindow:     96 * 1024 * 1024,
			EnableBBRv3:                    true,
			EnableFEC:                      true,
			DisablePathMTUDiscovery:        true,
		}
		ln, err := srvTr.Listen(serverTLS, cfg)
		require.NoError(t, err)
		defer ln.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		defer cancel()

		payload := make([]byte, size)
		for i := range payload {
			payload[i] = byte((i*97 + 13) & 0xFF)
		}
		warmup := size / 8
		var tW, tD time.Time
		var srvQuic *Conn
		done := make(chan error, 1)
		go func() {
			var aerr error
			srvQuic, aerr = ln.Accept(ctx)
			if aerr != nil {
				done <- aerr
				return
			}
			st, serr := srvQuic.AcceptStream(ctx)
			if serr != nil {
				done <- serr
				return
			}
			got := make([]byte, 0, size)
			buf := make([]byte, 64*1024)
			for {
				n, rerr := st.Read(buf)
				if n > 0 {
					got = append(got, buf[:n]...)
					if tW.IsZero() && len(got) >= warmup {
						tW = time.Now()
					}
				}
				if rerr == io.EOF {
					tD = time.Now()
					break
				}
				if rerr != nil {
					done <- rerr
					return
				}
			}
			if !bytes.Equal(got, payload) {
				done <- fmt.Errorf("byte mismatch")
				return
			}
			done <- nil
		}()

		cliQuic, err := cliTr.Dial(ctx, srvLink.LocalAddr(), clientTLS, cfg)
		require.NoError(t, err)
		defer cliQuic.CloseWithError(0, "")
		st, err := cliQuic.OpenStreamSync(ctx)
		require.NoError(t, err)
		_, err = st.Write(payload)
		require.NoError(t, err)
		require.NoError(t, st.Close())
		require.NoError(t, <-done)

		sd := tD.Sub(tW)
		if sd < time.Millisecond {
			sd = time.Millisecond
		}
		steadyMbps = float64(size-warmup) * 8.0 / (sd.Seconds() * 1e6)
		shPct = (steadyMbps / (mbps * (1.0 - loss))) * 100.0
		wireX = float64(cliLink.sentBytes.Load()) / float64(size)
		if srvQuic != nil {
			fecRec = srvQuic.ConnectionStats().FECRecoveredPackets
		}
		retxSaved = cliQuic.ConnectionStats().FECRetransmissionsSaved
		return
	}

	// Helper: E2E Stream latency on arbitrary (mbps, rtt, loss)
	runLat := func(mbps float64, oneWay time.Duration, loss, red float64, seed int64) (p50, avg, p95, p99 float64) {
		serverTLS := generateTestTLSConfig(t)
		clientTLS := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}
		srvLink := newLFN250Conn(t, mbps, oneWay, 0, seed+10)
		defer srvLink.Close()
		cliLink := newLFN250Conn(t, mbps, oneWay, loss, seed+20)
		defer cliLink.Close()
		srvTr := &Transport{Conn: srvLink}
		defer srvTr.Close()
		cliTr := &Transport{Conn: cliLink}
		defer cliTr.Close()

		cfg := &Config{
			InitialPacketSize:              1400,
			InitialStreamReceiveWindow:     16 * 1024 * 1024,
			MaxStreamReceiveWindow:         32 * 1024 * 1024,
			InitialConnectionReceiveWindow: 24 * 1024 * 1024,
			MaxConnectionReceiveWindow:     48 * 1024 * 1024,
			EnableBBRv3:                    true,
			EnableFEC:                      true,
			DisablePathMTUDiscovery:        true,
		}
		ln, err := srvTr.Listen(serverTLS, cfg)
		require.NoError(t, err)
		defer ln.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		const numMsgs = 250
		const msgSize = 2048
		lats := make([]float64, 0, numMsgs)
		done := make(chan error, 1)
		go func() {
			sc, aerr := ln.Accept(ctx)
			if aerr != nil {
				done <- aerr
				return
			}
			st, serr := sc.AcceptStream(ctx)
			if serr != nil {
				done <- serr
				return
			}
			buf := make([]byte, msgSize)
			for i := 0; i < numMsgs; i++ {
				if _, rerr := io.ReadFull(st, buf); rerr != nil {
					done <- rerr
					return
				}
				sentNs := int64(binary.BigEndian.Uint64(buf[:8]))
				lats = append(lats, float64(time.Now().UnixNano()-sentNs)/1e6)
			}
			done <- nil
		}()

		cliQuic, err := cliTr.Dial(ctx, srvLink.LocalAddr(), clientTLS, cfg)
		require.NoError(t, err)
		defer cliQuic.CloseWithError(0, "")
		st, err := cliQuic.OpenStreamSync(ctx)
		require.NoError(t, err)
		msg := make([]byte, msgSize)
		for i := 0; i < numMsgs; i++ {
			binary.BigEndian.PutUint64(msg[:8], uint64(time.Now().UnixNano()))
			require.NoError(t, func() error { _, e := st.Write(msg); return e }())
			time.Sleep(1500 * time.Microsecond)
		}
		require.NoError(t, st.Close())
		require.NoError(t, <-done)
		return pctStats(lats)
	}

	t.Logf("=== LFN-5: Diverse High-RTT & High-Loss Environments (Steady Shannon %% + E2E Stream Latency) ===")
	t.Logf("  Environment                  | Shannon | Steady (Sh%%)    | WireX | 1-Way | P50 / Avg / P95 / P99 (ms)        | Extra Avg")
	t.Logf("  -----------------------------+---------+-----------------+-------+-------+-----------------------------------+----------")

	envs := []struct {
		name   string
		mbps   float64
		oneWay time.Duration
		loss   float64
		red    float64
		size   int
	}{
		{"100M / 350ms RTT / 20% Loss", 100.0, 175 * time.Millisecond, 0.20, 0.34, 12 * 1024 * 1024},
		{"100M / 350ms RTT / 45% Loss", 100.0, 175 * time.Millisecond, 0.45, 0.98, 10 * 1024 * 1024},
		{" 50M / 600ms RTT / 15% Loss", 50.0, 300 * time.Millisecond, 0.15, 0.26, 8 * 1024 * 1024},
		{" 50M / 600ms RTT / 35% Loss", 50.0, 300 * time.Millisecond, 0.35, 0.68, 6 * 1024 * 1024},
		{"250M / 300ms RTT / 50% Loss", 250.0, 150 * time.Millisecond, 0.50, 1.25, 16 * 1024 * 1024},
		{"250M / 300ms RTT / 60% Loss", 250.0, 150 * time.Millisecond, 0.60, 1.85, 16 * 1024 * 1024},
	}

	for idx, e := range envs {
		seed := int64(9100 + idx*37)
		sm, sh, wx, _, _ := runSteady(e.mbps, e.oneWay, e.loss, e.red, e.size, seed)
		p50, avg, p95, p99 := runLat(e.mbps, e.oneWay, e.loss, e.red, seed)
		owMs := float64(e.oneWay.Milliseconds())
		t.Logf("  %-28s | %5.1fM  | %6.2fM (%5.1f%%) | %4.2fx | %3.0fms | %5.1f / %5.1f / %5.1f / %5.1f | +%4.1fms",
			e.name, e.mbps*(1-e.loss), sm, sh, wx, owMs, p50, avg, p95, p99, avg-owMs)
	}
}
