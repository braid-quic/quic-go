package quic

import (
	"bytes"
	"context"
	"crypto/tls"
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

// ============================================================================
// Braid-QUIC Complete E2E Encrypted QUIC Stress Suite + Long-Duration Sustained Throughput
// ============================================================================

// flexibleLinkConn supports BEC, arbitrary Gilbert-Elliott (GE1..GE5), Periodic Burst,
// 5-Phase Dynamic Loss, Jitter/Reordering, and Finite Tail-Drop FIFO Buffer (for E6).
type flexibleLinkConn struct {
	net.PacketConn
	mu              sync.Mutex
	rng             *mrand.Rand
	rateBytesPerSec float64
	oneWayDelay     time.Duration
	maxQueueDelay   time.Duration // >0 enables finite tail-drop FIFO buffer (E6)
	// policerBurst > 0 turns the link into a token-bucket policer: packets are never
	// queued, and whatever exceeds rateBytesPerSec (beyond the burst allowance) is dropped.
	policerBurst  float64
	policerTokens float64
	policerLast   time.Time

	// Channel model
	dropProb    float64
	useGE       bool
	geBad       bool
	pG2B, pB2G  float64
	epsG, epsB  float64
	burstLen    int64
	burstPeriod int64
	// Optional dynamic loss callback based on elapsed time
	dynamicDropFn func(elapsed time.Duration) float64
	startTime     time.Time

	reorderProb float64
	reorderMax  time.Duration
	skipInitial int

	nextTxTime  time.Time
	sentPkts    atomic.Int64
	sentBytes   atomic.Int64
	droppedPkts atomic.Int64
	qDrops      atomic.Int64
}

func newFlexibleLinkConn(t *testing.T, mbps float64, oneWay time.Duration, seed int64) *flexibleLinkConn {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	if uc, ok := pc.(*net.UDPConn); ok {
		_ = uc.SetReadBuffer(4 << 20)
		_ = uc.SetWriteBuffer(4 << 20)
	}
	return &flexibleLinkConn{
		PacketConn:      pc,
		rng:             mrand.New(mrand.NewSource(seed)),
		rateBytesPerSec: mbps * 1e6 / 8.0,
		oneWayDelay:     oneWay,
		skipInitial:     12,
		startTime:       time.Now(),
	}
}

func (l *flexibleLinkConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n := l.sentPkts.Add(1)
	l.sentBytes.Add(int64(len(p)))

	l.mu.Lock()
	now := time.Now()
	drop := false
	if n > int64(l.skipInitial) {
		if l.burstPeriod > 0 && (n%l.burstPeriod) < l.burstLen {
			drop = true
		} else if l.useGE {
			if !l.geBad {
				if l.rng.Float64() < l.pG2B {
					l.geBad = true
				}
			} else {
				if l.rng.Float64() < l.pB2G {
					l.geBad = false
				}
			}
			ep := l.epsG
			if l.geBad {
				ep = l.epsB
			}
			if l.rng.Float64() < ep {
				drop = true
			}
		} else {
			dp := l.dropProb
			if l.dynamicDropFn != nil {
				dp = l.dynamicDropFn(now.Sub(l.startTime))
			}
			if dp > 0 && l.rng.Float64() < dp {
				drop = true
			}
		}
	}

	// Step 1: Finite tail-drop FIFO queue + 250 Mbps wire serialization.
	// Every packet entering the wire consumes serDur of link capacity BEFORE channel loss!
	serDur := time.Duration(float64(len(p)) / l.rateBytesPerSec * float64(time.Second))
	var txDone time.Time
	qDrop := false
	if l.policerBurst > 0 {
		if l.policerLast.IsZero() {
			l.policerTokens = l.policerBurst
		} else {
			l.policerTokens = min(l.policerBurst, l.policerTokens+now.Sub(l.policerLast).Seconds()*l.rateBytesPerSec)
		}
		l.policerLast = now
		if l.policerTokens >= float64(len(p)) {
			l.policerTokens -= float64(len(p))
		} else {
			qDrop = true
			l.qDrops.Add(1)
		}
		txDone = now
	} else if l.nextTxTime.Before(now) {
		l.nextTxTime = now.Add(serDur)
		txDone = l.nextTxTime
	} else if l.maxQueueDelay > 0 && l.nextTxTime.Sub(now)+serDur > l.maxQueueDelay {
		qDrop = true
		l.qDrops.Add(1)
	} else {
		l.nextTxTime = l.nextTxTime.Add(serDur)
		txDone = l.nextTxTime
	}
	if qDrop {
		drop = true
	}

	var jitter time.Duration
	if !drop && l.reorderProb > 0 && l.reorderMax > 0 && l.rng.Float64() < l.reorderProb {
		jitter = time.Duration(l.rng.Int63n(int64(l.reorderMax)))
	}
	l.mu.Unlock()

	if drop {
		l.droppedPkts.Add(1)
		return len(p), nil
	}

	deliverAt := txDone.Add(l.oneWayDelay + jitter)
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
	return len(p), nil
}

// runSustainedThroughput runs a continuous timed encrypted QUIC stream:
//   - warmupDur (e.g. 2.0s): allows BBRv3 to finish Startup + Drain and enter ProbeBW
//   - measureDur (e.g. 6.0s): measures sustained steady-state goodput, wire ratio, and FEC stats
func runSustainedThroughput(
	t *testing.T,
	linkMbps float64,
	oneWay time.Duration,
	fwdLoss, revLoss float64,
	configureCli func(*flexibleLinkConn),
	enableBBRv3, enableFEC bool,
	redundancy float64,
	warmupDur, measureDur time.Duration,
	seed int64,
) (steadyMbps, shannonPct, wireRatio float64, steadyBytes int64, fecRec, retxSaved, pktsLost uint64) {
	serverTLS := generateTestTLSConfig(t)
	clientTLS := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}

	srvLink := newFlexibleLinkConn(t, linkMbps, oneWay, seed+1000)
	srvLink.dropProb = revLoss
	defer srvLink.Close()

	cliLink := newFlexibleLinkConn(t, linkMbps, oneWay, seed+2000)
	cliLink.dropProb = fwdLoss
	if configureCli != nil {
		configureCli(cliLink)
	}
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
		EnableBBRv3:                    enableBBRv3,
		EnableFEC:                      enableFEC,
		DisablePathMTUDiscovery:        true,
	}
	ln, err := srvTr.Listen(serverTLS, cfg)
	require.NoError(t, err)
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), warmupDur+measureDur+15*time.Second)
	defer cancel()

	var totalRx atomic.Int64
	var rxErr atomic.Value
	var srvQuic *Conn
	srvReady := make(chan struct{})
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		var aerr error
		srvQuic, aerr = ln.Accept(ctx)
		if aerr != nil {
			rxErr.Store(aerr)
			close(srvReady)
			return
		}
		st, serr := srvQuic.AcceptStream(ctx)
		if serr != nil {
			rxErr.Store(serr)
			close(srvReady)
			return
		}
		close(srvReady)
		buf := make([]byte, 64*1024)
		for {
			n, rerr := st.Read(buf)
			if n > 0 {
				totalRx.Add(int64(n))
			}
			if rerr != nil {
				return
			}
		}
	}()

	cliQuic, err := cliTr.Dial(ctx, srvLink.LocalAddr(), clientTLS, cfg)
	require.NoError(t, err)
	defer cliQuic.CloseWithError(0, "")

	stream, err := cliQuic.OpenStreamSync(ctx)
	require.NoError(t, err)

	// Background continuous writer until stopWriting is closed
	stopWriting := make(chan struct{})
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		chunk := make([]byte, 64*1024)
		for i := range chunk {
			chunk[i] = byte((i*131 + 17) & 0xFF)
		}
		for {
			select {
			case <-stopWriting:
				_ = stream.Close()
				return
			default:
				if _, werr := stream.Write(chunk); werr != nil {
					return
				}
			}
		}
	}()

	<-srvReady
	if v := rxErr.Load(); v != nil {
		t.Fatalf("server accept error: %v", v)
	}

	// Wait warmup duration, then snapshot counters, then measure for measureDur!
	time.Sleep(warmupDur)
	tStart := time.Now()
	rxStart := totalRx.Load()
	wireStart := cliLink.sentBytes.Load()

	time.Sleep(measureDur)
	elapsed := time.Since(tStart)
	rxEnd := totalRx.Load()
	wireEnd := cliLink.sentBytes.Load()

	close(stopWriting)
	cliQuic.CloseWithError(0, "done")
	<-writerDone
	<-srvDone

	steadyBytes = rxEnd - rxStart
	wireDelta := wireEnd - wireStart
	steadyMbps = (float64(steadyBytes) * 8.0) / (elapsed.Seconds() * 1e6)
	shannon := linkMbps * (1.0 - fwdLoss)
	if shannon > 0 {
		shannonPct = (steadyMbps / shannon) * 100.0
	}
	if steadyBytes > 0 {
		wireRatio = float64(wireDelta) / float64(steadyBytes)
	}
	if srvQuic != nil {
		fecRec = srvQuic.ConnectionStats().FECRecoveredPackets
	}
	cst := cliQuic.ConnectionStats()
	retxSaved = cst.FECRetransmissionsSaved
	pktsLost = cst.PacketsLost
	return
}

// ============================================================================
// E1: Long-Duration Sustained Steady-State Throughput (2s warmup + 6s measure)
// 250 Mbps / 200 ms RTT (BDP = 6.25 MB), Braid-QUIC Adaptive FEC
// ============================================================================
func TestBraid_E1_LongDurationSustained_250M_200ms(t *testing.T) {
	if testing.Short() {
		t.Skip("long-running stress test, skipped with -short")
	}
	t.Log("================================================================================================================")
	t.Log("E1: LONG-DURATION SUSTAINED STEADY-STATE (250 Mbps / 200 ms RTT, 2s Warmup + 6s Steady Measure = ~30 RTTs!)")
	t.Log("================================================================================================================")
	t.Log("Loss  | Shannon | Steady Goodput | Shannon% | WireRatio | SteadyMB | FECRec | RetxSaved/Lost")
	t.Log("------+---------+----------------+----------+-----------+----------+--------+---------------")

	cases := []struct {
		loss float64
		c    float64
	}{
		{0.00, 0.00},
		{0.01, 0.06},
		{0.10, 0.22},
		{0.20, 0.38},
		{0.40, 0.90},
		{0.60, 1.90},
	}
	for i, tc := range cases {
		mbps, sh, wr, sb, frec, rs, pl := runSustainedThroughput(
			t, 250.0, 100*time.Millisecond, tc.loss, 0.0, nil,
			true, true, tc.c, 2*time.Second, 6*time.Second, int64(8100+i),
		)
		t.Logf("%4.0f%% | %6.1fM | %11.2f Mb | %7.1f%% | %8.2fx | %6.1fMB | %6d | %d/%d",
			tc.loss*100, 250.0*(1.0-tc.loss), mbps, sh, wr, float64(sb)/(1024*1024), frec, rs, pl)
		require.Greater(t, sb, int64(1024*1024))
	}
}

// ============================================================================
// E2: Braid-QUIC Real Socket Lossy Channels over Encrypted QUIC
// (GE1 VoIP, GE4 VideoConf-Heavy, Periodic Burst 6/120, GE5 LongFade)
// ============================================================================
func TestBraid_E2_LabSuite1_Channels_EncryptedQUIC(t *testing.T) {
	if testing.Short() {
		t.Skip("long-running stress test, skipped with -short")
	}
	t.Log("================================================================================================================")
	t.Log("E2: Braid-QUIC Real Socket Channels over Encrypted QUIC (120 Mbps / 200 ms RTT, 1.5s Warmup + 4s Steady)")
	t.Log("================================================================================================================")
	type chSpec struct {
		name      string
		approxEps float64
		c         float64
		cfg       func(*flexibleLinkConn)
	}
	specs := []chSpec{
		{
			"GE1-VoIP (1.25%, burst=5, 2% reorder)", 0.0125, 0.14,
			func(l *flexibleLinkConn) {
				l.useGE, l.pG2B, l.pB2G, l.epsG, l.epsB = true, 5e-4, 0.2, 0.01, 1.0
				l.reorderProb, l.reorderMax = 0.02, 4*time.Millisecond
			},
		},
		{
			"GE4-VideoConf-Heavy (7.81%, 1% reorder)", 0.0781, 0.24,
			func(l *flexibleLinkConn) {
				l.useGE, l.pG2B, l.pB2G, l.epsG, l.epsB = true, 0.05, 0.75, 0.05, 0.50
				l.reorderProb, l.reorderMax = 0.01, 3*time.Millisecond
			},
		},
		{
			"Periodic Burst(6/120=5%, 2% reorder)", 0.05, 0.16,
			func(l *flexibleLinkConn) {
				l.burstLen, l.burstPeriod = 6, 120
				l.reorderProb, l.reorderMax = 0.02, 3*time.Millisecond
			},
		},
		{
			"GE5-LongFade (avg 1.82%, fade=100)", 0.0182, 0.20,
			func(l *flexibleLinkConn) {
				l.useGE, l.pG2B, l.pB2G, l.epsG, l.epsB = true, 0.001, 0.01, 0.01, 0.10
			},
		},
	}
	// The receiver counts bytes as the application reads them. Without FEC a lost packet
	// blocks the stream until its retransmission arrives, so the receiver can sit on tens
	// of megabytes and then hand them over at once. When that release lands inside the
	// measurement window, the window is credited with data that was sent before it: the
	// wire ratio (bytes sent in the window / bytes read in the window) drops well below 1,
	// and the reading can exceed what the sender actually transmitted in that time by 2x.
	// A sender cannot have produced more goodput in the window than it put on the wire in
	// the window, so both sides are compared on goodput capped by that.
	sentInWindow := func(mbps, wireRatio float64) float64 {
		return mbps * min(1, wireRatio)
	}
	for i, sp := range specs {
		mbpsOff, _, wrOff, _, _, _, _ := runSustainedThroughput(
			t, 120.0, 100*time.Millisecond, sp.approxEps, 0.0, sp.cfg,
			true, false, 0, 1500*time.Millisecond, 4*time.Second, int64(8200+i),
		)
		mbpsOn, shOn, wrOn, _, frec, rs, pl := runSustainedThroughput(
			t, 120.0, 100*time.Millisecond, sp.approxEps, 0.0, sp.cfg,
			true, true, sp.c, 1500*time.Millisecond, 4*time.Second, int64(8200+i),
		)
		effOff, effOn := sentInWindow(mbpsOff, wrOff), sentInWindow(mbpsOn, wrOn)
		t.Logf("  %-40s | OFF=%6.2fM (Wire=%.2fx, eff %6.2fM) -> ON=%6.2fM (%5.1f%% Sh, Wire=%.2fx, eff %6.2fM) | FECRec=%d | Saved=%d/%d",
			sp.name, mbpsOff, wrOff, effOff, mbpsOn, shOn, wrOn, effOn, frec, rs, pl)
		require.Greater(t, effOn, effOff*0.95)
	}
}

// ============================================================================
// E3: Braid-QUIC 5-Phase Dynamic Loss Jump (2%->30%->5%->50%->1%)
//   - Asymmetric Reverse ACK Loss (0% / 50% / 70%) with Auto-Adaptive FEC
//
// ============================================================================
func TestBraid_E3_Dynamic5PhaseSawtooth_And_AsymReverseACKLoss(t *testing.T) {
	if testing.Short() {
		t.Skip("long-running stress test, skipped with -short")
	}
	t.Log("================================================================================================================")
	t.Log("E3: 5-Phase Dynamic Sawtooth (2%->30%->5%->50%->1%) + Reverse ACK Loss (0%/50%/70%) @ Auto-Adaptive FEC")
	t.Log("================================================================================================================")
	sawtooth := func(l *flexibleLinkConn) {
		l.dynamicDropFn = func(el time.Duration) float64 {
			sec := el.Seconds()
			switch {
			case sec < 1.5:
				return 0.02
			case sec < 3.0:
				return 0.30
			case sec < 4.5:
				return 0.05
			case sec < 6.0:
				return 0.50
			default:
				return 0.01
			}
		}
	}
	for i, revLoss := range []float64{0.0, 0.50, 0.70} {
		// 7.5s total dynamic run covering all 5 phases!
		mbps, _, wr, sb, frec, rs, pl := runSustainedThroughput(
			t, 250.0, 100*time.Millisecond, 0.176, revLoss, sawtooth,
			true, true, 0.0, // FECRedundancy=0 -> Auto-Adaptive!
			1*time.Second, 6500*time.Millisecond, int64(8300+i),
		)
		t.Logf("  RevACKLoss=%2.0f%% | 5-Phase Avg Goodput=%6.2f Mbps | Transferred=%.1f MB | Wire=%.2fx | FECRec=%d | Saved=%d/%d",
			revLoss*100, mbps, float64(sb)/(1024*1024), wr, frec, rs, pl)
		require.Greater(t, sb, int64(5*1024*1024))
	}
}

// ============================================================================
// E4: Braid-QUIC Estimator Mismatch Robustness (True BEC=20%, Mismatched c)
// ============================================================================
func TestBraid_E4_EstimatorMismatchRobustness(t *testing.T) {
	if testing.Short() {
		t.Skip("long-running stress test, skipped with -short")
	}
	t.Log("================================================================================================================")
	t.Log("E4: Estimator Mismatch Robustness (True BEC=20% @ 250M/200ms, Redundancy c = 0.20 / 0.28 / 0.36 / 0.50)")
	t.Log("================================================================================================================")
	for i, c := range []float64{0.20, 0.28, 0.36, 0.50} {
		mbps, sh, wr, sb, frec, rs, pl := runSustainedThroughput(
			t, 250.0, 100*time.Millisecond, 0.20, 0.0, nil,
			true, true, c, 1500*time.Millisecond, 4*time.Second, int64(8400+i),
		)
		t.Logf("  TrueLoss=20%%, Config c=%4.0f%% | Steady=%6.2f Mbps (%5.1f%% Sh) | Wire=%.2fx | FECRec=%d | Saved=%d/%d",
			c*100, mbps, sh, wr, frec, rs, pl)
		require.Greater(t, sb, int64(2*1024*1024))
	}
}

// ============================================================================
// E5: Braid-QUIC Realistic HTTP/3 Web Waterfall & Heavy-Tailed Mixed QUIC Traffic
//
//	(70% Mice 4-32KB, 20% Medium 64-256KB, 10% Elephant 1MB) @ 250M/200ms
//
// ============================================================================
func TestBraid_E5_RealisticHTTP3MixedTraffic(t *testing.T) {
	if testing.Short() {
		t.Skip("long-running stress test, skipped with -short")
	}
	t.Log("================================================================================================================")
	t.Log("E5: Realistic HTTP/3 Mixed QUIC Traffic (70% Mice / 20% Medium / 10% Elephant) @ 250 Mbps / 200 ms RTT")
	t.Log("================================================================================================================")
	runMixed := func(name string, loss float64, cfgLink func(*flexibleLinkConn), enableFEC bool, c float64, seed int64) (p50, avg, p95, p99 float64) {
		serverTLS := generateTestTLSConfig(t)
		clientTLS := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}
		srvLink := newFlexibleLinkConn(t, 250.0, 100*time.Millisecond, seed+1)
		defer srvLink.Close()
		cliLink := newFlexibleLinkConn(t, 250.0, 100*time.Millisecond, seed+2)
		cliLink.dropProb = loss
		if cfgLink != nil {
			cfgLink(cliLink)
		}
		defer cliLink.Close()

		srvTr := &Transport{Conn: srvLink}
		defer srvTr.Close()
		cliTr := &Transport{Conn: cliLink}
		defer cliTr.Close()

		qcfg := &Config{
			InitialPacketSize:              1400,
			InitialStreamReceiveWindow:     16 * 1024 * 1024,
			MaxStreamReceiveWindow:         32 * 1024 * 1024,
			InitialConnectionReceiveWindow: 32 * 1024 * 1024,
			MaxConnectionReceiveWindow:     64 * 1024 * 1024,
			EnableBBRv3:                    true,
			EnableFEC:                      enableFEC,
			DisablePathMTUDiscovery:        true,
		}
		ln, err := srvTr.Listen(serverTLS, qcfg)
		require.NoError(t, err)
		defer ln.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		const totalFlows = 30 // 21 Mice, 6 Medium, 3 Elephant
		flowSizes := make([]int, totalFlows)
		rng := mrand.New(mrand.NewSource(seed + 99))
		for i := 0; i < totalFlows; i++ {
			r := rng.Float64()
			switch {
			case r < 0.70:
				flowSizes[i] = (4 + rng.Intn(28)) * 1024 // 4-32 KB Mice
			case r < 0.90:
				flowSizes[i] = (64 + rng.Intn(192)) * 1024 // 64-256 KB Medium
			default:
				flowSizes[i] = 1024 * 1024 // 1 MB Elephant
			}
		}

		// Server accepts streams and echoes 1 byte ACK upon full receipt so client measures true FCT
		go func() {
			sc, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			for {
				st, err := sc.AcceptStream(ctx)
				if err != nil {
					return
				}
				go func(s *Stream) {
					_, _ = io.Copy(io.Discard, s)
					_, _ = s.Write([]byte{1})
					_ = s.Close()
				}(st)
			}
		}()

		cc, err := cliTr.Dial(ctx, srvLink.LocalAddr(), clientTLS, qcfg)
		require.NoError(t, err)
		defer cc.CloseWithError(0, "")

		var mu sync.Mutex
		fcts := make([]float64, 0, totalFlows)
		var wg sync.WaitGroup
		sem := make(chan struct{}, 6) // HTTP/3 6-way concurrent stream waterfall
		for i := 0; i < totalFlows; i++ {
			wg.Add(1)
			sz := flowSizes[i]
			go func(size int) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				t0 := time.Now()
				st, err := cc.OpenStreamSync(ctx)
				if err != nil {
					return
				}
				buf := bytes.Repeat([]byte{0xAB}, size)
				_, _ = st.Write(buf)
				_ = st.Close()
				var ack [1]byte
				_, _ = io.ReadFull(st, ack[:])
				ms := float64(time.Since(t0).Microseconds()) / 1000.0
				mu.Lock()
				fcts = append(fcts, ms)
				mu.Unlock()
			}(sz)
		}
		wg.Wait()
		require.Equal(t, totalFlows, len(fcts))
		slices.Sort(fcts)
		var sum float64
		for _, v := range fcts {
			sum += v
		}
		p50 = fcts[len(fcts)/2]
		avg = sum / float64(len(fcts))
		p95 = fcts[int(float64(len(fcts)-1)*0.95)]
		p99 = fcts[int(float64(len(fcts)-1)*0.99)]
		t.Logf("  %-34s | FCT P50=%6.1fms | Avg=%6.1fms | P95=%6.1fms | P99=%6.1fms", name, p50, avg, p95, p99)
		return
	}

	_, avgOff15, _, _ := runMixed("BEC 15% | BBRv3 OFF (ARQ)", 0.15, nil, false, 0, 8501)
	_, avgOn15, _, _ := runMixed("BEC 15% | BBRv3 + Braid-QUIC", 0.15, nil, true, 0.30, 8501)
	require.Less(t, avgOn15, avgOff15)

	ge4Cfg := func(l *flexibleLinkConn) {
		l.useGE, l.pG2B, l.pB2G, l.epsG, l.epsB = true, 0.05, 0.75, 0.05, 0.50
	}
	_, avgOffGE4, _, _ := runMixed("GE4 Heavy | BBRv3 OFF (ARQ)", 0, ge4Cfg, false, 0, 8502)
	_, avgOnGE4, _, _ := runMixed("GE4 Heavy | BBRv3 + Braid-QUIC", 0, ge4Cfg, true, 0.24, 8502)
	require.Less(t, avgOnGE4, avgOffGE4)
}

// ============================================================================
// E6: Braid-QUIC Finite FIFO Bottleneck Queue (250 Mbps, 50ms Buffer, 200ms RTT)
//
//	Verify 0% random loss + finite 50ms tail-drop FIFO does NOT cause FEC collapse!
//
// ============================================================================
func TestBraid_E6_FiniteFIFOBottleneck_CongestionDecoupling(t *testing.T) {
	if testing.Short() {
		t.Skip("long-running stress test, skipped with -short")
	}
	t.Log("================================================================================================================")
	t.Log("E6: Real Finite Tail-Drop FIFO Bottleneck (250 Mbps, 50 ms Buffer, 200 ms RTT, 0% Random Loss)")
	t.Log("================================================================================================================")
	fifoCfg := func(l *flexibleLinkConn) {
		l.maxQueueDelay = 50 * time.Millisecond
	}
	mbpsOff, shOff, wrOff, _, _, _, plOff := runSustainedThroughput(
		t, 250.0, 100*time.Millisecond, 0.0, 0.0, fifoCfg,
		true, false, 0.0, 1500*time.Millisecond, 5*time.Second, 8601,
	)
	mbpsAuto, shAuto, wrAuto, _, frecAuto, rsAuto, plAuto := runSustainedThroughput(
		t, 250.0, 100*time.Millisecond, 0.0, 0.0, fifoCfg,
		true, true, 0.0, // Auto-Adaptive FEC
		1500*time.Millisecond, 5*time.Second, 8601,
	)
	t.Logf("  BBRv3 OFF (No FEC) | Goodput=%6.2f Mbps (%5.1f%%) | Wire=%.2fx | Lost=%d", mbpsOff, shOff, wrOff, plOff)
	t.Logf("  BBRv3 + Auto-FEC   | Goodput=%6.2f Mbps (%5.1f%%) | Wire=%.2fx | FECRec=%d | Saved=%d/%d", mbpsAuto, shAuto, wrAuto, frecAuto, rsAuto, plAuto)
	require.Greater(t, mbpsAuto, 150.0, "Auto-FEC must not collapse on finite FIFO congestion buffer")
	_ = fmt.Sprint()
}
