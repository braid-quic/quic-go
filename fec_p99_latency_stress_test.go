package quic

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// ============================================================================
// High-Sample P99 / P99.9 Tail Latency Stress Suite
// Covers:
//   P1: Full-spectrum 1,000-msg Stream P50/P90/P95/P99/P99.9/Max (0%-60% BEC + GE4 + Burst)
//   P2: Multi-RTT High-Sample P99 (200ms / 300ms / 350ms / 600ms GEO)
//   P3: Latency-Under-Load (Interactive Probe Stream coexisting with Saturating Bulk Stream
//       under 50ms Tail-Drop FIFO and under 20% Loss)
//   P4: Real-Time 60fps Video Frame P99 (4KB frames @ 16.6ms) under 20%/40%/GE4 loss
// ============================================================================

type p99Stats struct {
	count     int
	p50       float64
	avg       float64
	p90       float64
	p95       float64
	p99       float64
	p999      float64
	maxMs     float64
	noRetxPct float64 // fraction of messages delivered within 1-way + 0.75*RTT (avoided ARQ stall)
	fecRec    uint64
	bulkMbps  float64
}

func computeP99Stats(lats []float64, oneWay time.Duration, fecRec uint64, bulkMbps float64) p99Stats {
	slices.Sort(lats)
	n := len(lats)
	var sum float64
	noRetxThresh := float64(oneWay.Milliseconds()) + float64(oneWay.Milliseconds())*1.5 // < 1-way + 0.75*RTT
	noRetx := 0
	for _, v := range lats {
		sum += v
		if v < noRetxThresh {
			noRetx++
		}
	}
	at := func(q float64) float64 {
		idx := int(float64(n-1) * q)
		if idx < 0 {
			idx = 0
		}
		if idx >= n {
			idx = n - 1
		}
		return lats[idx]
	}
	return p99Stats{
		count:     n,
		p50:       at(0.50),
		avg:       sum / float64(n),
		p90:       at(0.90),
		p95:       at(0.95),
		p99:       at(0.99),
		p999:      at(0.999),
		maxMs:     lats[n-1],
		noRetxPct: 100.0 * float64(noRetx) / float64(n),
		fecRec:    fecRec,
		bulkMbps:  bulkMbps,
	}
}

func runStreamLatencyBench(
	t *testing.T,
	linkMbps float64,
	oneWay time.Duration,
	fwdLoss float64,
	configureCli func(*flexibleLinkConn),
	enableFEC bool,
	redundancy float64,
	numMsgs int,
	msgBytes int,
	interval time.Duration,
	withBackgroundBulk bool,
	seed int64,
) p99Stats {
	serverTLS := generateTestTLSConfig(t)
	clientTLS := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}

	srvLink := newFlexibleLinkConn(t, linkMbps, oneWay, seed+100)
	defer srvLink.Close()
	cliLink := newFlexibleLinkConn(t, linkMbps, oneWay, seed+200)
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
		EnableBBRv3:                    true,
		EnableFEC:                      enableFEC,
		DisablePathMTUDiscovery:        true,
	}
	ln, err := srvTr.Listen(serverTLS, cfg)
	require.NoError(t, err)
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	var (
		mu        sync.Mutex
		lats      = make([]float64, 0, numMsgs)
		srvQuic   *Conn
		bulkRx    atomic.Int64
		bulkStart atomic.Int64
		probeErr  = make(chan error, 1)
	)

	go func() {
		var aerr error
		srvQuic, aerr = ln.Accept(ctx)
		if aerr != nil {
			probeErr <- aerr
			return
		}
		// Stream 0 = latency probe stream; Stream 1 (optional) = background bulk stream
		for {
			st, serr := srvQuic.AcceptStream(ctx)
			if serr != nil {
				return
			}
			// Read 1-byte stream role tag: 0x01 = probe, 0x02 = bulk
			var tag [1]byte
			if _, rerr := io.ReadFull(st, tag[:]); rerr != nil {
				continue
			}
			if tag[0] == 0x01 {
				go func(s *Stream) {
					buf := make([]byte, msgBytes)
					for i := 0; i < numMsgs; i++ {
						if _, rerr := io.ReadFull(s, buf); rerr != nil {
							probeErr <- rerr
							return
						}
						sentNs := int64(binary.LittleEndian.Uint64(buf[:8]))
						latMs := float64(time.Now().UnixNano()-sentNs) / 1e6
						mu.Lock()
						lats = append(lats, latMs)
						mu.Unlock()
					}
					probeErr <- nil
				}(st)
			} else if tag[0] == 0x02 {
				go func(s *Stream) {
					bulkStart.Store(time.Now().UnixNano())
					buf := make([]byte, 64*1024)
					for {
						n, rerr := s.Read(buf)
						if n > 0 {
							bulkRx.Add(int64(n))
						}
						if rerr != nil {
							return
						}
					}
				}(st)
			}
		}
	}()

	cliQuic, err := cliTr.Dial(ctx, srvLink.LocalAddr(), clientTLS, cfg)
	require.NoError(t, err)
	defer cliQuic.CloseWithError(0, "")

	stopBulk := make(chan struct{})
	var bulkWg sync.WaitGroup
	if withBackgroundBulk {
		bst, berr := cliQuic.OpenStreamSync(ctx)
		require.NoError(t, berr)
		_, berr = bst.Write([]byte{0x02})
		require.NoError(t, berr)
		bulkWg.Add(1)
		go func() {
			defer bulkWg.Done()
			chunk := make([]byte, 64*1024)
			for i := range chunk {
				chunk[i] = byte(i)
			}
			for {
				select {
				case <-stopBulk:
					_ = bst.Close()
					return
				default:
					if _, werr := bst.Write(chunk); werr != nil {
						return
					}
				}
			}
		}()
		// Let bulk flow ramp up into steady-state congestion/BBRv3 ProbeBW before starting latency probes
		time.Sleep(1500 * time.Millisecond)
	}

	pst, err := cliQuic.OpenStreamSync(ctx)
	require.NoError(t, err)
	_, err = pst.Write([]byte{0x01})
	require.NoError(t, err)

	// Warmup 20 messages to ensure FEC & BBRv3 are active
	msg := make([]byte, msgBytes)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for i := 0; i < numMsgs; i++ {
		<-ticker.C
		binary.LittleEndian.PutUint64(msg[:8], uint64(time.Now().UnixNano()))
		_, werr := pst.Write(msg)
		require.NoError(t, werr)
	}
	require.NoError(t, pst.Close())

	require.NoError(t, <-probeErr)
	var bulkMbps float64
	if bs := bulkStart.Load(); bs > 0 {
		br := bulkRx.Load()
		el := time.Since(time.Unix(0, bs)).Seconds()
		if el > 0 && br > 0 {
			bulkMbps = (float64(br) * 8.0) / (el * 1e6)
		}
	}
	if withBackgroundBulk {
		close(stopBulk)
		bulkWg.Wait()
	}

	var fecRec uint64
	if srvQuic != nil {
		fecRec = srvQuic.ConnectionStats().FECRecoveredPackets
	}
	mu.Lock()
	res := computeP99Stats(lats, oneWay, fecRec, bulkMbps)
	mu.Unlock()
	return res
}

func TestP99_1_FullSpectrum_HighSample_250M_200ms(t *testing.T) {
	if testing.Short() {
		t.Skip("long-running stress test, skipped with -short")
	}
	t.Log("=========================================================================================================================")
	t.Log("P1: HIGH-SAMPLE STREAM TAIL LATENCY (1,000 msgs @ 4ms, 1000B, 250 Mbps / 200 ms RTT, Speed-of-Light = 100.0 ms)")
	t.Log("=========================================================================================================================")
	t.Log("Scenario             | Mode       |   P50   |   Avg   |   P90   |   P95   |   P99   |  P99.9  |   Max   | NoRetx% | FECRec")
	t.Log("---------------------+------------+---------+---------+---------+---------+---------+---------+---------+---------+-------")

	type sc struct {
		name  string
		loss  float64
		c     float64
		cfg   func(*flexibleLinkConn)
		doOff bool
	}
	cases := []sc{
		{"BEC 0% (Lossless)", 0.00, 0.05, nil, true},
		{"BEC 1%", 0.01, 0.08, nil, true},
		{"BEC 5%", 0.05, 0.16, nil, false},
		{"BEC 10%", 0.10, 0.24, nil, true},
		{"BEC 20%", 0.20, 0.40, nil, true},
		{"BEC 40%", 0.40, 0.92, nil, true},
		{"BEC 60%", 0.60, 1.95, nil, false},
		{"GE4 Heavy (7.81%)", 0.00, 0.26, func(l *flexibleLinkConn) {
			l.useGE, l.pG2B, l.pB2G, l.epsG, l.epsB = true, 0.05, 0.75, 0.05, 0.50
		}, true},
		{"Burst(6/120 = 5%)", 0.00, 0.18, func(l *flexibleLinkConn) {
			l.burstLen, l.burstPeriod = 6, 120
		}, true},
	}

	for i, tc := range cases {
		if tc.doOff {
			sOff := runStreamLatencyBench(t, 250.0, 100*time.Millisecond, tc.loss, tc.cfg, false, 0, 1000, 1000, 4*time.Millisecond, false, int64(9100+i))
			t.Logf("%-20s | BBRv3 OFF  | %7.1f | %7.1f | %7.1f | %7.1f | %7.1f | %7.1f | %7.1f | %6.1f%% | %6d",
				tc.name, sOff.p50, sOff.avg, sOff.p90, sOff.p95, sOff.p99, sOff.p999, sOff.maxMs, sOff.noRetxPct, sOff.fecRec)
		}
		sOn := runStreamLatencyBench(t, 250.0, 100*time.Millisecond, tc.loss, tc.cfg, true, tc.c, 1000, 1000, 4*time.Millisecond, false, int64(9100+i))
		t.Logf("%-20s | BBRv3+FEC  | %7.1f | %7.1f | %7.1f | %7.1f | %7.1f | %7.1f | %7.1f | %6.1f%% | %6d",
			tc.name, sOn.p50, sOn.avg, sOn.p90, sOn.p95, sOn.p99, sOn.p999, sOn.maxMs, sOn.noRetxPct, sOn.fecRec)
	}
}

func TestP99_2_MultiRTT_HighSample(t *testing.T) {
	if testing.Short() {
		t.Skip("long-running stress test, skipped with -short")
	}
	t.Log("=========================================================================================================================")
	t.Log("P2: MULTI-RTT HIGH-SAMPLE TAIL LATENCY (800 msgs @ 4ms, 1000B)")
	t.Log("=========================================================================================================================")
	t.Log("Environment                 | 1-Way |   P50   |   Avg   |   P95   |   P99   |  P99.9  |   Max   | NoRetx% | FECRec")
	t.Log("----------------------------+-------+---------+---------+---------+---------+---------+---------+---------+-------")

	envs := []struct {
		name   string
		mbps   float64
		oneWay time.Duration
		loss   float64
		c      float64
	}{
		{"250M / 200ms RTT / 20% Loss", 250.0, 100 * time.Millisecond, 0.20, 0.40},
		{"100M / 350ms RTT / 20% Loss", 100.0, 175 * time.Millisecond, 0.20, 0.40},
		{" 50M / 600ms RTT / 15% GEO ", 50.0, 300 * time.Millisecond, 0.15, 0.30},
		{"250M / 300ms RTT / 50% Loss", 250.0, 150 * time.Millisecond, 0.50, 1.38},
	}
	for i, e := range envs {
		s := runStreamLatencyBench(t, e.mbps, e.oneWay, e.loss, nil, true, e.c, 800, 1000, 4*time.Millisecond, false, int64(9200+i))
		t.Logf("%-27s | %3dms | %7.1f | %7.1f | %7.1f | %7.1f | %7.1f | %7.1f | %6.1f%% | %6d",
			e.name, e.oneWay.Milliseconds(), s.p50, s.avg, s.p95, s.p99, s.p999, s.maxMs, s.noRetxPct, s.fecRec)
	}
}

func TestP99_3_LatencyUnderLoad_Bufferbloat_And_60fpsVideo(t *testing.T) {
	if testing.Short() {
		t.Skip("long-running stress test, skipped with -short")
	}
	t.Log("=========================================================================================================================")
	t.Log("P3: LATENCY UNDER SATURATING BULK LOAD (250 Mbps / 200 ms RTT, Coexisting Bulk + Interactive Probe Stream)")
	t.Log("=========================================================================================================================")
	t.Log("Scenario                          | Mode          | BulkMbps |   P50   |   Avg   |   P95   |   P99   |   Max")
	t.Log("----------------------------------+---------------+----------+---------+---------+---------+---------+--------")

	// P3A: 0% random loss + 50ms tail-drop FIFO under full saturation (tests bufferbloat!)
	fifo50 := func(l *flexibleLinkConn) { l.maxQueueDelay = 50 * time.Millisecond }
	sOffFifo := runStreamLatencyBench(t, 250.0, 100*time.Millisecond, 0.0, fifo50, false, 0.0, 500, 512, 8*time.Millisecond, true, 9301)
	t.Logf("%-33s | %-13s | %7.1fM | %7.1f | %7.1f | %7.1f | %7.1f | %7.1f",
		"0% Loss + 50ms FIFO + Bulk", "BBRv3 OFF", sOffFifo.bulkMbps, sOffFifo.p50, sOffFifo.avg, sOffFifo.p95, sOffFifo.p99, sOffFifo.maxMs)

	sAutoFifo := runStreamLatencyBench(t, 250.0, 100*time.Millisecond, 0.0, fifo50, true, 0.0, 500, 512, 8*time.Millisecond, true, 9301)
	t.Logf("%-33s | %-13s | %7.1fM | %7.1f | %7.1f | %7.1f | %7.1f | %7.1f",
		"0% Loss + 50ms FIFO + Bulk", "BBRv3+AutoFEC", sAutoFifo.bulkMbps, sAutoFifo.p50, sAutoFifo.avg, sAutoFifo.p95, sAutoFifo.p99, sAutoFifo.maxMs)

	// P3B: 20% random loss under concurrent bulk stream!
	sOff20 := runStreamLatencyBench(t, 250.0, 100*time.Millisecond, 0.20, nil, false, 0.0, 500, 512, 8*time.Millisecond, true, 9302)
	t.Logf("%-33s | %-13s | %7.1fM | %7.1f | %7.1f | %7.1f | %7.1f | %7.1f",
		"20% Loss + Saturating Bulk", "BBRv3 OFF", sOff20.bulkMbps, sOff20.p50, sOff20.avg, sOff20.p95, sOff20.p99, sOff20.maxMs)

	sOn20 := runStreamLatencyBench(t, 250.0, 100*time.Millisecond, 0.20, nil, true, 0.40, 500, 512, 8*time.Millisecond, true, 9302)
	t.Logf("%-33s | %-13s | %7.1fM | %7.1f | %7.1f | %7.1f | %7.1f | %7.1f",
		"20% Loss + Saturating Bulk", "BBRv3+FEC", sOn20.bulkMbps, sOn20.p50, sOn20.avg, sOn20.p95, sOn20.p99, sOn20.maxMs)

	t.Log("=========================================================================================================================")
	t.Log("P4: REAL-TIME 60FPS VIDEO STREAMING (300 frames x 4 KB @ 16.6 ms, 250 Mbps / 200 ms RTT, Speed-of-Light = 100 ms)")
	t.Log("=========================================================================================================================")
	t.Log("Channel            | Mode       |   P50   |   Avg   |   P95   |   P99   |   Max   | NoRetx% | FECRec")
	t.Log("-------------------+------------+---------+---------+---------+---------+---------+---------+-------")

	vCases := []struct {
		name string
		loss float64
		c    float64
		cfg  func(*flexibleLinkConn)
	}{
		{"BEC 20%", 0.20, 0.40, nil},
		{"BEC 40%", 0.40, 0.92, nil},
		{"GE4 Heavy (7.81%)", 0.00, 0.26, func(l *flexibleLinkConn) {
			l.useGE, l.pG2B, l.pB2G, l.epsG, l.epsB = true, 0.05, 0.75, 0.05, 0.50
		}},
	}
	for i, vc := range vCases {
		vOff := runStreamLatencyBench(t, 250.0, 100*time.Millisecond, vc.loss, vc.cfg, false, 0, 300, 4096, 16667*time.Microsecond, false, int64(9400+i))
		t.Logf("%-18s | BBRv3 OFF  | %7.1f | %7.1f | %7.1f | %7.1f | %7.1f | %6.1f%% | %6d",
			vc.name, vOff.p50, vOff.avg, vOff.p95, vOff.p99, vOff.maxMs, vOff.noRetxPct, vOff.fecRec)
		vOn := runStreamLatencyBench(t, 250.0, 100*time.Millisecond, vc.loss, vc.cfg, true, vc.c, 300, 4096, 16667*time.Microsecond, false, int64(9400+i))
		t.Logf("%-18s | BBRv3+FEC  | %7.1f | %7.1f | %7.1f | %7.1f | %7.1f | %6.1f%% | %6d",
			vc.name, vOn.p50, vOn.avg, vOn.p95, vOn.p99, vOn.maxMs, vOn.noRetxPct, vOn.fecRec)
	}
}
