package quic

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// ============================================================================
// Normal Internet Browsing: Joint Burst + Throughput Stress Suite
// Covers:
//   B1: Non-FIN Persistent Stream Bursts (1-pkt / 4-pkt / 16-pkt / 64-pkt separated by 60ms idle)
//       Tests Burst-Tail Flush (no STREAM FIN!) across 1%, 10%, 20%, GE4 Heavy
//   B2: Multi-Stage Dependent QUIC Multi-Stream Waterfall (12KB -> 3x32KB -> 6x64KB + 4KB)
//       Simulates a 3-stage browser resource waterfall over custom QUIC streams
//       (speed-of-light floor = 3 RTT = 600ms @ 200ms RTT; 100 verified loads per mode)
//   B3: Real-World Wireless Channel Bursts over E2E Encrypted QUIC:
//       - Heavy Periodic Burst (12/150 = 8% consecutive drops)
//       - Pareto Heavy-Tailed Bursts + 5% bg
//       - Wi-Fi Roaming 30ms Micro-Blackout every 1.2s
// ============================================================================

func TestBurst_B1_NonFIN_PersistentStreamBursts(t *testing.T) {
	if testing.Short() {
		t.Skip("long-running stress test, skipped with -short")
	}
	t.Log("=========================================================================================================================")
	t.Log("B1: NON-FIN PERSISTENT STREAM INTERACTIVE BURSTS (WebSocket / RPC / Chat, 60ms Think-Time, 250 Mbps / 200 ms RTT)")
	t.Log("=========================================================================================================================")
	t.Log("Burst Size & Channel       | Mode       |   P50   |   Avg   |   P95   |   P99   |   Max   | NoRetx% | FECRec")
	t.Log("---------------------------+------------+---------+---------+---------+---------+---------+---------+-------")

	type bCase struct {
		name      string
		burstSize int
		numBursts int
		loss      float64
		c         float64
		cfg       func(*flexibleLinkConn)
	}
	ge4 := func(l *flexibleLinkConn) {
		l.useGE, l.pG2B, l.pB2G, l.epsG, l.epsB = true, 0.05, 0.75, 0.05, 0.50
	}
	cases := []bCase{
		{"1-pkt (1KB) @ BEC 1%", 1000, 80, 0.01, 0.08, nil},
		{"1-pkt (1KB) @ BEC 20%", 1000, 80, 0.20, 0.40, nil},
		{"4-pkt (5KB) @ BEC 10%", 5000, 80, 0.10, 0.24, nil},
		{"4-pkt (5KB) @ BEC 20%", 5000, 80, 0.20, 0.40, nil},
		{"16-pkt (20KB) @ BEC 20%", 20000, 60, 0.20, 0.40, nil},
		{"64-pkt (80KB) @ GE4 Heavy", 80000, 40, 0.00, 0.26, ge4},
	}

	for i, tc := range cases {
		sOff := runStreamLatencyBench(t, 250.0, 100*time.Millisecond, tc.loss, tc.cfg, false, 0, tc.numBursts, tc.burstSize, 60*time.Millisecond, false, int64(9500+i))
		t.Logf("%-26s | BBRv2 OFF  | %7.1f | %7.1f | %7.1f | %7.1f | %7.1f | %6.1f%% | %6d",
			tc.name, sOff.p50, sOff.avg, sOff.p95, sOff.p99, sOff.maxMs, sOff.noRetxPct, sOff.fecRec)

		sOn := runStreamLatencyBench(t, 250.0, 100*time.Millisecond, tc.loss, tc.cfg, true, tc.c, tc.numBursts, tc.burstSize, 60*time.Millisecond, false, int64(9500+i))
		t.Logf("%-26s | BBRv2+FEC  | %7.1f | %7.1f | %7.1f | %7.1f | %7.1f | %6.1f%% | %6d",
			tc.name, sOn.p50, sOn.avg, sOn.p95, sOn.p99, sOn.maxMs, sOn.noRetxPct, sOn.fecRec)
		require.LessOrEqual(t, sOn.p99, sOff.p99*1.05)
	}
}

func TestBurst_B2_MultiStageDependent_QUICWaterfall(t *testing.T) {
	if testing.Short() {
		t.Skip("long-running stress test, skipped with -short")
	}
	const pages = 100
	t.Log("=========================================================================================================================")
	t.Logf("B2: 3-STAGE DEPENDENT QUIC MULTI-STREAM WATERFALL (250 Mbps / 200 ms RTT, Floor = 3 RTT = 600 ms, N = %d Loads)", pages)
	t.Log("    Stage 1: 1x 12KB -> Stage 2: 3x 32KB parallel -> Stage 3: 6x 64KB + 1x 4KB parallel (exact byte & error checks)")
	t.Log("=========================================================================================================================")
	t.Log("Channel           | Mode       | PLT P50 | PLT Avg | PLT P95 | PLT P99 | PLT Max | Speedup Avg / P99")
	t.Log("------------------+------------+---------+---------+---------+---------+---------+------------------")

	runWaterfall := func(loss float64, cfgLink func(*flexibleLinkConn), enableFEC bool, c float64, seed int64) (p50, avg, p95, p99, maxMs float64, err error) {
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
			EnableBBRv2:                    true,
			EnableFEC:                      enableFEC,
			DisablePathMTUDiscovery:        true,
		}
		ln, err := srvTr.Listen(serverTLS, qcfg)
		if err != nil {
			return 0, 0, 0, 0, 0, err
		}
		defer ln.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
		defer cancel()

		// Custom QUIC stream server: reads 4-byte requested response size, writes response + FIN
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
					var hdr [4]byte
					if _, err := io.ReadFull(s, hdr[:]); err != nil {
						return
					}
					sz := int(binary.LittleEndian.Uint32(hdr[:]))
					_, _ = s.Write(bytes.Repeat([]byte{0x5A}, sz))
					_ = s.Close()
				}(st)
			}
		}()

		cc, err := cliTr.Dial(ctx, srvLink.LocalAddr(), clientTLS, qcfg)
		if err != nil {
			return 0, 0, 0, 0, 0, err
		}
		defer cc.CloseWithError(0, "")

		fetch := func(respBytes int) error {
			st, err := cc.OpenStreamSync(ctx)
			if err != nil {
				return err
			}
			var hdr [4]byte
			binary.LittleEndian.PutUint32(hdr[:], uint32(respBytes))
			if _, err := st.Write(hdr[:]); err != nil {
				return err
			}
			if err := st.Close(); err != nil {
				return err
			}
			n, err := io.Copy(io.Discard, st)
			if err != nil {
				return err
			}
			if n != int64(respBytes) {
				return fmt.Errorf("short stream response: got %d bytes, want %d", n, respBytes)
			}
			return nil
		}

		fetchAll := func(sizes []int) error {
			var wg sync.WaitGroup
			errCh := make(chan error, len(sizes))
			for _, sz := range sizes {
				wg.Add(1)
				go func(respBytes int) {
					defer wg.Done()
					if err := fetch(respBytes); err != nil {
						errCh <- err
					}
				}(sz)
			}
			wg.Wait()
			close(errCh)
			for err := range errCh {
				if err != nil {
					return err
				}
			}
			return nil
		}

		stage2Sizes := []int{32 * 1024, 32 * 1024, 32 * 1024}
		stage3Sizes := []int{64 * 1024, 64 * 1024, 64 * 1024, 64 * 1024, 64 * 1024, 64 * 1024, 4 * 1024}

		plts := make([]float64, 0, pages)
		for p := 0; p < pages; p++ {
			t0 := time.Now()
			// Stage 1: 12 KB primary document
			if err := fetch(12 * 1024); err != nil {
				return 0, 0, 0, 0, 0, fmt.Errorf("page %d stage 1: %w", p, err)
			}
			// Stage 2: 3 parallel 32 KB blocking resources
			if err := fetchAll(stage2Sizes); err != nil {
				return 0, 0, 0, 0, 0, fmt.Errorf("page %d stage 2: %w", p, err)
			}
			// Stage 3: 6 parallel 64 KB assets + 1x 4 KB payload
			if err := fetchAll(stage3Sizes); err != nil {
				return 0, 0, 0, 0, 0, fmt.Errorf("page %d stage 3: %w", p, err)
			}
			plts = append(plts, float64(time.Since(t0).Microseconds())/1000.0)
			// Brief pause between simulated navigations
			time.Sleep(15 * time.Millisecond)
		}

		slices.Sort(plts)
		var sum float64
		for _, v := range plts {
			sum += v
		}
		p50 = plts[len(plts)/2]
		avg = sum / float64(len(plts))
		p95 = plts[int(float64(len(plts)-1)*0.95)]
		p99 = plts[int(float64(len(plts)-1)*0.99)]
		maxMs = plts[len(plts)-1]
		return p50, avg, p95, p99, maxMs, nil
	}

	ge4 := func(l *flexibleLinkConn) {
		l.useGE, l.pG2B, l.pB2G, l.epsG, l.epsB = true, 0.05, 0.75, 0.05, 0.50
	}
	wCases := []struct {
		name string
		loss float64
		c    float64
		cfg  func(*flexibleLinkConn)
	}{
		{"BEC 10%", 0.10, 0.24, nil},
		{"BEC 20%", 0.20, 0.40, nil},
		{"GE4 Heavy (7.81%)", 0.00, 0.26, ge4},
	}
	type wRes struct {
		p50Off, avgOff, p95Off, p99Off, maxOff float64
		p50On, avgOn, p95On, p99On, maxOn      float64
		err                                    error
	}
	results := make([]wRes, len(wCases))
	var wg sync.WaitGroup
	for i, wc := range wCases {
		wg.Add(1)
		go func(idx int, c struct {
			name string
			loss float64
			c    float64
			cfg  func(*flexibleLinkConn)
		}) {
			defer wg.Done()
			var r wRes
			r.p50Off, r.avgOff, r.p95Off, r.p99Off, r.maxOff, r.err = runWaterfall(c.loss, c.cfg, false, 0, int64(9600+idx))
			if r.err == nil {
				r.p50On, r.avgOn, r.p95On, r.p99On, r.maxOn, r.err = runWaterfall(c.loss, c.cfg, true, c.c, int64(9600+idx))
			}
			results[idx] = r
		}(i, wc)
	}
	wg.Wait()

	for i, wc := range wCases {
		r := results[i]
		require.NoError(t, r.err, "channel %s failed", wc.name)
		t.Logf("%-17s | BBRv2 OFF  | %7.1f | %7.1f | %7.1f | %7.1f | %7.1f | -",
			wc.name, r.p50Off, r.avgOff, r.p95Off, r.p99Off, r.maxOff)
		t.Logf("%-17s | BBRv2+FEC  | %7.1f | %7.1f | %7.1f | %7.1f | %7.1f | %.2fx / %.2fx",
			wc.name, r.p50On, r.avgOn, r.p95On, r.p99On, r.maxOn, r.avgOff/r.avgOn, r.p99Off/r.p99On)
		require.Less(t, r.avgOn, r.avgOff)
	}
}

func TestBurst_B3_WirelessChannelBursts_E2E_ThroughputAndP99(t *testing.T) {
	if testing.Short() {
		t.Skip("long-running stress test, skipped with -short")
	}
	t.Log("=========================================================================================================================")
	t.Log("B3: REAL-WORLD WIRELESS CHANNEL BURSTS OVER E2E ENCRYPTED QUIC (250 Mbps / 200 ms RTT: Sustained Throughput + Burst P99)")
	t.Log("=========================================================================================================================")

	// 1) Heavy Periodic Burst (12 consecutive drops every 150 packets = 8% loss)
	burst12 := func(l *flexibleLinkConn) {
		l.burstLen, l.burstPeriod = 12, 150
	}
	// 2) Wi-Fi Roaming 30ms Micro-Blackout every 1.2s + 2% background loss
	wifiRoam := func(l *flexibleLinkConn) {
		l.dynamicDropFn = func(el time.Duration) float64 {
			mod := el % (1200 * time.Millisecond)
			if mod >= 600*time.Millisecond && mod < 630*time.Millisecond {
				return 1.0 // 30ms complete RF fade/handover blackout!
			}
			return 0.02
		}
	}
	// 3) Pareto-like Heavy-Tailed Bursts + 5% random background (modeled via high-burst GE: avgBad=15, epsB=0.85, epsG=0.05)
	paretoLike := func(l *flexibleLinkConn) {
		l.useGE, l.pG2B, l.pB2G, l.epsG, l.epsB = true, 0.005, 1.0/15.0, 0.05, 0.85
	}

	type chBench struct {
		name      string
		approxEps float64
		c         float64
		cfg       func(*flexibleLinkConn)
	}
	channels := []chBench{
		{"Heavy Burst(12/150 = 8%)", 0.08, 0.24, burst12},
		{"Wi-Fi Roaming 30ms Blackout+2%", 0.045, 0.22, wifiRoam},
		{"Heavy-Tailed Burst(avg15)+5%", 0.105, 0.30, paretoLike},
	}

	for i, ch := range channels {
		// A. 4s Sustained Throughput (OFF vs ON)
		tpOff, _, _, _, _, _, _ := runSustainedThroughput(t, 250.0, 100*time.Millisecond, ch.approxEps, 0, ch.cfg, true, false, 0, 1500*time.Millisecond, 4*time.Second, int64(9700+i))
		tpOn, shOn, wrOn, _, frec, rs, pl := runSustainedThroughput(t, 250.0, 100*time.Millisecond, ch.approxEps, 0, ch.cfg, true, true, ch.c, 1500*time.Millisecond, 4*time.Second, int64(9700+i))

		// B. Interactive 4-pkt (5KB) Burst P99 (OFF vs ON)
		bOff := runStreamLatencyBench(t, 250.0, 100*time.Millisecond, 0, ch.cfg, false, 0, 80, 5000, 50*time.Millisecond, false, int64(9800+i))
		bOn := runStreamLatencyBench(t, 250.0, 100*time.Millisecond, 0, ch.cfg, true, ch.c, 80, 5000, 50*time.Millisecond, false, int64(9800+i))

		t.Logf("  %-30s | Tput: OFF=%5.1fM -> ON=%5.1fM (%4.1f%% Sh, %.2fx) | 5KB Burst P99: OFF=%6.1fms -> ON=%6.1fms (P50=%.1fms, NoRetx=%.1f%%) | Rec=%d Saved=%d/%d",
			ch.name, tpOff, tpOn, shOn, wrOn, bOff.p99, bOn.p99, bOn.p50, bOn.noRetxPct, frec, rs, pl)
		require.Greater(t, tpOn, tpOff)
	}
	_ = math.Floor(0)
}
