package quic

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

// ============================================================================
// S9: Single-Listener 500-Connection Multi-Tenant Scale, Churn & Memory/Goroutine Audit
//
//	250 Braid-FEC Clients + 250 Legacy Non-FEC Clients across 5 Concurrent Waves
//	under 10% Loss (skipInitial = 0), verifying 0 leaked codecs (~1.5MB/conn) & timers!
//
// ============================================================================
func TestS9_MultiTenant500Connections_MemoryAndGoroutineLeakAudit(t *testing.T) {
	if testing.Short() {
		t.Skip("500-connection scale test skipped with -short")
	}

	runtime.GC()
	runtime.GC()
	time.Sleep(30 * time.Millisecond)
	var memBefore runtime.MemStats
	runtime.ReadMemStats(&memBefore)
	goroutinesBefore := runtime.NumGoroutine()

	const (
		waves       = 5
		connsPerWav = 100
		totalConns  = waves * connsPerWav // 500 connections on ONE server Transport!
	)

	rtr := newSimRouter()
	srvPipe := rtr.newPipe(simPipeConfig{
		rateBps:     1500e6 / 8, // 1.5 Gbps server downlink
		oneWayDelay: 4 * time.Millisecond,
		dropProb:    0.10,
		mtu:         1420,
	}, 90001)
	cliSharedPipe := rtr.newPipe(simPipeConfig{
		rateBps:     1500e6 / 8,
		oneWayDelay: 4 * time.Millisecond,
		dropProb:    0.10,
		mtu:         1420,
	}, 90002)

	srvAddr := &net.UDPAddr{IP: net.IPv4(10, 90, 0, 1), Port: 4433}
	srvEP := newSimEndpointConn(rtr, srvAddr, 32768, true, true)
	rtr.registerEndpoint(srvEP, srvPipe, 0)

	var resetKey StatelessResetKey
	for i := range resetKey {
		resetKey[i] = byte(i*13 + 5)
	}
	srvTr := &Transport{
		Conn:              srvEP,
		StatelessResetKey: &resetKey,
	}
	srvTLS := generateTestTLSConfig(t)
	srvCfg := &Config{
		InitialPacketSize:              1380,
		InitialStreamReceiveWindow:     512 * 1024,
		MaxStreamReceiveWindow:         1024 * 1024,
		InitialConnectionReceiveWindow: 1024 * 1024,
		MaxConnectionReceiveWindow:     2 * 1024 * 1024,
		HandshakeIdleTimeout:           10 * time.Second,
		MaxIdleTimeout:                 15 * time.Second,
		EnableDatagrams:                true,
		EnableBBRv3:                    true,
		EnableFEC:                      true, // Server supports both FEC and non-FEC tenants!
		DisablePathMTUDiscovery:        true,
	}

	ln, err := srvTr.Listen(srvTLS, srvCfg)
	require.NoError(t, err)

	srvCtx, srvCancel := context.WithCancel(context.Background())
	var srvAccepted, srvFECSessions, srvPlainSessions atomic.Int64
	var activeSrvConns sync.Map
	srvLoopDone := make(chan struct{})
	go func() {
		defer close(srvLoopDone)
		for {
			sc, aerr := ln.Accept(srvCtx)
			if aerr != nil {
				return
			}
			id := srvAccepted.Add(1)
			activeSrvConns.Store(id, sc)
			if sc.ConnectionState().SupportsFEC.Remote {
				srvFECSessions.Add(1)
			} else {
				srvPlainSessions.Add(1)
			}
			go func(connID int64, c *Conn) {
				defer activeSrvConns.Delete(connID)
				st, serr := c.AcceptStream(srvCtx)
				if serr != nil {
					return
				}
				data, rerr := io.ReadAll(st)
				if rerr != nil {
					return
				}
				// Echo payload back + close stream
				_, _ = st.Write(data)
				_ = st.Close()
			}(id, sc)
		}
	}()

	var peakHeapMB float64
	var completedConns atomic.Int64

	for w := 0; w < waves; w++ {
		var wg sync.WaitGroup
		errCh := make(chan error, connsPerWav)
		for cIdx := 0; cIdx < connsPerWav; cIdx++ {
			wg.Add(1)
			globalID := w*connsPerWav + cIdx
			go func(id int) {
				defer wg.Done()
				enableFEC := id%2 == 0 // Half Braid-FEC tenants, half standard QUIC tenants!

				cliAddr := &net.UDPAddr{
					IP:   net.IPv4(10, 91, byte(id/250), byte(id%250+1)),
					Port: 20000 + id,
				}
				cliEP := newSimEndpointConn(rtr, cliAddr, 512, true, true)
				rtr.registerEndpoint(cliEP, cliSharedPipe, 0)
				cliTr := &Transport{Conn: cliEP}
				defer func() {
					_ = cliTr.Close()
					_ = cliEP.Close()
				}()

				cCfg := &Config{
					InitialPacketSize:       1380,
					HandshakeIdleTimeout:    10 * time.Second,
					MaxIdleTimeout:          15 * time.Second,
					EnableDatagrams:         true,
					EnableBBRv3:             true,
					EnableFEC:               enableFEC,
					DisablePathMTUDiscovery: true,
				}
				ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
				defer cancel()

				cc, derr := cliTr.Dial(ctx, srvAddr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}, cCfg)
				if derr != nil {
					errCh <- fmt.Errorf("conn %d dial failed: %w", id, derr)
					return
				}
				if cc.ConnectionState().SupportsFEC.Local != enableFEC {
					errCh <- fmt.Errorf("conn %d FEC state mismatch", id)
					return
				}

				// Send a non-FIN datagram first to arm fecController.idleTimer on all 250 FEC clients!
				_ = cc.SendDatagram([]byte{byte(id), 1, 2, 3, 4, 5, 6, 7})

				st, oerr := cc.OpenStreamSync(ctx)
				if oerr != nil {
					cc.CloseWithError(0, "")
					errCh <- oerr
					return
				}
				msg := bytes.Repeat([]byte{byte(id & 0xFF), 0x5C}, 4096) // 8 KB bidirectional echo
				if _, werr := st.Write(msg); werr != nil {
					cc.CloseWithError(0, "")
					errCh <- werr
					return
				}
				_ = st.Close()
				echo, rerr := io.ReadAll(st)
				if rerr != nil || !bytes.Equal(echo, msg) {
					cc.CloseWithError(0, "")
					errCh <- fmt.Errorf("conn %d echo mismatch: err=%v len=%d", id, rerr, len(echo))
					return
				}
				cc.CloseWithError(0, "wave-done")
				completedConns.Add(1)
			}(globalID)
		}
		wg.Wait()
		close(errCh)
		for e := range errCh {
			require.NoError(t, e)
		}

		var mWave runtime.MemStats
		runtime.ReadMemStats(&mWave)
		mb := float64(mWave.HeapAlloc) / (1 << 20)
		if mb > peakHeapMB {
			peakHeapMB = mb
		}
	}

	// Tear down server listener, transport, and router cleanly
	srvCancel()
	_ = ln.Close()
	activeSrvConns.Range(func(_, v any) bool {
		v.(*Conn).CloseWithError(0, "shutdown")
		return true
	})
	_ = srvTr.Close()
	rtr.Close()
	<-srvLoopDone

	// Allow connection close queues & timers to settle, then force 3 GCs (clearing
	// sync.Pool primary + victim caches) and inspect residual heap & goroutines!
	time.Sleep(120 * time.Millisecond)
	runtime.GC()
	runtime.GC()
	runtime.GC()
	time.Sleep(40 * time.Millisecond)

	var memAfter runtime.MemStats
	runtime.ReadMemStats(&memAfter)
	goroutinesAfter := runtime.NumGoroutine()

	var heapDeltaMB float64
	if memAfter.HeapAlloc > memBefore.HeapAlloc {
		heapDeltaMB = float64(memAfter.HeapAlloc-memBefore.HeapAlloc) / (1 << 20)
	}
	goroutineDelta := goroutinesAfter - goroutinesBefore

	t.Logf("S9 500-Conn Multi-Tenant Churn (10%% loss, skipInitial=0): completed=%d/500 (FEC=%d, Plain=%d) | PeakHeap=%.1f MB -> PostGCHeapDelta=%.2f MB | GoroutineDelta=%+d (%d -> %d)",
		completedConns.Load(), srvFECSessions.Load(), srvPlainSessions.Load(),
		peakHeapMB, heapDeltaMB, goroutineDelta, goroutinesBefore, goroutinesAfter)

	require.Equal(t, int64(totalConns), completedConns.Load())
	require.Equal(t, int64(totalConns/2), srvFECSessions.Load())
	require.Equal(t, int64(totalConns/2), srvPlainSessions.Load())
	// 500 leaked Encoder+Decoder pairs (~2MB each) would retain ~500-1000 MB!
	require.Less(t, heapDeltaMB, 25.0, "memory leak detected after tearing down 500 Braid-QUIC connections")
	require.LessOrEqual(t, goroutineDelta, 10, "goroutine/timer leak detected after tearing down 500 connections")
}

// ============================================================================
// S10: 16-Flow Bottleneck Competition (Shallow 0.25-BDP vs Deep 1.6-BDP Queue)
//   - Cross-RTT Fairness (20 ms Near Flow vs 160 ms Far Flow, 8:1 RTT Ratio!)
//
// ============================================================================
func TestS10_NFlowCompetition_And_CrossRTTFairness(t *testing.T) {
	// Part A: N = 16 simultaneous Braid-Auto flows sharing a 320 Mbps bottleneck (20 Mbps fair share each)
	// across BOTH Shallow Buffer (12ms ≈ 0.24 BDP) and Deep Buffer (80ms ≈ 1.6 BDP) under 10% wireless loss!
	run16Flows := func(label string, maxQueue time.Duration, dropProb float64, seed int64) {
		synctest.Test(t, func(t *testing.T) {
			const (
				numFlows = 16
				linkMbps = 320.0
				oneWay   = 25 * time.Millisecond // 50 ms RTT -> BDP = 2.0 MB
			)
			rtr := newSimRouter()
			defer rtr.Close()

			sharedFwd := rtr.newPipe(simPipeConfig{
				rateBps:       linkMbps * 1e6 / 8.0,
				oneWayDelay:   oneWay,
				maxQueueDelay: maxQueue,
				aqm:           aqmTailDrop,
				dropProb:      dropProb,
				mtu:           1420,
			}, seed)
			sharedRev := rtr.newPipe(simPipeConfig{
				rateBps:     linkMbps * 2 * 1e6 / 8.0,
				oneWayDelay: oneWay,
				mtu:         1420,
			}, seed+1)

			rxCounters := make([]atomic.Int64, numFlows)
			cleanups := make([]func(), 0, numFlows)
			defer func() {
				for _, fn := range cleanups {
					fn()
				}
			}()

			srvTLS := generateTestTLSConfig(t)
			cliTLS := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}
			cfg := &Config{
				InitialPacketSize:              1380,
				InitialStreamReceiveWindow:     8 << 20,
				MaxStreamReceiveWindow:         16 << 20,
				InitialConnectionReceiveWindow: 16 << 20,
				MaxConnectionReceiveWindow:     32 << 20,
				HandshakeIdleTimeout:           15 * time.Second,
				MaxIdleTimeout:                 30 * time.Second,
				EnableBBRv3:                    true,
				EnableFEC:                      true,
				DisablePathMTUDiscovery:        true,
			}

			startBlast := make(chan struct{})
			for i := 0; i < numFlows; i++ {
				cliEP := newSimEndpointConn(rtr, &net.UDPAddr{IP: net.IPv4(10, 100, 1, byte(i+1)), Port: 30000 + i}, 2048, true, true)
				srvEP := newSimEndpointConn(rtr, &net.UDPAddr{IP: net.IPv4(10, 100, 2, byte(i+1)), Port: 5000 + i}, 2048, true, true)
				rtr.registerEndpoint(cliEP, sharedFwd, 0)
				rtr.registerEndpoint(srvEP, sharedRev, 0)

				srvTr := &Transport{Conn: srvEP}
				cliTr := &Transport{Conn: cliEP}
				ln, err := srvTr.Listen(srvTLS, cfg)
				require.NoError(t, err)

				ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
				var wg sync.WaitGroup
				idx := i
				wg.Add(1)
				go func() {
					defer wg.Done()
					sc, aerr := ln.Accept(ctx)
					if aerr != nil {
						return
					}
					st, serr := sc.AcceptStream(ctx)
					if serr != nil {
						return
					}
					buf := make([]byte, 32*1024)
					for {
						n, rerr := st.Read(buf)
						if n > 0 {
							rxCounters[idx].Add(int64(n))
						}
						if rerr != nil {
							return
						}
					}
				}()

				cc, err := cliTr.Dial(ctx, srvEP.LocalAddr(), cliTLS, cfg)
				require.NoError(t, err)
				st, err := cc.OpenStreamSync(ctx)
				require.NoError(t, err)

				stopW := make(chan struct{})
				wg.Add(1)
				go func(stagger time.Duration) {
					defer wg.Done()
					<-startBlast
					if stagger > 0 {
						time.Sleep(stagger)
					}
					chunk := make([]byte, 32*1024)
					for {
						select {
						case <-stopW:
							_ = st.Close()
							return
						default:
							if _, werr := st.Write(chunk); werr != nil {
								return
							}
						}
					}
				}(time.Duration(i*3) * time.Millisecond)

				cleanups = append(cleanups, func() {
					close(stopW)
					cancel()
					cc.CloseWithError(0, "done")
					_ = ln.Close()
					_ = cliTr.Close()
					_ = srvTr.Close()
					_ = cliEP.Close()
					_ = srvEP.Close()
					wg.Wait()
				})
			}
			close(startBlast)

			// Allow 16 simultaneous flows to complete Startup + 10-round maxBW aging + 1st ProbeRTT
			// convergence (11s in virtual synctest time = <1s wall time), then measure 6s steady-state!
			time.Sleep(11 * time.Second)
			snap := make([]int64, numFlows)
			for i := 0; i < numFlows; i++ {
				snap[i] = rxCounters[i].Load()
			}
			w0 := sharedFwd.sentBytes.Load()

			const measureSec = 6.0
			time.Sleep(6 * time.Second)
			wDelta := sharedFwd.sentBytes.Load() - w0

			var sumMbps, sumSqMbps float64
			minMbps, maxMbps := 1e9, 0.0
			var totalBytes int64
			for i := 0; i < numFlows; i++ {
				db := rxCounters[i].Load() - snap[i]
				totalBytes += db
				m := float64(db*8) / (measureSec * 1e6)
				sumMbps += m
				sumSqMbps += m * m
				if m < minMbps {
					minMbps = m
				}
				if m > maxMbps {
					maxMbps = m
				}
			}
			jain := (sumMbps * sumMbps) / (float64(numFlows) * max(1e-9, sumSqMbps))
			shannon := linkMbps * (1.0 - dropProb)
			shPct := 100.0 * sumMbps / shannon
			wireRatio := float64(wDelta) / float64(max(1, totalBytes))

			t.Logf("S10A 16-Flow (%s): Agg=%.1f/%.0fM (%.1f%% Shannon) | Jain=%.3f | FlowMin=%.1fM FlowMax=%.1fM | Wire=%.2fx | qDrops=%d",
				label, sumMbps, shannon, shPct, jain, minMbps, maxMbps, wireRatio, sharedFwd.qDrops.Load())

			require.Greater(t, jain, 0.72, "16-flow Jain fairness collapsed (%s)", label)
			require.Greater(t, minMbps, 1.5, "at least one flow completely starved among 16 competing flows (%s)", label)
			require.Greater(t, shPct, 70.0, "aggregate 16-flow utilization collapsed (%s)", label)
		})
	}

	run16Flows("Shallow 12ms (0.24 BDP) + 10% Loss", 12*time.Millisecond, 0.10, 91001)
	run16Flows("Deep 80ms (1.6 BDP) + 10% Loss", 80*time.Millisecond, 0.10, 91011)

	// Part B: Cross-RTT Fairness (20 ms Near Flow vs 160 ms Far Flow = 8:1 RTT Ratio!)
	// sharing a 160 Mbps CoDel+ECN + 10% wireless loss bottleneck!
	synctest.Test(t, func(t *testing.T) {
		rtr := newSimRouter()
		defer rtr.Close()

		// Base pipe delay = 10ms each way (Near Flow RTT = 20ms).
		// Far Flow adds +70ms extra one-way delay on each direction -> Far Flow RTT = 160ms!
		sharedFwd := rtr.newPipe(simPipeConfig{
			rateBps:       160.0 * 1e6 / 8.0, // Shannon @ 10% = 144 Mbps
			oneWayDelay:   10 * time.Millisecond,
			maxQueueDelay: 80 * time.Millisecond,
			aqm:           aqmCoDelECN,
			codelTarget:   6 * time.Millisecond,
			codelInterval: 80 * time.Millisecond,
			dropProb:      0.10,
			mtu:           1420,
		}, 92001)
		sharedRev := rtr.newPipe(simPipeConfig{
			rateBps:     320.0 * 1e6 / 8.0,
			oneWayDelay: 10 * time.Millisecond,
			mtu:         1420,
		}, 92002)

		startRTTFlow := func(id int, extraEachWay time.Duration) (*Conn, *atomic.Int64, func()) {
			cliEP := newSimEndpointConn(rtr, &net.UDPAddr{IP: net.IPv4(10, 102, 1, byte(id)), Port: 31000 + id}, 8192, true, true)
			srvEP := newSimEndpointConn(rtr, &net.UDPAddr{IP: net.IPv4(10, 102, 2, byte(id)), Port: 5100 + id}, 8192, true, true)
			rtr.registerEndpoint(cliEP, sharedFwd, extraEachWay)
			rtr.registerEndpoint(srvEP, sharedRev, extraEachWay)

			srvTr := &Transport{Conn: srvEP}
			cliTr := &Transport{Conn: cliEP}
			cfg := &Config{
				InitialPacketSize:              1400,
				InitialStreamReceiveWindow:     24 << 20,
				MaxStreamReceiveWindow:         48 << 20,
				InitialConnectionReceiveWindow: 48 << 20,
				MaxConnectionReceiveWindow:     96 << 20,
				MaxIdleTimeout:                 30 * time.Second,
				EnableBBRv3:                    true,
				EnableFEC:                      true,
				DisablePathMTUDiscovery:        true,
			}
			ln, err := srvTr.Listen(generateTestTLSConfig(t), cfg)
			require.NoError(t, err)

			ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
			var rx atomic.Int64
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				sc, err := ln.Accept(ctx)
				if err != nil {
					return
				}
				st, err := sc.AcceptStream(ctx)
				if err != nil {
					return
				}
				buf := make([]byte, 64*1024)
				for {
					n, rerr := st.Read(buf)
					if n > 0 {
						rx.Add(int64(n))
					}
					if rerr != nil {
						return
					}
				}
			}()

			cc, err := cliTr.Dial(ctx, srvEP.LocalAddr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}, cfg)
			require.NoError(t, err)
			st, err := cc.OpenStreamSync(ctx)
			require.NoError(t, err)

			stopW := make(chan struct{})
			wg.Add(1)
			go func() {
				defer wg.Done()
				chunk := make([]byte, 64*1024)
				for {
					select {
					case <-stopW:
						_ = st.Close()
						return
					default:
						if _, werr := st.Write(chunk); werr != nil {
							return
						}
					}
				}
			}()

			return cc, &rx, func() {
				close(stopW)
				cancel()
				cc.CloseWithError(0, "done")
				_ = ln.Close()
				_ = cliTr.Close()
				_ = srvTr.Close()
				_ = cliEP.Close()
				_ = srvEP.Close()
				wg.Wait()
			}
		}

		nearConn, rxNear, stopNear := startRTTFlow(1, 0)                // 20 ms RTT
		farConn, rxFar, stopFar := startRTTFlow(2, 35*time.Millisecond) // 20 + 4*35 = 160 ms RTT!
		defer stopNear()
		defer stopFar()

		time.Sleep(3 * time.Second)
		n0, f0 := rxNear.Load(), rxFar.Load()
		time.Sleep(6 * time.Second)
		dn, df := rxNear.Load()-n0, rxFar.Load()-f0

		nearMbps := float64(dn*8) / (6.0 * 1e6)
		farMbps := float64(df*8) / (6.0 * 1e6)
		aggMbps := nearMbps + farMbps
		jain := (aggMbps * aggMbps) / (2.0 * (nearMbps*nearMbps + farMbps*farMbps))

		t.Logf("S10B Cross-RTT 8:1 Fairness (160M CoDel+ECN + 10%% Loss): Near(sRTT=%v)=%.1f Mbps | Far(sRTT=%v)=%.1f Mbps | Agg=%.1f Mbps | Jain=%.3f",
			nearConn.ConnectionStats().SmoothedRTT.Round(time.Millisecond), nearMbps,
			farConn.ConnectionStats().SmoothedRTT.Round(time.Millisecond), farMbps,
			aggMbps, jain)

		// On an 8:1 RTT mismatch + 10% loss, Reno/Cubic starves the 160ms flow to < 1 Mbps!
		// Braid-Auto + BBRv3 keeps the 160ms LFN flow well-provisioned (> 15 Mbps) with high aggregate throughput.
		require.Greater(t, farMbps, 15.0, "160ms Far Flow starved by 20ms Near Flow")
		require.Greater(t, nearMbps, 15.0, "20ms Near Flow starved")
		require.Greater(t, aggMbps, 95.0, "aggregate cross-RTT throughput too low")
	})
}
