package quic

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

// ============================================================================
// S1: Long-Duration Multi-ProbeRTT (40s) + Permanent Base-RTT Step-Up (50ms -> 220ms)
//
//	Verifies that upward route RTT shifts without QUIC address migration do NOT
//	permanently pin minRTT low and starve Auto-FEC after BBRv3 ProbeRTT!
//
// ============================================================================
func TestS1_ProbeRTT_And_PermanentBaseRTTStepUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fwdCfg := simPipeConfig{
			rateBps:       120.0 * 1e6 / 8.0, // 120 Mbps
			oneWayDelay:   25 * time.Millisecond,
			maxQueueDelay: 80 * time.Millisecond,
			dropProb:      0.01,
			mtu:           1450,
		}
		revCfg := simPipeConfig{
			rateBps:     120.0 * 1e6 / 8.0,
			oneWayDelay: 25 * time.Millisecond,
			mtu:         1450,
		}
		rtr, cliConn, srvConn, fwdPipe, revPipe := newBiDiSimPair(fwdCfg, revCfg, 31001, true, true)
		defer rtr.Close()

		srvTr := &Transport{Conn: srvConn}
		defer srvTr.Close()
		cliTr := &Transport{Conn: cliConn}
		defer cliTr.Close()

		cfg := &Config{
			InitialPacketSize:              1400,
			InitialStreamReceiveWindow:     32 << 20,
			MaxStreamReceiveWindow:         64 << 20,
			InitialConnectionReceiveWindow: 64 << 20,
			MaxConnectionReceiveWindow:     128 << 20,
			MaxIdleTimeout:                 60 * time.Second,
			EnableBBRv3:                    true,
			EnableFEC:                      true,
			DisablePathMTUDiscovery:        true,
		}

		ln, err := srvTr.Listen(generateTestTLSConfig(t), cfg)
		require.NoError(t, err)
		defer ln.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
		defer cancel()

		var totalRx atomic.Int64
		srvDone := make(chan struct{})
		go func() {
			defer close(srvDone)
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
					totalRx.Add(int64(n))
				}
				if rerr != nil {
					return
				}
			}
		}()

		cc, err := cliTr.Dial(ctx, srvConn.LocalAddr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}, cfg)
		require.NoError(t, err)
		defer cc.CloseWithError(0, "done")

		st, err := cc.OpenStreamSync(ctx)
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

		// Phase 1 (0..6s): 50ms base RTT, 1% random loss
		time.Sleep(2 * time.Second)
		rxP1Start := totalRx.Load()
		time.Sleep(4 * time.Second)
		p1Mbps := float64((totalRx.Load()-rxP1Start)*8) / (4.0 * 1e6)
		p1Red := cc.fec.ActiveRedundancy()
		p1MinRTT := cc.sentPacketHandler.(interface{ CongestionMinRTT() time.Duration }).CongestionMinRTT()

		// Phase 2 (at t=6s): Underlying MPLS / LEO route shifts permanently to 220ms RTT (110ms 1-way)
		// AND wireless random loss jumps from 1% -> 20% WITHOUT changing IP/port!
		fwdPipe.updateConfig(func(c *simPipeConfig) {
			c.oneWayDelay = 110 * time.Millisecond
			c.dropProb = 0.20
		})
		revPipe.updateConfig(func(c *simPipeConfig) {
			c.oneWayDelay = 110 * time.Millisecond
		})

		// Wait across BBRv3's 10s ProbeRTT window + adaptation settling (t=6s -> t=24s)
		time.Sleep(18 * time.Second)
		postProbeMinRTT := cc.sentPacketHandler.(interface{ CongestionMinRTT() time.Duration }).CongestionMinRTT()
		postProbeRed := cc.fec.ActiveRedundancy()

		// Phase 3 (t=24s..38s = 14s steady measurement across ANOTHER ProbeRTT cycle!)
		rxP3Start := totalRx.Load()
		wireP3Start := fwdPipe.sentBytes.Load()
		time.Sleep(14 * time.Second)
		rxP3Delta := totalRx.Load() - rxP3Start
		wireP3Delta := fwdPipe.sentBytes.Load() - wireP3Start
		p3Mbps := float64(rxP3Delta*8) / (14.0 * 1e6)
		p3WireRatio := float64(wireP3Delta) / float64(max(1, rxP3Delta))
		p3ShannonPct := 100.0 * p3Mbps / (120.0 * 0.80)

		close(stopWrite)
		cc.CloseWithError(0, "done")
		<-writerDone
		<-srvDone

		cst := cc.ConnectionStats()
		t.Logf("S1 40s Multi-ProbeRTT + BaseRTT Step-Up (50ms/1%% -> 220ms/20%%): P1=%.1f Mbps (minRTT=%v, c=%.2f) -> Post-ProbeRTT minRTT=%v, c=%.2f | P3 Steady(14s)=%.1f Mbps (%.1f%% Shannon, Wire=%.2fx, Saved=%d)",
			p1Mbps, p1MinRTT.Round(time.Millisecond), p1Red,
			postProbeMinRTT.Round(time.Millisecond), postProbeRed,
			p3Mbps, p3ShannonPct, p3WireRatio, cst.FECRetransmissionsSaved)

		require.GreaterOrEqual(t, postProbeMinRTT, 200*time.Millisecond, "BBRv3 ProbeRTT must update windowed MinRTT to new 220ms route RTT")
		require.Greater(t, postProbeRed, 0.25, "Auto-FEC must unlock w_rand after ProbeRTT updates MinRTT and adapt to 20%% random loss")
		require.Greater(t, p3Mbps, 58.0, "post-ProbeRTT steady throughput collapsed under 20%% loss")
	})
}

// ============================================================================
// S2: Late-Comer Flow Joining an Already-Full Standing Tail-Drop FIFO Queue
//
//	Verifies that a flow entering while queue delay is already standing triggers
//	ProbeRTT, discovers true propagation RTT, and keeps Auto-FEC dormant on 0% random loss!
//
// ============================================================================
func TestS2_LateComer_JoiningStandingFIFOQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rtr := newSimRouter()
		defer rtr.Close()

		// Shared 120 Mbps / 60 ms tail-drop FIFO bottleneck, 100 ms base RTT (50 ms each way), 0% wireless loss!
		sharedFwd := rtr.newPipe(simPipeConfig{
			rateBps:       120.0 * 1e6 / 8.0,
			oneWayDelay:   50 * time.Millisecond,
			maxQueueDelay: 60 * time.Millisecond,
			aqm:           aqmTailDrop,
			dropProb:      0.0,
			mtu:           1450,
		}, 32001)
		sharedRev := rtr.newPipe(simPipeConfig{
			rateBps:     240.0 * 1e6 / 8.0,
			oneWayDelay: 50 * time.Millisecond,
			mtu:         1450,
		}, 32002)

		startFlow := func(port int) (*Conn, *atomic.Int64, func()) {
			cliEP := newSimEndpointConn(rtr, &net.UDPAddr{IP: net.IPv4(10, 1, 0, byte(port)), Port: 40000 + port}, 8192, true, true)
			srvEP := newSimEndpointConn(rtr, &net.UDPAddr{IP: net.IPv4(10, 2, 0, byte(port)), Port: 4430 + port}, 8192, true, true)
			rtr.registerEndpoint(cliEP, sharedFwd, 0)
			rtr.registerEndpoint(srvEP, sharedRev, 0)

			srvTr := &Transport{Conn: srvEP}
			cliTr := &Transport{Conn: cliEP}
			cfg := &Config{
				InitialPacketSize:              1400,
				InitialStreamReceiveWindow:     24 << 20,
				MaxStreamReceiveWindow:         48 << 20,
				InitialConnectionReceiveWindow: 48 << 20,
				MaxConnectionReceiveWindow:     96 << 20,
				MaxIdleTimeout:                 60 * time.Second,
				EnableBBRv3:                    true,
				EnableFEC:                      true,
				DisablePathMTUDiscovery:        true,
			}
			ln, err := srvTr.Listen(generateTestTLSConfig(t), cfg)
			require.NoError(t, err)

			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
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
						if _, err := st.Write(chunk); err != nil {
							return
						}
					}
				}
			}()

			cleanup := func() {
				close(stopW)
				cancel()
				cc.CloseWithError(0, "done")
				ln.Close()
				cliTr.Close()
				srvTr.Close()
				_ = cliEP.Close()
				_ = srvEP.Close()
				wg.Wait()
			}
			return cc, &rx, cleanup
		}

		// Flow A starts at t=0 and fills the pipe
		connA, rxA, stopA := startFlow(1)
		defer stopA()
		time.Sleep(3500 * time.Millisecond)

		// Flow B (Late-Comer) joins at t=3.5s while Flow A is actively saturating the bottleneck!
		connB, rxB, stopB := startFlow(2)
		defer stopB()

		// Let both flows run past their 10s ProbeRTT cycles (t=3.5s -> t=19.5s)
		time.Sleep(16 * time.Second)

		// Measure steady state over 8 seconds (t=19.5s -> t=27.5s)
		a0, b0 := rxA.Load(), rxB.Load()
		w0 := sharedFwd.sentBytes.Load()
		time.Sleep(8 * time.Second)
		da, db := rxA.Load()-a0, rxB.Load()-b0
		dw := sharedFwd.sentBytes.Load() - w0

		mbpsA := float64(da*8) / (8.0 * 1e6)
		mbpsB := float64(db*8) / (8.0 * 1e6)
		agg := mbpsA + mbpsB
		jain := (agg * agg) / (2.0 * (mbpsA*mbpsA + mbpsB*mbpsB))
		wireRatio := float64(dw) / float64(max(1, da+db))
		redA := connA.fec.ActiveRedundancy()
		redB := connB.fec.ActiveRedundancy()

		t.Logf("S2 Late-Comer on 120M/60ms FIFO (0%% wireless loss): FlowA=%.1f Mbps (c=%.3f) | LateFlowB=%.1f Mbps (c=%.3f) | Agg=%.1f Mbps | Jain=%.3f | Wire=%.2fx | qDrops=%d",
			mbpsA, redA, mbpsB, redB, agg, jain, wireRatio, sharedFwd.qDrops.Load())

		require.Less(t, redB, 0.12, "late-comer Auto-FEC must not mistake standing FIFO tail-drops for high wireless loss")
		require.Less(t, wireRatio, 1.15, "aggregate wire overhead must remain lean on 0%%-wireless-loss FIFO")
		require.Greater(t, jain, 0.80, "late-comer and incumbent must converge to fair share")
		require.Greater(t, agg, 95.0, "aggregate bottleneck utilization must remain high")
	})
}

// ============================================================================
// S3: RFC 8289 CoDel AQM + Real ECN CE Marking + 15% Wireless Random Erasure
//
//	Verifies simultaneous ECN queue control (low sRTT) and high-rate FEC recovery!
//
// ============================================================================
func TestS3_CoDelAQM_ECNMarking_With_WirelessRandomLoss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		runMode := func(enableFEC bool) (mbps, wireRatio float64, srtt time.Duration, ecnMarks, qDrops, randDrops int64, fecRec uint64, activeC float64) {
			fwdCfg := simPipeConfig{
				rateBps:       150.0 * 1e6 / 8.0, // 150 Mbps -> Shannon @ 15% wireless loss = 127.5 Mbps
				oneWayDelay:   50 * time.Millisecond,
				maxQueueDelay: 80 * time.Millisecond,
				aqm:           aqmCoDelECN,
				codelTarget:   6 * time.Millisecond,
				codelInterval: 80 * time.Millisecond,
				dropProb:      0.15, // 15% random wireless loss AFTER CoDel ECN marking!
				reorderProb:   0.03,
				reorderMax:    6 * time.Millisecond,
				mtu:           1450,
			}
			revCfg := simPipeConfig{
				rateBps:     150.0 * 1e6 / 8.0,
				oneWayDelay: 50 * time.Millisecond,
				dropProb:    0.02,
				mtu:         1450,
			}
			rtr, cliConn, srvConn, fwdPipe, _ := newBiDiSimPair(fwdCfg, revCfg, 33001, true, true)
			defer rtr.Close()

			srvTr := &Transport{Conn: srvConn}
			defer srvTr.Close()
			cliTr := &Transport{Conn: cliConn}
			defer cliTr.Close()

			cfg := &Config{
				InitialPacketSize:              1400,
				InitialStreamReceiveWindow:     32 << 20,
				MaxStreamReceiveWindow:         64 << 20,
				InitialConnectionReceiveWindow: 64 << 20,
				MaxConnectionReceiveWindow:     128 << 20,
				EnableBBRv3:                    true,
				EnableFEC:                      enableFEC,
				DisablePathMTUDiscovery:        true,
			}
			ln, err := srvTr.Listen(generateTestTLSConfig(t), cfg)
			require.NoError(t, err)
			defer ln.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
			defer cancel()

			var totalRx atomic.Int64
			var srvQuic *Conn
			srvDone := make(chan struct{})
			go func() {
				defer close(srvDone)
				var aerr error
				srvQuic, aerr = ln.Accept(ctx)
				if aerr != nil {
					return
				}
				st, serr := srvQuic.AcceptStream(ctx)
				if serr != nil {
					return
				}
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

			cc, err := cliTr.Dial(ctx, srvConn.LocalAddr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}, cfg)
			require.NoError(t, err)
			defer cc.CloseWithError(0, "done")

			st, err := cc.OpenStreamSync(ctx)
			require.NoError(t, err)

			stopW := make(chan struct{})
			wDone := make(chan struct{})
			go func() {
				defer close(wDone)
				chunk := make([]byte, 64*1024)
				for {
					select {
					case <-stopW:
						_ = st.Close()
						return
					default:
						if _, err := st.Write(chunk); err != nil {
							return
						}
					}
				}
			}()

			time.Sleep(2 * time.Second)
			rx0 := totalRx.Load()
			w0 := fwdPipe.sentBytes.Load()
			var srttSum time.Duration
			const samples = 12
			for range samples {
				time.Sleep(500 * time.Millisecond)
				srttSum += cc.ConnectionStats().SmoothedRTT
			}
			rxDelta := totalRx.Load() - rx0
			wDelta := fwdPipe.sentBytes.Load() - w0

			srtt = srttSum / samples
			if cc.fec != nil {
				activeC = cc.fec.ActiveRedundancy()
			}

			close(stopW)
			cc.CloseWithError(0, "done")
			<-wDone
			<-srvDone

			mbps = float64(rxDelta*8) / (6.0 * 1e6)
			wireRatio = float64(wDelta) / float64(max(1, rxDelta))
			ecnMarks = fwdPipe.ecnMarked.Load()
			qDrops = fwdPipe.qDrops.Load()
			randDrops = fwdPipe.randDrops.Load()
			if srvQuic != nil {
				fecRec = srvQuic.ConnectionStats().FECRecoveredPackets
			}
			return
		}

		mbpsPlain, wrPlain, srttPlain, ecnPlain, qdPlain, rdPlain, _, _ := runMode(false)
		mbpsBraid, wrBraid, srttBraid, ecnBraid, qdBraid, rdBraid, recBraid, cBraid := runMode(true)

		t.Logf("S3 CoDel+ECN + 15%% Wireless Loss (150M / 100ms base RTT, Shannon=127.5M):")
		t.Logf("  Plain-BBRv3: Goodput=%6.1f Mbps | Wire=%.2fx | sRTT=%v | ECNMarks=%d QDrops=%d RandDrops=%d",
			mbpsPlain, wrPlain, srttPlain.Round(time.Millisecond), ecnPlain, qdPlain, rdPlain)
		t.Logf("  Braid-Auto : Goodput=%6.1f Mbps | Wire=%.2fx | sRTT=%v | ECNMarks=%d QDrops=%d RandDrops=%d | FECRec=%d c=%.2f",
			mbpsBraid, wrBraid, srttBraid.Round(time.Millisecond), ecnBraid, qdBraid, rdBraid, recBraid, cBraid)

		require.Greater(t, ecnBraid, int64(0), "expected CoDel to emit real ECN CE markings on ECT(0) QUIC packets")
		require.Less(t, srttBraid, 130*time.Millisecond, "ECN + BBRv3 must keep queuing delay tightly bounded (<30ms over 100ms base RTT)")
		require.Greater(t, cBraid, 0.20, "Auto-FEC must adapt to 15%% wireless loss alongside CoDel ECN")
		require.Greater(t, mbpsBraid, mbpsPlain*1.25, "Braid-Auto must significantly outperform Plain-BBRv3 on ECN+wireless-loss link")
		require.Greater(t, mbpsBraid, 75.0)
	})
}

// ============================================================================
// S3b: Shallow-Buffer Generalization Sweep & Dynamic Bottleneck Widening
//
//	Verifies zero magic-constant overfitting across unseen (bufferDepth x RTT x loss)
//	shallow-FIFO points AND verifies genuine capacity step-up (70 -> 200 Mbps) unlocks!
//
// ============================================================================
func TestS3b_ShallowFIFOGeneralization_And_DynamicRateLift(t *testing.T) {
	grid := []struct {
		name      string
		mbps      float64
		rtt       time.Duration
		qBuf      time.Duration
		loss      float64
		maxSteady float64
		minShPct  float64
	}{
		{"5ms-FIFO@60ms-RTT", 150, 60 * time.Millisecond, 5 * time.Millisecond, 0.00, 1.12, 72.0},
		{"8ms-FIFO@100ms-RTT", 180, 100 * time.Millisecond, 8 * time.Millisecond, 0.00, 1.12, 72.0},
		{"10ms-FIFO@120ms-RTT", 200, 120 * time.Millisecond, 10 * time.Millisecond, 0.00, 1.12, 72.0},
		{"15ms-FIFO@200ms-RTT", 250, 200 * time.Millisecond, 15 * time.Millisecond, 0.00, 1.12, 72.0},
		{"18ms-FIFO@300ms-RTT", 200, 300 * time.Millisecond, 18 * time.Millisecond, 0.00, 1.12, 68.0},
		{"12ms-FIFO@160ms+5%Loss", 160, 160 * time.Millisecond, 12 * time.Millisecond, 0.05, 1.32, 68.0},
	}

	for idx, tc := range grid {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				fwdCfg := simPipeConfig{
					rateBps:       tc.mbps * 1e6 / 8.0,
					oneWayDelay:   tc.rtt / 2,
					maxQueueDelay: tc.qBuf,
					dropProb:      tc.loss,
					mtu:           1450,
				}
				revCfg := simPipeConfig{
					rateBps:     tc.mbps * 1e6 / 8.0,
					oneWayDelay: tc.rtt / 2,
					mtu:         1450,
				}
				rtr, cliConn, srvConn, fwdPipe, _ := newBiDiSimPair(fwdCfg, revCfg, int64(34000+idx*17), true, true)
				defer rtr.Close()

				srvTr := &Transport{Conn: srvConn}
				defer srvTr.Close()
				cliTr := &Transport{Conn: cliConn}
				defer cliTr.Close()

				cfg := &Config{
					InitialPacketSize:              1400,
					InitialStreamReceiveWindow:     32 << 20,
					MaxStreamReceiveWindow:         64 << 20,
					InitialConnectionReceiveWindow: 64 << 20,
					MaxConnectionReceiveWindow:     128 << 20,
					MaxIdleTimeout:                 30 * time.Second,
					EnableBBRv3:                    true,
					EnableFEC:                      true,
					DisablePathMTUDiscovery:        true,
				}
				ln, err := srvTr.Listen(generateTestTLSConfig(t), cfg)
				require.NoError(t, err)
				defer ln.Close()

				ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
				defer cancel()

				var totalRx atomic.Int64
				srvDone := make(chan struct{})
				go func() {
					defer close(srvDone)
					sc, aerr := ln.Accept(ctx)
					if aerr != nil {
						return
					}
					st, serr := sc.AcceptStream(ctx)
					if serr != nil {
						return
					}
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

				cc, err := cliTr.Dial(ctx, srvConn.LocalAddr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}, cfg)
				require.NoError(t, err)
				defer cc.CloseWithError(0, "done")
				st, err := cc.OpenStreamSync(ctx)
				require.NoError(t, err)

				stopW := make(chan struct{})
				wDone := make(chan struct{})
				go func() {
					defer close(wDone)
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

				time.Sleep(3 * time.Second)
				rx0 := totalRx.Load()
				w0 := fwdPipe.sentBytes.Load()
				time.Sleep(6 * time.Second)
				rxDelta := totalRx.Load() - rx0
				wDelta := fwdPipe.sentBytes.Load() - w0
				activeC := cc.fec.ActiveRedundancy()

				close(stopW)
				cc.CloseWithError(0, "done")
				<-wDone
				<-srvDone

				mbps := float64(rxDelta*8) / (6.0 * 1e6)
				shPct := mbps / (tc.mbps * (1.0 - tc.loss)) * 100.0
				steadyWire := float64(wDelta) / float64(max(1, rxDelta))
				t.Logf("S3b %-22s: Goodput=%6.1f Mbps (%5.1f%% Sh) | SteadyWire=%.2fx | c=%.3f | qDrops=%d",
					tc.name, mbps, shPct, steadyWire, activeC, fwdPipe.qDrops.Load())
				require.LessOrEqual(t, steadyWire, tc.maxSteady, "shallow FIFO %s must not spiral into 1/(1-p) FEC blowup", tc.name)
				require.GreaterOrEqual(t, shPct, tc.minShPct, "shallow FIFO %s goodput too low", tc.name)
			})
		})
	}

	t.Run("DynamicLift_70M_to_200M", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			fwdCfg := simPipeConfig{
				rateBps:       70.0 * 1e6 / 8.0,
				oneWayDelay:   60 * time.Millisecond,
				maxQueueDelay: 6 * time.Millisecond, // ultra-shallow (< 12ms knee!)
				dropProb:      0.05,
				mtu:           1450,
			}
			revCfg := simPipeConfig{
				rateBps:     200.0 * 1e6 / 8.0,
				oneWayDelay: 60 * time.Millisecond,
				mtu:         1450,
			}
			rtr, cliConn, srvConn, fwdPipe, _ := newBiDiSimPair(fwdCfg, revCfg, 34999, true, true)
			defer rtr.Close()

			srvTr := &Transport{Conn: srvConn}
			defer srvTr.Close()
			cliTr := &Transport{Conn: cliConn}
			defer cliTr.Close()

			cfg := &Config{
				InitialPacketSize:              1400,
				InitialStreamReceiveWindow:     32 << 20,
				MaxStreamReceiveWindow:         64 << 20,
				InitialConnectionReceiveWindow: 64 << 20,
				MaxConnectionReceiveWindow:     128 << 20,
				MaxIdleTimeout:                 35 * time.Second,
				EnableBBRv3:                    true,
				EnableFEC:                      true,
				DisablePathMTUDiscovery:        true,
			}
			ln, err := srvTr.Listen(generateTestTLSConfig(t), cfg)
			require.NoError(t, err)
			defer ln.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			var totalRx atomic.Int64
			srvDone := make(chan struct{})
			go func() {
				defer close(srvDone)
				sc, aerr := ln.Accept(ctx)
				if aerr != nil {
					return
				}
				st, serr := sc.AcceptStream(ctx)
				if serr != nil {
					return
				}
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

			cc, err := cliTr.Dial(ctx, srvConn.LocalAddr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}, cfg)
			require.NoError(t, err)
			defer cc.CloseWithError(0, "done")
			st, err := cc.OpenStreamSync(ctx)
			require.NoError(t, err)

			stopW := make(chan struct{})
			wDone := make(chan struct{})
			go func() {
				defer close(wDone)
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

			// Phase 1: locked cleanly under 70 Mbps / 6ms shallow bottleneck + 5% wireless loss
			time.Sleep(2500 * time.Millisecond)
			rx1Start := totalRx.Load()
			w1Start := fwdPipe.sentBytes.Load()
			time.Sleep(4 * time.Second)
			p1Mbps := float64((totalRx.Load()-rx1Start)*8) / (4.0 * 1e6)
			p1Wire := float64(fwdPipe.sentBytes.Load()-w1Start) / float64(max(1, totalRx.Load()-rx1Start))

			// Phase 2: Bottleneck widens from 70 Mbps -> 200 Mbps (still 6ms shallow buffer + 5% wireless loss!)
			fwdPipe.updateConfig(func(c *simPipeConfig) {
				c.rateBps = 200.0 * 1e6 / 8.0
			})
			time.Sleep(4 * time.Second) // allow gentle 1.10x probe to verify lossless breakthrough and ramp 1.25x
			rx2Start := totalRx.Load()
			w2Start := fwdPipe.sentBytes.Load()
			time.Sleep(5 * time.Second)
			p2Mbps := float64((totalRx.Load()-rx2Start)*8) / (5.0 * 1e6)
			p2Wire := float64(fwdPipe.sentBytes.Load()-w2Start) / float64(max(1, totalRx.Load()-rx2Start))

			close(stopW)
			cc.CloseWithError(0, "done")
			<-wDone
			<-srvDone

			t.Logf("S3b DynamicLift (70M->200M @ 120ms RTT, 6ms FIFO + 5%% Loss): P1=%.1f Mbps (Wire=%.2fx) -> P2=%.1f Mbps (Wire=%.2fx)",
				p1Mbps, p1Wire, p2Mbps, p2Wire)
			require.LessOrEqual(t, p1Wire, 1.35, "Phase 1 must stay free of shallow-FIFO FEC blowup")
			require.LessOrEqual(t, p2Wire, 1.35, "Phase 2 must stay free of shallow-FIFO FEC blowup after widening")
			require.Greater(t, p2Mbps, 130.0, "flow must unlock policerConfirmed and reclaim newly widened 200M bottleneck")
		})
	})
}
