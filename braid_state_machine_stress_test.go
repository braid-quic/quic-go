package quic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apernet/quic-go/internal/handshake"
	"github.com/apernet/quic-go/internal/protocol"
	"github.com/stretchr/testify/require"
)

// ============================================================================
// S4: Zero-Exemption Handshake Loss (skipInitial = 0) + 0-RTT Acceptance & Rejection
//
//	Verifies TLS 1.3 Initial/Handshake/HANDSHAKE_DONE/Coalesced packet loss,
//	0-RTT session ticket EnableFEC preservation, and 0-RTT rejection fallback!
//
// ============================================================================
func TestS4_ZeroExemptionHandshakeLoss_And_0RTTResumptionAndRejection(t *testing.T) {
	// Part A: 20 sequential connections under 30% bidirectional loss + 15% reordering
	// starting from packet #1 (skipInitial = 0: Initial & Handshake packets drop too!).
	synctest.Test(t, func(t *testing.T) {
		const trials = 20
		srvTLS := generateTestTLSConfig(t)
		cliTLS := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}

		for i := 0; i < trials; i++ {
			fwdCfg := simPipeConfig{
				rateBps:     80.0 * 1e6 / 8.0,
				oneWayDelay: 25 * time.Millisecond,
				skipInitial: 0, // NO handshake exemption!
				dropProb:    0.30,
				reorderProb: 0.15,
				reorderMax:  20 * time.Millisecond,
				mtu:         1400,
			}
			revCfg := fwdCfg
			rtr, cliConn, srvConn, _, _ := newBiDiSimPair(fwdCfg, revCfg, int64(41000+i*13), true, true)

			srvTr := &Transport{Conn: srvConn}
			cliTr := &Transport{Conn: cliConn}
			cfg := &Config{
				HandshakeIdleTimeout: 12 * time.Second,
				MaxIdleTimeout:       15 * time.Second,
				EnableBBRv3:          true,
				EnableFEC:            true,
			}

			ln, err := srvTr.Listen(srvTLS, cfg)
			require.NoError(t, err)

			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			want := bytes.Repeat([]byte{byte(i + 1), 0xA7}, 16*1024)
			srvErr := make(chan error, 1)
			go func() {
				sc, aerr := ln.Accept(ctx)
				if aerr != nil {
					srvErr <- aerr
					return
				}
				st, serr := sc.AcceptStream(ctx)
				if serr != nil {
					srvErr <- serr
					return
				}
				got, rerr := io.ReadAll(st)
				if rerr != nil {
					srvErr <- rerr
					return
				}
				if !bytes.Equal(got, want) {
					srvErr <- fmt.Errorf("trial %d payload mismatch", i)
					return
				}
				srvErr <- nil
			}()

			cc, err := cliTr.Dial(ctx, srvConn.LocalAddr(), cliTLS, cfg)
			require.NoError(t, err, "trial %d handshake failed under 30%% zero-exemption loss", i)
			require.True(t, cc.ConnectionState().SupportsFEC.Remote)

			st, err := cc.OpenStreamSync(ctx)
			require.NoError(t, err)
			_, err = st.Write(want)
			require.NoError(t, err)
			require.NoError(t, st.Close())
			require.NoError(t, <-srvErr)

			cc.CloseWithError(0, "done")
			ln.Close()
			cliTr.Close()
			srvTr.Close()
			rtr.Close()
			cancel()
		}
		t.Logf("S4A Zero-Exemption Handshake Loss (skipInitial=0, 30%% bi-dir loss + 15%% reorder): %d/%d connections succeeded!", trials, trials)
	})

	// Part B: 0-RTT Resumption Accepted (with EnableFEC ticket preservation + max datagrams)
	//         AND 0-RTT Rejection Fallback under 25% loss (skipInitial = 0)!
	synctest.Test(t, func(t *testing.T) {
		srvTLS := generateTestTLSConfig(t)
		srvTLS.ServerName = "localhost"

		sessionCache := tls.NewLRUClientSessionCache(16)
		tokenStore := NewLRUTokenStore(16, 16)
		cliTLS := &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         "localhost",
			NextProtos:         []string{"braid-0rtt"},
			ClientSessionCache: sessionCache,
		}
		srvTLS.NextProtos = []string{"braid-0rtt"}

		var tokenKey TokenGeneratorKey
		for i := range tokenKey {
			tokenKey[i] = byte(i*7 + 3)
		}

		qCfg := &Config{
			HandshakeIdleTimeout: 12 * time.Second,
			MaxIdleTimeout:       15 * time.Second,
			Allow0RTT:            true,
			TokenStore:           tokenStore,
			EnableDatagrams:      true,
			EnableBBRv3:          true,
			EnableFEC:            true,
		}

		// 1) Warmup session to obtain 0-RTT TLS session ticket + NEW_TOKEN
		{
			rtr, cliEP, srvEP, _, _ := newBiDiSimPair(
				simPipeConfig{rateBps: 100e6 / 8, oneWayDelay: 20 * time.Millisecond, mtu: 1400},
				simPipeConfig{rateBps: 100e6 / 8, oneWayDelay: 20 * time.Millisecond, mtu: 1400},
				42001, true, true,
			)
			srvTr := &Transport{Conn: srvEP, TokenGeneratorKey: &tokenKey}
			cliTr := &Transport{Conn: cliEP}
			ln, err := srvTr.ListenEarly(srvTLS, qCfg)
			require.NoError(t, err)

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			srvDone := make(chan struct{})
			go func() {
				defer close(srvDone)
				sc, err := ln.Accept(ctx)
				if err != nil {
					return
				}
				<-sc.HandshakeComplete()
				time.Sleep(100 * time.Millisecond)
			}()

			cc, err := cliTr.Dial(ctx, srvEP.LocalAddr(), cliTLS, qCfg)
			require.NoError(t, err)
			// Wait for Post-Handshake NewSessionTicket + NEW_TOKEN frames
			time.Sleep(150 * time.Millisecond)
			cc.CloseWithError(0, "ticket-ready")
			<-srvDone
			ln.Close()
			cliTr.Close()
			srvTr.Close()
			rtr.Close()
			cancel()
		}

		// 2) Session 2: 0-RTT Accepted under 25% bi-directional loss (skipInitial = 0)!
		{
			lossyCfg := simPipeConfig{
				rateBps:     100e6 / 8,
				oneWayDelay: 25 * time.Millisecond,
				skipInitial: 0,
				dropProb:    0.25,
				mtu:         1400,
			}
			rtr, cliEP, srvEP, _, _ := newBiDiSimPair(lossyCfg, lossyCfg, 42002, true, true)
			// Bind server to the same IP:Port so TokenStore + SessionCache match!
			srvTr := &Transport{Conn: srvEP, TokenGeneratorKey: &tokenKey}
			cliTr := &Transport{Conn: cliEP}
			ln, err := srvTr.ListenEarly(srvTLS, qCfg)
			require.NoError(t, err)

			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			earlyData := bytes.Repeat([]byte{0xE0}, 24*1024)
			postData := bytes.Repeat([]byte{0x1A}, 64*1024)
			wantAll := append(slicesClone(earlyData), postData...)

			var srvFEC *Conn
			srvErr := make(chan error, 1)
			go func() {
				sc, err := ln.Accept(ctx)
				if err != nil {
					srvErr <- err
					return
				}
				srvFEC = sc
				st, err := sc.AcceptStream(ctx)
				if err != nil {
					srvErr <- err
					return
				}
				got, err := io.ReadAll(st)
				if err != nil {
					srvErr <- err
					return
				}
				if !bytes.Equal(got, wantAll) {
					srvErr <- fmt.Errorf("0-RTT+1-RTT stream mismatch: got %d want %d", len(got), len(wantAll))
					return
				}
				srvErr <- nil
			}()

			earlyConn, err := cliTr.DialEarly(ctx, srvEP.LocalAddr(), cliTLS, qCfg)
			require.NoError(t, err)

			// Verify our transport_parameters.go fix: SupportsFEC.Remote is already true in 0-RTT!
			require.True(t, earlyConn.ConnectionState().SupportsFEC.Remote, "0-RTT session ticket must preserve SupportsFEC.Remote")

			// Verify max-sized datagram queued during 0-RTT respects fecPayloadHeadroom
			var dgTooLarge *DatagramTooLargeError
			require.ErrorAs(t, earlyConn.SendDatagram(make([]byte, 4000)), &dgTooLarge)
			require.NoError(t, earlyConn.SendDatagram(bytes.Repeat([]byte{0xD0}, int(dgTooLarge.MaxDatagramPayloadSize))))

			st, err := earlyConn.OpenStreamSync(ctx)
			require.NoError(t, err)
			_, err = st.Write(earlyData)
			require.NoError(t, err)

			select {
			case <-earlyConn.HandshakeComplete():
			case <-ctx.Done():
				t.Fatal("timeout waiting for 0-RTT handshake completion under 25% loss")
			}
			require.True(t, earlyConn.ConnectionState().Used0RTT, "expected 0-RTT to be accepted")

			// Continue writing 1-RTT data over the same stream with encrypted FEC now active!
			_, err = st.Write(postData)
			require.NoError(t, err)
			require.NoError(t, st.Close())
			require.NoError(t, <-srvErr)
			require.Greater(t, srvFEC.ConnectionStats().FECRecoveredPackets+earlyConn.ConnectionStats().FECRepairsSent, uint64(5))
			t.Logf("S4B-1 0-RTT Accepted (25%% loss, skipInitial=0): Used0RTT=true | SupportsFECIn0RTT=true | FECRepairs=%d FECRec=%d",
				earlyConn.ConnectionStats().FECRepairsSent, srvFEC.ConnectionStats().FECRecoveredPackets)

			// Give session ticket for Session 3 time to arrive
			time.Sleep(120 * time.Millisecond)
			earlyConn.CloseWithError(0, "done")
			ln.Close()
			cliTr.Close()
			srvTr.Close()
			rtr.Close()
			cancel()
		}

		// 3) Session 3: 0-RTT Rejected (fresh server TLS cert/ticket key) under 20% loss -> seamless 1-RTT FEC fallback!
		{
			lossyCfg := simPipeConfig{
				rateBps:     100e6 / 8,
				oneWayDelay: 20 * time.Millisecond,
				skipInitial: 0,
				dropProb:    0.20,
				mtu:         1400,
			}
			rtr, cliEP, srvEP, _, _ := newBiDiSimPair(lossyCfg, lossyCfg, 42003, true, true)
			freshSrvTLS := generateTestTLSConfig(t) // fresh session ticket encryption key -> rejects 0-RTT!
			freshSrvTLS.NextProtos = []string{"braid-0rtt"}

			srvTr := &Transport{Conn: srvEP}
			cliTr := &Transport{Conn: cliEP}
			ln, err := srvTr.ListenEarly(freshSrvTLS, qCfg)
			require.NoError(t, err)

			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			payload1RTT := bytes.Repeat([]byte{0xF3}, 48*1024)
			srvErr := make(chan error, 1)
			go func() {
				sc, err := ln.Accept(ctx)
				if err != nil {
					srvErr <- err
					return
				}
				st, err := sc.AcceptStream(ctx)
				if err != nil {
					srvErr <- err
					return
				}
				got, err := io.ReadAll(st)
				if err != nil {
					srvErr <- err
					return
				}
				if !bytes.Equal(got, payload1RTT) {
					srvErr <- errors.New("payload mismatch after 0-RTT rejection")
					return
				}
				srvErr <- nil
			}()

			earlyConn, err := cliTr.DialEarly(ctx, srvEP.LocalAddr(), cliTLS, qCfg)
			require.NoError(t, err)

			// Write 0-RTT stream that will be rejected by server!
			st0, err := earlyConn.OpenStream()
			require.NoError(t, err)
			_, _ = st0.Write([]byte("rejected-0rtt"))

			<-earlyConn.HandshakeComplete()
			require.False(t, earlyConn.ConnectionState().Used0RTT, "expected fresh server ticket key to reject 0-RTT")

			// After Err0RTTRejected, NextConnection() hands us the live 1-RTT Braid-FEC connection!
			conn1RTT, err := earlyConn.NextConnection(ctx)
			require.NoError(t, err)
			require.True(t, conn1RTT.ConnectionState().SupportsFEC.Remote)

			st1, err := conn1RTT.OpenStreamSync(ctx)
			require.NoError(t, err)
			_, err = st1.Write(payload1RTT)
			require.NoError(t, err)
			require.NoError(t, st1.Close())
			require.NoError(t, <-srvErr)
			t.Logf("S4B-2 0-RTT Rejected -> NextConnection() 1-RTT Braid-FEC Recovery PASS (RepairsSent=%d)",
				conn1RTT.ConnectionStats().FECRepairsSent)

			conn1RTT.CloseWithError(0, "done")
			ln.Close()
			cliTr.Close()
			srvTr.Close()
			rtr.Close()
			cancel()
		}

		// 4) Session 4: Server restarts with SAME TLS ticket key but EnableFEC=false -> ValidFor0RTT
		//    must reject 0-RTT cleanly and fall back to plain 1-RTT!
		{
			noFECCfg := &Config{
				Allow0RTT:       true,
				EnableDatagrams: true,
				EnableBBRv3:     true,
				EnableFEC:       false,
			}
			cleanCfg := simPipeConfig{rateBps: 100e6 / 8, oneWayDelay: 10 * time.Millisecond, mtu: 1400}
			rtr, cliEP, srvEP, _, _ := newBiDiSimPair(cleanCfg, cleanCfg, 42004, true, true)
			srvTr := &Transport{Conn: srvEP}
			cliTr := &Transport{Conn: cliEP}
			ln, err := srvTr.ListenEarly(srvTLS, noFECCfg) // SAME srvTLS ticket key as Session 1/2!
			require.NoError(t, err)

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			srvDone := make(chan error, 1)
			go func() {
				sc, err := ln.Accept(ctx)
				if err != nil {
					srvDone <- err
					return
				}
				<-sc.HandshakeComplete()
				srvDone <- nil
			}()

			earlyConn, err := cliTr.DialEarly(ctx, srvEP.LocalAddr(), cliTLS, qCfg)
			require.NoError(t, err)
			<-earlyConn.HandshakeComplete()
			require.False(t, earlyConn.ConnectionState().Used0RTT, "ValidFor0RTT must reject 0-RTT when EnableFEC changed across server restart")
			conn1RTT, err := earlyConn.NextConnection(ctx)
			require.NoError(t, err)
			require.False(t, conn1RTT.ConnectionState().SupportsFEC.Remote)
			require.NoError(t, <-srvDone)

			conn1RTT.CloseWithError(0, "done")
			ln.Close()
			cliTr.Close()
			srvTr.Close()
			rtr.Close()
			cancel()
		}
	})
}

func slicesClone(b []byte) []byte {
	cp := make([]byte, len(b))
	copy(cp, b)
	return cp
}

// ============================================================================
// S5: Active DPLPMTUD Probing (DisablePathMTUDiscovery = false) + Path Shrinkage
//
//	Verifies upward MTU discovery (1200 -> ~1440) under 15% loss AND migrating to a
//	constrained 1250B MTU path while large FEC repair frames are queued!
//
// ============================================================================
func TestS5_DPLPMTUD_ActiveProbing_And_MidStreamMTUShrinkage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rtr := newSimRouter()
		defer rtr.Close()

		// Path 1 supports 1450B MTU with 12% packet loss; Path 2 supports only 1250B MTU with 12% loss!
		fwd1 := rtr.newPipe(simPipeConfig{
			rateBps:     120e6 / 8,
			oneWayDelay: 15 * time.Millisecond,
			dropProb:    0.12,
			mtu:         1450,
		}, 45001)
		fwd2 := rtr.newPipe(simPipeConfig{
			rateBps:     120e6 / 8,
			oneWayDelay: 20 * time.Millisecond,
			dropProb:    0.12,
			mtu:         1250, // Smaller MTU! Queued ~1420B repairs from Path 1 must be safely dropped via DropRepair()!
		}, 45002)
		rev := rtr.newPipe(simPipeConfig{
			rateBps:     120e6 / 8,
			oneWayDelay: 15 * time.Millisecond,
			dropProb:    0.05,
			mtu:         1450,
		}, 45003)

		cliEP1 := newSimEndpointConn(rtr, &net.UDPAddr{IP: net.IPv4(10, 5, 0, 1), Port: 45001}, 8192, true, true)
		cliEP2 := newSimEndpointConn(rtr, &net.UDPAddr{IP: net.IPv4(10, 5, 0, 2), Port: 45002}, 8192, true, true)
		srvEP := newSimEndpointConn(rtr, &net.UDPAddr{IP: net.IPv4(10, 5, 0, 10), Port: 4433}, 8192, true, true)
		rtr.registerEndpoint(cliEP1, fwd1, 0)
		rtr.registerEndpoint(cliEP2, fwd2, 0)
		rtr.registerEndpoint(srvEP, rev, 0)

		srvTr := &Transport{Conn: srvEP}
		defer srvTr.Close()
		tr1 := &Transport{Conn: cliEP1}
		defer tr1.Close()
		tr2 := &Transport{Conn: cliEP2}
		defer tr2.Close()

		cfg := &Config{
			InitialPacketSize:              protocol.MinInitialPacketSize, // 1200B start!
			DisablePathMTUDiscovery:        false,                         // DPLPMTUD ENABLED!
			InitialStreamReceiveWindow:     16 << 20,
			MaxStreamReceiveWindow:         32 << 20,
			InitialConnectionReceiveWindow: 32 << 20,
			MaxConnectionReceiveWindow:     64 << 20,
			EnableDatagrams:                true,
			EnableBBRv3:                    true,
			EnableFEC:                      true,
		}

		ln, err := srvTr.Listen(generateTestTLSConfig(t), cfg)
		require.NoError(t, err)
		defer ln.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		const totalBytes = 4 * 1024 * 1024
		payload, wantHash := makeDeterministicData(55, totalBytes)

		var gotHash [32]byte
		srvErr := make(chan error, 1)
		go func() {
			sc, err := ln.Accept(ctx)
			if err != nil {
				srvErr <- err
				return
			}
			st, err := sc.AcceptStream(ctx)
			if err != nil {
				srvErr <- err
				return
			}
			got, err := io.ReadAll(st)
			if err != nil {
				srvErr <- err
				return
			}
			gotHash = sha256.Sum256(got)
			srvErr <- nil
		}()

		cc, err := tr1.Dial(ctx, srvEP.LocalAddr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}, cfg)
		require.NoError(t, err)
		defer cc.CloseWithError(0, "done")

		initMaxPayload := cc.maxPayloadSizeEstimate.Load()
		st, err := cc.OpenStreamSync(ctx)
		require.NoError(t, err)

		// Send first 2.5 MB on Path 1 (1450 MTU) so DPLPMTUD probes upward from 1200 -> ~1440!
		const split = 2560 * 1024
		for off := 0; off < split; off += 32 * 1024 {
			_, err := st.Write(payload[off : off+32*1024])
			require.NoError(t, err)
			time.Sleep(15 * time.Millisecond)
		}
		probedMaxPayload := cc.maxPayloadSizeEstimate.Load()

		// Now switch to Path 2 whose physical MTU is only 1250B while Path 1 repairs are queued!
		path2, err := cc.AddPath(tr2)
		require.NoError(t, err)
		require.NoError(t, path2.Probe(ctx))
		require.NoError(t, path2.Switch())

		// Stream remaining 1.5 MB over the 1250B-MTU path (triggers switchToNewPath + DPLPMTUD on 1250B ceiling)!
		for off := split; off < len(payload); off += 32 * 1024 {
			_, err := st.Write(payload[off:min(off+32*1024, len(payload))])
			require.NoError(t, err)
			time.Sleep(15 * time.Millisecond)
		}
		require.NoError(t, st.Close())
		require.NoError(t, <-srvErr)
		finalMaxPayload := cc.maxPayloadSizeEstimate.Load()

		require.Equal(t, wantHash, gotHash, "SHA-256 mismatch across DPLPMTUD growth + MTU shrinkage migration")
		require.Greater(t, probedMaxPayload, initMaxPayload+150, "DPLPMTUD must discover larger MTU (>1380B) on Path 1 under 12%% loss")
		require.Less(t, finalMaxPayload, probedMaxPayload, "Path 2 (1250B MTU) maxPayloadSizeEstimate must stay strictly below Path 1 (1450B MTU)")
		require.Greater(t, fwd2.sentPkts.Load(), int64(50), "expected substantial traffic over Path 2")
		t.Logf("S5 DPLPMTUD + MTU Shrinkage: initPayload=%dB -> path1Probed=%dB -> path2Capped=%dB | path1MTUDrops=%d path2MTUDrops=%d | SHA-256 PASS",
			initMaxPayload, probedMaxPayload, finalMaxPayload, fwd1.mtuDrops.Load(), fwd2.mtuDrops.Load())
	})
}

// ============================================================================
// S6: High-Frequency TLS 1.3 KeyUpdate (KeyPhase Flips) + Passive NAT Rebinding
//
//	Verifies dozens of 1-RTT AEAD key rotations interleaved with abrupt NAT
//	source-port changes (no AddPath!) under 20% loss + 25ms reordering!
//
// ============================================================================
func TestS6_FrequentTLSKeyUpdate_And_PassiveNATRebinding_UnderLoss(t *testing.T) {
	origFirst := handshake.FirstKeyUpdateInterval
	resetKU := handshake.SetKeyUpdateInterval(45)
	handshake.FirstKeyUpdateInterval = 25
	t.Cleanup(func() {
		resetKU()
		handshake.FirstKeyUpdateInterval = origFirst
	})

	synctest.Test(t, func(t *testing.T) {
		fwdCfg := simPipeConfig{
			rateBps:     100e6 / 8,
			oneWayDelay: 20 * time.Millisecond,
			dropProb:    0.20,
			reorderProb: 0.10,
			reorderMax:  25 * time.Millisecond,
			mtu:         1400,
		}
		revCfg := simPipeConfig{
			rateBps:     100e6 / 8,
			oneWayDelay: 20 * time.Millisecond,
			dropProb:    0.15,
			reorderProb: 0.08,
			reorderMax:  20 * time.Millisecond,
			mtu:         1400,
		}
		rtr, cliEP, srvEP, _, _ := newBiDiSimPair(fwdCfg, revCfg, 46001, true, true)
		defer rtr.Close()

		srvTr := &Transport{Conn: srvEP}
		defer srvTr.Close()
		cliTr := &Transport{Conn: cliEP}
		defer cliTr.Close()

		cfg := &Config{
			InitialPacketSize:              1350,
			InitialStreamReceiveWindow:     16 << 20,
			MaxStreamReceiveWindow:         32 << 20,
			InitialConnectionReceiveWindow: 32 << 20,
			MaxConnectionReceiveWindow:     64 << 20,
			MaxIdleTimeout:                 20 * time.Second,
			KeepAlivePeriod:                100 * time.Millisecond,
			EnableBBRv3:                    true,
			EnableFEC:                      true,
			DisablePathMTUDiscovery:        true,
		}
		ln, err := srvTr.Listen(generateTestTLSConfig(t), cfg)
		require.NoError(t, err)
		defer ln.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()

		const payloadLen = 3 * 1024 * 1024
		cliData, wantCliHash := makeDeterministicData(61, payloadLen)
		srvData, wantSrvHash := makeDeterministicData(62, payloadLen)

		var gotCliHash [32]byte
		var srvConn *Conn
		srvErr := make(chan error, 1)
		go func() {
			sc, err := ln.Accept(ctx)
			if err != nil {
				srvErr <- err
				return
			}
			srvConn = sc
			st, err := sc.AcceptStream(ctx)
			if err != nil {
				srvErr <- err
				return
			}
			go func() {
				_, _ = st.Write(srvData)
				_ = st.Close()
			}()
			got, err := io.ReadAll(st)
			if err != nil {
				srvErr <- err
				return
			}
			gotCliHash = sha256.Sum256(got)
			srvErr <- nil
		}()

		cc, err := cliTr.Dial(ctx, srvEP.LocalAddr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}, cfg)
		require.NoError(t, err)
		defer cc.CloseWithError(0, "done")

		st, err := cc.OpenStreamSync(ctx)
		require.NoError(t, err)

		// Reader for server -> client bidirectional data
		var gotSrvHash [32]byte
		readErr := make(chan error, 1)
		go func() {
			got, err := io.ReadAll(st)
			if err != nil {
				readErr <- err
				return
			}
			gotSrvHash = sha256.Sum256(got)
			readErr <- nil
		}()

		// Abruptly rebind client's NAT source port 4 times during transfer, giving each new
		// NAT mapping ~650ms (> 20% PATH_CHALLENGE retry backoff) to validate & switch!
		rebinds := 0
		const chunk = 32 * 1024
		totalChunks := len(cliData) / chunk
		stepChunks := totalChunks / 5
		for idx := 0; idx < totalChunks; idx++ {
			if idx > 0 && idx%stepChunks == 0 && rebinds < 4 {
				rebinds++
				newAddr := &net.UDPAddr{IP: net.IPv4(10, 0, 99, byte(rebinds)), Port: 51000 + rebinds}
				rtr.rebindEndpoint(cliEP, newAddr)
			}
			off := idx * chunk
			_, err := st.Write(cliData[off:min(off+chunk, len(cliData))])
			require.NoError(t, err)
			time.Sleep(40 * time.Millisecond)
		}
		// Wait up to 1.5s for 4th NAT path challenge/response + non-probing packet switch under 20% loss
		for wait := 0; wait < 15 && srvConn.RemoteAddr().String() != "10.0.99.4:51004"; wait++ {
			time.Sleep(100 * time.Millisecond)
		}
		require.NoError(t, st.Close())
		require.NoError(t, <-srvErr)
		require.NoError(t, <-readErr)

		require.Equal(t, wantCliHash, gotCliHash, "client->server corrupted under KeyUpdate + NAT rebinding")
		require.Equal(t, wantSrvHash, gotSrvHash, "server->client corrupted under KeyUpdate + NAT rebinding")
		require.Equal(t, "10.0.99.4:51004", srvConn.RemoteAddr().String(), "server must validate and switch to final NAT-rebound address")
		t.Logf("S6 Frequent KeyUpdate (every 45 pkts) + %d Passive NAT Rebindings @ 20%%/15%% Loss: 6 MB bi-dir SHA-256 PASS | finalRemote=%s | FECRec(srv=%d, cli=%d)",
			rebinds, srvConn.RemoteAddr(), srvConn.ConnectionStats().FECRecoveredPackets, cc.ConnectionStats().FECRecoveredPackets)
	})
}

// ============================================================================
// S7: Tight Flow-Control Backpressure (MAX_DATA / MAX_STREAM_DATA Starvation)
//   - Reliable Partial Stream Reset (RESET_STREAM_AT) + Credit Release under 25% Loss
//
// ============================================================================
func TestS7_TightFlowControlBackpressure_And_ResetStreamAt_UnderHeavyLoss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lossCfg := simPipeConfig{
			rateBps:     80e6 / 8,
			oneWayDelay: 20 * time.Millisecond,
			dropProb:    0.25, // 25% bidirectional loss!
			reorderProb: 0.08,
			reorderMax:  15 * time.Millisecond,
			mtu:         1350,
		}
		rtr, cliEP, srvEP, _, _ := newBiDiSimPair(lossCfg, lossCfg, 47001, true, true)
		defer rtr.Close()

		srvTr := &Transport{Conn: srvEP}
		defer srvTr.Close()
		cliTr := &Transport{Conn: cliEP}
		defer cliTr.Close()

		// Deliberately tiny receive windows (32 KB stream / 64 KB connection) so MAX_DATA,
		// MAX_STREAM_DATA, DATA_BLOCKED, and STREAM_DATA_BLOCKED fire hundreds of times!
		cfg := &Config{
			InitialPacketSize:                1320,
			InitialStreamReceiveWindow:       32 * 1024,
			MaxStreamReceiveWindow:           48 * 1024,
			InitialConnectionReceiveWindow:   64 * 1024,
			MaxConnectionReceiveWindow:       96 * 1024,
			EnableStreamResetPartialDelivery: true,
			EnableBBRv3:                      true,
			EnableFEC:                        true,
			DisablePathMTUDiscovery:          true,
		}

		ln, err := srvTr.Listen(generateTestTLSConfig(t), cfg)
		require.NoError(t, err)
		defer ln.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
		defer cancel()

		const (
			numStreams     = 12
			fullSize       = 192 * 1024 // 6x MaxStreamReceiveWindow!
			reliablePrefix = 40 * 1024  // exceeds InitialStreamReceiveWindow -> forces window update before RESET_STREAM_AT completes!
		)

		var fullVerified, resetPartialVerified atomic.Int64
		srvDone := make(chan error, 1)
		go func() {
			sc, err := ln.Accept(ctx)
			if err != nil {
				srvDone <- err
				return
			}
			var wg sync.WaitGroup
			errCh := make(chan error, numStreams)
			for i := 0; i < numStreams; i++ {
				st, err := sc.AcceptUniStream(ctx)
				if err != nil {
					errCh <- err
					break
				}
				wg.Add(1)
				go func(s *ReceiveStream) {
					defer wg.Done()
					// Slow backpressured reader (reads 8 KB chunks with pauses) to force DATA_BLOCKED!
					var got []byte
					buf := make([]byte, 8*1024)
					var finalErr error
					for {
						n, rerr := s.Read(buf)
						if n > 0 {
							got = append(got, buf[:n]...)
						}
						if rerr != nil {
							finalErr = rerr
							break
						}
						time.Sleep(6 * time.Millisecond)
					}
					if len(got) < 4 {
						errCh <- fmt.Errorf("stream too short: %d bytes (err=%v)", len(got), finalErr)
						return
					}
					id := binary.BigEndian.Uint32(got[:4])
					wantData, _ := makeDeterministicData(byte(id+10), fullSize)
					binary.BigEndian.PutUint32(wantData[:4], id)

					if id%2 == 0 {
						if finalErr != io.EOF || !bytes.Equal(got, wantData) {
							errCh <- fmt.Errorf("even stream %d failed: len=%d err=%v", id, len(got), finalErr)
							return
						}
						fullVerified.Add(1)
					} else {
						var strErr *StreamError
						if !errors.As(finalErr, &strErr) || strErr.ErrorCode != 0x77 {
							errCh <- fmt.Errorf("odd stream %d expected StreamError(0x77), got %v", id, finalErr)
							return
						}
						if len(got) < reliablePrefix || !bytes.Equal(got[:reliablePrefix], wantData[:reliablePrefix]) {
							errCh <- fmt.Errorf("odd stream %d reliable prefix violated: got %d bytes (< %d)", id, len(got), reliablePrefix)
							return
						}
						resetPartialVerified.Add(1)
					}
				}(st)
			}
			wg.Wait()
			close(errCh)
			for e := range errCh {
				srvDone <- e
				return
			}
			srvDone <- nil
		}()

		cc, err := cliTr.Dial(ctx, srvEP.LocalAddr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}, cfg)
		require.NoError(t, err)
		defer cc.CloseWithError(0, "done")
		require.True(t, cc.ConnectionState().SupportsStreamResetPartialDelivery.Remote)

		var cliWG sync.WaitGroup
		sem := make(chan struct{}, 4)
		for i := 0; i < numStreams; i++ {
			sem <- struct{}{}
			cliWG.Add(1)
			go func(id uint32) {
				defer cliWG.Done()
				defer func() { <-sem }()
				st, err := cc.OpenUniStreamSync(ctx)
				require.NoError(t, err)
				data, _ := makeDeterministicData(byte(id+10), fullSize)
				binary.BigEndian.PutUint32(data[:4], id)

				if id%2 == 0 {
					_, err := st.Write(data)
					require.NoError(t, err)
					require.NoError(t, st.Close())
				} else {
					// Write 40 KB reliable prefix (> 32 KB initial window!), mark reliable boundary,
					// write extra tail, then CancelWrite -> triggers RESET_STREAM_AT!
					_, err := st.Write(data[:reliablePrefix])
					require.NoError(t, err)
					st.SetReliableBoundary()
					_, _ = st.Write(data[reliablePrefix : reliablePrefix+16*1024])
					st.CancelWrite(0x77)
				}
			}(uint32(i))
		}
		cliWG.Wait()
		require.NoError(t, <-srvDone)

		require.Equal(t, int64(numStreams/2), fullVerified.Load())
		require.Equal(t, int64(numStreams/2), resetPartialVerified.Load())
		t.Logf("S7 Tight Flow-Control (32KB/64KB) + RESET_STREAM_AT @ 25%% Bi-Dir Loss: fullStreams=%d/%d resetReliablePrefix=%d/%d | FECRepairs=%d Saved=%d",
			fullVerified.Load(), numStreams/2, resetPartialVerified.Load(), numStreams/2,
			cc.ConnectionStats().FECRepairsSent, cc.ConnectionStats().FECRetransmissionsSaved)
	})
}
