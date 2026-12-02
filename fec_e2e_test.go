package quic

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	mrand "math/rand"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go/qlogwriter"
	"github.com/stretchr/testify/require"
)

// lossyPacketConn wraps a real loopback UDP PacketConn with configurable packet loss,
// one-way propagation delay, and raw wire packet inspection (size & anti-DPI check).
type lossyPacketConn struct {
	net.PacketConn
	mu           sync.Mutex
	rng          *mrand.Rand
	dropProb     float64
	oneWayDelay  time.Duration
	skipInitial  int // let first N handshake packets pass cleanly so TLS 1.3 handshake completes deterministically
	sentCount    atomic.Int64
	droppedCount atomic.Int64
	maxWireSize  atomic.Int64
	wireSamples  [][]byte
	captureWire  bool
}

func newLossyPacketConn(t *testing.T, dropProb float64, oneWayDelay time.Duration, seed int64, capture bool) *lossyPacketConn {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	return &lossyPacketConn{
		PacketConn:  pc,
		rng:         mrand.New(mrand.NewSource(seed)),
		dropProb:    dropProb,
		oneWayDelay: oneWayDelay,
		skipInitial: 12,
		captureWire: capture,
	}
}

func (l *lossyPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n := l.sentCount.Add(1)
	if int64(len(p)) > l.maxWireSize.Load() && n > int64(l.skipInitial) {
		l.maxWireSize.Store(int64(len(p)))
	}
	if l.captureWire && n > int64(l.skipInitial) {
		cp := make([]byte, len(p))
		copy(cp, p)
		l.mu.Lock()
		if len(l.wireSamples) < 200 {
			l.wireSamples = append(l.wireSamples, cp)
		}
		l.mu.Unlock()
	}

	if n > int64(l.skipInitial) && l.dropProb > 0 {
		l.mu.Lock()
		drop := l.rng.Float64() < l.dropProb
		l.mu.Unlock()
		if drop {
			l.droppedCount.Add(1)
			return len(p), nil
		}
	}

	// The delay applies from the very first packet; only loss is waived for the handshake.
	// A path that delivers its first packets instantly would pin the connection's minRTT
	// near zero, so the real RTT would later be mistaken for queuing delay and
	// auto-adaptive FEC would treat all loss as congestion.
	if l.oneWayDelay > 0 {
		cp := make([]byte, len(p))
		copy(cp, p)
		time.AfterFunc(l.oneWayDelay, func() {
			_, _ = l.PacketConn.WriteTo(cp, addr)
		})
		return len(p), nil
	}
	return l.PacketConn.WriteTo(p, addr)
}

func generateTestTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{certDER}, PrivateKey: key}},
		NextProtos:   []string{"braid-quic-test"},
	}
}

// Test 1 & 2: Verify TLS 1.3 negotiation, ZERO plaintext FEC headers on the wire,
// and dynamic repair packet length (no 1280B full-MTU padding on small payloads!).
func TestFECEncrypted1RTTAndDynamicLength(t *testing.T) {
	serverTLS := generateTestTLSConfig(t)
	clientTLS := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}

	srvConn := newLossyPacketConn(t, 0.0, 0, 1, false)
	defer srvConn.Close()
	cliConn := newLossyPacketConn(t, 0.0, 0, 2, true)
	defer cliConn.Close()

	srvTr := &Transport{Conn: srvConn}
	defer srvTr.Close()
	cliTr := &Transport{Conn: cliConn}
	defer cliTr.Close()

	cfg := &Config{
		EnableDatagrams:         true,
		EnableFEC:               true,
		FECRedundancy:           0.35,
		DisablePathMTUDiscovery: true,
	}

	ln, err := srvTr.Listen(serverTLS, cfg)
	require.NoError(t, err)
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var srvQuic *Conn
	srvDone := make(chan error, 1)
	go func() {
		var aerr error
		srvQuic, aerr = ln.Accept(ctx)
		if aerr != nil {
			srvDone <- aerr
			return
		}
		for i := 0; i < 120; i++ {
			_, rerr := srvQuic.ReceiveDatagram(ctx)
			if rerr != nil {
				srvDone <- rerr
				return
			}
		}
		srvDone <- nil
	}()

	cliQuic, err := cliTr.Dial(ctx, srvConn.LocalAddr(), clientTLS, cfg)
	require.NoError(t, err)
	defer cliQuic.CloseWithError(0, "")

	// 1. Verify TransportParameter negotiation
	cs := cliQuic.ConnectionState()
	require.True(t, cs.SupportsFEC.Local, "local FEC should be enabled")
	require.True(t, cs.SupportsFEC.Remote, "remote FEC should be negotiated")

	// 2. Send 120 small (100-byte) datagrams so dynamic repair length is exercised
	smallMsg := bytes.Repeat([]byte{0x42}, 100)
	for i := 0; i < 120; i++ {
		require.NoError(t, cliQuic.SendDatagram(smallMsg))
		time.Sleep(500 * time.Microsecond)
	}
	require.NoError(t, <-srvDone)

	stats := cliQuic.ConnectionStats()
	require.Greater(t, stats.FECRepairsSent, uint64(20), "expected encrypted FEC repair frames to be sent")

	// 3. Anti-DPI Wire Inspection: verify ZERO plaintext 0xfe01/0xfe02 varint markers
	//    and confirm dynamic repair packet sizes stayed compact (< 300 bytes, NOT 1200B full MTU!)
	maxWire := cliConn.maxWireSize.Load()
	t.Logf("[ANTI-DPI + DYNAMIC LEN] RepairsSent=%d, MaxWire1RTTSize=%d bytes (for 100B payloads)",
		stats.FECRepairsSent, maxWire)
	require.Less(t, maxWire, int64(350), "repair packets must use dynamic length, not full-MTU padding")

	// Varint encoding of FrameTypeFECSource (0xfe01) is 0x80 0x00 0xfe 0x01;
	// Varint encoding of FrameTypeFECRepair (0xfe02) is 0x80 0x00 0xfe 0x02.
	fecSrcMarker := []byte{0x80, 0x00, 0xfe, 0x01}
	fecRepMarker := []byte{0x80, 0x00, 0xfe, 0x02}
	cliConn.mu.Lock()
	for _, raw := range cliConn.wireSamples {
		// Short header bit: (raw[0] & 0x80) == 0
		if len(raw) > 0 && (raw[0]&0x80) == 0 {
			require.NotContains(t, raw, fecSrcMarker, "plaintext FECSource marker leaked on wire!")
			require.NotContains(t, raw, fecRepMarker, "plaintext FECRepair marker leaked on wire!")
		}
	}
	cliConn.mu.Unlock()
}

// Test 3: Real Unreliable QUIC Datagrams (RFC 9221) under 15% packet loss:
// Standard QUIC permanently loses ~15%; Encrypted 1-RTT Braid-QUIC recovers ~99-100%!
func TestFECE2ELossyDatagramRecovery(t *testing.T) {
	runDgram := func(enableFEC bool, redundancy float64) (received int, fecRecovered uint64, repairsSent uint64) {
		serverTLS := generateTestTLSConfig(t)
		clientTLS := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}

		srvConn := newLossyPacketConn(t, 0.0, 0, 10, false)
		defer srvConn.Close()
		cliConn := newLossyPacketConn(t, 0.15, 0, 20, false) // 15% forward UDP drop!
		defer cliConn.Close()

		srvTr := &Transport{Conn: srvConn}
		defer srvTr.Close()
		cliTr := &Transport{Conn: cliConn}
		defer cliTr.Close()

		cfg := &Config{
			EnableDatagrams:         true,
			EnableFEC:               enableFEC,
			FECRedundancy:           redundancy,
			DisablePathMTUDiscovery: true,
		}
		ln, err := srvTr.Listen(serverTLS, cfg)
		require.NoError(t, err)
		defer ln.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()

		const totalMsgs = 400
		seen := make(map[uint32]bool, totalMsgs)
		var mu sync.Mutex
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
				msg, rerr := srvQuic.ReceiveDatagram(ctx)
				if rerr != nil {
					return
				}
				if len(msg) >= 4 {
					id := binary.BigEndian.Uint32(msg[:4])
					// Verify exact payload integrity
					expByte := byte((id * 37) & 0xFF)
					if len(msg) == 200 && msg[4] == expByte && msg[199] == expByte {
						mu.Lock()
						seen[id] = true
						mu.Unlock()
					}
				}
			}
		}()

		cliQuic, err := cliTr.Dial(ctx, srvConn.LocalAddr(), clientTLS, cfg)
		require.NoError(t, err)
		defer cliQuic.CloseWithError(0, "")
		<-accepted

		msg := make([]byte, 200)
		for i := uint32(0); i < totalMsgs; i++ {
			binary.BigEndian.PutUint32(msg[:4], i)
			b := byte((i * 37) & 0xFF)
			for j := 4; j < len(msg); j++ {
				msg[j] = b
			}
			require.NoError(t, cliQuic.SendDatagram(msg))
			time.Sleep(300 * time.Microsecond)
		}
		time.Sleep(250 * time.Millisecond)

		mu.Lock()
		received = len(seen)
		mu.Unlock()
		if srvQuic != nil {
			st := srvQuic.ConnectionStats()
			fecRecovered = st.FECRecoveredPackets
		}
		repairsSent = cliQuic.ConnectionStats().FECRepairsSent
		return
	}

	recOff, _, _ := runDgram(false, 0)
	recOn, fecRec, repSent := runDgram(true, 0.35)
	t.Logf("[15%% LOSS DATAGRAMS (400 sent)] FEC OFF: %d/400 (%.1f%%) | FEC ON: %d/400 (%.1f%%), RepairsSent=%d, FECRecovered=%d",
		recOff, float64(recOff)/4.0, recOn, float64(recOn)/4.0, repSent, fecRec)

	require.Greater(t, recOn, recOff+35, "encrypted 1-RTT FEC must recover lost unreliable QUIC datagrams")
	require.GreaterOrEqual(t, recOn, 390, "expected >=97.5% datagram delivery under 15% UDP loss with FEC")
	require.Greater(t, fecRec, uint64(30), "expected >=30 packets recovered by Braid-QUIC")
}

// Test 4: Real Encrypted QUIC Stream Transfer (256 KB) under 10%, 25%, and 40% Loss + 60 ms RTT!
// Compares: Default NewReno (FEC OFF) vs BBRv2 (FEC OFF) vs BBRv2 + Encrypted 1-RTT Braid-QUIC (FEC ON).
func TestFECE2ELossyStreamSpeedup(t *testing.T) {
	if testing.Short() {
		t.Skip("long-running stress test, skipped with -short")
	}
	runStream := func(loss float64, enableBBRv2, enableFEC bool, redundancy float64) (dur time.Duration, fecRec, repSent, retxSaved, pktsLost uint64) {
		serverTLS := generateTestTLSConfig(t)
		clientTLS := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}

		srvConn := newLossyPacketConn(t, 0.0, 30*time.Millisecond, 100, false)
		defer srvConn.Close()
		cliConn := newLossyPacketConn(t, loss, 30*time.Millisecond, 200, false) // 60 ms RTT!
		defer cliConn.Close()

		srvTr := &Transport{Conn: srvConn}
		defer srvTr.Close()
		cliTr := &Transport{Conn: cliConn}
		defer cliTr.Close()

		cfg := &Config{
			EnableBBRv2:             enableBBRv2,
			EnableFEC:               enableFEC,
			FECRedundancy:           redundancy,
			DisablePathMTUDiscovery: true,
		}
		ln, err := srvTr.Listen(serverTLS, cfg)
		require.NoError(t, err)
		defer ln.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()

		payload := make([]byte, 256*1024)
		for i := range payload {
			payload[i] = byte((i*131 + 17) & 0xFF)
		}

		var srvQuic *Conn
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
			got, rerr := io.ReadAll(st)
			if rerr != nil {
				srvErr <- rerr
				return
			}
			if !bytes.Equal(got, payload) {
				srvErr <- fmt.Errorf("payload mismatch: got %d bytes", len(got))
				return
			}
			srvErr <- nil
		}()

		cliQuic, err := cliTr.Dial(ctx, srvConn.LocalAddr(), clientTLS, cfg)
		require.NoError(t, err)
		defer cliQuic.CloseWithError(0, "")

		t0 := time.Now()
		stream, err := cliQuic.OpenStreamSync(ctx)
		require.NoError(t, err)
		_, err = stream.Write(payload)
		require.NoError(t, err)
		require.NoError(t, stream.Close())

		require.NoError(t, <-srvErr)
		dur = time.Since(t0)
		// Let final FECRecoveredFrame arrive at sender for stats
		time.Sleep(80 * time.Millisecond)
		if srvQuic != nil {
			fecRec = srvQuic.ConnectionStats().FECRecoveredPackets
		}
		cst := cliQuic.ConnectionStats()
		repSent = cst.FECRepairsSent
		retxSaved = cst.FECRetransmissionsSaved
		pktsLost = cst.PacketsLost
		return
	}

	for _, tc := range []struct {
		name string
		loss float64
		red  float64
	}{
		{"10% Loss / 60ms RTT", 0.10, 0.22},
		{"25% Loss / 60ms RTT", 0.25, 0.50},
		{"40% Loss / 60ms RTT", 0.40, 0.90},
		{"20% Loss (Auto-Adaptive FEC)", 0.20, 0.0},
	} {
		durReno, _, _, _, lostReno := runStream(tc.loss, false, false, 0)
		durBBR, _, _, _, lostBBR := runStream(tc.loss, true, false, 0)
		durBBRFEC, fecRec, repSent, retxSaved, lostFEC := runStream(tc.loss, true, true, tc.red)
		t.Logf("[%s | 256KB] NewReno: %v (Lost=%d) | BBRv2: %v (Lost=%d) | BBRv2+FEC: %v (%.2fx vs Reno, Repairs=%d, FECRec=%d, RetxSaved=%d, Lost=%d)",
			tc.name,
			durReno.Round(time.Millisecond), lostReno,
			durBBR.Round(time.Millisecond), lostBBR,
			durBBRFEC.Round(time.Millisecond), float64(durReno)/float64(durBBRFEC),
			repSent, fecRec, retxSaved, lostFEC)
		require.Greater(t, fecRec, uint64(5), "expected encrypted FEC to recover lost stream packets")
	}
}

type syncBufWriteCloser struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBufWriteCloser) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBufWriteCloser) Close() error { return nil }

func (s *syncBufWriteCloser) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// TestFEC_QlogNoPanic verifies that enabling qlog on both client and server encodes
// sent and received FEC_SOURCE, FEC_REPAIR, and FEC_RECOVERED frames without panicking.
func TestFEC_QlogNoPanic(t *testing.T) {
	serverTLS := generateTestTLSConfig(t)
	clientTLS := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}

	srvConn := newLossyPacketConn(t, 0.0, 15*time.Millisecond, 701, false)
	defer srvConn.Close()
	cliConn := newLossyPacketConn(t, 0.20, 15*time.Millisecond, 702, false)
	defer cliConn.Close()

	var cliLog, srvLog syncBufWriteCloser
	makeTracer := func(dst *syncBufWriteCloser) func(context.Context, bool, ConnectionID) qlogwriter.Trace {
		return func(_ context.Context, isClient bool, connID ConnectionID) qlogwriter.Trace {
			tr := qlogwriter.NewConnectionFileSeq(dst, isClient, connID)
			go tr.Run()
			return tr
		}
	}

	srvTr := &Transport{Conn: srvConn}
	defer srvTr.Close()
	cliTr := &Transport{Conn: cliConn}
	defer cliTr.Close()

	srvCfg := &Config{
		EnableDatagrams:         true,
		EnableBBRv2:             true,
		EnableFEC:               true,
		FECRedundancy:           0.35,
		DisablePathMTUDiscovery: true,
		Tracer:                  makeTracer(&srvLog),
	}
	cliCfg := &Config{
		EnableDatagrams:         true,
		EnableBBRv2:             true,
		EnableFEC:               true,
		FECRedundancy:           0.35,
		DisablePathMTUDiscovery: true,
		Tracer:                  makeTracer(&cliLog),
	}

	ln, err := srvTr.Listen(serverTLS, srvCfg)
	require.NoError(t, err)
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	payload := bytes.Repeat([]byte("Q"), 128*1024)
	srvDone := make(chan error, 1)
	closeSrv := make(chan struct{})
	srvClosed := make(chan struct{})
	go func() {
		defer close(srvClosed)
		sc, err := ln.Accept(ctx)
		if err != nil {
			srvDone <- err
			return
		}
		defer sc.CloseWithError(0, "")
		st, err := sc.AcceptStream(ctx)
		if err != nil {
			srvDone <- err
			return
		}
		got, err := io.ReadAll(st)
		if err != nil {
			srvDone <- err
			return
		}
		if !bytes.Equal(got, payload) {
			srvDone <- fmt.Errorf("payload mismatch: got %d bytes", len(got))
			return
		}
		srvDone <- nil
		// Keep server connection open briefly so queued FECRecoveredFrame is sent and logged.
		<-closeSrv
	}()

	cc, err := cliTr.Dial(ctx, srvConn.LocalAddr(), clientTLS, cliCfg)
	require.NoError(t, err)
	st, err := cc.OpenStreamSync(ctx)
	require.NoError(t, err)
	_, err = st.Write(payload)
	require.NoError(t, err)
	require.NoError(t, st.Close())
	require.NoError(t, <-srvDone)
	time.Sleep(150 * time.Millisecond)
	close(closeSrv)
	cc.CloseWithError(0, "")
	<-srvClosed
	time.Sleep(50 * time.Millisecond)

	allLogs := cliLog.String() + srvLog.String()
	require.True(t, strings.Contains(allLogs, `"fec_source"`), "expected qlog to record fec_source frames")
	require.True(t, strings.Contains(allLogs, `"fec_repair"`), "expected qlog to record fec_repair frames")
	require.True(t, strings.Contains(allLogs, `"fec_recovered"`), "expected qlog to record fec_recovered frames")
}

// reorderPacketConn delays selected 1-RTT packets so that subsequent FEC repair packets
// arrive and recover them first, and then delivers the delayed original source packets later.
type reorderPacketConn struct {
	net.PacketConn
	delayEvery int
	extraDelay time.Duration
	baseDelay  time.Duration
	count      atomic.Int64
	delayed    atomic.Int64
}

func (r *reorderPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n := r.count.Add(1)
	cp := make([]byte, len(p))
	copy(cp, p)
	delay := r.baseDelay
	// Only reorder 1-RTT short-header packets (first byte bit 7 == 0) after handshake.
	if n > 8 && len(cp) > 0 && (cp[0]&0x80) == 0 && int(n)%r.delayEvery == 0 {
		delay += r.extraDelay
		r.delayed.Add(1)
	}
	time.AfterFunc(delay, func() {
		_, _ = r.PacketConn.WriteTo(cp, addr)
	})
	return len(p), nil
}

// TestFEC_NoDuplicateDatagramOnDelayedSource verifies that when a source packet carrying a
// DATAGRAM is delayed, recovered first by FEC, and then arrives late on the wire, the
// connection layer skips duplicate frame handling so the DATAGRAM is delivered at most once.
func TestFEC_NoDuplicateDatagramOnDelayedSource(t *testing.T) {
	serverTLS := generateTestTLSConfig(t)
	clientTLS := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}

	srvRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer srvRaw.Close()
	cliRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer cliRaw.Close()

	// Delay every 4th 1-RTT packet by 120ms so FEC repairs recover it first,
	// then the delayed original source packet arrives 120ms later!
	cliConn := &reorderPacketConn{
		PacketConn: cliRaw,
		delayEvery: 4,
		baseDelay:  5 * time.Millisecond,
		extraDelay: 120 * time.Millisecond,
	}

	srvTr := &Transport{Conn: srvRaw}
	defer srvTr.Close()
	cliTr := &Transport{Conn: cliConn}
	defer cliTr.Close()

	cfg := &Config{
		EnableDatagrams:         true,
		EnableBBRv2:             true,
		EnableFEC:               true,
		FECRedundancy:           0.50,
		DisablePathMTUDiscovery: true,
	}
	ln, err := srvTr.Listen(serverTLS, cfg)
	require.NoError(t, err)
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	const numDgrams = 60
	var mu sync.Mutex
	counts := make(map[uint32]int, numDgrams)
	var srvConn *Conn
	srvReady := make(chan struct{})
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		sc, err := ln.Accept(ctx)
		if err != nil {
			return
		}
		srvConn = sc
		close(srvReady)
		for {
			msg, err := sc.ReceiveDatagram(ctx)
			if err != nil {
				return
			}
			if len(msg) >= 4 {
				id := binary.BigEndian.Uint32(msg[:4])
				mu.Lock()
				counts[id]++
				mu.Unlock()
			}
		}
	}()

	cc, err := cliTr.Dial(ctx, srvRaw.LocalAddr(), clientTLS, cfg)
	require.NoError(t, err)
	defer cc.CloseWithError(0, "")
	<-srvReady

	for i := uint32(0); i < numDgrams; i++ {
		buf := make([]byte, 200)
		binary.BigEndian.PutUint32(buf[:4], i)
		require.NoError(t, cc.SendDatagram(buf))
		time.Sleep(4 * time.Millisecond)
	}
	// Wait well past the 120ms reorder delay so all delayed originals arrive after FEC recovery.
	time.Sleep(350 * time.Millisecond)
	cancel()
	<-srvDone

	require.Greater(t, cliConn.delayed.Load(), int64(5), "expected multiple 1-RTT packets to be delayed/reordered")
	require.Greater(t, srvConn.ConnectionStats().FECRecoveredPackets, uint64(0), "expected FEC to recover delayed packets before originals arrived")

	mu.Lock()
	defer mu.Unlock()
	duplicates := 0
	for id, cnt := range counts {
		if cnt > 1 {
			duplicates++
			t.Errorf("DATAGRAM %d was delivered %d times (expected at most 1)", id, cnt)
		}
	}
	require.Equal(t, 0, duplicates, "duplicate DATAGRAM deliveries detected")
	require.Equal(t, numDgrams, len(counts), "expected all %d unique DATAGRAMs delivered", numDgrams)
}

// TestFEC_BBRv2FECModeOnlyAfterNegotiation verifies that BBRv2 does NOT activate FEC mode
// merely because local Config.EnableFEC is true; it activates only when the peer also
// negotiates enable_fec during the handshake.
func TestFEC_BBRv2FECModeOnlyAfterNegotiation(t *testing.T) {
	serverTLS := generateTestTLSConfig(t)
	clientTLS := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}

	checkCase := func(serverEnableFEC bool) (supportsRemote bool, fecActive bool, ccFECMode bool) {
		srvRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
		require.NoError(t, err)
		defer srvRaw.Close()
		cliRaw, err := net.ListenPacket("udp", "127.0.0.1:0")
		require.NoError(t, err)
		defer cliRaw.Close()

		srvTr := &Transport{Conn: srvRaw}
		defer srvTr.Close()
		cliTr := &Transport{Conn: cliRaw}
		defer cliTr.Close()

		srvCfg := &Config{
			EnableBBRv2:             true,
			EnableFEC:               serverEnableFEC,
			DisablePathMTUDiscovery: true,
		}
		cliCfg := &Config{
			EnableBBRv2:             true,
			EnableFEC:               true,
			DisablePathMTUDiscovery: true,
		}

		ln, err := srvTr.Listen(serverTLS, srvCfg)
		require.NoError(t, err)
		defer ln.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		go func() {
			sc, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			<-ctx.Done()
			sc.CloseWithError(0, "")
		}()

		cc, err := cliTr.Dial(ctx, srvRaw.LocalAddr(), clientTLS, cliCfg)
		require.NoError(t, err)
		defer cc.CloseWithError(0, "")

		supportsRemote = cc.ConnectionState().SupportsFEC.Remote
		fecActive = cc.fec != nil && cc.fec.IsActive()
		if inspector, ok := cc.sentPacketHandler.(interface{ CongestionFECMode() bool }); ok {
			ccFECMode = inspector.CongestionFECMode()
		}
		return
	}

	// Peer does NOT support FEC: BBRv2 must stay in standard mode (fecMode=false).
	remoteNo, activeNo, ccModeNo := checkCase(false)
	require.False(t, remoteNo, "peer without EnableFEC should report SupportsFEC.Remote=false")
	require.False(t, activeNo, "FEC controller must not activate when peer did not negotiate FEC")
	require.False(t, ccModeNo, "BBRv2 fecMode must remain false when peer did not negotiate FEC")

	// Peer DOES support FEC: BBRv2 activates FEC mode after handshake negotiation.
	remoteYes, activeYes, ccModeYes := checkCase(true)
	require.True(t, remoteYes, "peer with EnableFEC should report SupportsFEC.Remote=true")
	require.True(t, activeYes, "FEC controller should activate after both peers negotiate FEC")
	require.True(t, ccModeYes, "BBRv2 fecMode should become true after both peers negotiate FEC")
}
