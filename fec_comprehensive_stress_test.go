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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// realisticLinkConn simulates a REAL bandwidth-capped LFN link over loopback UDP:
// - Strict link-rate serialization (e.g. 50 Mbps) with FIFO transmit schedule (so FEC overhead costs real time!)
// - One-way propagation delay (e.g. 30 ms -> 60 ms RTT)
// - Random BEC loss, periodic burst blackouts, and optional packet reordering jitter
type realisticLinkConn struct {
	net.PacketConn
	mu              sync.Mutex
	rng             *mrand.Rand
	rateBytesPerSec float64 // 0 = unlimited
	oneWayDelay     time.Duration
	dropProb        float64
	burstLen        int
	burstPeriod     int
	reorderProb     float64
	reorderMax      time.Duration
	skipInitial     int

	nextTxTime  time.Time
	sentPkts    atomic.Int64
	sentBytes   atomic.Int64
	droppedPkts atomic.Int64
}

func newRealisticLinkConn(
	t *testing.T,
	mbps float64,
	oneWayDelay time.Duration,
	dropProb float64,
	seed int64,
) *realisticLinkConn {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	return &realisticLinkConn{
		PacketConn:      pc,
		rng:             mrand.New(mrand.NewSource(seed)),
		rateBytesPerSec: mbps * 1e6 / 8.0,
		oneWayDelay:     oneWayDelay,
		dropProb:        dropProb,
		skipInitial:     12,
	}
}

func (l *realisticLinkConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n := l.sentPkts.Add(1)
	l.sentBytes.Add(int64(len(p)))

	l.mu.Lock()
	// 1. Realistic time-based burst blackout check (burstLen ms blackout every burstPeriod ms)
	now := time.Now()
	drop := false
	if l.burstLen > 0 && l.burstPeriod > 0 {
		ms := now.UnixMilli() % int64(l.burstPeriod)
		if ms < int64(l.burstLen) {
			drop = true
		}
	}
	// 2. Random BEC check
	if !drop && l.dropProb > 0 && l.rng.Float64() < l.dropProb {
		drop = true
	}

	// Handshake packets are exempt from loss only. They still take the link's delay:
	// instant delivery would pin the connection's minRTT near zero, and the real RTT
	// would then be mistaken for queuing delay by the auto-adaptive FEC controller.
	if n <= int64(l.skipInitial) {
		drop = false
	}

	// 3. Real link serialization delay (FIFO pacing schedule at link rate!)
	var txDone time.Time
	if l.rateBytesPerSec > 0 {
		serDur := time.Duration(float64(len(p)) / l.rateBytesPerSec * float64(time.Second))
		if l.nextTxTime.Before(now) {
			l.nextTxTime = now.Add(serDur)
		} else {
			l.nextTxTime = l.nextTxTime.Add(serDur)
		}
		txDone = l.nextTxTime
	} else {
		txDone = now
	}

	// 4. Optional reorder jitter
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
	if wait <= 0 {
		return l.PacketConn.WriteTo(p, addr)
	}
	cp := make([]byte, len(p))
	copy(cp, p)
	time.AfterFunc(wait, func() {
		_, _ = l.PacketConn.WriteTo(cp, addr)
	})
	return len(p), nil
}

type stressResult struct {
	dur         time.Duration
	goodputMbps float64
	wireMB      float64
	fecRec      uint64
	repSent     uint64
	retxSaved   uint64
	pktsLost    uint64
}

func runRealisticStream(
	t *testing.T,
	mbps float64,
	oneWay time.Duration,
	fwdLoss, revLoss float64,
	burstLen, burstPeriod int,
	reordProb float64,
	reordMax time.Duration,
	sizeBytes int,
	enableBBRv3, enableFEC bool,
	redundancy float64,
	seed int64,
) stressResult {
	serverTLS := generateTestTLSConfig(t)
	clientTLS := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}

	srvLink := newRealisticLinkConn(t, mbps, oneWay, revLoss, seed+1000)
	defer srvLink.Close()
	cliLink := newRealisticLinkConn(t, mbps, oneWay, fwdLoss, seed+2000)
	cliLink.burstLen = burstLen
	cliLink.burstPeriod = burstPeriod
	cliLink.reorderProb = reordProb
	cliLink.reorderMax = reordMax
	defer cliLink.Close()

	srvTr := &Transport{Conn: srvLink}
	defer srvTr.Close()
	cliTr := &Transport{Conn: cliLink}
	defer cliTr.Close()

	cfg := &Config{
		EnableBBRv3:             enableBBRv3,
		EnableFEC:               enableFEC,
		DisablePathMTUDiscovery: true,
	}
	ln, err := srvTr.Listen(serverTLS, cfg)
	require.NoError(t, err)
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	payload := make([]byte, sizeBytes)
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

	select {
	case err := <-srvErr:
		require.NoError(t, err)
	case <-time.After(8 * time.Second):
		cst := cliQuic.ConnectionStats()
		var sst ConnectionStats
		if srvQuic != nil {
			sst = srvQuic.ConnectionStats()
		}
		t.Fatalf("STALL after 8s: cli(Sent=%d Lost=%d CWND=%d RepSent=%d RetxSaved=%d) srv(Rcv=%d FECRepRcv=%d FECRec=%d)",
			cst.PacketsSent, cst.PacketsLost, cst.CongestionWindow, cst.FECRepairsSent, cst.FECRetransmissionsSaved,
			sst.PacketsReceived, sst.FECRepairsReceived, sst.FECRecoveredPackets)
	}
	dur := time.Since(t0)

	var fecRec uint64
	if srvQuic != nil {
		fecRec = srvQuic.ConnectionStats().FECRecoveredPackets
	}
	cst := cliQuic.ConnectionStats()
	gp := (float64(sizeBytes) * 8.0) / (dur.Seconds() * 1e6)
	wireMB := float64(cliLink.sentBytes.Load()) / (1024.0 * 1024.0)

	return stressResult{
		dur:         dur,
		goodputMbps: gp,
		wireMB:      wireMB,
		fecRec:      fecRec,
		repSent:     cst.FECRepairsSent,
		retxSaved:   cst.FECRetransmissionsSaved,
		pktsLost:    cst.PacketsLost,
	}
}

// MATRIX 1: Bandwidth-Capped 50 Mbps / 60 ms RTT Full-Spectrum (0%, 5%, 10%, 20%, 30%, 40% BEC)
// Uses 512 KB stream so link serialization + BBRv3 pacing + FEC overhead are all realistically measured!
func TestStressMatrix1_BandwidthCappedSpectrum(t *testing.T) {
	if testing.Short() {
		t.Skip("long-running stress test, skipped with -short")
	}
	const (
		linkMbps = 50.0
		oneWay   = 30 * time.Millisecond // 60 ms RTT
		size     = 512 * 1024
	)
	t.Logf("=== MATRIX 1: Bandwidth-Capped %.0f Mbps / %v RTT (512 KB Encrypted Stream) ===", linkMbps, 2*oneWay)
	t.Logf("  Loss  | Shannon | NewReno (Mbps / ms)   | BBRv3 (Mbps / ms)     | BBRv3+FEC (Mbps / ms) | Speedup | FECRec / RetxSaved")
	t.Logf("  ------+---------+-----------------------+-----------------------+-----------------------+---------+-------------------")

	cases := []struct {
		loss float64
		red  float64
	}{
		{0.00, 0.05},
		{0.05, 0.12},
		{0.10, 0.22},
		{0.20, 0.38},
		{0.30, 0.62},
		{0.40, 0.90},
	}

	for idx, tc := range cases {
		seed := int64(500 + idx*17)
		rReno := runRealisticStream(t, linkMbps, oneWay, tc.loss, 0, 0, 0, 0, 0, size, false, false, 0, seed)
		rBBR := runRealisticStream(t, linkMbps, oneWay, tc.loss, 0, 0, 0, 0, 0, size, true, false, 0, seed)
		rFEC := runRealisticStream(t, linkMbps, oneWay, tc.loss, 0, 0, 0, 0, 0, size, true, true, tc.red, seed)
		shannon := linkMbps * (1.0 - tc.loss)
		t.Logf("  %4.0f%% | %5.1fM  | %5.2fM / %5dms      | %5.2fM / %5dms      | %5.2fM / %5dms      | %5.2fx  | %3d / %3d",
			tc.loss*100, shannon,
			rReno.goodputMbps, rReno.dur.Milliseconds(),
			rBBR.goodputMbps, rBBR.dur.Milliseconds(),
			rFEC.goodputMbps, rFEC.dur.Milliseconds(),
			rFEC.goodputMbps/rReno.goodputMbps,
			rFEC.fecRec, rFEC.retxSaved)
	}
}

// MATRIX 2: Bidirectional Extreme Loss (Forward + Reverse Simultaneous Loss)
func TestStressMatrix2_BidirectionalLoss(t *testing.T) {
	if testing.Short() {
		t.Skip("long-running stress test, skipped with -short")
	}
	const (
		linkMbps = 50.0
		oneWay   = 30 * time.Millisecond
		size     = 256 * 1024
	)
	t.Logf("=== MATRIX 2: Bidirectional Simultaneous Loss (50 Mbps / 60 ms RTT, 256 KB) ===")
	for idx, tc := range []struct {
		name string
		fwd  float64
		rev  float64
		red  float64
	}{
		{"20% Fwd + 20% Rev", 0.20, 0.20, 0.38},
		{"35% Fwd + 35% Rev", 0.35, 0.35, 0.78},
		{"20% Fwd + 60% Rev ACK Drop", 0.20, 0.60, 0.38},
	} {
		seed := int64(900 + idx*31)
		rReno := runRealisticStream(t, linkMbps, oneWay, tc.fwd, tc.rev, 0, 0, 0, 0, size, false, false, 0, seed)
		rFEC := runRealisticStream(t, linkMbps, oneWay, tc.fwd, tc.rev, 0, 0, 0, 0, size, true, true, tc.red, seed)
		t.Logf("  %-26s | NewReno: %5.2fM (%dms) | BBRv3+FEC: %5.2fM (%dms, %.2fx, FECRec=%d, RetxSaved=%d)",
			tc.name, rReno.goodputMbps, rReno.dur.Milliseconds(),
			rFEC.goodputMbps, rFEC.dur.Milliseconds(),
			rFEC.goodputMbps/rReno.goodputMbps, rFEC.fecRec, rFEC.retxSaved)
	}
}

// MATRIX 3 & 4: Burst Blackout + Heavy Packet Reordering
func TestStressMatrix3_BurstAndReorder(t *testing.T) {
	if testing.Short() {
		t.Skip("long-running stress test, skipped with -short")
	}
	const (
		linkMbps = 50.0
		oneWay   = 30 * time.Millisecond
		size     = 256 * 1024
	)
	t.Logf("=== MATRIX 3 & 4: Burst Blackouts & Reorder Jitter (50 Mbps / 60 ms RTT, 256 KB) ===")

	// Realistic time-based burst blackout: 25ms total blackout every 200ms (~12.5% burst loss) + 2% BEC
	rRenoB := runRealisticStream(t, linkMbps, oneWay, 0.02, 0, 25, 200, 0, 0, size, false, false, 0, 1201)
	rFECB := runRealisticStream(t, linkMbps, oneWay, 0.02, 0, 25, 200, 0, 0, size, true, true, 0.35, 1201)
	t.Logf("  Burst(25ms/200ms)+2%% BEC   | NewReno: %5.2fM (%dms) | BBRv3+FEC: %5.2fM (%dms, %.2fx, FECRec=%d)",
		rRenoB.goodputMbps, rRenoB.dur.Milliseconds(),
		rFECB.goodputMbps, rFECB.dur.Milliseconds(),
		rFECB.goodputMbps/rRenoB.goodputMbps, rFECB.fecRec)

	// Reordering: 15% BEC + 20% packets delayed by 0..35ms jitter (heavy out-of-order!)
	rRenoR := runRealisticStream(t, linkMbps, oneWay, 0.15, 0, 0, 0, 0.20, 35*time.Millisecond, size, false, false, 0, 1301)
	rFECR := runRealisticStream(t, linkMbps, oneWay, 0.15, 0, 0, 0, 0.20, 35*time.Millisecond, size, true, true, 0.30, 1301)
	t.Logf("  15%% BEC + 20%% Reord(35ms)  | NewReno: %5.2fM (%dms) | BBRv3+FEC: %5.2fM (%dms, %.2fx, FECRec=%d)",
		rRenoR.goodputMbps, rRenoR.dur.Milliseconds(),
		rFECR.goodputMbps, rFECR.dur.Milliseconds(),
		rFECR.goodputMbps/rRenoR.goodputMbps, rFECR.fecRec)
}

// MATRIX 5: 8 Concurrent Bidirectional Streams on 1 QUIC Connection under 20% Loss (Byte-Exact!)
func TestStressMatrix5_ConcurrentMultiStream(t *testing.T) {
	if testing.Short() {
		t.Skip("long-running stress test, skipped with -short")
	}
	serverTLS := generateTestTLSConfig(t)
	clientTLS := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}

	srvLink := newRealisticLinkConn(t, 50.0, 25*time.Millisecond, 0.10, 1501)
	defer srvLink.Close()
	cliLink := newRealisticLinkConn(t, 50.0, 25*time.Millisecond, 0.20, 1502)
	defer cliLink.Close()

	srvTr := &Transport{Conn: srvLink}
	defer srvTr.Close()
	cliTr := &Transport{Conn: cliLink}
	defer cliTr.Close()

	cfg := &Config{
		EnableBBRv3:             true,
		EnableFEC:               true,
		DisablePathMTUDiscovery: true,
	}
	ln, err := srvTr.Listen(serverTLS, cfg)
	require.NoError(t, err)
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	const numStreams = 8
	const perStreamBytes = 64 * 1024

	var srvQuic *Conn
	srvDone := make(chan error, 1)
	go func() {
		var aerr error
		srvQuic, aerr = ln.Accept(ctx)
		if aerr != nil {
			srvDone <- aerr
			return
		}
		var wg sync.WaitGroup
		errCh := make(chan error, numStreams)
		for i := 0; i < numStreams; i++ {
			st, serr := srvQuic.AcceptStream(ctx)
			if serr != nil {
				errCh <- serr
				break
			}
			wg.Add(1)
			go func(s *Stream) {
				defer wg.Done()
				got, rerr := io.ReadAll(s)
				if rerr != nil {
					errCh <- rerr
					return
				}
				if len(got) != perStreamBytes {
					errCh <- fmt.Errorf("stream len %d != %d", len(got), perStreamBytes)
					return
				}
				tag := binary.BigEndian.Uint32(got[:4])
				for j := 4; j < len(got); j++ {
					if got[j] != byte((int(tag)*31+j)&0xFF) {
						errCh <- fmt.Errorf("stream %d byte mismatch at %d", tag, j)
						return
					}
				}
			}(st)
		}
		wg.Wait()
		select {
		case e := <-errCh:
			srvDone <- e
		default:
			srvDone <- nil
		}
	}()

	cliQuic, err := cliTr.Dial(ctx, srvLink.LocalAddr(), clientTLS, cfg)
	require.NoError(t, err)
	defer cliQuic.CloseWithError(0, "")

	t0 := time.Now()
	var wg sync.WaitGroup
	for sIdx := 0; sIdx < numStreams; sIdx++ {
		wg.Add(1)
		go func(id uint32) {
			defer wg.Done()
			st, oerr := cliQuic.OpenStreamSync(ctx)
			require.NoError(t, oerr)
			buf := make([]byte, perStreamBytes)
			binary.BigEndian.PutUint32(buf[:4], id)
			for j := 4; j < len(buf); j++ {
				buf[j] = byte((int(id)*31 + j) & 0xFF)
			}
			_, werr := st.Write(buf)
			require.NoError(t, werr)
			require.NoError(t, st.Close())
		}(uint32(sIdx))
	}
	wg.Wait()
	require.NoError(t, <-srvDone)
	dur := time.Since(t0)

	st := srvQuic.ConnectionStats()
	cst := cliQuic.ConnectionStats()
	gp := float64(numStreams*perStreamBytes*8) / (dur.Seconds() * 1e6)
	t.Logf("=== MATRIX 5: 8 Concurrent Streams (512 KB total, 20%% Fwd / 10%% Rev, 50 Mbps / 50 ms RTT) ===")
	t.Logf("  ALL 8/8 Streams Byte-Exact PASS | Time=%dms | Goodput=%.2f Mbps | Repairs=%d | FECRec=%d | RetxSaved=%d",
		dur.Milliseconds(), gp, cst.FECRepairsSent, st.FECRecoveredPackets, cst.FECRetransmissionsSaved)
	require.Greater(t, st.FECRecoveredPackets, uint64(20))
}
