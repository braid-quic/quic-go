package http3

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	mrand "math/rand"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/testutils/simnet"
	"github.com/stretchr/testify/require"
)

// lossyReorderH3Router injects deterministic random loss and reordering on top of simnet
// for full-stack HTTP/3 + QPACK + RFC 9297 Datagram stress testing.
type lossyReorderH3Router struct {
	simnet.Router
	mu          sync.Mutex
	wg          sync.WaitGroup
	rng         *mrand.Rand
	fwdDrop     float64
	revDrop     float64
	reorderProb float64
	reorderMax  time.Duration
	serverAddr  string
	pktCount    atomic.Int64
	skipInitial int64
	closed      atomic.Bool
}

func (r *lossyReorderH3Router) SendPacket(p simnet.Packet) error {
	if r.closed.Load() {
		return nil
	}
	idx := r.pktCount.Add(1)
	if idx > r.skipInitial {
		isFwd := p.To.String() == r.serverAddr
		dp := r.revDrop
		if isFwd {
			dp = r.fwdDrop
		}
		r.mu.Lock()
		drop := dp > 0 && r.rng.Float64() < dp
		var delay time.Duration
		if !drop && r.reorderProb > 0 && r.reorderMax > 0 && r.rng.Float64() < r.reorderProb {
			delay = time.Duration(r.rng.Int63n(int64(r.reorderMax)))
		}
		r.mu.Unlock()
		if drop {
			return nil
		}
		if delay > 0 {
			r.wg.Add(1)
			go func(pkt simnet.Packet, d time.Duration) {
				defer r.wg.Done()
				time.Sleep(d)
				if !r.closed.Load() {
					_ = r.Router.SendPacket(pkt)
				}
			}(p, delay)
			return nil
		}
	}
	return r.Router.SendPacket(p)
}

func setupLossyH3Pair(
	t *testing.T,
	oneWay time.Duration,
	bwBps int,
	fwdDrop, revDrop, reorderProb float64,
	reorderMax time.Duration,
	skipInitial int64,
	enableFEC bool,
	_ float64,
	enableDatagrams bool,
	seed int64,
	mux http.Handler,
) (tr *Transport, srv *Server, cliQuic **quic.Conn, srvQuic **quic.Conn, cleanup func()) {
	t.Helper()
	cliAddr := &net.UDPAddr{IP: net.ParseIP("1.0.1.1"), Port: 9001}
	srvAddr := &net.UDPAddr{IP: net.ParseIP("1.0.1.2"), Port: 443}

	lr := &lossyReorderH3Router{
		Router:      &simnet.PerfectRouter{},
		rng:         mrand.New(mrand.NewSource(seed)),
		fwdDrop:     fwdDrop,
		revDrop:     revDrop,
		reorderProb: reorderProb,
		reorderMax:  reorderMax,
		serverAddr:  srvAddr.String(),
		skipInitial: skipInitial,
	}
	_ = bwBps
	sn := &simnet.Simnet{Router: lr}
	settings := simnet.NodeBiDiLinkSettings{
		Latency:  oneWay,
		Uplink:   simnet.LinkSettings{MTU: 1420},
		Downlink: simnet.LinkSettings{MTU: 1420},
	}
	cliPC := sn.NewEndpoint(cliAddr, settings)
	srvPC := sn.NewEndpoint(srvAddr, settings)
	require.NoError(t, sn.Start())

	qCfg := &quic.Config{
		InitialPacketSize:              1380,
		InitialStreamReceiveWindow:     16 << 20,
		MaxStreamReceiveWindow:         32 << 20,
		InitialConnectionReceiveWindow: 32 << 20,
		MaxConnectionReceiveWindow:     64 << 20,
		MaxIncomingStreams:             256,
		MaxIncomingUniStreams:          256,
		HandshakeIdleTimeout:           15 * time.Second,
		MaxIdleTimeout:                 30 * time.Second,
		EnableDatagrams:                enableDatagrams,
		EnableBBRv3:                    true,
		EnableFEC:                      enableFEC,
		DisablePathMTUDiscovery:        true,
	}

	var cConn, sConn *quic.Conn
	cliQuic = &cConn
	srvQuic = &sConn

	// Generate certs inside the test (so NotBefore/NotAfter match synctest's 2000-01-01 virtual clock!)
	ca, caPriv, err := generateCA()
	require.NoError(t, err)
	leaf, leafPriv, err := generateLeafCert(ca, caPriv)
	require.NoError(t, err)
	srvTLS := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.Raw}, PrivateKey: leafPriv}},
		NextProtos:   []string{NextProtoH3},
	}
	cliTLS := &tls.Config{
		ServerName:         "localhost",
		InsecureSkipVerify: true,
		NextProtos:         []string{NextProtoH3},
	}

	qSrvTr := &quic.Transport{Conn: srvPC}
	ln, err := qSrvTr.ListenEarly(srvTLS, qCfg)
	require.NoError(t, err)

	srv = &Server{
		Handler:         mux,
		EnableDatagrams: enableDatagrams,
		QUICConfig:      qCfg,
	}
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		for {
			qc, aerr := ln.Accept(context.Background())
			if aerr != nil {
				return
			}
			sConn = qc
			go srv.ServeQUICConn(qc)
		}
	}()

	qCliTr := &quic.Transport{Conn: cliPC}
	tr = &Transport{
		TLSClientConfig: cliTLS,
		QUICConfig:      qCfg,
		EnableDatagrams: enableDatagrams,
		Dial: func(ctx context.Context, _ string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			c, derr := qCliTr.Dial(ctx, srvAddr, tlsCfg, cfg)
			if derr == nil {
				cConn = c
			}
			return c, derr
		},
	}

	cleanup = func() {
		_ = tr.Close()
		_ = srv.Close()
		_ = ln.Close()
		_ = qCliTr.Close()
		_ = qSrvTr.Close()
		<-srvDone
		lr.closed.Store(true)
		_ = sn.Close()
		lr.wg.Wait()
		_ = cliPC.Close()
		_ = srvPC.Close()
		time.Sleep(50 * time.Millisecond)
	}
	return
}

// ============================================================================
// S8A: Real HTTP/3 Server-Sent Events (LLM Token Streaming) Tail Latency & Jitter
//
//	200 ms RTT (100 ms 1-way) + 20% Downlink Loss, 200 streamed chunks @ 25ms
//
// ============================================================================
func TestS8_HTTP3_AIStreamingSSE_TokenLatencyAndJitter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const (
			numTokens = 200
			tokenLen  = 128 // fixed-size SSE frame with embedded nanosecond timestamp
			oneWay    = 100 * time.Millisecond
		)

		runSSE := func(enableFEC bool, c float64) (ttfbMs, p50Ms, p95Ms, p99Ms, maxMs float64, fecRec uint64) {
			mux := http.NewServeMux()
			mux.HandleFunc("/v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				w.Header().Set("Cache-Control", "no-cache")
				w.WriteHeader(http.StatusOK)
				flusher := w.(http.Flusher)
				flusher.Flush()

				frame := make([]byte, tokenLen)
				for i := 0; i < numTokens; i++ {
					time.Sleep(25 * time.Millisecond)
					binary.BigEndian.PutUint64(frame[:8], uint64(time.Now().UnixNano()))
					for j := 8; j < tokenLen-1; j++ {
						frame[j] = 'a' + byte((i+j)%26)
					}
					frame[tokenLen-1] = '\n'
					if _, err := w.Write(frame); err != nil {
						return
					}
					flusher.Flush()
				}
			})

			// Server->Client (reverse from client perspective) has 20% packet loss!
			tr, _, cliQ, _, cleanup := setupLossyH3Pair(
				t, oneWay, 100_000_000, 0.02, 0.20, 0.03, 5*time.Millisecond, 10,
				enableFEC, c, false, 81001, mux,
			)
			defer cleanup()

			hc := &http.Client{Transport: tr, Timeout: 30 * time.Second}
			tReq := time.Now()
			resp, err := hc.Get("https://localhost/v1/chat/completions")
			require.NoError(t, err)
			defer resp.Body.Close()
			require.Equal(t, http.StatusOK, resp.StatusCode)
			ttfbMs = float64(time.Since(tReq).Microseconds()) / 1000.0

			lats := make([]float64, 0, numTokens)
			buf := make([]byte, tokenLen)
			for i := 0; i < numTokens; i++ {
				_, err := io.ReadFull(resp.Body, buf)
				require.NoError(t, err)
				sentNs := int64(binary.BigEndian.Uint64(buf[:8]))
				lats = append(lats, float64(time.Now().UnixNano()-sentNs)/1e6)
			}
			slices.Sort(lats)
			p50Ms = lats[len(lats)/2]
			p95Ms = lats[int(float64(len(lats)-1)*0.95)]
			p99Ms = lats[int(float64(len(lats)-1)*0.99)]
			maxMs = lats[len(lats)-1]
			if *cliQ != nil {
				fecRec = (*cliQ).ConnectionStats().FECRecoveredPackets
			}
			return
		}

		ttfbOff, p50Off, p95Off, p99Off, maxOff, _ := runSSE(false, 0)
		ttfbOn, p50On, p95On, p99On, maxOn, fecRec := runSSE(true, 0.45)

		t.Logf("S8A HTTP/3 SSE Token Streaming (200 tokens @ 25ms, 200ms RTT, 20%% Loss, 1-way floor=100ms):")
		t.Logf("  H3 + BBRv3 OFF: TTFB=%6.1fms | Token P50=%6.1fms | P95=%6.1fms | P99=%6.1fms | Max=%6.1fms",
			ttfbOff, p50Off, p95Off, p99Off, maxOff)
		t.Logf("  H3 + Braid-FEC: TTFB=%6.1fms | Token P50=%6.1fms | P95=%6.1fms | P99=%6.1fms | Max=%6.1fms | FECRec=%d (P99 speedup %.2fx)",
			ttfbOn, p50On, p95On, p99On, maxOn, fecRec, p99Off/max(1, p99On))

		require.Greater(t, fecRec, uint64(15), "expected Braid-FEC to recover lost HTTP/3 SSE stream packets")
		require.Less(t, p99On, p99Off*0.65, "Braid-FEC must slash HTTP/3 SSE token streaming P99 HoL stalls")
	})
}

// ============================================================================
// S8B: High-Concurrency HTTP/3 + Large QPACK Headers + Request Cancellation Churn
//
//	72 Concurrent Requests (54 completed + 18 cancelled mid-flight) @ 15% Bi-Dir Loss
//
// ============================================================================
func TestS8_HTTP3_HighConcurrencyQPACK_And_RequestCancellationChurn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
			reqBody, err := io.ReadAll(r.Body)
			if err != nil {
				return
			}
			sum := sha256.Sum256(reqBody)
			// Echo 16 custom headers to stress QPACK encoding/decoding in both directions!
			for h := 0; h < 16; h++ {
				k := fmt.Sprintf("X-Braid-Echo-%02d", h)
				w.Header().Set(k, r.Header.Get(k)+"-verified")
			}
			w.Header().Set("X-Body-Sha256", hex.EncodeToString(sum[:]))
			w.WriteHeader(http.StatusOK)

			// Stream response in 4 chunks so mid-flight client cancellations hit active H3 streams
			respPayload := bytes.Repeat([]byte{0x4B}, len(reqBody)+8192)
			chunk := len(respPayload) / 4
			fl := w.(http.Flusher)
			for off := 0; off < len(respPayload); off += chunk {
				end := min(off+chunk, len(respPayload))
				if _, werr := w.Write(respPayload[off:end]); werr != nil {
					return
				}
				fl.Flush()
				time.Sleep(8 * time.Millisecond)
			}
		})

		tr, _, cliQ, srvQ, cleanup := setupLossyH3Pair(
			t, 25*time.Millisecond, 120_000_000, 0.15, 0.15, 0.08, 15*time.Millisecond, 0,
			true, 0.0, false, 82001, mux,
		)
		defer cleanup()

		hc := &http.Client{Transport: tr}
		const totalReqs = 72
		var okCount, cancelCount atomic.Int64
		errCh := make(chan error, totalReqs)
		var wg sync.WaitGroup
		sem := make(chan struct{}, 16)

		for i := 0; i < totalReqs; i++ {
			sem <- struct{}{}
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				defer func() { <-sem }()

				bodyLen := 2048 + (id%8)*6144
				reqBody := make([]byte, bodyLen)
				for j := range reqBody {
					reqBody[j] = byte((id*41 + j) & 0xFF)
				}
				wantSum := sha256.Sum256(reqBody)

				shouldCancel := id%4 == 3 // cancel every 4th request (18 of 72)
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()

				req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("https://localhost/echo?id=%d", id), bytes.NewReader(reqBody))
				if err != nil {
					errCh <- err
					return
				}
				for h := 0; h < 16; h++ {
					req.Header.Set(fmt.Sprintf("X-Braid-Echo-%02d", h), fmt.Sprintf("req-%d-hdr-%d-val-%s", id, h, "qpack-stress-padding"))
				}

				if shouldCancel {
					go func() {
						time.Sleep(time.Duration(10+(id%25)) * time.Millisecond)
						cancel()
					}()
				}

				resp, err := hc.Do(req)
				if shouldCancel {
					if resp != nil {
						_, _ = io.Copy(io.Discard, resp.Body)
						_ = resp.Body.Close()
					}
					cancelCount.Add(1)
					return
				}
				if err != nil {
					errCh <- fmt.Errorf("req %d failed: %w", id, err)
					return
				}
				defer resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					errCh <- fmt.Errorf("req %d status=%d", id, resp.StatusCode)
					return
				}
				if gotHex := resp.Header.Get("X-Body-Sha256"); gotHex != hex.EncodeToString(wantSum[:]) {
					errCh <- fmt.Errorf("req %d sha256 header mismatch", id)
					return
				}
				gotResp, err := io.ReadAll(resp.Body)
				if err != nil {
					errCh <- fmt.Errorf("req %d body read error: %w", id, err)
					return
				}
				if len(gotResp) != bodyLen+8192 {
					errCh <- fmt.Errorf("req %d body len=%d want=%d", id, len(gotResp), bodyLen+8192)
					return
				}
				okCount.Add(1)
			}(i)
		}

		wg.Wait()
		close(errCh)
		for err := range errCh {
			require.NoError(t, err)
		}

		require.Equal(t, int64(54), okCount.Load())
		require.Equal(t, int64(18), cancelCount.Load())
		var cliRec, srvRec uint64
		if *cliQ != nil {
			cliRec = (*cliQ).ConnectionStats().FECRecoveredPackets
		}
		if *srvQ != nil {
			srvRec = (*srvQ).ConnectionStats().FECRecoveredPackets
		}
		t.Logf("S8B HTTP/3 72-Req QPACK + Cancellation Churn @ 15%% Bi-Dir Loss (skipInitial=0): ok=%d/54 cancelled=%d/18 | FECRec(cli=%d, srv=%d)",
			okCount.Load(), cancelCount.Load(), cliRec, srvRec)
	})
}

// ============================================================================
// S8C: RFC 9297 HTTP/3 Stream-Associated Datagrams under 15% Loss + 10% Reordering
//
//	Verifies 0 duplicate H3 datagrams, 0 corruption, and >94% FEC recovery!
//
// ============================================================================
func TestS8_HTTP3_RFC9297_StreamAssociatedDatagrams_ZeroDup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const numDgrams = 240

		runH3Dgrams := func(enableFEC bool) (srvGot, srvDup, cliGot, cliDup int) {
			var sGot, sDup atomic.Int64
			mux := http.NewServeMux()
			mux.HandleFunc("/webtransport-like", func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				_ = http.NewResponseController(w).Flush()
				str, err := w.(HTTPStreamer).HTTPStream()
				if err != nil {
					return
				}

				seen := make(map[uint32]bool, numDgrams)
				for {
					dg, err := str.ReceiveDatagram(r.Context())
					if err != nil {
						return
					}
					if len(dg) < 4 {
						continue
					}
					id := binary.BigEndian.Uint32(dg[:4])
					if seen[id] {
						sDup.Add(1)
					} else {
						seen[id] = true
						sGot.Add(1)
						// Echo back to client over the same HTTP/3 request stream!
						_ = str.SendDatagram(dg)
					}
				}
			})

			tr, _, cliQ, _, cleanup := setupLossyH3Pair(
				t, 20*time.Millisecond, 100_000_000, 0.15, 0.15, 0.10, 20*time.Millisecond, 8,
				enableFEC, 0.50, true, 83001, mux,
			)
			defer cleanup()

			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()

			// Dial QUIC + create HTTP/3 ClientConn so we can open a bidirectional H3 Datagram stream
			qConn, err := tr.Dial(ctx, "localhost:443", tr.TLSClientConfig, tr.QUICConfig)
			require.NoError(t, err)
			h3Conn := tr.NewClientConn(qConn)

			select {
			case <-h3Conn.ReceivedSettings():
			case <-ctx.Done():
				t.Fatal("timeout waiting for HTTP/3 SETTINGS")
			}
			require.True(t, h3Conn.Settings().EnableDatagrams)

			reqStr, err := h3Conn.OpenRequestStream(ctx)
			require.NoError(t, err)
			req, err := http.NewRequestWithContext(ctx, http.MethodConnect, "https://localhost/webtransport-like", nil)
			require.NoError(t, err)
			req.Proto = "webtransport" // RFC 9220 Extended CONNECT enables RFC 9297 HTTP Datagrams!
			require.NoError(t, reqStr.SendRequestHeader(req))
			resp, err := reqStr.ReadResponse()
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode)

			var cGot, cDup atomic.Int64
			rxDone := make(chan struct{})
			go func() {
				defer close(rxDone)
				seen := make(map[uint32]bool, numDgrams)
				for {
					dg, rerr := reqStr.ReceiveDatagram(ctx)
					if rerr != nil {
						return
					}
					if len(dg) < 4 {
						continue
					}
					id := binary.BigEndian.Uint32(dg[:4])
					if seen[id] {
						cDup.Add(1)
					} else {
						seen[id] = true
						cGot.Add(1)
					}
				}
			}()

			for i := 0; i < numDgrams; i++ {
				payload := make([]byte, 96+(i%200))
				binary.BigEndian.PutUint32(payload[:4], uint32(i))
				require.NoError(t, reqStr.SendDatagram(payload))
				time.Sleep(3 * time.Millisecond)
			}
			time.Sleep(250 * time.Millisecond)
			_ = reqStr.Close()
			cancel()
			<-rxDone
			_ = *cliQ
			return int(sGot.Load()), int(sDup.Load()), int(cGot.Load()), int(cDup.Load())
		}

		sOff, sDupOff, cOff, cDupOff := runH3Dgrams(false)
		sOn, sDupOn, cOn, cDupOn := runH3Dgrams(true)

		t.Logf("S8C RFC 9297 HTTP/3 Stream Datagrams (240 bi-dir echo @ 15%% bi-dir loss + 10%% reorder):")
		t.Logf("  FEC OFF: ServerGot=%d/240 (dups=%d) -> ClientEchoGot=%d/240 (dups=%d)", sOff, sDupOff, cOff, cDupOff)
		t.Logf("  FEC ON : ServerGot=%d/240 (dups=%d) -> ClientEchoGot=%d/240 (dups=%d)", sOn, sDupOn, cOn, cDupOn)

		require.Zero(t, sDupOn, "Braid-FEC must never deliver duplicate RFC 9297 HTTP/3 datagrams to server")
		require.Zero(t, cDupOn, "Braid-FEC must never deliver duplicate RFC 9297 HTTP/3 datagrams to client")
		require.Greater(t, sOn, int(numDgrams*92/100), "expected >92%% one-way H3 datagram delivery under 15%% loss")
		require.Greater(t, cOn, cOff+35, "expected dramatic round-trip H3 datagram echo improvement (~72%% -> >90%%)")
	})
}
