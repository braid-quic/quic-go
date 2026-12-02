# Braid-QUIC (Hysteria 2 / `apernet/quic-go` Edition)

[中文](README.md) | **English**

**Braid-QUIC** is a QUIC-native sliding-window Forward Error Correction (FEC) and BBRv2 congestion-control fork of [`apernet/quic-go`](UPSTREAM_README.md) (`v0.65.0-mod-rename`, the Hysteria 2 fork of `quic-go`). It preserves all Hysteria 2 fork features (`ChromeParrot`/uTLS, `OmitMaxDatagramFrameSize`, `StreamDispatcher`, pluggable congestion control, `DisablePathManager`, etc.) while natively embedding encrypted 1-RTT FEC and FEC-aware BBRv2 into the QUIC transport layer.

All FEC source sequence numbers, repair payloads, and recovery notifications are carried strictly inside QUIC 1-RTT AEAD-encrypted frames. On the wire, traffic uses standard RFC 9000 short headers, dynamic repair packet lengths (no fixed-MTU zero padding), TLS 1.3 key-derived coding coefficients, and QUIC's native pacer.

---

## Interactive Whitepaper & Documentation Webpage

The standalone technical whitepaper—covering step-by-step derivations of all 9 closed-form analytical formulas, an interactive parameter calculator, full extra-traffic/overhead accounting, 6 channel loss models, and complete benchmark charts—is included as a zero-dependency webpage:

- **English Whitepaper**: [`docs/en.html`](docs/en.html)
- **中文版白皮书（默认）**: [`docs/index.html`](docs/index.html)
- **View locally**: open `docs/en.html` or `docs/index.html` directly in any browser (works 100% offline and prints cleanly to PDF).
- **Publish via GitHub Pages**: in repository **Settings → Pages**, deploy from your default branch's `/docs` directory. GitHub Pages serves `docs/index.html` (Chinese default) with a one-click switcher to `docs/en.html` (English).

---

## Key Features

- **Encrypted 1-RTT QUIC Wire Extension & Zero-Fingerprint Mode**:
  - **Standard negotiation**: transport parameter `0xff0f` (`enable_fec`) negotiates support during the TLS 1.3 handshake (backward-compatible with standard QUIC peers).
  - **Stealth / Hysteria 2 zero-fingerprint mode**: when `ChromeParrot` or `Config.OmitFECTransportParam` is set, `0xff0f` is completely omitted from both Initial ClientHello and Server EncryptedExtensions. After negotiating FEC inside an encrypted 1-RTT application control channel (e.g., Hysteria 2 HTTP/3 `/auth` header `Hysteria-FEC: 1`), both peers call `conn.ActivateFEC(redundancy)` to enable FEC seamlessly.
  - Encrypted 1-RTT frames: `0xfe01` (`FEC_SOURCE`), `0xfe02` (`FEC_REPAIR`, 8-byte compact metadata + dynamic payload length), and `0xfe03` (`FEC_RECOVERED`, up to 96 recovered source sequence numbers per frame).
  - Per-connection 32-byte coding secret exported via TLS 1.3 `ExportKeyingMaterial("EXPORTER-braid-quic-v1", nil, 32)` across both stdlib `crypto/tls` and uTLS (`ChromeParrot`).
- **Formula-Driven Sliding-Window Codec (`internal/fec`)**:
  - Combines sparse XOR (`crypto/subtle.XORBytes`) and SIMD-accelerated GF(2^8) (ARM64 NEON / AMD64 SSSE3+AVX2 nibble-table assembly with portable fallback) repair symbols across both long windows (for throughput and burst recovery) and short windows (for millisecond-level interactive latency), scheduled smoothly with fractional accumulators.
  - All parameters (redundancy ratio, window width, XOR/GF degrees, short-window share, tail-flush count, and burst-end debounce) are evaluated from continuous closed-form equations with zero hardcoded loss buckets.
  - Hardened decoder: fixed-capacity 256-column overflow-safe Gaussian elimination, RFC 1982 wrap-safe 32-bit sequence numbers, constant memory (about `2 MB` of live heap per encoder + decoder pair at a full-MTU 1200-byte payload, allocated lazily only once FEC is activated), and `maxWinLen`-guarded eviction.
- **Tight Coupling with Loss Recovery & BBRv2**:
  - Incoming `0xfe03` (`FEC_RECOVERED`) frames call `sentPacketHandler.MarkFECRecovered(pn)` to release `bytesInFlight`, acknowledge contained stream frames (canceling spurious retransmissions), and prevent false congestion events.
  - BBRv2 (`internal/congestion/bbrv2_sender.go`) uses a round-indexed 10-round max bandwidth filter and a smooth logistic queuing-delay confidence weight (`w_rand`, with 2-RTT peak hold) to distinguish random link loss from bottleneck FIFO congestion, avoiding congestion-loss redundancy blowup.
  - Burst-tail protection: flushes tight GF(2^8) tail repairs immediately on `STREAM FIN`, and after an RTT-adaptive silence debounce (`2–10 ms`) for non-FIN bursts (WebSocket, RPC, 60fps video) with 0% extra overhead during continuous bulk downloads.

---

## Quick Start

### 1. Standard QUIC Handshake Negotiation (`0xff0f`)

```go
cfg := &quic.Config{
	EnableBBRv2:   true, // Enable Braid-QUIC BBRv2 congestion control
	EnableFEC:     true, // Negotiate encrypted 1-RTT FEC (0xff0f)
	FECRedundancy: 0.0,  // 0 = auto-adaptive (CLT + queuing-delay decoupling)
	                    // >0 = fixed proactive redundancy ratio (e.g. 0.25)

	// Recommended for high-BDP links (e.g. 250 Mbps / 200 ms RTT -> BDP = 6.25 MB):
	InitialStreamReceiveWindow:     32 << 20,
	MaxStreamReceiveWindow:         64 << 20,
	InitialConnectionReceiveWindow: 48 << 20,
	MaxConnectionReceiveWindow:     96 << 20,
}
```

### 2. Zero-Fingerprint / `ChromeParrot` Post-Handshake Activation (Hysteria 2)

```go
// Client (ChromeParrot omits 0xff0f automatically)
cliCfg := &quic.Config{
	ChromeParrot:          true,
	EnableFEC:             true,
	OmitFECTransportParam: true,
	FECRedundancy:         0.0,
	EnableBBRv2:           true,
}

// Server (never exposes 0xff0f to active probers)
srvCfg := &quic.Config{
	EnableFEC:             true,
	OmitFECTransportParam: true,
	FECRedundancy:         0.0,
	EnableBBRv2:           true,
}

// Once the encrypted 1-RTT control channel confirms mutual FEC support:
if err := conn.ActivateFEC(0); err != nil {
	// handle error
}
```

You can also select built-in BBRv2 without FEC:
```go
conn.UseBBRv2(false)
```

Inspect runtime FEC counters via `conn.ConnectionStats()`:
- `FECRepairsSent`
- `FECRepairsReceived`
- `FECRecoveredPackets`
- `FECRetransmissionsSaved`

---

## Verified Benchmarks (`250 Mbps / 200 ms RTT`)

| Test Scenario | Baseline (BBRv2, No FEC) | **Braid-QUIC** | Notes |
| :--- | :---: | :---: | :--- |
| **6s Sustained Bulk (0% / 1% / 10% / 20% / 40% / 60% loss)** | 1.9–3.5 Mbps @ 20% | **97.8% / 100.0% / 84.4% / 84.7% / 78.7% / 75.4% Shannon** | 54–177 MB per run; wire ratio 0.91×–2.89× |
| **50 ms Tail-Drop FIFO Bottleneck (0% random loss)** | 195.6 Mbps (78.2%) | **247.3 Mbps (98.9% link util)** | Wire ratio **1.01×** (no congestion amplification) |
| **1,000 Interactive Messages P99 (1% / 10% / 20% / 40% loss)** | 312 / 716 / 1,021 / 2,004 ms | **184 / 176 / 204 / 364 ms** | 100 ms 1-way floor; 93.3%–100.0% zero-retx |
| **60fps 4 KB Video Frames P99 (20% / 40% / heavy burst)** | 821.5 / 2,030.0 / 737.7 ms | **117.2 / 133.6 / 116.4 ms** | 99.3%–100.0% zero-retx |
| **Simulated 3-Stage Web Waterfall P99 (QUIC multi-stream, 20% loss, N=100)** | 2,099.3 ms | **837.5 ms** | 600 ms 3-RTT floor (Avg 632.9 ms, P95 628.1 ms, 2.51× P99 speedup) |
| **1,000,000-Packet Codec Endurance (15% & 40% loss)** | - | **100.000% & 100.000% recovery** | 0 byte errors; **about 2 MB** live heap per encoder + decoder pair at 1200-byte payloads |

---

## Running the Test Suites

```bash
# 1. Core codec, wire frames, qlog, TLS/uTLS exporter, BBRv2, and loss recovery tests (with race detector)
go test -race -count=1 ./internal/fec/... ./internal/wire/... ./internal/congestion/... ./internal/ackhandler/... ./internal/handshake/... ./qlog/...

# 2. End-to-end encrypted QUIC, dynamic length, datagram headroom, ChromeParrot+ActivateFEC, and stream speedup tests
go test -v -race -count=1 -run "TestFEC|TestPackFEC|TestConfig" .

# 3. ChromeParrot and Datagram integration tests
go test -count=1 ./integrationtests/self -run "TestChromeParrot|TestDatagram"

# 4. GF(2^8) SIMD vs purego benchmarks
go test -bench=BenchmarkGF256 -benchmem ./internal/fec/...
go test -tags=purego -bench=BenchmarkGF256 -benchmem ./internal/fec/...
```

---

## Code Layout

- `docs/index.html` / `docs/en.html` — Bilingual standalone interactive technical whitepaper (GitHub Pages ready)
- `internal/fec/gf256.go`, `gf256_arm64.s`, `gf256_amd64.s` — GF(2^8) tables and NEON / SSSE3+AVX2 SIMD multiply-accumulate & XOR kernels
- `internal/fec/engine.go` — Braid-QUIC sliding-window encoder/decoder and analytical parameter formulas
- `internal/fec/braid_codec_stress_test.go`, `braid_codec_variants_test.go` — Codec endurance, channel-loss variant, and throughput torture tests
- `internal/handshake/tls_conn_utls.go`, `crypto_setup.go` — Unified `ExportKeyingMaterial` across stdlib `crypto/tls` and uTLS (`ChromeParrot`)
- `internal/wire/fec_frame.go`, `frame_type.go`, `frame_parser.go`, `transport_parameters.go` — 1-RTT encrypted FEC wire frames, atomic parser toggle, and `0xff0f` negotiation
- `internal/congestion/bbrv2_sender.go` — FEC-aware BBRv2 congestion controller
- `internal/ackhandler/sent_packet_handler.go`, `wire_loss.go`, `sent_packet_history.go` — `MarkFECRecovered`, windowed EWMA `WireLossRate`, and time-threshold recovery
- `fec_controller.go`, `packet_packer.go`, `connection.go`, `config.go`, `interface.go` — QUIC connection integration, `ActivateFEC`, `UseBBRv2`, and stats
- `fec_chrome_parrot_test.go`, `fec_e2e_test.go`, `fec_packer_test.go`, `fec_controller_test.go` — E2E and `ChromeParrot` integration tests

---

## Upstream & License

Braid-QUIC is built on top of [`apernet/quic-go`](https://github.com/HyNetworks/quic-go) (original README preserved in [UPSTREAM_README.md](UPSTREAM_README.md)) and [`quic-go`](https://github.com/quic-go/quic-go), following the MIT license in [LICENSE](LICENSE).
