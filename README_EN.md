# Braid-QUIC (Hysteria 2 / `apernet/quic-go` Edition)

[中文](README.md) | **English**

**Braid-QUIC** is a QUIC-native, always-adaptive sliding-window Forward Error Correction (FEC) and **IETF BBRv3** congestion-control fork of [`apernet/quic-go`](UPSTREAM_README.md) (`v0.65.0-mod-rename`, the Hysteria 2 fork of `quic-go`). It preserves all Hysteria 2 fork features (`ChromeParrot`/uTLS, `OmitMaxDatagramFrameSize`, `StreamDispatcher`, pluggable congestion control, `DisablePathManager`, etc.) while natively embedding encrypted 1-RTT adaptive FEC and FEC-aware BBRv3 into the QUIC transport layer.

All FEC source sequence numbers, repair payloads, and recovery notifications are carried strictly inside QUIC 1-RTT AEAD-encrypted frames. On the wire, traffic uses standard RFC 9000 short headers, dynamic repair packet lengths (no fixed-MTU zero padding), TLS 1.3 key-derived coding coefficients, and QUIC's native pacer.

---

## Interactive Whitepaper & Documentation Webpage

The standalone technical whitepaper—covering step-by-step derivations of all 9 closed-form analytical formulas, an interactive parameter calculator, full extra-traffic/overhead accounting, 6 channel loss models, and complete benchmark charts—is published online and bundled as a zero-dependency webpage:

- **Online Whitepaper (English)**: <https://newfec.github.io/quic-go/en.html>
- **在线白皮书（中文默认）**: <https://newfec.github.io/quic-go/>
- **View locally**: open [`docs/en.html`](docs/en.html) or [`docs/index.html`](docs/index.html) directly in any browser (works 100% offline and prints cleanly to PDF).

---

## Key Features

- **Encrypted 1-RTT QUIC Wire Extension & Zero-Fingerprint Mode**:
  - **Standard negotiation**: transport parameter `0xff0f` (`enable_fec`) negotiates support during the TLS 1.3 handshake (backward-compatible with standard QUIC peers).
  - **Stealth / Hysteria 2 zero-fingerprint mode**: when `ChromeParrot` or `Config.OmitFECTransportParam` is set, `0xff0f` is completely omitted from both Initial ClientHello and Server EncryptedExtensions. After negotiating FEC inside an encrypted 1-RTT application control channel (e.g., Hysteria 2 HTTP/3 `/auth` header `Hysteria-FEC: 1`), both peers call `conn.ActivateFEC()` to enable adaptive FEC seamlessly.
  - Encrypted 1-RTT frames: `0xfe01` (`FEC_SOURCE`), `0xfe02` (`FEC_REPAIR`, 8-byte compact metadata + dynamic payload length), and `0xfe03` (`FEC_RECOVERED`, up to 96 recovered source sequence numbers per frame).
  - Per-connection 32-byte coding secret exported via TLS 1.3 `ExportKeyingMaterial("EXPORTER-braid-quic-v1", nil, 32)` across both stdlib `crypto/tls` and uTLS (`ChromeParrot`).
- **Formula-Driven Sliding-Window Codec (`internal/fec`)**:
  - Combines sparse XOR (`crypto/subtle.XORBytes`) and SIMD-accelerated GF(2^8) (ARM64 NEON / AMD64 SSSE3+AVX2 nibble-table assembly with portable fallback) repair symbols across both long windows (for throughput and burst recovery) and short windows (for millisecond-level interactive latency), scheduled smoothly with fractional accumulators.
  - All parameters (redundancy ratio, window width, XOR/GF degrees, short-window share, tail-flush count, and burst-end debounce) are evaluated from continuous closed-form equations with zero hardcoded loss buckets.
  - Hardened decoder: fixed-capacity 256-column overflow-safe Gaussian elimination, RFC 1982 wrap-safe 32-bit sequence numbers, constant memory (about `2 MB` of live heap per encoder + decoder pair at a full-MTU 1200-byte payload, allocated lazily only once FEC is activated), and `maxWinLen`-guarded eviction.
- **Tight Coupling with Loss Recovery & BBRv3**:
  - Incoming `0xfe03` (`FEC_RECOVERED`) frames call `sentPacketHandler.MarkFECRecovered(pn)` to release `bytesInFlight`, acknowledge contained stream frames (canceling spurious retransmissions), and prevent false congestion events.
  - The built-in congestion controller (`internal/congestion/bbrv2_sender.go`, preserving `BBRv2Sender` / `EnableBBRv2` names for API compatibility with `BBRv3Sender` alias) is aligned to **IETF BBRv3** (`Drain 0.35`, `ProbeBW_DOWN 0.90`, 15% `inflight_hi` headroom, exponential `1,2,4,8...` MSS `ProbeBW_UP` probing with `2.25x` cwnd gain, randomized `ProbeCruise`, L4S `ecnAlpha` proportional backoff, and lower-bound reset on `ProbeRTT` exit), paired with a smooth logistic queuing-delay confidence weight (`w_rand`, with 2-RTT peak hold) to distinguish random link loss from bottleneck FIFO congestion.
  - Burst-tail protection: flushes tight GF(2^8) tail repairs immediately on `STREAM FIN`, and after an RTT-adaptive silence debounce (`2–10 ms`) for non-FIN bursts (WebSocket, RPC, 60fps video) with 0% extra overhead during continuous bulk downloads.

---

## Quick Start

### 1. Standard QUIC Handshake Negotiation (`0xff0f`)

```go
cfg := &quic.Config{
	EnableBBRv2: true, // Enable Braid-QUIC BBRv2 congestion control
	EnableFEC:   true, // Negotiate encrypted 1-RTT adaptive FEC (0xff0f; redundancy is always auto-adaptive)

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
	EnableBBRv2:           true,
}

// Server (never exposes 0xff0f to active probers)
srvCfg := &quic.Config{
	EnableFEC:             true,
	OmitFECTransportParam: true,
	EnableBBRv2:           true,
}

// Once the encrypted 1-RTT control channel confirms mutual FEC support:
if err := conn.ActivateFEC(); err != nil {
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

## Verified Benchmarks (Always-Adaptive FEC + BBRv3, `250 Mbps / 200 ms RTT`, Application Goodput)

| Test Scenario | Baseline (BBRv3, No FEC) | **Braid-QUIC (Always-Adaptive)** | Notes |
| :--- | :---: | :---: | :--- |
| **6s Sustained Bulk (0% / 1% / 10% / 20% / 40% / 60% loss)** | ~1.9 Mbps @ 20% | **96.7% / 94.5% / 89.8% / 88.7% / 85.2% / 71.1% Shannon** | Goodput 241.9 / 233.8 / 202.0 / 177.3 / **127.8** / 71.1 Mbps; wire ratio 0.96×–2.82× |
| **50 ms Tail-Drop FIFO Bottleneck (0% random loss)** | 169.3–223.6 Mbps | **238.8–240.9 Mbps (95.5%–96.3% link util)** | Wire ratio **1.03×–1.04×** (no congestion amplification) |
| **1,000 Interactive Messages P99 (1% / 10% / 20% / 40% / Heavy Burst)** | 312 / 564 / 986 / 1,858 / 637 ms | **336 / 360 / 328 / 432 / 204 ms** | 100 ms 1-way floor; P50 100.2–108.3 ms; 92.5%–100.0% zero-retx |
| **60fps 4 KB Video Frames P99 (20% / 40% / heavy burst)** | 933 / 2,275 / 631 ms | **151.8 / 219.3 / 175.3 ms** | 99.7%–100.0% zero-retx (up to 10.4×–17.4× lower P99) |
| **Latency Under Saturating Bulk (0%+50ms FIFO / 20% loss)** | 0.6M bulk, P99 1,165 ms @ 20% | **0% FIFO: 205.9M bulk + P99 147.4 ms; 20%: 151.4M bulk** | Zero bufferbloat under full load |
| **Simulated 3-Stage Web Waterfall P99 (QUIC multi-stream, 10% / 20% / GE4, N=100)** | 1,749 / 1,758 / 1,521 ms | **637.1 / 878.9 / 651.9 ms** | 600 ms 3-RTT floor (P50 steady at **619.3–619.5 ms**) |
| **SIMD Codec Throughput & 2M-Packet Endurance (ARM64 NEON)** | - | **1-Core Enc 22.6 / Dec 24.6 Gbps; 8-Core E2E 56.3 Gbps (10% loss)** | 2M pkts 100.000% recovery, 0 byte errors; **2.05 MB** live heap at 1200B payload |

---

## Running the Test Suites

```bash
# 1. Core codec, wire frames, qlog, TLS/uTLS exporter, BBRv3, and ACK-gap loss recovery tests (with race detector)
go test -race -count=1 ./internal/fec/... ./internal/wire/... ./internal/congestion/... ./internal/ackhandler/... ./internal/handshake/... ./qlog/...

# 2. End-to-end encrypted QUIC, dynamic length, datagram headroom, ChromeParrot+ActivateFEC, and stream speedup tests
go test -v -race -count=1 -run "TestFEC|TestPackFEC|TestConfig" .

# 3. Full 250M/200ms sustained, P99 latency, web waterfall, shared-bottleneck fairness, and wireless burst suites (run without -race for accurate timing)
go test -v -count=1 -timeout 25m -run "TestBraid_E|TestStressVar_|TestBurst_|TestP99_|TestLFN|TestStressMatrix" .

# 4. ChromeParrot and Datagram integration tests
go test -count=1 ./integrationtests/self -run "TestChromeParrot|TestDatagram"

# 5. GF(2^8) SIMD vs purego benchmarks
go test -bench=BenchmarkGF256 -benchmem ./internal/fec/...
go test -tags=purego -bench=BenchmarkGF256 -benchmem ./internal/fec/...
```

---

## Code Layout

- `docs/index.html` / `docs/en.html` — Bilingual standalone interactive technical whitepaper (GitHub Pages ready)
- `internal/fec/gf256.go`, `gf256_arm64.s`, `gf256_amd64.s` — GF(2^8) tables and NEON / SSSE3+AVX2 SIMD multiply-accumulate & XOR kernels
- `internal/fec/engine.go` — Braid-QUIC sliding-window encoder/decoder and analytical parameter formulas (`ConfigForLoss` driven directly by effective loss)
- `internal/fec/braid_codec_stress_test.go`, `braid_codec_variants_test.go` — Codec endurance, channel-loss variant, and throughput torture tests
- `internal/handshake/tls_conn_utls.go`, `crypto_setup.go` — Unified `ExportKeyingMaterial` across stdlib `crypto/tls` and uTLS (`ChromeParrot`)
- `internal/wire/fec_frame.go`, `frame_type.go`, `frame_parser.go`, `transport_parameters.go` — 1-RTT encrypted FEC wire frames, atomic parser toggle, and `0xff0f` negotiation
- `internal/congestion/bbrv2_sender.go`, `bbrv2_sender_test.go` — IETF BBRv3-aligned FEC-aware congestion controller (`BBRv2Sender` compat name + `BBRv3Sender` alias)
- `internal/ackhandler/sent_packet_handler.go`, `wire_loss.go`, `wire_loss_test.go`, `sent_packet_history.go` — `MarkFECRecovered`, ACK-gap physical wire-loss estimator, active-window EWMA blending, and effective sample size `N_eff`
- `fec_controller.go`, `packet_packer.go`, `connection.go`, `config.go`, `interface.go` — QUIC connection integration, `ActivateFEC()`, `UseBBRv2`, one-sided `1.0σ` UCB sizing, and stats
- `fec_chrome_parrot_test.go`, `fec_e2e_test.go`, `fec_packer_test.go`, `fec_controller_test.go` — E2E and `ChromeParrot` integration tests
- `braid_e2e_stress_test.go`, `braid_stress_variants_test.go`, `fec_burst_browsing_test.go`, `fec_p99_latency_stress_test.go`, `fec_lfn_250m_200ms_test.go`, `fec_comprehensive_stress_test.go` — Full-scenario E2E stress test suites (skipped under `-short`)

---

## Upstream & License

Braid-QUIC is built on top of [`apernet/quic-go`](https://github.com/HyNetworks/quic-go) (original README preserved in [UPSTREAM_README.md](UPSTREAM_README.md)) and [`quic-go`](https://github.com/quic-go/quic-go), following the MIT license in [LICENSE](LICENSE).
