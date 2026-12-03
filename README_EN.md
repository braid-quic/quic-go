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
  - **Standard negotiation**: transport parameter `0xff0f` (`enable_fec`) negotiates support during the TLS 1.3 handshake (backward-compatible with standard QUIC peers; note that Initial packets use DCID-derived keys readable to passive observers, so stealth deployments should use the zero-fingerprint mode below).
  - **Stealth / Hysteria 2 zero-fingerprint mode**: when `ChromeParrot` or `Config.OmitFECTransportParam` is set, `0xff0f` is completely omitted from both Initial ClientHello and Server EncryptedExtensions. After negotiating FEC inside an encrypted 1-RTT application control channel (e.g., Hysteria 2 HTTP/3 `/auth` header `Hysteria-FEC: 1`), both peers call `conn.ActivateFEC()` to enable adaptive FEC seamlessly.
  - Encrypted 1-RTT frames: `0xfe01` (`FEC_SOURCE`, 4B varint type + 1–4B seq = 5–8 bytes), `0xfe02` (`FEC_REPAIR`, 8B compact metadata / 13–14B total frame header + dynamic payload length), and `0xfe03` (`FEC_RECOVERED`, up to 96 recovered source sequence numbers per frame).
  - Per-connection 32-byte coding seed exported via TLS 1.3 `ExportKeyingMaterial("EXPORTER-braid-quic-v1", nil, 32)` across both stdlib `crypto/tls` and uTLS (`ChromeParrot`) to decorrelate sampling graphs across connections.
- **Continuous Parametric Sliding-Window Codec (`internal/fec`)**:
  - Combines sparse XOR (`crypto/subtle.XORBytes`) and SIMD-accelerated GF(2^8) (ARM64 NEON / AMD64 SSSE3+AVX2 nibble-table assembly with portable fallback) repair symbols across both long windows (for throughput and burst recovery) and short windows (for millisecond-level interactive latency), scheduled smoothly with fractional accumulators.
  - All parameters (redundancy ratio, RTT-time-capped window width `min(W(ε), 0.65·minRTT/Δt_pkt)`, XOR/GF degrees, short-window share, tail-flush count, and two-stage smooth burst-end debounce) are evaluated from smooth continuous empirical curves with zero step-function buckets.
  - Hardened decoder: fixed-capacity 256-column overflow-safe Gaussian elimination, RFC 1982 wrap-safe 32-bit sequence numbers, constant memory (about `2 MB` of live heap per encoder + decoder pair at a full-MTU 1200-byte payload, allocated lazily only once FEC is activated), and `maxWinLen`-guarded eviction.
- **Tight Coupling with Loss Recovery & BBRv3**:
  - **Instant Retransmission Cancellation + Adaptive FEC Grace + Dormant Fast Retransmit**: Incoming `0xfe03` (`FEC_RECOVERED`) frames call `sentPacketHandler.MarkFECRecovered(pn)` to free `bytesInFlight`, acknowledge contained stream frames immediately, and measure real receiver decode wait `decWait`. While FEC is active, loss detection adapts its time grace from `mean + 3·dev` (`[max(15ms, RTT/8), RTT/2]`) instead of fixed `1.375× RTT`; once auto-FEC drops to its 0%-loss floor (`c <= 3.5%`), Dormant-FEC Fast Retransmit restores RFC 9002's 3-packet fast retransmit.
  - **Built-in IETF BBRv3 + Below-Capacity `Drain/Down` Sampling + Physics-Invariant Policer Detection**: Full IETF BBRv3 (`internal/congestion/bbrv3_sender.go`: `Drain 0.35`, `ProbeBW_DOWN 0.90`, 15% `inflight_hi` headroom, exponential `ProbeBW_UP`, randomized `ProbeCruise`, L4S `ecnAlpha`, lower-bound reset on `ProbeRTT`), enhanced with four safeguards: (1) raw-bandwidth Startup plateau detection & queue brake, (2) mid-round `ProbeBW_UP` stop-loss on `smoothedRTT`, (3) phase-tagged below-capacity `Drain/Down` packet-range sampling (`downLossCap`, decoupled from probe-gain state and covering the `q/qScale` inflection knee) that breaks the steady-state neutral fixed point across shallow FIFOs (`0.97×–1.08×` steady wire across `5–18ms × 60–300ms`, `0.99×` on 10 ms FIFO) and CoDel 5 ms AQM (`Jain = 0.985`), and (4) 4-signature zero-queue policer detection (`1.10x` gentle probing) that lifts back to `1.25x` only when full-round conserved delivery, probe survival efficiency, zero excess loss, and low queue all hold simultaneously.
  - **Single-Source Random-Loss Baseline & Burst Sensing**:
    - `BBRv3Sender` is the single source of truth for `randLossEst` shared directly with `fecController` (eliminating drift between FEC and CC): downward moves track unconditionally (`τ↓ = 0.35·RTT`), while upward moves are bounded by both `w_rand²` and `downLossCap` (`τ↑ = 0.50·RTT`, frozen during policer hold / probing).
    - Paired with zero-allocation **excess burst variance `burstExcess()`** (window-to-window swing above binomial variance + back-to-back drop clustering `p_adj`) and a `0.5σ` UCB margin (`N_eff` clamped to `[12, 256]`): strictly 0 extra overhead on lossless and stationary BEC links while proactively cushioning Gilbert-Elliott bursts.
  - **Deficit Burst-Tail Flush + Sparse Time-Triggered Repair**: Flushes net-deficit GF(2^8) tail repairs on `STREAM FIN` (smallest count whose exact binomial failure probability is ≤ 0.5%, minus proactive repairs already sent), smoothly attenuates non-FIN periodic bursts (`T_debounce` + `T_ramp`) to eliminate the VoIP rate cliff, and adds an oldest-uncovered deadline (`clamp(0.18·minRTT, 10ms, 40ms)`) for sparse active streams—beating no-FEC across all quantiles at 1% loss with 0% bulk overhead.

---

## Quick Start

### 1. Standard QUIC Handshake Negotiation (`0xff0f`)

```go
cfg := &quic.Config{
	EnableBBRv3: true, // Enable Braid-QUIC BBRv3 congestion control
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
	EnableBBRv3:           true,
}

// Server (never exposes 0xff0f to active probers)
srvCfg := &quic.Config{
	EnableFEC:             true,
	OmitFECTransportParam: true,
	EnableBBRv3:           true,
}

// Once the encrypted 1-RTT control channel confirms mutual FEC support:
if err := conn.ActivateFEC(); err != nil {
	// handle error
}
```

You can also select built-in BBRv3 without FEC:
```go
conn.UseBBRv3(false)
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
| **6s Sustained Bulk (0% / 1% / 10% / 20% / 40% / 60% loss)** | Lossless 235.9M; 20% loss 1.0–2.1M; 60% stalls | **80.0% / 85.4% / 76.5% / 74.3% / 75.5% / 69.8% Shannon** | Goodput `200.1 / 211.3 / 172.1 / 148.7 / 113.2 / 69.8 Mbps` (60% Shannon ceiling is `100.0M`; 0% leaves 15% headroom) |
| **3-Way Gain Attribution (10% / 20% / 40% vs. Comp No-FEC)** | Comp BBRv3 (No FEC): `187.4 / 135.3 / 81.6M` | **Braid: `172.6 / 147.4 / 109.8M`; 60fps P99 `3.1× / 6.5× / 14.3×` lower** | At 20%–40% loss FEC leads bulk `+8.9%` / `+34.6%` & cuts 60fps P99 to `239.9 / 151.8 / 143.6 ms` |
| **Router FIFO, 10 ms Shallow FIFO & CoDel 5 ms AQM (0% loss)** | 50 ms FIFO No-FEC `159.9–194.6M` | **50 ms FIFO `203.3M (1.06×)` · 10 ms `246.3M` (Steady `0.99×`) · CoDel 2-Flow `Jain 0.985`** | 50 ms vs Plain BBRv3 `Jain 0.994`; `Drain` sampling breaks steady fixed point (see §9 for 10ms Startup) |
| **1,000 Interactive Messages P99 (1% / 10% / 20% / 40% / GE4)** | `327.1 / 767.5 / 818.1 / 1,753.8 / 689.4 ms` | **`338.3 / 368.2 / 380.2 / 672.3 / 224.3 ms`** | 1% P95 cut `286.4 → 176.5 ms` (1KB single-pkt P99 `362.3 → 109.4 ms`); 40% P99 cut `1,753.8 → 672.3 ms`; 0% P99 `100.7 ms` |
| **60fps 4 KB Video P99 (20% / 40% / GE4) & VoIP Smoothness** | `984.2 / 1,993.8 / 766.9 ms` | **`361.0 / 392.8 / 332.6 ms`** (Control: `151.8 / 143.6 ms`) | `94.0%–97.0%` zero-retx; VoIP `7.5→8.5→150ms` ratio `1.95×→2.47×→5.93×` (zero cliff) |
| **3-Stage Web Waterfall & HTTP/3 Mixed Traffic P99 (10% / 20% / GE4)** | Waterfall `1,500 / 1,929 / 1,415 ms`; HTTP/3 `10,127 / 5,258 ms` | **Waterfall P99 `940 / 1,024 / 654 ms` (P95 `622–623 ms`); HTTP/3 `461 / 703 ms`** | **`1.60×–2.16×`** faster waterfall P99 (N=100); **`7.5×–22.0×`** faster HTTP/3 P99 |
| **SIMD Codec Throughput & 2M-Packet Endurance (ARM64 NEON)** | - | **1-Core Enc 22.8–119.4 / Dec 27.2–121.3 Gbps; NEON GFMul 436G / GFMac 360G / XOR 543 Gbps** | `0 allocs/op`; 2M pkts 100.000% recovery, 0 byte errors; **1.55–2.05 MB** heap |

### S1–S12 Protocol State-Machine, Control-Loop, Fairness, HTTP/3 & Adversarial Security Matrix

| Suite | Stress Dimension & Conditions | Verified Result (`EnableBBRv3 + EnableFEC`) |
| :--- | :--- | :--- |
| **S1** | 40s Multi-`ProbeRTT` + Permanent Route Base-RTT Step-Up (`50ms/1% → 220ms/20%`) | Windowed `MinRTT` tracks `50ms → 220ms`, redundancy `c: 0.04 → 0.35–0.39`, steady **61.7–80.5 Mbps (64.3%–83.8% Shannon)** |
| **S2** | Late-Comer Joining Saturated `120M / 60ms` Tail-Drop FIFO (`0%` wireless loss) | Fair convergence **Jain = 0.913–0.993** (`Agg = 98.0–103.9M`), dormant floor `c = 0.030`, wire ratio `1.06×` |
| **S3** | RFC 8289 CoDel AQM + Real `ECN-CE` Marking + `15%` Wireless Loss (`150M / 100ms`) | Plain BBRv3 `1.3–1.5 Mbps` → **Braid-Auto 89.2–94.4 Mbps (`59×–72.6×` speedup)**, mean `sRTT = 102–107 ms` |
| **S3b** | `5–18ms` Shallow FIFO × `60–300ms` RTT Sweep (incl. `+5%` loss) + `70M → 200M` Dynamic Policer Lift | 6-point sweep **`0.97×–1.14×` steady wire (`90.8%–93.0%` Shannon)**; dynamic rate lift **`32.6 → 172.0 Mbps`** |
| **S4** | `skipInitial=0` `30%` Bi-Dir Handshake Loss + `0-RTT` Accept / Reject / `EnableFEC` Ticket Guard | `20/20` handshakes pass; `0-RTT` resumption & `Err0RTTRejected → NextConnection()` fallback pass cleanly |
| **S5** | Active DPLPMTUD Probing + Mid-Stream Path MTU Shrinkage (`1450B → 1250B`) | Max payload adapts `1158B → 1389B → 1205B` with `24B` FEC headroom; bi-dir SHA-256 verified |
| **S6** | Frequent TLS 1.3 `KeyUpdate` (every 45 pkts) + 4 Passive NAT Rebindings (`20%/15%` loss) | 6 MB bi-dir SHA-256 pass (1,235 FEC recoveries); fixed upstream `sentPacketHandler` path-probe + `lossTime` busy-spin |
| **S7** | Tight `32KB/64KB` Flow-Control Backpressure + `RESET_STREAM_AT` (`25%` bi-dir loss) | `6/6` full streams + `6/6` reliable-prefix resets delivered accurately with zero deadlocks |
| **S8** | HTTP/3 AI SSE Streaming (`20%` loss), 72-Req QPACK + `25%` Cancel Storm, RFC 9297 H3 Datagrams | SSE Token **P99 cut `725.7 ms → 125.0 ms` (`5.81×` faster)**; `54/54` QPACK pass; `240/240` H3 Datagram echo with **0 duplicates** |
| **S9** | 500-Connection Multi-Tenant Churn (`250` FEC + `250` Plain @ `10%` loss) Leak Audit | `500/500` completed; post-close **`GoroutineDelta = +0 (2 → 2)`**, zero leaked timers |
| **S10** | 16-Flow Competition (`12ms` Shallow & `80ms` Deep FIFO + `10%` loss) & `20ms vs 160ms` 8:1 Cross-RTT | 16-flow Shallow **Jain = 0.944–0.952**, Deep **Jain = 0.935–0.948**; 8:1 Cross-RTT **Jain = 0.690–0.989** |
| **S11** | Optimistic `FEC_RECOVERED` Spoofing Defense + 11 Forbidden/Malformed Inner Vectors + `32,768` Ring Wrap | Uncovered seqs & inner `ACK`/`CONNECTION_CLOSE`/`PATH_CHALLENGE`/nested FEC 100% rejected with `PROTOCOL_VIOLATION`, 0 panics |
| **S12** | `container/heap` Min-Heap Event-Wheel Simulator + Real Kernel `*net.UDPConn` OOB ECN/DF/DPLPMTUD | Zero per-packet timer storms; real kernel OOB socket **367.4 Mbps**, `FECController` hot path `335.7 ns/op (0 allocs)` |

---

## Running the Test Suites

```bash
# 1. Core codec, wire frames, qlog, TLS/uTLS exporter, BBRv3, and ACK-gap loss recovery tests (with race detector)
go test -race -count=1 ./internal/fec/... ./internal/wire/... ./internal/congestion/... ./internal/ackhandler/... ./internal/handshake/... ./qlog/...

# 2. End-to-end encrypted QUIC, dynamic length, datagram headroom, ChromeParrot+ActivateFEC, and stream speedup tests
go test -v -race -count=1 -run "TestFEC|TestPackFEC|TestConfig" .

# 3. Full 250M/200ms sustained, P99 latency, web waterfall, shared-bottleneck fairness, and wireless burst suites (run without -race for accurate timing)
go test -v -count=1 -timeout 25m -run "TestBraid_E|TestStressVar_|TestBurst_|TestP99_|TestLFN|TestStressMatrix" .

# 4. S1-S12 control-loop, state-machine, N-flow fairness, HTTP/3, and adversarial security suites (-race supported)
go test -v -race -count=1 -run "TestS1_|TestS2_|TestS3_|TestS3b_|TestS4_|TestS5_|TestS6_|TestS7_|TestS11_|TestS12_" .
go test -v -race -count=1 -run "TestS8_" ./http3
go test -v -count=1 -run "TestS9_|TestS10_" .

# 5. ChromeParrot and Datagram integration tests
go test -count=1 ./integrationtests/self -run "TestChromeParrot|TestDatagram"

# 6. GF(2^8) SIMD vs purego benchmarks
go test -bench=. -benchmem ./internal/fec/...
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
- `internal/congestion/bbrv3_sender.go`, `bbrv3_sender_test.go` — IETF BBRv3 FEC-aware congestion controller (decoupled `randLossEst`, zero-queue policer detector with `1.10x` gentle probing, mid-round `ProbeBW_UP` stop-loss) and unit tests
- `internal/ackhandler/sent_packet_handler.go`, `wire_loss.go`, `wire_loss_test.go`, `sent_packet_history.go` — `MarkFECRecovered`, dormant-FEC fast retransmit, ACK-gap physical wire-loss estimator, active-window EWMA blending, `N_eff`, and `burstExcess` excess burst variance
- `fec_controller.go`, `packet_packer.go`, `connection.go`, `config.go`, `interface.go` — QUIC connection integration, `ActivateFEC()`, `UseBBRv3`, queue/policer-decoupled `randLossEst` + `burstExcessEst`, one-sided `0.5σ` UCB sizing, and stats
- `fec_chrome_parrot_test.go`, `fec_e2e_test.go`, `fec_packer_test.go`, `fec_controller_test.go` — E2E and `ChromeParrot` integration tests
- `braid_e2e_stress_test.go`, `braid_stress_variants_test.go`, `braid_audit_controls_test.go`, `fec_burst_browsing_test.go`, `fec_p99_latency_stress_test.go`, `fec_lfn_250m_200ms_test.go`, `fec_comprehensive_stress_test.go` — Full-scenario E2E and control-group audit suites (skipped under `-short`)
- `braid_sim_harness_test.go`, `braid_control_loop_stress_test.go`, `braid_state_machine_stress_test.go`, `braid_scale_and_fairness_stress_test.go`, `braid_adversarial_security_test.go`, `http3/braid_http3_stress_test.go`, `scripts/macos_dummynet_stress.sh` — `S1`–`S12` min-heap link simulator, control-loop, QUIC state-machine, 500-conn churn, 16-flow & cross-RTT fairness, HTTP/3, and adversarial security stress suites

---

## Upstream & License

Braid-QUIC is built on top of [`apernet/quic-go`](https://github.com/HyNetworks/quic-go) (original README preserved in [UPSTREAM_README.md](UPSTREAM_README.md)) and [`quic-go`](https://github.com/quic-go/quic-go), following the MIT license in [LICENSE](LICENSE).
