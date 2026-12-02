# Braid-QUIC (Hysteria 2 / `apernet/quic-go` Edition)

**中文** | [English](README_EN.md)

**Braid-QUIC** 是一个基于 [`apernet/quic-go`](UPSTREAM_README.md)（`v0.65.0-mod-rename`，Hysteria 2 定制分支）的开源分支，在完整保留 Hysteria 2 全部反审查与扩展能力（`ChromeParrot` / uTLS、`OmitMaxDatagramFrameSize`、`StreamDispatcher`、外部拥塞控制接口、`DisablePathManager` 等）的基础上，将**全自适应滑动窗口前向纠错（FEC）**、**QUIC 丢包重传**与对齐 **IETF BBRv3** 的拥塞控制原生集成在 QUIC 加密传输层内部。

所有 FEC 源包序号、修复载荷与恢复通知都严格放在 QUIC 1-RTT AEAD 加密帧内。在网线上呈现标准 RFC 9000 短包头、按真实包长动态决定修复包大小（不做固定 MTU 补零填充）、用 TLS 1.3 密钥派生编码系数，并统一经由 QUIC 原生 Pacer 平滑发包。

---

## 技术白皮书与交互式说明网页

完整技术白皮书已部署上线，并作为零外部依赖的静态网页内置在仓库中，包含 **9 个连续解析公式的逐步推导与手算示例**、**实时参数计算器**、**冗余流量全账本**、**6 种网络丢包模型说明**以及全部实测图表：

- **在线阅读（中文默认）**：<https://newfec.github.io/quic-go/>
- **Online Whitepaper (English)**：<https://newfec.github.io/quic-go/en.html>
- **本地离线查看**：直接在浏览器中打开 [`docs/index.html`](docs/index.html) 或 [`docs/en.html`](docs/en.html)（完全离线可用，可直接打印为 PDF）。

---

## 核心特性

- **原生 1-RTT 加密扩展协议 & 零指纹握手模式**：
  - **标准协商模式**：通过传输参数 `0xff0f`（`enable_fec`）在 TLS 1.3 握手期间自动协商，对普通 QUIC 节点完全向后兼容。
  - **隐蔽 / Hysteria 2 零指纹模式**：当启用 `ChromeParrot` 或 `Config.OmitFECTransportParam` 时，握手期间（包括客户端 Initial ClientHello 与服务端 EncryptedExtensions）**完全不发送 `0xff0f`**；待应用层 1-RTT 控制信道（如 Hysteria 2 HTTP/3 `/auth` 的 `Hysteria-FEC: 1`）完成协商后，双方调用 `conn.ActivateFEC()` 即可在 1-RTT 内无缝激活自适应 FEC。
  - 新增 3 种 1-RTT 加密扩展帧：`0xfe01`（源包序号 `FEC_SOURCE`）、`0xfe02`（8 字节紧凑头 + 动态长度载荷的修复包 `FEC_REPAIR`）、`0xfe03`（单帧最多捎带 96 个已恢复序号的通知帧 `FEC_RECOVERED`）。
  - 同时兼容标准库 `crypto/tls` 与 uTLS（`ChromeParrot`）的 TLS 1.3 `ExportKeyingMaterial("EXPORTER-braid-quic-v1", nil, 32)`，为每条连接派生字节级一致的独立编码密钥。
- **全解析公式驱动的滑动窗口编解码（`internal/fec`）**：
  - 滑动窗口内同时使用稀疏异或（`crypto/subtle.XORBytes`）与 GF(2^8) 向量编码（ARM64 NEON / AMD64 SSSE3+AVX2 查表乘加汇编 + 纯 Go 回退），并用小数累加器平滑交替发送**长窗口修复包**（保吞吐与抗突发）和**短窗口修复包**（压低交互延迟）。
  - 所有运行参数（冗余率、窗宽、XOR/GF 采样度数、短窗占比、尾部补发个数、突发静默等待时间）全部由闭式数学公式连续求值，不写死分段档位。
  - 解码器加固：固定 256 列溢出安全的高斯消元行（零截断）、RFC 1982 32 位序号回绕安全、恒定内存（满 MTU 1200 字节载荷下，一对编码器 + 解码器常驻堆约 `2 MB`，仅在确认激活 FEC 后分配）及按历史最大窗宽保护的内存清理。
- **与丢包恢复、BBRv3 拥塞控制打通**：
  - 收到 `0xfe03` 恢复通知后调用 `sentPacketHandler.MarkFECRecovered(pn)` 立即释放 `bytesInFlight`、确认对应流帧以取消虚假重传，避免触发误判拥塞。
  - 内置拥塞控制器（`internal/congestion/bbrv2_sender.go`，对外保留 `BBRv2Sender` / `EnableBBRv2` 兼容命名并提供 `BBRv3Sender` 别名）已对齐 **IETF BBRv3**（`Drain 0.35`、`ProbeBW_DOWN 0.90`、15% `inflight_hi` headroom、`ProbeBW_UP` 指数斜率 `1,2,4,8...` MSS 探测与 `2.25×` cwnd gain、随机化 `ProbeCruise`、L4S `ecnAlpha` 比例退避与 `ProbeRTT` 退出重置下界），并结合平滑 Logistic 排队延迟权重 `w_rand`（带 2-RTT 峰值保持）区分随机丢包和路由器有限队列拥塞，防止堵车时误加冗余。
  - 正常上网短突发保护：流带 `STREAM FIN` 时零等待补发尾部修复包；不带 `FIN` 的长连接突发（WebSocket、RPC、60fps 视频帧）在静默 `2–10 ms`（随 RTT 自适应）后单次补发紧凑尾包，持续大文件下载期间零额外开销。

---

## 快速上手

### 1. 标准 QUIC 握手协商模式（`0xff0f`）

```go
cfg := &quic.Config{
	EnableBBRv2: true, // 启用 BBRv2 拥塞控制
	EnableFEC:   true, // 握手协商 1-RTT 加密自适应 FEC (0xff0f，冗余率始终自动追踪真实随机丢包率)

	// 高带宽高延迟链路（如 250 Mbps / 200 ms RTT，BDP = 6.25 MB）建议放大收发窗口：
	InitialStreamReceiveWindow:     32 << 20,
	MaxStreamReceiveWindow:         64 << 20,
	InitialConnectionReceiveWindow: 48 << 20,
	MaxConnectionReceiveWindow:     96 << 20,
}
```

### 2. 零指纹 / `ChromeParrot` + 握手后 1-RTT 激活模式（Hysteria 2）

```go
// 客户端（ChromeParrot 默认省略 0xff0f）
cliCfg := &quic.Config{
	ChromeParrot:          true,
	EnableFEC:             true,
	OmitFECTransportParam: true,
	EnableBBRv2:           true,
}

// 服务端（不向主动探测者暴露 0xff0f）
srvCfg := &quic.Config{
	EnableFEC:             true,
	OmitFECTransportParam: true,
	EnableBBRv2:           true,
}

// 在应用层 1-RTT 鉴权协商确认双方均启用 FEC 后调用：
if err := conn.ActivateFEC(); err != nil {
	// 处理激活错误
}
```

也可以在未开启 FEC 时单独切换到内置 BBRv2：
```go
conn.UseBBRv2(false)
```

可通过 `conn.ConnectionStats()` 实时查看运行统计：
- `FECRepairsSent`（已发修复包数）
- `FECRepairsReceived`（已收修复包数）
- `FECRecoveredPackets`（FEC 恢复的丢失源包数）
- `FECRetransmissionsSaved`（成功拦截的虚假重传数）

---

## 核心实测数据（全自适应 FEC + BBRv3，`250 Mbps / 200 ms RTT`，应用层 Goodput）

| 测试场景 | 无 FEC 对照（仅 BBRv3） | **Braid-QUIC（全自适应）** | 备注 |
| :--- | :---: | :---: | :--- |
| **6 秒持续大流（0% / 1% / 10% / 20% / 40% / 60% 随机丢包）** | 20% 丢包仅 ~1.9 Mbps | **96.7% / 94.5% / 89.8% / 88.7% / 85.2% / 71.1% 香农极限** | 稳态 Goodput 241.9 / 233.8 / 202.0 / 177.3 / **127.8** / 71.1 Mbps；线缆倍率 0.96×–2.82× |
| **50 ms 有限尾丢弃路由器队列（0% 随机丢包）** | 169.3–223.6 Mbps | **238.8–240.9 Mbps（95.5%–96.3% 带宽利用率）** | 线缆倍率 **1.03×–1.04×**，精准识别堵车不加冗余 |
| **1,000 条交互消息 P99 延迟（1% / 10% / 20% / 40% / 视频重突发）** | 312 / 564 / 986 / 1,858 / 637 ms | **336 / 360 / 328 / 432 / 204 ms** | 单程 100 ms；P50 100.2–108.3 ms；92.5%–100.0% 免重传 |
| **60fps 4 KB 实时视频帧 P99（20% / 40% / 视频重突发）** | 933 / 2,275 / 631 ms | **151.8 / 219.3 / 175.3 ms** | 99.7%–100.0% 免重传（最高提速 10.4×–17.4×） |
| **饱和大流下交互延迟（0%+50ms FIFO / 20% 丢包）** | 20% 大流 0.6M，P99 1,165 ms | **0% FIFO 大流 205.9M + P99 147.4 ms；20% 大流 151.4M** | 满载不触发缓冲区膨胀 |
| **模拟 3 阶段强依赖网页瀑布流 P99（QUIC 多流，10% / 20% / GE4，N=100）** | 1,749 / 1,758 / 1,521 ms | **637.1 / 878.9 / 651.9 ms** | 3-RTT 下限 600 ms（P50 稳在 **619.3–619.5 ms**） |
| **编解码算力与 200 万包耐力（ARM64 NEON SIMD）** | - | **单核编 22.6 / 解 24.6 Gbps；8 核聚合 56.3 Gbps（10% 丢包）** | 200 万包 100.000% 恢复、0 损坏；1200B 载荷常驻堆 **2.05 MB** |

---

## 运行测试套件

```bash
# 1. 核心编解码、线缆帧、qlog、握手导出、BBRv3 与 ACK-Gap 物理丢包率单元测试（含竞态检测）
go test -race -count=1 ./internal/fec/... ./internal/wire/... ./internal/congestion/... ./internal/ackhandler/... ./internal/handshake/... ./qlog/...

# 2. 端到端加密 QUIC、动态包长、Datagram 预算、ChromeParrot+ActivateFEC 与流加速验证
go test -v -race -count=1 -run "TestFEC|TestPackFEC|TestConfig" .

# 3. 完整 250M/200ms 稳态、P99 延迟、网页瀑布流、共享瓶颈公平性与无线突发全场景压测（耗时较长，建议不加 -race）
go test -v -count=1 -timeout 25m -run "TestBraid_E|TestStressVar_|TestBurst_|TestP99_|TestLFN|TestStressMatrix" .

# 4. ChromeParrot 与 Datagram 集成测试
go test -count=1 ./integrationtests/self -run "TestChromeParrot|TestDatagram"

# 5. GF(2^8) SIMD vs purego 基准测试
go test -bench=BenchmarkGF256 -benchmem ./internal/fec/...
go test -tags=purego -bench=BenchmarkGF256 -benchmem ./internal/fec/...
```

---

## 代码目录索引

- `docs/index.html` / `docs/en.html` — 中英双语交互式技术白皮书网页（支持 GitHub Pages）
- `internal/fec/gf256.go`, `gf256_arm64.s`, `gf256_amd64.s` — GF(2^8) 查表与 NEON / SSSE3+AVX2 向量乘加、XOR 核心
- `internal/fec/engine.go` — Braid-QUIC 滑动窗口编解码器与全部解析公式（`ConfigForLoss` 直接由有效丢包率驱动）
- `internal/fec/braid_codec_stress_test.go`, `braid_codec_variants_test.go` — 编解码极限耐力、随机丢包模型与多核算力压测
- `internal/handshake/tls_conn_utls.go`, `crypto_setup.go` — `crypto/tls` 与 uTLS（`ChromeParrot`）统一的 `ExportKeyingMaterial`
- `internal/wire/fec_frame.go`, `frame_type.go`, `frame_parser.go`, `transport_parameters.go` — 1-RTT 加密 FEC 帧、原子解析开关与 `0xff0f` 协商
- `internal/congestion/bbrv2_sender.go`, `bbrv2_sender_test.go` — 对齐 IETF BBRv3 的 FEC 感知拥塞控制（保留 `BBRv2Sender` 兼容名 + `BBRv3Sender` 别名）
- `internal/ackhandler/sent_packet_handler.go`, `wire_loss.go`, `wire_loss_test.go`, `sent_packet_history.go` — `MarkFECRecovered`、ACK-Gap 实时物理丢包估测、活跃窗口 EWMA 融合与等效样本量 `N_eff`
- `fec_controller.go`, `packet_packer.go`, `connection.go`, `config.go`, `interface.go` — QUIC 连接集成、`ActivateFEC()`、`UseBBRv2`、单侧 `1.0σ` UCB 置信上界与统计指标
- `fec_chrome_parrot_test.go`, `fec_e2e_test.go`, `fec_packer_test.go`, `fec_controller_test.go` — 端到端与 `ChromeParrot` 集成测试
- `braid_e2e_stress_test.go`, `braid_stress_variants_test.go`, `fec_burst_browsing_test.go`, `fec_p99_latency_stress_test.go`, `fec_lfn_250m_200ms_test.go`, `fec_comprehensive_stress_test.go` — 6 套全场景端到端压测套件（`-short` 自动跳过）

---

## 上游项目与开源协议

本仓库基于 [`apernet/quic-go`](https://github.com/HyNetworks/quic-go)（原上游 README 保留在 [UPSTREAM_README.md](UPSTREAM_README.md)）及 [`quic-go`](https://github.com/quic-go/quic-go) 构建，遵循 [LICENSE](LICENSE) 中的 MIT 协议。
