# Braid-QUIC (Hysteria 2 / `apernet/quic-go` Edition)

**中文** | [English](README_EN.md)

**Braid-QUIC** 是一个基于 [`apernet/quic-go`](UPSTREAM_README.md)（`v0.65.0-mod-rename`，Hysteria 2 定制分支）的开源分支，在完整保留 Hysteria 2 全部反审查与扩展能力（`ChromeParrot` / uTLS、`OmitMaxDatagramFrameSize`、`StreamDispatcher`、外部拥塞控制接口、`DisablePathManager` 等）的基础上，将**全自适应滑动窗口前向纠错（FEC）**、**QUIC 丢包重传**与对齐 **IETF BBRv3** 的拥塞控制原生集成在 QUIC 加密传输层内部。

所有 FEC 源包序号、修复载荷与恢复通知都严格放在 QUIC 1-RTT AEAD 加密帧内。在网线上呈现标准 RFC 9000 短包头、按真实包长动态决定修复包大小（不做固定 MTU 补零填充）、用 TLS 1.3 密钥派生编码系数，并统一经由 QUIC 原生 Pacer 平滑发包。

---

## 技术白皮书与交互式说明网页

完整技术白皮书已部署上线，并作为零外部依赖的静态网页内置在仓库中，包含 **9 个连续解析公式的逐步推导与手算示例**、**实时参数计算器**、**冗余流量全账本**、**6 种网络丢包模型说明**以及全部实测图表：

- **在线阅读（中文默认）**：<https://braid-quic.github.io/quic-go/>
- **Online Whitepaper (English)**：<https://braid-quic.github.io/quic-go/en.html>
- **本地离线查看**：直接在浏览器中打开 [`docs/index.html`](docs/index.html) 或 [`docs/en.html`](docs/en.html)（完全离线可用，可直接打印为 PDF）。

---

## 核心特性

- **原生 1-RTT 加密扩展协议 & 零指纹握手模式**：
  - **标准协商模式**：通过传输参数 `0xff0f`（`enable_fec`）在 TLS 1.3 握手期间自动协商，对普通 QUIC 节点完全向后兼容（注意：客户端 Initial 包由公开 DCID 派生密钥加密，旁路观察者可读出 `0xff0f`；隐蔽部署请启用下述零指纹模式）。
  - **隐蔽 / Hysteria 2 零指纹模式**：当启用 `ChromeParrot` 或 `Config.OmitFECTransportParam` 时，握手期间（包括客户端 Initial ClientHello 与服务端 EncryptedExtensions）**完全不发送 `0xff0f`**；待应用层 1-RTT 控制信道（如 Hysteria 2 HTTP/3 `/auth` 的 `Hysteria-FEC: 1`）完成协商后，双方调用 `conn.ActivateFEC()` 即可在 1-RTT 内无缝激活自适应 FEC。
  - 新增 3 种 1-RTT 加密扩展帧：`0xfe01`（源包序号 `FEC_SOURCE`，含 4 字节 varint 类型共 5–8 字节）、`0xfe02`（8 字节编码元数据 / 13–14 字节完整帧头 + 动态长度载荷 `FEC_REPAIR`）、`0xfe03`（单帧最多捎带 96 个已恢复序号的通知帧 `FEC_RECOVERED`）。
  - 同时兼容标准库 `crypto/tls` 与 uTLS（`ChromeParrot`）的 TLS 1.3 `ExportKeyingMaterial("EXPORTER-braid-quic-v1", nil, 32)`，为每条连接派生独立的跨连接去相关编码种子。
- **连续解析曲线驱动的滑动窗口编解码（`internal/fec`）**：
  - 滑动窗口内同时使用稀疏异或（`crypto/subtle.XORBytes`）与 GF(2^8) 向量编码（ARM64 NEON / AMD64 SSSE3+AVX2 查表乘加汇编 + 纯 Go 回退），并用小数累加器平滑交替发送**长窗口修复包**（保吞吐与抗突发）和**短窗口修复包**（压低交互延迟）。
  - 所有运行参数（冗余率、含 RTT 时间上限 `0.65·minRTT/Δt_pkt` 的窗宽、XOR/GF 采样度数、短窗占比、尾部补发个数、两阶段平滑静默等待时间）全部由连续光滑的经验解析曲线实时求值，替代离散分段档位。
  - 解码器加固：固定 256 列溢出安全的高斯消元行（零截断）、RFC 1982 32 位序号回绕安全、恒定内存（满 MTU 1200 字节载荷下，一对编码器 + 解码器常驻堆约 `2 MB`，仅在确认激活 FEC 后分配）及按历史最大窗宽保护的内存清理。
- **与丢包恢复、BBRv3 拥塞控制协同工作**：
  - **救回即取消重传 + 自适应 FEC 判丢宽限 + 无损休眠快重传**：收到 `0xfe03` 恢复通知后调用 `sentPacketHandler.MarkFECRecovered(pn)` 立即释放 `bytesInFlight`、确认流帧取消重传，并统计对端实际解码等待 `decWait`；FEC 活跃期间根据实测解码等待的 `mean + 3·dev` 动态调整时间判丢宽限（`[max(15ms, RTT/8), RTT/2]`，替代固定 `1.375× RTT`），而当自适应 FEC 降回 0% 丢包保底休眠态（`c ≤ 3.5%`）时自动恢复 RFC 9002 的 3 包快重传（Dormant-FEC Fast Retransmit）。
  - **内置 IETF BBRv3 自适应控制边界与低于容量 `Drain/Down` 采样**：完整实现 IETF BBRv3（`internal/congestion/bbrv3_sender.go`：`Drain 0.35`、`ProbeBW_DOWN 0.90`、15% `inflight_hi` headroom、指数 `ProbeBW_UP`、随机化 `ProbeCruise`、L4S `ecnAlpha`、`ProbeRTT` 退出重置下界），由链路 RTT、步调与二项统计统一导出关键控制边界：① 采样窗口下界 `max(minPacingDelay + G, minRTT/4)`，高丢包下按二项存活率变异系数 $\text{CV}$ 自动扩窗至 `minRTT/2`；② 稳态 `ProbeBW_CRUISE` 隔离的轮次级 3/4 EWMA `pathJitter` 配合 `0.90×` 单轮可排空排队阈值 `Q_thresh = max(0.10·minRTT, 3·pathJitter + 2G)`，并将 `randomLossConfidence()` 排队尺度同步对齐至 `max(8ms, Q_thresh)`、在 `Startup` 冷启动期保留当轮峰值 `roundMaxRTTVar` 且深队列急刹需连续两轮触发，兼顾高抖动高丢包与有限 FIFO 尾延迟；③ `Drain / ProbeBW_DOWN` 低于容量采样（`downLossCap`）打破浅缓存/CoDel AQM 的稳态中性不动点（`5–18ms × 60–300ms` 浅缓存 `90.4%–96.4%` 香农，10 ms 浅缓存 `222.5M / Steady 0.97×`）；④ 基于令牌桶守恒律与 $3\sigma$ 检验的零队列限速器检测（温和探测增益 `1/0.90 ≈ 1.11×`、保持期 `max(10·minRTT, bwProbeWait)`、成熟流基础 RTT 骤降 `> 15%` 对称释放旧路径上限）。
  - **单一真源的随机丢包基线与突发感知**：
    - `BBRv3Sender` 统一维护纯净随机丢包基线 `randLossEst` 并直接共享给 `fecController`（消除两套估计器漂移）：总丢包下降时无条件快速收敛（`τ↓ = 0.35·RTT`），上升时受 `w_rand²` 权重与 `downLossCap` 双重制约（`τ↑ = 0.50·RTT`，限速/探测期暂停向上更新）。
    - 叠加零分配的**超额突发方差 `burstExcess()`**（64 包窗口间超额方差 + 丢包相邻聚集度 `p_adj`）与 `0.5σ` UCB 置信上界（`N_eff` 封顶 256）：在 0% 无损与均匀随机丢包（BEC）上不膨胀冗余，自动为 Gilbert-Elliott 突发信道预留余量。
  - **突发净差额尾补发 + 稀疏流时间触发修复**：流带 `STREAM FIN` 时零等待按突发包数与已发修复包的净差额补发（单包与多包统一按精确二项尾概率 ≤ 0.5% 取最小个数）；不带 `FIN` 的长连接突发经两阶段平滑衰减（`T_debounce` + `T_ramp`）消除 VoIP 低频速率悬崖；低丢包稀疏连续流叠加最老未覆盖源包时间预算（`clamp(0.18·minRTT, 10ms, 40ms)`），使 1% 丢包交互流全分位数优于无 FEC，大文件下载期间零额外开销。

---

## 快速上手

### 1. 标准 QUIC 握手协商模式（`0xff0f`）

```go
cfg := &quic.Config{
	EnableBBRv3: true, // 启用 BBRv3 拥塞控制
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
	EnableBBRv3:           true,
}

// 服务端（不向主动探测者暴露 0xff0f）
srvCfg := &quic.Config{
	EnableFEC:             true,
	OmitFECTransportParam: true,
	EnableBBRv3:           true,
}

// 在应用层 1-RTT 鉴权协商确认双方均启用 FEC 后调用：
if err := conn.ActivateFEC(); err != nil {
	// 处理激活错误
}
```

也可以在未开启 FEC 时单独切换到内置 BBRv3：
```go
conn.UseBBRv3(false)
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
| **6 秒持续大流（0% / 1% / 10% / 20% / 40% / 60% 随机丢包）** | 无损 235.9M；20% 丢包 1.0–2.1M；60% 断流 | **78.3% / 81.3% / 77.6% / 69.9% / 75.5% / 69.0% 香农极限** | Goodput `195.7 / 201.3 / 174.6 / 139.8 / 113.3 / 69.0 Mbps`（`LFN-3` 24MB 稳态达 `87.6% / 83.5% / 84.5% / 84.8% / 79.6%`） |
| **收益归因三方对照（10% / 20% / 40%，含补偿版无 FEC）** | 补偿版 BBRv3 无 FEC：`108.2 / 115.7 / 65.9M` | **Braid：`196.3 / 171.9 / 123.9M`（`87.2% / 85.9% / 82.6%` 香农）；60fps P99 低 `2.2× / 5.5× / 7.4×`** | 10%–40% 吞吐全面领先 `+48.5%`–`+88.0%`；60fps 视频 P99 压至 `252.3 / 176.6 / 311.5 ms` |
| **路由器队列、10ms 浅缓冲、CoDel 5ms 与满载共存 P99（0% 丢包）** | 50ms FIFO 无 FEC `174.6M`；满载共存 P95 `365.4ms` / P99 `439.3ms` | **50ms FIFO `212.2M (1.01×)` · 10ms `222.5M (Steady 0.97×)` · 满载共存 P95 `150.1ms` / P99 `359.8ms`** | CoDel 5ms 双流 `Jain 0.783`；50ms FIFO 队列丢包大降 `3.7×` |
| **1,000 条交互消息 P99 延迟（1% / 10% / 20% / 40% / 60% / GE4）** | `308.3 / 717.8 / 859.4 / 1,777.3 / - / 692.5 ms` | **`300.3 / 371.9 / 376.2 / 648.4 / 512.8 / 315.9 ms`** | 60% 丢包 P99 仅 `512.8 ms`（免重传 `93.6%`）；0% 无损 P99 `100.7 ms` |
| **60fps 4 KB 实时视频帧 P99（20% / 40% / GE4）& VoIP 平滑性** | `862.7 / 1,987.2 / 779.5 ms` | **`334.2 / 383.6 / 200.2 ms`**（免重传 `96.7%–99.7%`） | VoIP `7.5→8.5→150ms` 倍率 `2.02×→2.19×→5.93×`（无悬崖） |
| **模拟 3 阶段网页瀑布流 & HTTP/3 混合流量 P99（10% / 20% / GE4）** | 瀑布流 `1,486 / 1,897 / 1,398 ms`；HTTP/3 `14,217 / 9,722 ms` | **瀑布流 P99 `1,012 / 672 / 861 ms`（P95 `628–634 ms`）；HTTP/3 `528 / 821 ms`** | 瀑布流 20% P99 提速 **`2.82×`**；HTTP/3 混合流 P99 提速 **`11.8×–26.9×`** |
| **编解码算力与 200 万包耐力（ARM64 NEON SIMD）** | - | **单核编 22.8–119.4 / 解 27.2–121.3 Gbps；NEON GFMul 436G / GFMac 360G / XOR 543 Gbps** | `0 allocs/op`；200 万包 100.000% 恢复、0 损坏；常驻堆 **1.55–2.05 MB** |

### S1–S12 协议状态机、控制环、公平性、HTTP/3 与对抗安全压测矩阵

| 套件 | 压测维度与极端条件 | 实测结果（`EnableBBRv3 + EnableFEC`） |
| :--- | :--- | :--- |
| **S1** | 40s 多轮 `ProbeRTT` + 底层路由基线 RTT 永久跃迁（`50ms/1% → 220ms/20%`） | 窗口 `MinRTT` 自动追随 `50ms → 220ms`，冗余 `c: 0.04 → 0.35–0.39`，稳态 **61.7–80.5 Mbps（64.3%–83.8% 香农）** |
| **S2** | 满载 `120M / 60ms` FIFO 队列中途加入后入流（0% 无线丢包） | 双流收敛 **Jain = 0.923–0.997**（总吞吐 `96.1–99.5M`），冗余维持休眠下界 `c = 0.030`、队列丢包仅 `3,960` |
| **S3** | RFC 8289 CoDel AQM + 真实 `ECN-CE` 标记 + 15% 无线随机丢包（`150M / 100ms`） | 普通 BBRv3 `1.5 Mbps` → **Braid-Auto 90.9 Mbps（60.6× 提速）**，平均 `sRTT = 100 ms` |
| **S3b** | `5–18ms` 浅缓冲 × `60–300ms` RTT（含 5% 无线丢包）跨域泛化 + `70M → 200M` 限速动态放宽 | 6 组浅缓冲跨域 **`90.4%–96.4%` 香农（稳态倍率 `1.00×–1.14×`）**；动态放宽自解锁 **`56.6 → 170.3 Mbps`** |
| **S4** | `skipInitial=0` 握手期 30% 双向丢包 + `0-RTT` 恢复 / 拒绝 / `EnableFEC` 票据一致性校验 | `20/20` 握手 100% 成功；`0-RTT` 恢复激活与 `Err0RTTRejected → NextConnection()` 回退全部零死锁通过 |
| **S5** | 主动 DPLPMTUD 探测 + 传输中途链路 MTU 骤缩（`1450B → 1250B`） | 最大载荷 `1158B → 1389B → 1205B` 动态收敛，预留 `24B` FEC 头余量，双向 SHA-256 零损坏 |
| **S6** | 每 45 包高频 TLS 1.3 `KeyUpdate` + 4 次被动 NAT 端口漂移（20%/15% 双向丢包） | 6 MB 双向 SHA-256 通过（救回 1,235 包），并修复上游 `sentPacketHandler` 路径探测与 `lossTime` 定时器空转漏洞 |
| **S7** | `32KB/64KB` 紧缩流控反压 + `RESET_STREAM_AT` 可靠前缀重置（25% 双向丢包） | `6/6` 全量流与 `6/6` 可靠前缀流全部精确送达，零流控死锁 |
| **S8** | HTTP/3 AI SSE 流式输出（20% 丢包）、72 并发 QPACK + 25% 取消风暴、RFC 9297 H3 Datagram | SSE Token **P99 由 725.7 ms 降至 125.0 ms（5.81× 提速）**；QPACK `54/54` 完成；H3 Datagram `240/240` 回显且 **0 重复包** |
| **S9** | 500 并发多租户连接风暴（250 FEC + 250 普通，10% 丢包）内存与协程泄漏审计 | `500/500` 全部完成，关闭回收后 **`GoroutineDelta = +0 (2 → 2)`**，定时器零泄漏 |
| **S10** | 16 流竞争（`12ms` 浅缓冲 / `80ms` 深缓冲 + 10% 丢包）& `20ms vs 160ms` 8:1 跨 RTT 竞争 | 16 流深缓冲 **Jain = 0.947**、浅缓冲 **Jain = 0.868–0.980**；8:1 跨 RTT **Jain = 0.983** |
| **S11** | 伪造乐观 `FEC_RECOVERED` 投毒防御 + 11 类加密内层违规/空帧攻击 + `32,768` 环回绕与洪泛 | 未覆盖序号与内层 `ACK`/`CONNECTION_CLOSE`/`PATH_CHALLENGE`/嵌套 FEC 100% 触发 `PROTOCOL_VIOLATION` 拦截，0 panic |
| **S12** | `container/heap` 最小堆事件轮模拟器 + 真实内核 `*net.UDPConn` OOB ECN/DF/DPLPMTUD | 消除逐包 `time.AfterFunc` 协程风暴；真实内核 OOB socket 实测 **367.4 Mbps**，`FECController` 热路径 `335.7 ns/op (0 allocs)` |

### 延迟 × 丢包 × 抖动 300 组笛卡尔积压测摘要（`200 Mbps / 150 ms FIFO`，含满载单程时延）

覆盖 `5 档 RTT (50–250 ms) × 6 档丢包 (1%–70%) × 5 档单向抖动 (0/5/15/30/80 ms) × 2 种方向（仅下行 / 双向对称）`，300/300 零报错：

| 单向抖动（双程波动） | 仅下行均值 Sh% | 双向均值 Sh% | 代表性稳态吞吐（150–200 ms RTT，仅下行） | 50–150 ms RTT 满载单程 P50 / P99 |
| :--- | :---: | :---: | :--- | :--- |
| **0 ms**（无抖动） | **75.7%** | **64.3%** | `1%: 171–187M · 15%: 144–149M · 30%: 108–123M · 50%: 67M · 70%: 43–44M` | `P50 = 25/50/76 ms · P99 = 32–126 ms` |
| **5 ms**（双程 0–10 ms） | **72.2%** | **67.3%** | `1%: 167–204M · 15%: 135M · 30%: 117–122M · 50%: 72–86M · 70%: 39–43M` | `P50 = 28/53/78 ms · P99 = 41–183 ms` |
| **15 ms**（双程 0–30 ms） | **64.1%** | **61.8%** | `1%: 195–199M · 15%: 126–141M · 30%: 84–116M · 50%: 55–83M · 70%: 44M` | `P50 = 34/64/84 ms · P99 = 54–149 ms` |
| **30 ms**（双程 0–60 ms） | **67.7%** | **58.3%** | `1%: 163M · 5%: 167–170M · 15%: 129–150M · 30%: 106–110M · 50%: 72–73M · 70%: 36–43M` | `P50 = 40/70/95 ms · P99 = 70–240 ms` |
| **80 ms**（双程 0–160 ms） | **46.4%** | **36.2%** | `1%: 122–131M · 5%: 127–156M · 15%: 99–104M · 30%: 73M · 50%: 55M · 70%: 14–24M` | `P50 = 66/97/120 ms`（50ms 极端 320% 相对抖动受 FIFO 防护约束） |

---

## 运行测试套件

```bash
# 1. 核心编解码、线缆帧、qlog、握手导出、BBRv3 与 ACK-Gap 物理丢包率单元测试（含竞态检测）
go test -race -count=1 ./internal/fec/... ./internal/wire/... ./internal/congestion/... ./internal/ackhandler/... ./internal/handshake/... ./qlog/...

# 2. 端到端加密 QUIC、动态包长、Datagram 预算、ChromeParrot+ActivateFEC 与流加速验证
go test -v -race -count=1 -run "TestFEC|TestPackFEC|TestConfig" .

# 3. 完整 250M/200ms 稳态、P99 延迟、网页瀑布流、共享瓶颈公平性与无线突发全场景压测（耗时较长，建议不加 -race）
go test -v -count=1 -timeout 25m -run "TestBraid_E|TestStressVar_|TestBurst_|TestP99_|TestLFN|TestStressMatrix" .

# 4. S1-S12 协议控制环、状态机、多流公平性、HTTP/3 与对抗安全压测套件（支持 -race）
go test -v -race -count=1 -run "TestS1_|TestS2_|TestS3_|TestS3b_|TestS4_|TestS5_|TestS6_|TestS7_|TestS11_|TestS12_" .
go test -v -race -count=1 -run "TestS8_" ./http3
go test -v -count=1 -run "TestS9_|TestS10_" .

# 5. ChromeParrot 与 Datagram 集成测试
go test -count=1 ./integrationtests/self -run "TestChromeParrot|TestDatagram"

# 6. GF(2^8) SIMD vs purego 基准测试
go test -bench=. -benchmem ./internal/fec/...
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
- `internal/congestion/bbrv3_sender.go`, `bbrv3_sender_test.go` — IETF BBRv3 FEC 感知拥塞控制（自适应控制边界、Cruise 隔离 `pathJitter`、抖动对齐 `randomLossConfidence`、冷启动抖动保护、0ms Policer 温和探测）与单元测试
- `internal/ackhandler/sent_packet_handler.go`, `wire_loss.go`, `wire_loss_test.go`, `sent_packet_history.go` — `MarkFECRecovered`、Dormant-FEC 快重传、ACK-Gap 实时物理丢包、活跃窗口 EWMA 融合、等效样本量 `N_eff` 与超额突发方差 `burstExcess`
- `fec_controller.go`, `packet_packer.go`, `connection.go`, `config.go`, `interface.go` — QUIC 连接集成、`ActivateFEC()`、`UseBBRv3`、队列/Policer 解耦 `randLossEst` + `burstExcessEst` + 单侧 `0.5σ` UCB 置信上界与统计指标
- `fec_chrome_parrot_test.go`, `fec_e2e_test.go`, `fec_packer_test.go`, `fec_controller_test.go` — 端到端与 `ChromeParrot` 集成测试
- `braid_e2e_stress_test.go`, `braid_stress_variants_test.go`, `braid_audit_controls_test.go`, `fec_burst_browsing_test.go`, `fec_p99_latency_stress_test.go`, `fec_lfn_250m_200ms_test.go`, `fec_comprehensive_stress_test.go` — 全场景端到端与控制组审计压测套件（`-short` 自动跳过）
- `braid_sim_harness_test.go`, `braid_control_loop_stress_test.go`, `braid_state_machine_stress_test.go`, `braid_scale_and_fairness_stress_test.go`, `braid_adversarial_security_test.go`, `http3/braid_http3_stress_test.go`, `scripts/macos_dummynet_stress.sh` — `S1`–`S12` 最小堆链路模拟器、控制环、QUIC 状态机、500 连接多租户、16 流与跨 RTT 公平性、HTTP/3 及安全对抗压测套件

---

## 上游项目与开源协议

本仓库基于 [`apernet/quic-go`](https://github.com/HyNetworks/quic-go)（原上游 README 保留在 [UPSTREAM_README.md](UPSTREAM_README.md)）及 [`quic-go`](https://github.com/quic-go/quic-go) 构建，遵循 [LICENSE](LICENSE) 中的 MIT 协议。
