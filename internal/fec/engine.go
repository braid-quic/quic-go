package fec

import (
	"encoding/binary"
	"math"
	"sync"
)

// Config configures the Braid-QUIC sliding-window FEC codec.
// All coding geometry parameters are computed from continuous closed-form formulas
// (zero step-bucket presets!), except EdgeCount which is a fixed wire-format invariant (4)
// so Encoder and Decoder stay synchronized across hitless mid-stream redundancy changes.
type Config struct {
	LossRate        float64 // Effective random erasure rate eps_eff used to derive this geometry
	WindowSize      uint8   // Sliding window width W(eps)
	RedundancyRatio float64 // Proactive repair-to-source ratio c(eps, W)
	XORFrac         float64 // Continuous fraction of repair symbols using sparse XOR
	XORDegree       uint8   // Peeling-calibrated degree of sparse XOR repair symbols
	GFDegree        uint8   // Rank-calibrated degree of GF(2^8) repair symbols
	LocalFrac       float64 // Continuous fraction of short-window local repairs
	LocalWindow     uint8   // Short-window / tail-flush window width W_loc(eps)
	EdgeCount       uint8   // Wire-format invariant guaranteed newest edges (4)
}

// Wire-format invariants and calibrated analytical constants for Formulas 2–6.
// Constants are grouped by whether they are hard wire/solver limits or two-point
// rational calibrations anchored to concrete operating points.
const (
	// Wire-format invariants (must match Encoder/Decoder and RepairSymbol header):
	//   - maxRepairDegree: 7-bit degree field in RepairSymbol.FlagsDeg (bits 0..6 = 0..127).
	//   - wireEdgeCount: guaranteed newest source packets included in every repair symbol.
	maxRepairDegree uint8 = 0x7f
	wireEdgeCount   uint8 = 4

	// Formula 2 & 3 (redundancy <-> erasure rate):
	//   - maxSupportedLoss: hard erasure ceiling (72%). BBRv3's delivery-rate compensation
	//     1/(1-eps) stays bounded at <= 3.57x.
	//   - maxRedundancy: proactive redundancy ceiling (3.40 = 340%), comfortably above
	//     Formula 2's uncapped value at 72% (c(0.72, 59) = 3.32) so full 1.85 sigma CLT
	//     headroom is preserved across the entire supported loss range.
	maxSupportedLoss = 0.72
	maxRedundancy    = 3.40

	// Formula 4 (sliding window width W(eps) = clamp(round(W0 / (1 + k_W * eps)), minW, 127)):
	//   - windowLowLossBase (116): low-loss ceiling below 7-bit maxRepairDegree (127),
	//     keeping 2*W <= 232 < 256 so overlapping windows fit inside decMatrixMaxCols (256).
	//   - windowDecaySlope (1.35): two-point rational calibration anchored at W(0) = 116
	//     and W(0.60) = 64 (where concurrent unknowns U = W*eps = 38.4 keeps O(U^2)
	//     GF(2^8) elimination fast): k_W = (116/64 - 1) / 0.60 = 1.354 -> 1.35.
	//   - minWindow (52): extreme-loss floor (13 * wireEdgeCount) so CLT overhead
	//     z / sqrt(W) stays bounded (~26% max) even at eps = 0.72.
	windowLowLossBase = 116.0
	windowDecaySlope  = 1.35
	minWindow         = 52

	// Formula 6 (short-window share f_loc(eps) & width W_loc(eps, W)):
	//   - localFracLowLoss (0.32): ~1/3 of repairs target short windows at low loss
	//     when global full-window rank is plentiful, cutting interactive P99 latency.
	//   - localFracHighLoss (0.16): half of low-loss share at eps=0.60, preserving 84%
	//     of repairs for global full-window rank under heavy erasure.
	//   - localFracDecaySlope (1.65): two-point rational calibration connecting
	//     f_loc(0) = 0.32 and f_loc(0.60) = 0.16: (0.32/0.16 - 1) / 0.60 = 1.667 -> 1.65.
	//   - localWinBaseDivisor (3.0): low-loss subdivision W_loc ~ W/3 (~3x faster local
	//     closure than the full window).
	//   - localWinLossSlope (1.5): widens divisor to 3.0 + 1.5*0.60 = 3.9 at eps=0.60
	//     (W_loc = 64/3.9 ~ 16), keeping expected local unknowns W_loc*eps around 5..10.
	//   - minLocalWindow (16): 4 * wireEdgeCount, wide enough to absorb a 4..8 packet
	//     micro-burst without small-window rank waste.
	//   - maxLocalWindow (32): caps short-window closure span at <= 32 source packets.
	localFracLowLoss    = 0.32
	localFracHighLoss   = 0.16
	localFracDecaySlope = 1.65
	localWinBaseDivisor = 3.0
	localWinLossSlope   = 1.5
	minLocalWindow      = 16
	maxLocalWindow      = 32
)

// InferLossFromRedundancy numerically inverts Formula 2 (OptimalRedundancy) on
// [0.005, maxSupportedLoss] via 24-step bisection (< 1e-6 error, zero fit constants).
// Retained for standalone codec tests calling DefaultConfig(c); live QUIC connections
// call ConfigForLoss / SetLossRateWithMaxWindow directly without inversion.
func InferLossFromRedundancy(c float64) float64 {
	if c <= 0 {
		return 0
	}
	if c <= 0.03 {
		return 0.005 * (c / 0.03)
	}
	if c >= maxRedundancy {
		return maxSupportedLoss
	}
	lo, hi := 0.005, maxSupportedLoss
	for range 24 {
		mid := 0.5 * (lo + hi)
		if OptimalRedundancy(mid) < c {
			lo = mid
		} else {
			hi = mid
		}
	}
	return 0.5 * (lo + hi)
}

// OptimalWindow computes the continuous closed-form sliding window width W(eps):
//
//	W(eps) = clamp(round(116 / (1 + 1.35 * eps)), 52, 127)
//
// Balances finite-window CLT Shannon overhead (propto 1/sqrt(W)) against coupled-block
// rank/P99 latency (propto W*eps) with strictly monotonic, discontinuity-free scaling.
func OptimalWindow(eps float64) uint8 {
	if eps < 0 {
		eps = 0
	}
	w := int(math.Round(windowLowLossBase / (1.0 + windowDecaySlope*eps)))
	if w < minWindow {
		w = minWindow
	}
	if w > int(maxRepairDegree) {
		w = int(maxRepairDegree)
	}
	return uint8(w)
}

// OptimalRedundancy computes the finite-window CLT redundancy ratio for an observed
// random link erasure rate eps using the default packet-count window OptimalWindow(eps):
//
//	sigma_L^2 + sigma_R^2 = W*eps*(1-eps) + c_min*W*eps*(1-eps) = W*eps
//	c(eps, W) = (eps + z * sqrt(eps / W)) / (1 - eps) + 0.015
//
// with z = 1.85 (evaluated at the Shannon critical point c_min = eps/(1-eps)).
func OptimalRedundancy(eps float64) float64 {
	return OptimalRedundancyForWindow(eps, OptimalWindow(eps))
}

// OptimalRedundancyForWindow evaluates Formula 2 for an explicit window width w
// (used when a low-pps stream caps the window by an RTT time budget).
func OptimalRedundancyForWindow(eps float64, w uint8) float64 {
	if eps < 0.005 {
		return 0.03
	}
	if eps > maxSupportedLoss {
		eps = maxSupportedLoss
	}
	wf := float64(w)
	if wf < float64(minLocalWindow) {
		wf = float64(minLocalWindow)
	}
	const z = 1.85
	c := (eps+z*math.Sqrt(eps/wf))/(1.0-eps) + 0.015
	if c > maxRedundancy {
		c = maxRedundancy
	}
	return c
}

// ConfigForLoss evaluates all Braid-QUIC coding parameters directly from the
// effective random erasure rate eps_eff, without any redundancy-to-loss inversion.
func ConfigForLoss(eps float64) Config {
	return ConfigForLossWithMaxWindow(eps, 0)
}

// ConfigForLossWithMaxWindow evaluates all Braid-QUIC coding parameters directly from
// eps_eff while optionally capping the sliding window width to maxWin packets (e.g.
// derived from an RTT time budget T_budget / pktInterval for low-pps interactive flows).
// When capped, Formula 2 redundancy and degrees are recomputed consistently for the
// effective window width.
func ConfigForLossWithMaxWindow(eps float64, maxWin uint8) Config {
	if eps < 0 {
		eps = 0
	}
	if eps > maxSupportedLoss {
		eps = maxSupportedLoss
	}
	w := OptimalWindow(eps)
	if maxWin > 0 && maxWin < w {
		if maxWin < minLocalWindow {
			w = minLocalWindow
		} else {
			w = maxWin
		}
	}
	return configForLossWithWindowAndRedundancy(eps, w, OptimalRedundancyForWindow(eps, w))
}

// DefaultConfig evaluates all Braid-QUIC coding parameters from continuous closed-form
// analytical equations of the inferred erasure rate eps_hat = InferLossFromRedundancy(c).
// Retained for standalone codec unit tests and simulations; QUIC connections always use
// adaptive ConfigForLossWithMaxWindow / SetLossRateWithMaxWindow.
func DefaultConfig(redundancy float64) Config {
	if redundancy <= 0 {
		redundancy = 0.20
	}
	eps := InferLossFromRedundancy(redundancy)
	return configForLossWithWindowAndRedundancy(eps, OptimalWindow(eps), redundancy)
}

func configForLossWithWindowAndRedundancy(eps float64, w uint8, redundancy float64) Config {
	wf := float64(w)

	// 1. GF(2^8) full-rank density: rho_GF(eps) = clamp(0.72 + 0.16*eps, 0.72, 0.85)
	rhoGF := math.Min(0.85, 0.72+0.16*eps)
	minGD := math.Min(16, wf)
	gd := uint8(math.Max(minGD, math.Min(wf, math.Round(rhoGF*wf))))

	// 2. Sparse XOR degree: d_XOR = clamp(round(W / (2 + 3.5*eps)), min(12, W/2), W/2)
	minXD := math.Min(12, wf*0.5)
	xd := uint8(math.Max(minXD, math.Min(wf*0.5, math.Round(wf/(2.0+3.5*eps)))))

	// 3. Smooth XOR vs GF(2^8) mix ratio: f_XOR(eps) = clamp(0.65 - 0.35*eps, 0.35, 0.65)
	xf := math.Max(0.35, math.Min(0.65, 0.65-0.35*eps))

	// 4. Continuous short-window local repair fraction & width (Formula 6):
	//    f_loc(eps) = clamp(0.32 / (1 + 1.65*eps), 0.16, 0.32)
	//    W_loc(eps) = clamp(round(W / (3.0 + 1.5*eps)), 16, min(32, W))
	lf := math.Max(localFracHighLoss, math.Min(localFracLowLoss, localFracLowLoss/(1.0+localFracDecaySlope*eps)))
	maxLW := math.Min(float64(maxLocalWindow), wf)
	minLW := math.Min(float64(minLocalWindow), wf)
	lw := uint8(math.Max(minLW, math.Min(maxLW, math.Round(wf/(localWinBaseDivisor+localWinLossSlope*eps)))))
	if lw >= w {
		// When the time-capped main window is already at the short-window floor,
		// all repairs operate over the tight main window directly.
		lf = 0
	}

	return Config{
		LossRate:        eps,
		WindowSize:      w,
		RedundancyRatio: redundancy,
		XORFrac:         xf,
		XORDegree:       xd,
		GFDegree:        gd,
		LocalFrac:       lf,
		LocalWindow:     lw,
		EdgeCount:       wireEdgeCount, // Wire-format invariant (must match Decoder)
	}
}

// tailFlushCountLocked computes the exact analytical tail repair count so that
// P(all k tail repairs lost) = eps^k <= 0.005 (99.5% tail survival):
//
//	k = clamp(ceil(ln(0.005) / ln(max(eps, 0.05))), 2, 12)
func (e *Encoder) tailFlushCountLocked() int {
	c := e.cfg.RedundancyRatio
	if c <= 0 {
		return 0
	}
	eps := e.cfg.LossRate
	if eps <= 0 {
		eps = InferLossFromRedundancy(c)
	}
	if eps < 0.05 {
		eps = 0.05
	}
	if eps > maxSupportedLoss {
		eps = maxSupportedLoss
	}
	// ln(0.005) = -5.298317366548036
	k := int(math.Ceil(math.Log(0.005) / math.Log(eps)))
	if k < 2 {
		k = 2
	}
	if k > 12 {
		k = 12
	}
	return k
}

// AdaptiveTailFlushCount returns the analytical trailing repair count for STREAM FIN.
func (e *Encoder) AdaptiveTailFlushCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.tailFlushCountLocked()
}

// tailFailureTarget is the residual probability that a burst tail still needs an ARQ
// retransmission after all of its tail repairs were sent (Formula 7, delta = 0.5%).
const tailFailureTarget = 0.005

// binomialTailAbove returns P(X > k) for X ~ Bin(m, p).
func binomialTailAbove(m, k int, p float64) float64 {
	if k >= m {
		return 0
	}
	q := 1.0 - p
	term := math.Pow(q, float64(m))
	cdf := term
	for i := 1; i <= k; i++ {
		term *= float64(m-i+1) / float64(i) * p / q
		cdf += term
	}
	if cdf >= 1 {
		return 0
	}
	return 1.0 - cdf
}

// exactTailRepairs returns the smallest k in [0, maxK] such that n source packets plus
// k dense repairs, each erased independently with probability eps, remain decodable with
// probability >= 1 - tailFailureTarget. With MDS-like GF(2^8) repairs, decoding fails
// exactly when more than k of the n+k packets are lost: P(Bin(n+k, eps) > k).
// For n = 1 this reduces to eps^(k+1) <= tailFailureTarget.
func exactTailRepairs(n int, eps float64, maxK int) int {
	for k := 0; k < maxK; k++ {
		if binomialTailAbove(n+k, k, eps) <= tailFailureTarget {
			return k
		}
	}
	return maxK
}

// TailFlushCountForBurst computes the deficit number of tail repairs needed for a burst
// of burstPkts source packets during which emittedInBurst proactive repairs were already
// emitted. The target is the exact binomial count over n = min(burstPkts, W_loc) packets
// (n <= 32, so no CLT approximation is needed): the smallest k with
// P(Bin(n+k, eps) > k) <= 0.005, capped at 11 for single packets and 12 otherwise.
// Repairs already emitted in the burst are subtracted (proportioned to the trailing
// window for long bursts), so the result is 0 when the burst is already covered.
func (e *Encoder) TailFlushCountForBurst(burstPkts, emittedInBurst int) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	c := e.cfg.RedundancyRatio
	if c <= 0 || burstPkts <= 0 {
		return 0
	}
	eps := e.cfg.LossRate
	if eps <= 0 {
		eps = InferLossFromRedundancy(c)
	}
	if eps < 0.05 {
		eps = 0.05
	}
	if eps > maxSupportedLoss {
		eps = maxSupportedLoss
	}
	wLoc := int(e.cfg.LocalWindow)
	if wLoc <= 0 {
		wLoc = 24
	}
	n := burstPkts
	emittedTail := max(emittedInBurst, 0)
	if n > wLoc {
		// Scale emitted repairs proportionally to the trailing wLoc-packet window.
		emittedTail = int(math.Floor(float64(emittedTail) * float64(wLoc) / float64(n)))
		n = wLoc
	}
	maxK := 12
	if n == 1 {
		maxK = 11
	}
	return max(exactTailRepairs(n, eps, maxK)-emittedTail, 0)
}

// DebitAccumulator gently credits the proactive fractional accumulator after a
// time-triggered sparse-stream repair so low-pps flows do not immediately double-emit.
func (e *Encoder) DebitAccumulator(delta float64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.acc -= delta
	if e.acc < 0 {
		e.acc = 0
	}
}

// RepairSymbol is the 8-byte compact metadata + dynamic-length payload carried inside
// an encrypted QUIC 1-RTT FEC_REPAIR frame.
type RepairSymbol struct {
	WinR     uint32
	WinLen   uint8
	FlagsDeg uint8 // bit 7: isXOR (1=sparse XOR, 0=GF256); bits 0..6: degree
	Seed16   uint16
	Payload  []byte // Dynamic length = max(2 + len(src_i)) over referenced packets!
}

func (r RepairSymbol) IsXOR() bool { return (r.FlagsDeg & 0x80) != 0 }
func (r RepairSymbol) Deg() uint8  { return r.FlagsDeg & 0x7f }

// RFC 1982 wrap-safe 32-bit sequence comparisons.
func seqLt(a, b uint32) bool { return int32(a-b) < 0 }
func seqGt(a, b uint32) bool { return int32(a-b) > 0 }
func seqGe(a, b uint32) bool { return int32(a-b) >= 0 }

func splitmix64(x uint64) uint64 {
	x += 0x9E3779B97F4A7C15
	x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9
	x = (x ^ (x >> 27)) * 0x94D049BB133111EB
	return x ^ (x >> 31)
}

func deriveSeed(secret uint64, winR uint32, seed16 uint16) uint64 {
	return splitmix64(secret ^ (uint64(winR) << 16) ^ uint64(seed16))
}

func prngGFCoeff(seed uint64, id uint32) byte {
	v := byte(splitmix64(seed^(uint64(id)*0x9E3779B97F4A7C15)) & 0xFF)
	if v == 0 {
		return 1
	}
	return v
}

// sampleEdgeIDs deterministically selects `deg` distinct packet IDs in [wl, wr],
// always including the newest `edgeCnt` packets to guarantee 0% 0-Survival.
//
// Sender and receiver both run this on the same seed, so the sequence of IDs it produces
// is part of the wire protocol: any change to which IDs come out, or in which order,
// breaks decoding against peers running the previous version.
func sampleEdgeIDs(seed uint64, wl, wr uint32, deg, edgeCnt uint8, out []uint32) []uint32 {
	out = out[:0]
	span := uint32(wr-wl) + 1
	if uint32(deg) >= span {
		for k := uint32(0); k < span; k++ {
			out = append(out, wl+k)
		}
		return out
	}
	ec := edgeCnt
	if ec > deg {
		ec = deg
	}
	for k := uint8(0); k < ec; k++ {
		out = append(out, wr-uint32(k))
	}
	// The edge packets occupy the top ec offsets of the window and the random picks below
	// are confined to the remSpan offsets beneath them, so only the random picks can
	// collide with each other. deg < span <= 2^32, but a window never exceeds 255 packets
	// on the wire; the bitmap covers that case and wider spans fall back to a scan.
	remSpan := span - uint32(ec)
	var taken [4]uint64
	useBitmap := remSpan <= 256
	h := seed
	for k := ec; k < deg; k++ {
		h = splitmix64(h)
		off := uint32(h % uint64(remSpan))
		if useBitmap {
			for taken[off>>6]&(1<<(off&63)) != 0 {
				if off+1 >= remSpan {
					off = 0
				} else {
					off++
				}
			}
			taken[off>>6] |= 1 << (off & 63)
		} else {
			for containsU32(out, wl+off) {
				if off+1 >= remSpan {
					off = 0
				} else {
					off++
				}
			}
		}
		out = append(out, wl+off)
	}
	return out
}

func containsU32(s []uint32, v uint32) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// ============================================================================
// Encoder (Dynamic Repair Length + TLS 1.3 Key-Derived Seed)
// ============================================================================

// The encoder only ever references source packets in [winR-WindowSize+1, winR], and
// WindowSize is a uint8, so 256 slots always cover the widest possible window.
// Every slot keeps its packet buffer, so the ring size bounds the encoder's memory.
const encRingSize = 256
const encRingMask = encRingSize - 1

type encSlot struct {
	valid bool
	seq   uint32
	data  []byte // [2B origLen LE][origPayload]
}

// Encoder implements the sending side of Braid-QUIC FEC.
type Encoder struct {
	mu         sync.Mutex
	cfg        Config
	secret     uint64
	nextSeq    uint32
	lastSeq    uint32
	sourceSpan uint8 // contiguous source packets in the ring, saturated at the widest encodable window
	acc        float64
	localAcc   float64 // Fractional accumulator for smooth short-window scheduling
	xorAcc     float64 // Fractional accumulator for smooth XOR/GF(2^8) scheduling
	repCnt     uint64
	seedCnt    uint16
	ring       [encRingSize]encSlot
	idScratch  []uint32
}

func NewEncoder(cfg Config) *Encoder {
	return &Encoder{
		cfg:       cfg,
		secret:    0x6A09E667F3BCC908, // replaced by TLS 1.3 exporter secret once handshake completes
		idScratch: make([]uint32, 0, 256),
	}
}

// foldSecret reduces an arbitrary-length exported secret (>= 8 bytes) into a 64-bit seed,
// incorporating all 8-byte blocks (e.g. all 32 bytes from TLS 1.3 ExportKeyingMaterial).
func foldSecret(secret []byte) (uint64, bool) {
	if len(secret) < 8 {
		return 0, false
	}
	s := binary.LittleEndian.Uint64(secret[:8])
	for off := 8; off+8 <= len(secret); off += 8 {
		s ^= splitmix64(binary.LittleEndian.Uint64(secret[off:off+8]) ^ uint64(off))
	}
	return s, true
}

// SetSecret sets the 32-byte connection-unique secret derived via TLS 1.3 ExportKeyingMaterial.
func (e *Encoder) SetSecret(secret []byte) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if s, ok := foldSecret(secret); ok {
		e.secret = s
	}
}

// RedundancyRatio returns the encoder's currently active proactive redundancy ratio.
func (e *Encoder) RedundancyRatio() float64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cfg.RedundancyRatio
}

// SetLossRate dynamically re-evaluates redundancy and all continuous analytical
// coding geometry parameters directly from the effective random erasure rate eps_eff.
func (e *Encoder) SetLossRate(eps float64) {
	e.SetLossRateWithMaxWindow(eps, 0)
}

// SetLossRateWithMaxWindow updates the encoder geometry from eps_eff with an optional
// RTT time-budget cap maxWin on the sliding window width, returning the active
// redundancy ratio.
func (e *Encoder) SetLossRateWithMaxWindow(eps float64, maxWin uint8) float64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	def := ConfigForLossWithMaxWindow(eps, maxWin)
	e.cfg.LossRate = def.LossRate
	e.cfg.RedundancyRatio = def.RedundancyRatio
	e.cfg.WindowSize = def.WindowSize
	e.cfg.XORFrac = def.XORFrac
	e.cfg.XORDegree = def.XORDegree
	e.cfg.GFDegree = def.GFDegree
	e.cfg.LocalFrac = def.LocalFrac
	e.cfg.LocalWindow = def.LocalWindow
	return def.RedundancyRatio
}

// SetRedundancy dynamically adjusts proactive redundancy and re-evaluates all continuous
// analytical coding geometry parameters without breaking the stream.
func (e *Encoder) SetRedundancy(ratio float64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if ratio < 0 {
		ratio = 0
	}
	if ratio > 3.5 {
		ratio = 3.5
	}
	e.cfg.RedundancyRatio = ratio
	if ratio > 0 {
		def := DefaultConfig(ratio)
		e.cfg.LossRate = def.LossRate
		e.cfg.WindowSize = def.WindowSize
		e.cfg.XORFrac = def.XORFrac
		e.cfg.XORDegree = def.XORDegree
		e.cfg.GFDegree = def.GFDegree
		e.cfg.LocalFrac = def.LocalFrac
		e.cfg.LocalWindow = def.LocalWindow
	}
}

// PeekSeq returns the sequence number the next ReserveSeq call will hand out,
// without consuming it.
func (e *Encoder) PeekSeq() uint32 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.nextSeq
}

// ReserveSeq reserves the next 32-bit FEC source sequence number.
func (e *Encoder) ReserveSeq() uint32 {
	e.mu.Lock()
	defer e.mu.Unlock()
	seq := e.nextSeq
	e.nextSeq++
	return seq
}

// AddSourcePacket records the exact plaintext frames of a 1-RTT packet and returns
// zero or more dynamic-length RepairSymbols ready to be queued into QUIC's paced sender.
// If flushTail > 0 (e.g. on STREAM FIN), emits flushTail extra repair symbols to protect
// the stream tail from QUIC PTO stalls.
func (e *Encoder) AddSourcePacket(seq uint32, plaintext []byte, flushTail int) []RepairSymbol {
	return e.AddSourcePacketScoped(seq, plaintext, flushTail, 0)
}

// AddSourcePacketScoped behaves like AddSourcePacket, except when tailCap > 0 it scopes
// trailing FIN repairs to min(tailCap, LocalWindow) packets so tiny 1-packet requests do not
// mix with older packets from earlier requests or bloat dynamic repair lengths.
func (e *Encoder) AddSourcePacketScoped(seq uint32, plaintext []byte, flushTail int, tailCap uint8) []RepairSymbol {
	if len(plaintext) > math.MaxUint16 {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	// Store [2B origLen LE][plaintext] with exact dynamic length (no 1380B padding!)
	slot := &e.ring[seq&encRingMask]
	need := 2 + len(plaintext)
	if cap(slot.data) < need {
		slot.data = make([]byte, need)
	} else {
		slot.data = slot.data[:need]
	}
	binary.LittleEndian.PutUint16(slot.data[:2], uint16(len(plaintext)))
	copy(slot.data[2:], plaintext)
	slot.seq = seq
	slot.valid = true
	if e.sourceSpan == 0 || seq != e.lastSeq+1 {
		e.sourceSpan = 1
	} else if e.sourceSpan < math.MaxUint8 {
		e.sourceSpan++
	}
	e.lastSeq = seq

	if e.cfg.RedundancyRatio <= 0 {
		return nil
	}

	var out []RepairSymbol
	e.acc += e.cfg.RedundancyRatio
	for e.acc >= 1.0 {
		e.acc -= 1.0
		if sym, ok := e.buildRepairLocked(seq); ok {
			out = append(out, sym)
		}
	}
	effTailCap := e.cfg.LocalWindow
	if effTailCap == 0 {
		effTailCap = 24
	}
	if tailCap > 0 && tailCap < effTailCap {
		effTailCap = tailCap
	}
	for k := 0; k < flushTail; k++ {
		if sym, ok := e.buildTailRepairLocked(seq, effTailCap); ok {
			out = append(out, sym)
		}
	}
	return out
}

// FlushBurstTail emits tight-horizon dense GF(2^8) repair symbols covering the trailing
// min(burstPkts, LocalWindow) packets of an idle-ended non-FIN traffic burst (WebSocket, RPC,
// 60fps video frame, HTTP/3 chunk). Never called during continuous bulk downloads!
func (e *Encoder) FlushBurstTail(burstPkts int) []RepairSymbol {
	return e.FlushBurstTailCount(burstPkts, -1)
}

// FlushBurstTailCount emits up to count dense GF(2^8) repair symbols covering the trailing
// min(burstPkts, LocalWindow) packets. When count < 0, uses AdaptiveTailFlushCount().
func (e *Encoder) FlushBurstTailCount(burstPkts, count int) []RepairSymbol {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.sourceSpan == 0 || e.cfg.RedundancyRatio <= 0 || burstPkts <= 0 || count == 0 {
		return nil
	}
	k := count
	if k < 0 {
		k = e.tailFlushCountLocked()
	}
	if k > 12 {
		k = 12
	}
	tailCap := e.cfg.LocalWindow
	if tailCap == 0 {
		tailCap = 24
	}
	if burstPkts < int(tailCap) {
		tailCap = uint8(burstPkts)
	}
	out := make([]RepairSymbol, 0, k)
	for i := 0; i < k; i++ {
		if sym, ok := e.buildTailRepairLocked(e.lastSeq, tailCap); ok {
			out = append(out, sym)
		}
	}
	return out
}

// buildTailRepairLocked produces a dense GF(2^8) repair symbol tightly scoped to the
// last tailCap packets (<= 24) so short bursts (even 1-4 packets) get 100% coverage,
// compact dynamic wire size, and zero cross-contamination from older packets.
func (e *Encoder) buildTailRepairLocked(winR uint32, tailCap uint8) (RepairSymbol, bool) {
	winLen := min(max(1, tailCap), e.sourceSpan, maxRepairDegree)
	if winLen == 0 {
		return RepairSymbol{}, false
	}
	wl := winR - uint32(winLen) + 1
	e.seedCnt++
	seed16 := e.seedCnt
	seed := deriveSeed(e.secret, winR, seed16)

	ids := e.idScratch[:0]
	for k := uint32(0); k < uint32(winLen); k++ {
		ids = append(ids, wl+k)
	}
	e.idScratch = ids

	maxLen := 0
	for _, id := range ids {
		sl := &e.ring[id&encRingMask]
		if !sl.valid || sl.seq != id {
			return RepairSymbol{}, false
		}
		if len(sl.data) > maxLen {
			maxLen = len(sl.data)
		}
	}
	if maxLen == 0 {
		return RepairSymbol{}, false
	}

	pay := make([]byte, maxLen)
	for _, id := range ids {
		sl := &e.ring[id&encRingMask]
		gfMacRegion(pay[:len(sl.data)], sl.data, prngGFCoeff(seed, id))
	}
	return RepairSymbol{
		WinR:     winR,
		WinLen:   winLen,
		FlagsDeg: winLen & 0x7f, // GF(2^8), full dense coverage of [wl..winR]
		Seed16:   seed16,
		Payload:  pay,
	}, true
}

func (e *Encoder) buildRepairLocked(winR uint32) (RepairSymbol, bool) {
	winLen := min(e.cfg.WindowSize, e.sourceSpan)
	if winLen == 0 {
		return RepairSymbol{}, false
	}

	// Smooth fractional-accumulator scheduling across short-window and full-window repairs:
	//   - LocalFrac(eps) = clamp(0.32 / (1 + 1.65*eps), 0.16, 0.32)
	//   - LocalWindow(eps) = clamp(round(W / (3 + 1.5*eps)), 16, 32)
	//   - XORFrac(eps) = clamp(0.65 - 0.35*eps, 0.35, 0.65)
	e.repCnt++
	localFrac := e.cfg.LocalFrac
	if localFrac <= 0 {
		localFrac = 0.25
	}
	localCap := e.cfg.LocalWindow
	if localCap == 0 {
		localCap = 24
	}
	e.localAcc += localFrac
	isLocal := false
	if e.localAcc >= 1.0 {
		e.localAcc -= 1.0
		isLocal = true
	}
	if isLocal && winLen > localCap {
		winLen = localCap
	} else {
		isLocal = false
	}
	wl := winR - uint32(winLen) + 1

	e.xorAcc += e.cfg.XORFrac
	isXOR := false
	if e.xorAcc >= 1.0 {
		e.xorAcc -= 1.0
		isXOR = true
	}
	// Local short-horizon repairs always use dense GF(2^8) so any 1-3 local erasures close in 1 step.
	if isLocal {
		isXOR = false
	}
	deg := e.cfg.GFDegree
	if isXOR {
		deg = e.cfg.XORDegree
	}
	if deg > winLen {
		deg = winLen
	}
	if deg > maxRepairDegree {
		deg = maxRepairDegree
	}
	if deg == 0 {
		return RepairSymbol{}, false
	}
	e.seedCnt++
	seed16 := e.seedCnt
	seed := deriveSeed(e.secret, winR, seed16)

	ids := sampleEdgeIDs(seed, wl, winR, deg, e.cfg.EdgeCount, e.idScratch)
	e.idScratch = ids

	// Dynamic repair length: ONLY as large as the largest packet actually referenced!
	maxLen := 0
	for _, id := range ids {
		sl := &e.ring[id&encRingMask]
		if !sl.valid || sl.seq != id {
			return RepairSymbol{}, false
		}
		if len(sl.data) > maxLen {
			maxLen = len(sl.data)
		}
	}
	if maxLen == 0 {
		return RepairSymbol{}, false
	}

	pay := make([]byte, maxLen)
	for _, id := range ids {
		sl := &e.ring[id&encRingMask]
		if isXOR {
			xorRegion(pay[:len(sl.data)], sl.data)
		} else {
			gfMacRegion(pay[:len(sl.data)], sl.data, prngGFCoeff(seed, id))
		}
	}

	flagsDeg := deg & 0x7f
	if isXOR {
		flagsDeg |= 0x80
	}
	return RepairSymbol{
		WinR:     winR,
		WinLen:   winLen,
		FlagsDeg: flagsDeg,
		Seed16:   seed16,
		Payload:  pay,
	}, true
}

// ============================================================================
// Decoder (Braid-QUIC: CAP=256 Overflow-Safe + Dynamic Length + Wrap-Safe)
// ============================================================================

const (
	decRingSize = 8192
	decRingMask = decRingSize - 1
	maxPivots   = 512
	maxRowCap   = 256
	// decBufPoolMax bounds the free-list of packet buffers reclaimed from evicted slots.
	decBufPoolMax = 256
	// decStartupSlack is how far below the first sequence number seen the decoder still
	// accepts unknowns. The first packets of a connection can be lost or reordered like
	// any others, and a repair symbol never spans more than 255 packets.
	decStartupSlack = 256
	// recLogSize is the number of most recent sequence numbers for which the decoder
	// remembers "delivered through FEC recovery". It far outlives the payload ring, so
	// a late original of a recovered packet is still recognised as a duplicate after
	// its payload was evicted. One bit per sequence number: 32 KB.
	recLogSize = 1 << 18
	recLogMask = recLogSize - 1
)

type fixedRow struct {
	n   int
	col [maxRowCap]uint32
	val [maxRowCap]byte
}

func (r *fixedRow) clear() { r.n = 0 }

func (r *fixedRow) push(c uint32, v byte) bool {
	if r.n >= maxRowCap {
		return false
	}
	r.col[r.n] = c
	r.val[r.n] = v
	r.n++
	return true
}

func (r *fixedRow) findCol(c uint32) int {
	if r.n == 0 || seqLt(c, r.col[0]) || seqGt(c, r.col[r.n-1]) {
		return -1
	}
	lo, hi := 0, r.n-1
	for lo <= hi {
		mid := (lo + hi) >> 1
		if r.col[mid] == c {
			return mid
		}
		if seqLt(r.col[mid], c) {
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return -1
}

func (r *fixedRow) eraseAt(pos int) {
	copy(r.col[pos:r.n-1], r.col[pos+1:r.n])
	copy(r.val[pos:r.n-1], r.val[pos+1:r.n])
	r.n--
}

func (r *fixedRow) sortByCol() {
	for i := 1; i < r.n; i++ {
		kc, kv := r.col[i], r.val[i]
		j := i - 1
		for j >= 0 && seqGt(r.col[j], kc) {
			r.col[j+1] = r.col[j]
			r.val[j+1] = r.val[j]
			j--
		}
		r.col[j+1] = kc
		r.val[j+1] = kv
	}
}

// combineRows merges dst ^= factor * src into dst. Returns false on overflow (NEVER truncates!).
func combineRows(dst, src *fixedRow, factor byte, tmp *fixedRow) bool {
	tmp.clear()
	i, j := 0, 0
	for i < dst.n && j < src.n {
		if seqLt(dst.col[i], src.col[j]) {
			if !tmp.push(dst.col[i], dst.val[i]) {
				return false
			}
			i++
		} else if seqGt(dst.col[i], src.col[j]) {
			v := src.val[j]
			if factor != 1 {
				v = mulGF(v, factor)
			}
			if v != 0 && !tmp.push(src.col[j], v) {
				return false
			}
			j++
		} else {
			sv := src.val[j]
			if factor != 1 {
				sv = mulGF(sv, factor)
			}
			v := dst.val[i] ^ sv
			if v != 0 && !tmp.push(dst.col[i], v) {
				return false
			}
			i++
			j++
		}
	}
	for ; i < dst.n; i++ {
		if !tmp.push(dst.col[i], dst.val[i]) {
			return false
		}
	}
	for ; j < src.n; j++ {
		v := src.val[j]
		if factor != 1 {
			v = mulGF(v, factor)
		}
		if v != 0 && !tmp.push(src.col[j], v) {
			return false
		}
	}
	*dst = *tmp
	return true
}

type decSlot struct {
	valid bool
	seq   uint32
	data  []byte // [2B origLen LE][origPayload]
}

type pivotSlot struct {
	active   bool
	pivotCol uint32
	row      fixedRow
	payload  []byte // dynamic length!
}

type reinsItem struct {
	row     fixedRow
	payload []byte
}

// Decoder implements the receiving side of Braid-QUIC FEC.
type Decoder struct {
	mu           sync.Mutex
	secret       uint64
	edgeCount    uint8
	ring         [decRingSize]decSlot
	pivots       [maxPivots]pivotSlot
	colToPivot   [decRingSize]int16
	activeList   []uint16
	freeList     []uint16
	scratchRow   fixedRow
	solvedQ      []uint32
	reinsBuf     []reinsItem
	idScratch    []uint32
	bufPool      [][]byte // packet buffers reclaimed from evicted ring slots
	recLog       []uint64 // bitmap over (maxSeenSeq-recLogSize, maxSeenSeq]: recovered by FEC
	payScratch   []byte   // working copy of the repair payload being reduced
	minActiveSeq uint32
	maxSeenSeq   uint32
	seenAny      bool
	reorderSpan  uint32
	maxWinLen    uint32

	RecoveredCount uint64
	OverflowDrops  uint64
}

func NewDecoder(edgeCount uint8) *Decoder {
	if edgeCount == 0 {
		edgeCount = 4
	}
	d := &Decoder{
		secret:     0x6A09E667F3BCC908,
		edgeCount:  edgeCount,
		activeList: make([]uint16, 0, maxPivots),
		freeList:   make([]uint16, 0, maxPivots),
		solvedQ:    make([]uint32, 0, 256),
		reinsBuf:   make([]reinsItem, 0, 32),
		idScratch:  make([]uint32, 0, 256),
		recLog:     make([]uint64, recLogSize/64),
	}
	for i := range d.colToPivot {
		d.colToPivot[i] = -1
	}
	for i := maxPivots - 1; i >= 0; i-- {
		d.freeList = append(d.freeList, uint16(i))
	}
	return d
}

// SetSecret sets the 32-byte TLS 1.3 exported secret matching the sender.
func (d *Decoder) SetSecret(secret []byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if s, ok := foldSecret(secret); ok {
		d.secret = s
	}
}

func (d *Decoder) hasSeq(seq uint32) bool {
	sl := &d.ring[seq&decRingMask]
	return sl.valid && sl.seq == seq
}

func (d *Decoder) observeSeq(seq uint32) {
	if !d.seenAny {
		// The first sequence number to arrive is not necessarily the first one sent.
		// Leave room below it, so earlier packets can still be recovered or accepted.
		d.minActiveSeq = seq - decStartupSlack
		d.maxSeenSeq = seq
		d.seenAny = true
		return
	}
	if seqGt(seq, d.maxSeenSeq) {
		d.advanceRecLog(seq)
		d.maxSeenSeq = seq
	} else {
		span := uint32(d.maxSeenSeq - seq)
		if span < decRingSize/2 && span > d.reorderSpan {
			d.reorderSpan = span
		}
	}
}

func (d *Decoder) adaptiveEvict(winLen uint32) {
	if !d.seenAny {
		return
	}
	// Never let a short-window or tail-flush repair (winLen=1..32) shrink the
	// eviction horizon and prematurely destroy active full-window source packets or pivots!
	if winLen > d.maxWinLen {
		d.maxWinLen = winLen
	}
	effWin := d.maxWinLen
	if effWin < 64 {
		effWin = 64
	}
	horizon := 3*effWin + 128
	if 2*d.reorderSpan+128 > horizon {
		horizon = 2*d.reorderSpan + 128
	}
	if horizon > decRingSize-256 {
		horizon = decRingSize - 256
	}
	cutoff := d.maxSeenSeq - horizon
	if seqLt(d.minActiveSeq, cutoff) && cutoff-d.minActiveSeq >= decRingSize {
		// The peer's sequence number jumped further than the ring is wide. Stepping
		// minActiveSeq one by one would take up to 2^31 iterations per frame, so sweep
		// the ring once instead.
		d.evictAllBelow(cutoff)
		return
	}
	for seqLt(d.minActiveSeq, cutoff) {
		idx := d.minActiveSeq & decRingMask
		if d.ring[idx].valid && d.ring[idx].seq == d.minActiveSeq {
			d.ring[idx].valid = false
			d.recycleBuf(&d.ring[idx])
		}
		if pidx := d.colToPivot[idx]; pidx >= 0 && d.pivots[pidx].active && d.pivots[pidx].pivotCol == d.minActiveSeq {
			for ai, s := range d.activeList {
				if int16(s) == pidx {
					d.releasePivot(ai)
					break
				}
			}
		}
		d.minActiveSeq++
	}
}

// advanceRecLog clears the recovery-log bits of the sequence numbers that enter the
// log's range when maxSeenSeq moves up to newMax, so stale bits from one lap of the
// bitmap earlier are never read as current.
func (d *Decoder) advanceRecLog(newMax uint32) {
	if newMax-d.maxSeenSeq >= recLogSize {
		clear(d.recLog)
		return
	}
	for s := d.maxSeenSeq + 1; s != newMax+1; s++ {
		d.recLog[(s&recLogMask)>>6] &^= 1 << (s & 63)
	}
}

// wasRecovered reports whether seq was delivered through FEC recovery. It only knows
// about the most recent recLogSize sequence numbers; anything older reads as false.
func (d *Decoder) wasRecovered(seq uint32) bool {
	if seqGt(seq, d.maxSeenSeq) || d.maxSeenSeq-seq >= recLogSize {
		return false
	}
	return d.recLog[(seq&recLogMask)>>6]&(1<<(seq&63)) != 0
}

// evictAllBelow drops every source packet and pivot older than cutoff in O(ring) time.
func (d *Decoder) evictAllBelow(cutoff uint32) {
	for i := range d.ring {
		sl := &d.ring[i]
		if sl.valid && seqLt(sl.seq, cutoff) {
			sl.valid = false
			d.recycleBuf(sl)
		}
	}
	for ai := 0; ai < len(d.activeList); {
		if seqLt(d.pivots[d.activeList[ai]].pivotCol, cutoff) {
			d.releasePivot(ai)
		} else {
			ai++
		}
	}
	d.minActiveSeq = cutoff
}

// recycleBuf moves an evicted slot's packet buffer to the bounded free-list, so the
// decoder's memory tracks the active horizon rather than the full ring.
func (d *Decoder) recycleBuf(sl *decSlot) {
	if sl.data == nil {
		return
	}
	if len(d.bufPool) < decBufPoolMax {
		d.bufPool = append(d.bufPool, sl.data)
	}
	sl.data = nil
}

// slotData sizes sl.data to n bytes, reusing the slot's own buffer or a recycled one.
func (d *Decoder) slotData(sl *decSlot, n int) {
	if cap(sl.data) >= n {
		sl.data = sl.data[:n]
		return
	}
	if k := len(d.bufPool); k > 0 {
		b := d.bufPool[k-1]
		d.bufPool[k-1] = nil
		d.bufPool = d.bufPool[:k-1]
		if cap(b) >= n {
			sl.data = b[:n]
			return
		}
	}
	sl.data = make([]byte, n, (n+255)&^255)
}

func (d *Decoder) releasePivot(aidx int) {
	slot := d.activeList[aidx]
	if idx := d.pivots[slot].pivotCol & decRingMask; d.colToPivot[idx] == int16(slot) {
		d.colToPivot[idx] = -1
	}
	d.pivots[slot].active = false
	d.freeList = append(d.freeList, slot)
	last := len(d.activeList) - 1
	d.activeList[aidx] = d.activeList[last]
	d.activeList = d.activeList[:last]
}

func (d *Decoder) allocPivot() uint16 {
	if n := len(d.freeList); n > 0 {
		s := d.freeList[n-1]
		d.freeList = d.freeList[:n-1]
		return s
	}
	best := 0
	bc := d.pivots[d.activeList[0]].pivotCol
	for i := 1; i < len(d.activeList); i++ {
		pc := d.pivots[d.activeList[i]].pivotCol
		if seqLt(pc, bc) {
			bc = pc
			best = i
		}
	}
	slot := d.activeList[best]
	d.releasePivot(best)
	d.freeList = d.freeList[:len(d.freeList)-1]
	return slot
}

func ensureLen(b []byte, n int) []byte {
	if len(b) >= n {
		return b
	}
	if cap(b) >= n {
		old := len(b)
		b = b[:n]
		clear(b[old:])
		return b
	}
	nb := make([]byte, n)
	copy(nb, b)
	return nb
}

// RecoveredPacket holds a lost source packet recovered by Braid-QUIC FEC.
type RecoveredPacket struct {
	Seq  uint32
	Data []byte
}

func (d *Decoder) markRecovered(seq uint32, framed []byte, isRepair bool, recoveredOut *[]RecoveredPacket) {
	if seqLt(seq, d.minActiveSeq) || d.hasSeq(seq) {
		return
	}
	if len(framed) < 2 {
		return
	}
	origLen := int(binary.LittleEndian.Uint16(framed[:2]))
	if origLen > len(framed)-2 {
		// Safety guard against malformed/truncated frame
		return
	}
	exactFramed := framed[:2+origLen]

	sl := &d.ring[seq&decRingMask]
	d.slotData(sl, len(exactFramed))
	copy(sl.data, exactFramed)
	sl.seq = seq
	sl.valid = true

	if isRepair {
		d.RecoveredCount++
		d.recLog[(seq&recLogMask)>>6] |= 1 << (seq & 63)
		cp := make([]byte, origLen)
		copy(cp, exactFramed[2:])
		*recoveredOut = append(*recoveredOut, RecoveredPacket{Seq: seq, Data: cp})
	}
}

func (d *Decoder) insertEq(row *fixedRow, pay []byte, recoveredOut *[]RecoveredPacket) {
	for row.n > 0 {
		lead := row.col[0]
		pidx := d.colToPivot[lead&decRingMask]
		if pidx < 0 || !d.pivots[pidx].active || d.pivots[pidx].pivotCol != lead {
			break
		}
		factor := row.val[0]
		if !combineRows(row, &d.pivots[pidx].row, factor, &d.scratchRow) {
			d.OverflowDrops++
			return
		}
		pbuf := d.pivots[pidx].payload
		pay = ensureLen(pay, len(pbuf))
		gfMacRegion(pay, pbuf, factor)
	}
	if row.n == 0 {
		return
	}
	pcol := row.col[0]
	pval := row.val[0]
	if pval != 1 {
		invP := invGF(pval)
		gfMulRegion(pay, invP)
		for i := 0; i < row.n; i++ {
			row.val[i] = mulGF(row.val[i], invP)
		}
	}
	for idx := 1; idx < row.n; {
		col := row.col[idx]
		pidx := d.colToPivot[col&decRingMask]
		if pidx >= 0 && d.pivots[pidx].active && d.pivots[pidx].pivotCol == col {
			factor := row.val[idx]
			if !combineRows(row, &d.pivots[pidx].row, factor, &d.scratchRow) {
				d.OverflowDrops++
				return
			}
			pbuf := d.pivots[pidx].payload
			pay = ensureLen(pay, len(pbuf))
			gfMacRegion(pay, pbuf, factor)
			idx = 1
		} else {
			idx++
		}
	}
	if row.n == 1 {
		sc := row.col[0]
		if !d.hasSeq(sc) && seqGe(sc, d.minActiveSeq) {
			d.markRecovered(sc, pay, true, recoveredOut)
			d.solvedQ = append(d.solvedQ, sc)
		}
		return
	}
	slot := d.allocPivot()
	d.pivots[slot].active = true
	d.pivots[slot].pivotCol = pcol
	d.pivots[slot].row = *row
	d.pivots[slot].payload = make([]byte, len(pay))
	copy(d.pivots[slot].payload, pay)
	d.colToPivot[pcol&decRingMask] = int16(slot)
	d.activeList = append(d.activeList, slot)
}

func (d *Decoder) cascadeQueue(recoveredOut *[]RecoveredPacket) {
	for qh := 0; qh < len(d.solvedQ); qh++ {
		s := d.solvedQ[qh]
		if !d.hasSeq(s) {
			continue
		}
		sdata := d.ring[s&decRingMask].data
		d.reinsBuf = d.reinsBuf[:0]

		for ai := 0; ai < len(d.activeList); {
			slot := d.activeList[ai]
			p := &d.pivots[slot]
			pos := p.row.findCol(s)
			if pos < 0 {
				ai++
				continue
			}
			p.payload = ensureLen(p.payload, len(sdata))
			gfMacRegion(p.payload, sdata, p.row.val[pos])
			wasPivot := p.pivotCol == s
			p.row.eraseAt(pos)

			if p.row.n == 0 {
				d.releasePivot(ai)
			} else if p.row.n == 1 {
				sc := p.row.col[0]
				cv := p.row.val[0]
				if cv != 1 {
					gfMulRegion(p.payload, invGF(cv))
				}
				solvedPay := p.payload
				d.releasePivot(ai)
				if !d.hasSeq(sc) && seqGe(sc, d.minActiveSeq) {
					d.markRecovered(sc, solvedPay, true, recoveredOut)
					d.solvedQ = append(d.solvedQ, sc)
				}
			} else if wasPivot {
				d.reinsBuf = append(d.reinsBuf, reinsItem{row: p.row, payload: p.payload})
				d.releasePivot(ai)
			} else {
				ai++
			}
		}
		for i := range d.reinsBuf {
			d.insertEq(&d.reinsBuf[i].row, d.reinsBuf[i].payload, recoveredOut)
		}
	}
	d.solvedQ = d.solvedQ[:0]
}

// OnSourcePacket records a received 1-RTT source packet's plaintext frames and returns
// (recoveredPackets, alreadyHadSeq). If alreadyHadSeq is true, this packet was already
// recovered by FEC earlier, so the caller can skip duplicate Datagram/frame delivery.
func (d *Decoder) OnSourcePacket(seq uint32, plaintext []byte) ([]RecoveredPacket, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.observeSeq(seq)
	// Evict before touching the ring, so everything still active lies within one ring
	// width of maxSeenSeq and two live sequence numbers can never share a slot.
	d.adaptiveEvict(128)
	if d.hasSeq(seq) {
		return nil, true
	}
	if seqLt(seq, d.minActiveSeq) {
		// The payload is gone, but the recovery log still knows whether this packet's
		// frames were already delivered through FEC. A late original that was never
		// recovered is new to the application and must be handled normally.
		return nil, d.wasRecovered(seq)
	}

	// Write [2B origLen LE][plaintext] straight into the ring slot.
	sl := &d.ring[seq&decRingMask]
	d.slotData(sl, 2+len(plaintext))
	binary.LittleEndian.PutUint16(sl.data[:2], uint16(len(plaintext)))
	copy(sl.data[2:], plaintext)
	sl.seq = seq
	sl.valid = true

	var recovered []RecoveredPacket
	if len(d.activeList) > 0 {
		d.solvedQ = d.solvedQ[:0]
		d.solvedQ = append(d.solvedQ, seq)
		d.cascadeQueue(&recovered)
	}
	return recovered, false
}

// OnRepairSymbol processes an encrypted 1-RTT FEC_REPAIR frame and returns all
// newly recovered original source packet payloads (exact original byte lengths!).
func (d *Decoder) OnRepairSymbol(sym RepairSymbol) []RecoveredPacket {
	d.mu.Lock()
	defer d.mu.Unlock()

	if sym.WinLen == 0 || len(sym.Payload) < 2 {
		return nil
	}
	isXOR := sym.IsXOR()
	deg := sym.Deg()
	if deg == 0 || deg > sym.WinLen {
		return nil
	}
	// Only a well-formed symbol may advance the window.
	wl := sym.WinR - uint32(sym.WinLen) + 1
	d.observeSeq(sym.WinR)
	d.adaptiveEvict(uint32(sym.WinLen))
	seed := deriveSeed(d.secret, sym.WinR, sym.Seed16)

	ids := sampleEdgeIDs(seed, wl, sym.WinR, deg, d.edgeCount, d.idScratch)
	d.idScratch = ids

	// Reduce a scratch copy: whatever survives is copied again into a ring slot or pivot.
	buf := append(d.payScratch[:0], sym.Payload...)
	defer func() { d.payScratch = buf[:0] }()

	var row fixedRow
	for _, id := range ids {
		if d.hasSeq(id) {
			sdata := d.ring[id&decRingMask].data
			buf = ensureLen(buf, len(sdata))
			if isXOR {
				xorRegion(buf, sdata)
			} else {
				gfMacRegion(buf, sdata, prngGFCoeff(seed, id))
			}
		} else if seqGe(id, d.minActiveSeq) {
			coeff := byte(1)
			if !isXOR {
				coeff = prngGFCoeff(seed, id)
			}
			if !row.push(id, coeff) {
				d.OverflowDrops++
				return nil
			}
		} else {
			return nil // references expired packet
		}
	}
	if row.n == 0 {
		return nil
	}

	var recovered []RecoveredPacket
	if row.n == 1 {
		sc := row.col[0]
		cv := row.val[0]
		if cv != 1 {
			gfMulRegion(buf, invGF(cv))
		}
		d.markRecovered(sc, buf, true, &recovered)
		if len(d.activeList) > 0 {
			d.solvedQ = d.solvedQ[:0]
			d.solvedQ = append(d.solvedQ, sc)
			d.cascadeQueue(&recovered)
		}
		return recovered
	}

	row.sortByCol()
	d.solvedQ = d.solvedQ[:0]
	d.insertEq(&row, buf, &recovered)
	if len(d.solvedQ) > 0 {
		d.cascadeQueue(&recovered)
	}
	return recovered
}
