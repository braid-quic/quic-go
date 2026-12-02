package quic

import (
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apernet/quic-go/internal/fec"
	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/internal/utils/ringbuffer"
	"github.com/apernet/quic-go/internal/wire"
)

// fecPayloadHeadroom is the payload space the packer keeps free in every FEC source
// packet. It covers the FEC_SOURCE tag on the packet itself and the extra framing of a
// repair symbol derived from it, so that symbol still fits into a packet of the same size.
// SendDatagram subtracts the same amount, so it never accepts a datagram the packer
// would then be unable to send.
const fecPayloadHeadroom protocol.ByteCount = 24

const (
	maxFECRepairQueueLen = 2048
	// initialAdaptiveLoss seeds a fresh adaptive FEC encoder before the first 12 resolved
	// packets return from the wire (OptimalRedundancy(0.08) ~ 16% startup overhead; drops
	// to the 3% floor immediately on the first lossless ACK batch).
	initialAdaptiveLoss = 0.08
	// lossEstConfidenceZ adds a 1.0-sigma one-sided upper confidence margin
	// z_est * sqrt(p*(1-p)/N_eff) when sizing FEC from a noisy wire-loss sample, so
	// finite-sample estimation dips below true loss do not starve the sliding window
	// while remaining strictly 0 when p == 0 (lossless / congestion-only links) and
	// keeping high-loss steady-state wire overhead tight near Formula 2's Shannon target.
	lossEstConfidenceZ = 1.0
	// seqToPNRingSize must exceed 1.5 * BDP in source packets so FECRecoveredFrame can
	// still resolve the QUIC packet number on high-BDP links (e.g. 1 Gbps / 200 ms RTT).
	seqToPNRingSize = 32768
	seqToPNRingMask = seqToPNRingSize - 1
)

type seqPNEntry struct {
	valid bool
	seq   uint32
	pn    protocol.PacketNumber
}

// fecController bridges the Braid-QUIC FEC codec (internal/fec) into quic-go's 1-RTT
// encrypted packet packer, native QUIC pacer, loss recovery (FECRecoveredFrame ->
// MarkFECRecovered), and BBRv3 congestion control. Redundancy is always auto-adaptive.
type fecController struct {
	active atomic.Bool

	enc *fec.Encoder
	dec *fec.Decoder

	mu               sync.Mutex
	queue            ringbuffer.RingBuffer[*wire.FECRepairFrame]
	pendingRecovered []uint32
	seqToPN          []seqPNEntry // allocated in Activate
	hasData          func()
	burstPkts        int
	idleDebounce     time.Duration // RTT-adaptive: clamp(0.04 * minRTT, 2ms, 10ms)
	recentMaxQ       time.Duration // 2-RTT peak queuing delay (phase-aligned with WireLossRate EWMA)
	recentMaxQAt     time.Time
	idleTimer        *time.Timer
	idleArmed        bool      // idleTimer is pending and will call onIdleBurstEdge
	lastSourceAt     time.Time // when the most recent non-FIN source packet was packed
	closed           bool

	repairsSent          atomic.Uint64
	repairsReceived      atomic.Uint64
	packetsRecovered     atomic.Uint64
	retransmissionsSaved atomic.Uint64
}

func newFECController(hasData func()) *fecController {
	// The codec state (roughly 1.5 MB) is only allocated in Activate, once the handshake
	// or 1-RTT control channel has confirmed that the peer negotiated FEC. Before that,
	// a connection costs nothing.
	return &fecController{
		hasData: hasData,
	}
}

// Activate enables encrypted 1-RTT adaptive FEC using the TLS 1.3 ExportKeyingMaterial
// secret. It allocates the encoder, decoder and seq-to-PN ring. Calling it again once
// active or after Close is a no-op.
func (fc *fecController) Activate(tlsSecret []byte) {
	if fc.active.Load() {
		return
	}
	fc.mu.Lock()
	if fc.active.Load() || fc.closed {
		fc.mu.Unlock()
		return
	}
	cfg := fec.ConfigForLoss(initialAdaptiveLoss)
	enc := fec.NewEncoder(cfg)
	dec := fec.NewDecoder(cfg.EdgeCount)
	if len(tlsSecret) > 0 {
		enc.SetSecret(tlsSecret)
		dec.SetSecret(tlsSecret)
	}
	fc.enc = enc
	fc.dec = dec
	fc.seqToPN = make([]seqPNEntry, seqToPNRingSize)
	fc.pendingRecovered = make([]uint32, 0, 64)
	fc.active.Store(true)
	fc.mu.Unlock()
}

func (fc *fecController) IsActive() bool {
	return fc != nil && fc.active.Load()
}

// PeekSourceSeq returns the sequence number the next ReserveSourceSeq call will return.
// The packer uses it to check that the FEC_SOURCE frame fits before consuming the number:
// a reserved but unsent sequence number would leave a permanent hole in the coding window.
func (fc *fecController) PeekSourceSeq() uint32 {
	return fc.enc.PeekSeq()
}

// ReserveSourceSeq reserves the next 32-bit FEC source sequence number.
func (fc *fecController) ReserveSourceSeq() uint32 {
	return fc.enc.ReserveSeq()
}

// MapSeqToPN records the mapping from FEC source sequence number to QUIC 1-RTT PacketNumber
// so incoming FECRecoveredFrames can cancel spurious QUIC retransmissions via MarkFECRecovered.
func (fc *fecController) MapSeqToPN(seq uint32, pn protocol.PacketNumber) {
	if !fc.IsActive() {
		return
	}
	fc.mu.Lock()
	fc.seqToPN[seq&seqToPNRingMask] = seqPNEntry{valid: true, seq: seq, pn: pn}
	fc.mu.Unlock()
}

// LookupPN retrieves the QUIC PacketNumber for a given FEC source sequence number.
func (fc *fecController) LookupPN(seq uint32) (protocol.PacketNumber, bool) {
	if !fc.IsActive() {
		return protocol.InvalidPacketNumber, false
	}
	fc.mu.Lock()
	defer fc.mu.Unlock()
	e := &fc.seqToPN[seq&seqToPNRingMask]
	if e.valid && e.seq == seq {
		e.valid = false // consume once
		return e.pn, true
	}
	return protocol.InvalidPacketNumber, false
}

// UpdateObservedLoss dynamically adjusts Braid-QUIC redundancy using closed-form
// analytical equations (zero step-bucket presets!):
//  1. One-sided estimation confidence bound (when effSamples > 0 and wireLoss > 0):
//     eps_ucb = min(0.72, wireLoss + 1.25 * sqrt(wireLoss*(1-wireLoss)/N_eff))
//  2. Smooth logistic queuing-delay confidence:
//     r_q = (max(latestRTT, smoothedRTT) - minRTT) / max(20ms, 0.10 * minRTT)
//     w_rand = 1 / (1 + exp(6 * (r_q - 0.85)))
//  3. Direct loss-driven geometry & finite-window CLT redundancy:
//     ConfigForLoss(eps_ucb * w_rand)
//
// Also updates the RTT-adaptive burst-tail debounce T_debounce = clamp(0.04*minRTT, 2ms, 10ms).
func (fc *fecController) UpdateObservedLoss(wireLoss float64, effSamples float64, latestRTT, smoothedRTT, minRTT time.Duration) {
	if !fc.IsActive() {
		return
	}
	if minRTT > 0 {
		deb := time.Duration(float64(minRTT) * 0.04)
		if deb < 2*time.Millisecond {
			deb = 2 * time.Millisecond
		}
		if deb > 10*time.Millisecond {
			deb = 10 * time.Millisecond
		}
		fc.mu.Lock()
		fc.idleDebounce = deb
		fc.mu.Unlock()
	}
	if wireLoss < 0 {
		return
	}
	lossEst := wireLoss
	if lossEst > 0 && lossEst < 1 && effSamples > 0 {
		lossEst += lossEstConfidenceZ * math.Sqrt(lossEst*(1.0-lossEst)/effSamples)
		if lossEst > 0.72 {
			lossEst = 0.72
		}
	}
	wRand := 1.0
	if minRTT > 0 {
		refRTT := latestRTT
		if smoothedRTT > refRTT {
			refRTT = smoothedRTT
		}
		var qNow time.Duration
		if refRTT > minRTT {
			qNow = refRTT - minRTT
		}
		now := time.Now()
		holdWin := 2 * minRTT
		if holdWin < 200*time.Millisecond {
			holdWin = 200 * time.Millisecond
		}
		fc.mu.Lock()
		if qNow >= fc.recentMaxQ || now.Sub(fc.recentMaxQAt) > holdWin {
			fc.recentMaxQ = qNow
			fc.recentMaxQAt = now
		}
		effQ := fc.recentMaxQ
		fc.mu.Unlock()
		if effQ > 0 {
			qScale := math.Max(float64(20*time.Millisecond), float64(minRTT)*0.10)
			rq := float64(effQ) / qScale
			wRand = 1.0 / (1.0 + math.Exp(6.0*(rq-0.85)))
		}
	}
	effRandLoss := lossEst * wRand
	fc.enc.SetLossRate(effRandLoss)
}

// Close stops any active burst-tail flush timer cleanly on connection teardown.
func (fc *fecController) Close() {
	if fc == nil {
		return
	}
	fc.mu.Lock()
	fc.closed = true
	if fc.idleTimer != nil {
		fc.idleTimer.Stop()
		fc.idleTimer = nil
	}
	fc.mu.Unlock()
}

// idleBurstDebounceLocked returns how long the sender has to stay silent before a burst
// counts as finished.
func (fc *fecController) idleBurstDebounceLocked() time.Duration {
	if fc.idleDebounce > 0 {
		return fc.idleDebounce
	}
	return 8 * time.Millisecond
}

// onIdleBurstEdge fires ONCE after 8 ms of source-packet silence (app-limited burst end),
// emitting tight-horizon GF(2^8) tail repairs for non-FIN bursts (WebSocket, RPC, 60fps video,
// HTTP/3 chunks) while adding 0.00% overhead to continuous bulk downloads (gap < 1 ms)!
//
// The timer is not pushed back on every source packet; that would be a timer-heap
// operation per packet. OnSourcePacked only records the time, and the timer, when it
// fires, checks whether the silence has really lasted long enough and otherwise re-arms
// itself for the remainder. A continuous flow thus costs one timer wake-up per debounce
// interval instead of one timer reset per packet.
func (fc *fecController) onIdleBurstEdge() {
	fc.mu.Lock()
	if fc.closed || !fc.IsActive() || fc.burstPkts <= 0 {
		fc.idleArmed = false
		fc.mu.Unlock()
		return
	}
	if wait := fc.idleBurstDebounceLocked() - time.Since(fc.lastSourceAt); wait > 0 {
		fc.idleTimer.Reset(wait)
		fc.mu.Unlock()
		return
	}
	fc.idleArmed = false
	bp := fc.burstPkts
	fc.burstPkts = 0
	fc.mu.Unlock()

	syms := fc.enc.FlushBurstTail(bp)
	if len(syms) == 0 {
		return
	}
	fc.mu.Lock()
	if fc.closed {
		fc.mu.Unlock()
		return
	}
	for _, s := range syms {
		if fc.queue.Len() >= maxFECRepairQueueLen {
			_ = fc.queue.PopFront()
		}
		fc.queue.PushBack(&wire.FECRepairFrame{
			WinR:     s.WinR,
			WinLen:   s.WinLen,
			FlagsDeg: s.FlagsDeg,
			Seed16:   s.Seed16,
			Data:     s.Payload,
		})
	}
	fc.mu.Unlock()
	if fc.hasData != nil {
		fc.hasData()
	}
}

// OnSourcePacked feeds the exact plaintext frames of a 1-RTT source packet into the
// Braid-QUIC encoder and enqueues any generated dynamic-length FECRepairFrames into
// QUIC's native paced sending loop via hasData().
func (fc *fecController) OnSourcePacked(seq uint32, plaintextFrames []byte, isFin bool) {
	if !fc.IsActive() || len(plaintextFrames) == 0 {
		return
	}
	flushTail := 0
	var tailCap uint8
	if isFin {
		flushTail = fc.enc.AdaptiveTailFlushCount()
		fc.mu.Lock()
		bp := fc.burstPkts + 1
		fc.mu.Unlock()
		if bp > 255 {
			bp = 255
		}
		tailCap = uint8(bp)
	}
	syms := fc.enc.AddSourcePacketScoped(seq, plaintextFrames, flushTail, tailCap)

	fc.mu.Lock()
	if !fc.closed {
		if isFin {
			// The FIN already carried its tail repairs. A pending timer finds no burst
			// left and disarms itself.
			fc.burstPkts = 0
		} else {
			fc.burstPkts++
			fc.lastSourceAt = time.Now()
			if !fc.idleArmed {
				fc.idleArmed = true
				if fc.idleTimer == nil {
					fc.idleTimer = time.AfterFunc(fc.idleBurstDebounceLocked(), fc.onIdleBurstEdge)
				} else {
					fc.idleTimer.Reset(fc.idleBurstDebounceLocked())
				}
			}
		}
		for _, s := range syms {
			if fc.queue.Len() >= maxFECRepairQueueLen {
				_ = fc.queue.PopFront()
			}
			fc.queue.PushBack(&wire.FECRepairFrame{
				WinR:     s.WinR,
				WinLen:   s.WinLen,
				FlagsDeg: s.FlagsDeg,
				Seed16:   s.Seed16,
				Data:     s.Payload,
			})
		}
	}
	fc.mu.Unlock()
	if len(syms) > 0 && fc.hasData != nil {
		fc.hasData()
	}
}

func (fc *fecController) PeekRepair() *wire.FECRepairFrame {
	if !fc.IsActive() {
		return nil
	}
	fc.mu.Lock()
	defer fc.mu.Unlock()
	if fc.queue.Empty() {
		return nil
	}
	return fc.queue.PeekFront()
}

// PopRepair removes the front repair frame after it was written into a packet.
func (fc *fecController) PopRepair() {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	if !fc.queue.Empty() {
		_ = fc.queue.PopFront()
		fc.repairsSent.Add(1)
	}
}

// DropRepair discards the front repair frame without sending it. It does not count
// towards FECRepairsSent.
func (fc *fecController) DropRepair() {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	if !fc.queue.Empty() {
		_ = fc.queue.PopFront()
	}
}

func (fc *fecController) HasPendingRecovered() bool {
	if !fc.IsActive() {
		return false
	}
	fc.mu.Lock()
	defer fc.mu.Unlock()
	return len(fc.pendingRecovered) > 0
}

// maxRecoveredSeqsPerFrame caps how many sequence numbers one FECRecoveredFrame carries.
const maxRecoveredSeqsPerFrame = 96

// PopRecoveredFrame builds a compact encrypted FECRecoveredFrame to piggyback on the next
// outgoing 1-RTT packet. It carries as many pending sequence numbers as fit into maxLen
// (at most maxRecoveredSeqsPerFrame) and leaves the rest queued for the next packet.
// It returns nil, dequeuing nothing, if not even one sequence number fits.
func (fc *fecController) PopRecoveredFrame(maxLen protocol.ByteCount, v protocol.Version) *wire.FECRecoveredFrame {
	if !fc.IsActive() {
		return nil
	}
	fc.mu.Lock()
	defer fc.mu.Unlock()
	n := min(len(fc.pendingRecovered), maxRecoveredSeqsPerFrame)
	probe := wire.FECRecoveredFrame{Seqs: fc.pendingRecovered[:n]}
	for n > 0 && probe.Length(v) > maxLen {
		n--
		probe.Seqs = fc.pendingRecovered[:n]
	}
	if n == 0 {
		return nil
	}
	seqs := make([]uint32, n)
	copy(seqs, fc.pendingRecovered[:n])
	// Compact in place so the backing array is reused instead of leaking its head.
	fc.pendingRecovered = append(fc.pendingRecovered[:0], fc.pendingRecovered[n:]...)
	return &wire.FECRecoveredFrame{Seqs: seqs}
}

func (fc *fecController) enqueueRecoveredSeqs(recs []fec.RecoveredPacket) {
	if len(recs) == 0 {
		return
	}
	fc.packetsRecovered.Add(uint64(len(recs)))
	fc.mu.Lock()
	for _, r := range recs {
		if len(fc.pendingRecovered) < 4096 {
			fc.pendingRecovered = append(fc.pendingRecovered, r.Seq)
		}
	}
	fc.mu.Unlock()
	if fc.hasData != nil {
		fc.hasData()
	}
}

func (fc *fecController) OnSourceReceived(seq uint32, plaintextFrames []byte) ([][]byte, bool) {
	if !fc.IsActive() || len(plaintextFrames) == 0 {
		return nil, false
	}
	recs, alreadyHad := fc.dec.OnSourcePacket(seq, plaintextFrames)
	if len(recs) == 0 {
		return nil, alreadyHad
	}
	fc.enqueueRecoveredSeqs(recs)
	out := make([][]byte, len(recs))
	for i, r := range recs {
		out[i] = r.Data
	}
	return out, alreadyHad
}

func (fc *fecController) OnRepairReceived(f *wire.FECRepairFrame) [][]byte {
	if !fc.IsActive() || f == nil {
		return nil
	}
	fc.repairsReceived.Add(1)
	recs := fc.dec.OnRepairSymbol(fec.RepairSymbol{
		WinR:     f.WinR,
		WinLen:   f.WinLen,
		FlagsDeg: f.FlagsDeg,
		Seed16:   f.Seed16,
		Payload:  f.Data,
	})
	if len(recs) == 0 {
		return nil
	}
	fc.enqueueRecoveredSeqs(recs)
	out := make([][]byte, len(recs))
	for i, r := range recs {
		out[i] = r.Data
	}
	return out
}
