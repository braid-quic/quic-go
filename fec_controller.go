package quic

import (
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go/internal/fec"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/utils/ringbuffer"
	"github.com/sagernet/quic-go/internal/wire"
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
	// lossEstConfidenceZ adds a 0.5-sigma one-sided upper confidence margin
	// z_est * sqrt(p*(1-p)/N_eff) when sizing FEC from a noisy wire-loss sample, paired
	// with excess burst variability estimation so finite-sample estimation dips and
	// Gilbert-Elliott fades do not starve the sliding window while remaining strictly 0
	// on lossless links and tight near Formula 2's Shannon target on stationary BEC.
	lossEstConfidenceZ = 0.5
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
	burstPkts         int
	burstRepairs      int           // proactive repairs already emitted during the current burst
	idleDebounce      time.Duration // RTT-adaptive: clamp(0.04 * minRTT, 2ms, 10ms)
	idleRamp          time.Duration // RTT-adaptive smooth tail-flush ramp: clamp(0.25 * minRTT, 20ms, 60ms)
	maxUncoveredWait  time.Duration // RTT-adaptive sparse-stream repair deadline: clamp(0.18 * minRTT, 10ms, 40ms)
	pktInterval       time.Duration // EWMA of active within-burst inter-packet spacing (for RTT window time cap)
	oldestUncoveredAt time.Time     // timestamp of oldest source packet since the last emitted repair
	recentMaxQ        time.Duration // 2-RTT peak queuing delay (phase-aligned with WireLossRate EWMA)
	recentMaxQAt      time.Time
	lastMinRTT        time.Duration // detects upward base-RTT shifts (e.g. ProbeRTT reroute)
	randLossEst       float64       // queue- & policer-decoupled baseline random erasure estimate
	burstExcessEst    float64       // queue- & policer-decoupled excess burst variability beyond i.i.d. BEC
	hasRandLoss       bool
	hasRepairedAny    bool   // true once at least one FEC_REPAIR frame has been transmitted
	maxRepairedSeq    uint32 // highest source sequence covered by any transmitted FEC_REPAIR frame
	lastLossUpdateAt  time.Time
	clock             func() time.Time // time.Now, replaceable in tests
	idleTimer         *time.Timer
	idleArmed         bool      // idleTimer is pending and will call onIdleBurstEdge
	lastSourceAt      time.Time // when the most recent non-FIN source packet was packed
	lastIdleEdgeAt    time.Time // when stage-1 idle burst edge last fired (eliminates T_debounce rate cliff)
	tailAcc           float64   // fractional accumulator for smoothly attenuated periodic tail flushes
	pendingTailRemain int       // stage-2 remaining tail repairs if silence persists past idleDebounce+idleRamp
	pendingTailBurst  int       // burst packet count carried over to stage-2 flush
	closed            bool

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
		clock:   time.Now,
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

// ActiveRedundancy returns the encoder's current target repair redundancy ratio,
// or 0 when FEC is inactive.
func (fc *fecController) ActiveRedundancy() float64 {
	if !fc.IsActive() {
		return 0
	}
	return fc.enc.RedundancyRatio()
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
	pn, found, _ := fc.LookupValidPN(seq)
	return pn, found
}

// LookupValidPN validates that seq could legitimately have been recovered by a previously
// transmitted FEC_REPAIR frame (defending against optimistic FEC_RECOVERED spoofing before
// any repair covering seq was ever sent) and consumes its seq->PN mapping at most once.
func (fc *fecController) LookupValidPN(seq uint32) (pn protocol.PacketNumber, found bool, valid bool) {
	if !fc.IsActive() {
		return protocol.InvalidPacketNumber, false, true
	}
	fc.mu.Lock()
	defer fc.mu.Unlock()
	if !fc.hasRepairedAny || int32(seq-fc.maxRepairedSeq) > 0 {
		return protocol.InvalidPacketNumber, false, false
	}
	e := &fc.seqToPN[seq&seqToPNRingMask]
	if e.valid && e.seq == seq {
		e.valid = false // consume once
		return e.pn, true, true
	}
	return protocol.InvalidPacketNumber, false, true
}

// UpdateObservedLoss dynamically adjusts Braid-QUIC redundancy using closed-form
// analytical equations (zero step-bucket presets!):
//  1. Smooth logistic queuing-delay confidence:
//     r_q = (max(latestRTT, smoothedRTT) - minRTT) / max(20ms, 0.10 * minRTT)
//     w_rand = 1 / (1 + exp(6 * (r_q - 0.85)))
//  2. Queue- & policer-decoupled continuous random-loss & burst-variability estimators:
//     - Because eps_total >= eps_rand always holds, downward moves (wireLoss < randLossEst)
//       track unconditionally with time constant 0.35 * RTT.
//     - Upward moves (wireLoss >= randLossEst) are gated by w_rand^2 (and frozen while
//       freezeUp is true during policer hold or ProbeBW-Up overshooting), so transient queues
//       hold the learned random-loss baseline instead of zeroing out FEC, while congestion
//       tail-drops and policer bursts never inflate redundancy.
//     - burstExcessEst tracks excess burst variability beyond i.i.d. BEC with the same
//       queue/policer decoupling (and resets to 0 whenever policerActive is true).
//  3. Finite-sample confidence bound + excess burst headroom + loss-driven geometry:
//     eps_design = min(0.72, eps_rand + z_est*sqrt(eps_rand*(1-eps_rand)/N_eff) + min(burstExcess, eps_rand))
//     ConfigForLoss(eps_design)
//
// Returns the active redundancy ratio (or -1 if unchanged).
// Also updates the RTT-adaptive burst-tail debounce T_debounce = clamp(0.04*minRTT, 2ms, 10ms).
func (fc *fecController) UpdateObservedLoss(wireLoss, effSamples, burstExcess float64, latestRTT, smoothedRTT, minRTT time.Duration, policerActive, freezeUp bool, bbrRandLoss float64) float64 {
	if !fc.IsActive() {
		return -1
	}
	if minRTT > 0 {
		deb := time.Duration(float64(minRTT) * 0.04)
		if deb < 2*time.Millisecond {
			deb = 2 * time.Millisecond
		}
		if deb > 10*time.Millisecond {
			deb = 10 * time.Millisecond
		}
		ramp := time.Duration(float64(minRTT) * 0.25)
		if ramp < 20*time.Millisecond {
			ramp = 20 * time.Millisecond
		}
		if ramp > 60*time.Millisecond {
			ramp = 60 * time.Millisecond
		}
		maxUnc := time.Duration(float64(minRTT) * 0.18)
		if maxUnc < 10*time.Millisecond {
			maxUnc = 10 * time.Millisecond
		}
		if maxUnc > 40*time.Millisecond {
			maxUnc = 40 * time.Millisecond
		}
		fc.mu.Lock()
		fc.idleDebounce = deb
		fc.idleRamp = ramp
		fc.maxUncoveredWait = maxUnc
		fc.mu.Unlock()
	}
	if wireLoss < 0 {
		return -1
	}
	now := fc.clock()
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
		holdWin := 2 * minRTT
		if holdWin < 200*time.Millisecond {
			holdWin = 200 * time.Millisecond
		}
		fc.mu.Lock()
		if fc.lastMinRTT > 0 && minRTT > fc.lastMinRTT {
			// Base RTT stepped up (e.g. ProbeRTT discovered a longer route): rebase recentMaxQ
			// immediately so old route delay is not mistaken for standing queue for holdWin.
			delta := minRTT - fc.lastMinRTT
			if fc.recentMaxQ > delta {
				fc.recentMaxQ -= delta
			} else {
				fc.recentMaxQ = 0
			}
		}
		fc.lastMinRTT = minRTT
		if qNow >= fc.recentMaxQ || now.Sub(fc.recentMaxQAt) > holdWin {
			fc.recentMaxQ = qNow
			fc.recentMaxQAt = now
		}
		effQ := fc.recentMaxQ
		fc.mu.Unlock()
		if effQ > 0 {
			qScale := math.Max(float64(8*time.Millisecond), float64(minRTT)*0.10)
			rq := float64(effQ) / qScale
			wRand = 1.0 / (1.0 + math.Exp(6.0*(rq-0.85)))
		}
	}

	rtt := minRTT
	if rtt < 50*time.Millisecond {
		rtt = 50 * time.Millisecond
	}

	fc.mu.Lock()
	if !fc.hasRandLoss {
		if bbrRandLoss >= 0 {
			fc.randLossEst = bbrRandLoss
			fc.burstExcessEst = burstExcess * wRand
			fc.hasRandLoss = true
			fc.lastLossUpdateAt = now
		} else if !policerActive && !freezeUp {
			fc.randLossEst = wireLoss * wRand
			fc.burstExcessEst = burstExcess * wRand
			fc.hasRandLoss = true
			fc.lastLossUpdateAt = now
		}
	} else {
		dt := now.Sub(fc.lastLossUpdateAt)
		if dt < 0 {
			dt = 0
		}
		fc.lastLossUpdateAt = now
		if policerActive {
			fc.burstExcessEst = 0
		}
		if bbrRandLoss >= 0 {
			// Single source of truth: when BBRv3 is active, mirror its decoupled
			// random-loss estimate directly so BBR bandwidth compensation and FEC
			// redundancy sizing can never drift apart.
			fc.randLossEst = bbrRandLoss
		} else {
			// Fallback path when paired with a non-BBR congestion controller (e.g. NewReno).
			if wireLoss < fc.randLossEst {
				tau := 0.35 * rtt.Seconds()
				alpha := 1.0 - math.Exp(-dt.Seconds()/tau)
				fc.randLossEst += alpha * (wireLoss - fc.randLossEst)
			} else if !policerActive && !freezeUp {
				wEff := wRand * wRand
				tau := 0.50 * rtt.Seconds()
				alpha := 1.0 - math.Exp(-dt.Seconds()*wEff/tau)
				fc.randLossEst += alpha * (wireLoss - fc.randLossEst)
			}
		}
		// Track excess burst variability with the same queue & policer decoupling:
		// decay downward when burstiness subsides, gate upward by wRand^2.
		if burstExcess < fc.burstExcessEst {
			tau := 0.50 * rtt.Seconds()
			alpha := 1.0 - math.Exp(-dt.Seconds()/tau)
			fc.burstExcessEst += alpha * (burstExcess - fc.burstExcessEst)
		} else if !policerActive && !freezeUp {
			wEff := wRand * wRand
			tau := 0.50 * rtt.Seconds()
			alpha := 1.0 - math.Exp(-dt.Seconds()*wEff/tau)
			fc.burstExcessEst += alpha * (burstExcess - fc.burstExcessEst)
		}
	}
	effRandLoss := fc.randLossEst
	effBurst := fc.burstExcessEst
	hasEst := fc.hasRandLoss
	pktGap := fc.pktInterval
	fc.mu.Unlock()

	if !hasEst {
		return -1
	}
	designLoss := effRandLoss
	if designLoss > 0.005 && designLoss < 0.72 {
		nEff := effSamples
		if nEff < 12 {
			nEff = 12
		} else if nEff > 256 {
			// Cap at the wire-loss EWMA effective sample size so transient 2-window
			// good-state dips on bursty channels do not strip away burst headroom.
			nEff = 256
		}
		ucb := lossEstConfidenceZ * math.Sqrt(designLoss*(1.0-designLoss)/nEff)
		burst := min(effBurst, effRandLoss)
		designLoss += ucb + burst
	}
	if designLoss > 0.72 {
		designLoss = 0.72
	}
	// Cap the sliding window by an RTT time budget (0.65 * minRTT / pktInterval) so
	// low-pps interactive streams (e.g. 4ms spacing at 200ms RTT) close erasures well
	// before QUIC's 1.375 * RTT FEC-active loss timer, while bulk downloads (0.05ms gap)
	// remain completely uncapped at OptimalWindow(designLoss).
	var maxWin uint8
	if minRTT > 0 && pktGap > 0 {
		budget := time.Duration(float64(minRTT) * 0.65)
		capPkts := int(float64(budget) / float64(pktGap))
		if capPkts < 16 {
			capPkts = 16
		}
		if capPkts < 127 {
			maxWin = uint8(capPkts)
		}
	}
	return fc.enc.SetLossRateWithMaxWindow(designLoss, maxWin)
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

// idleBurstRampLocked returns the smooth attenuation horizon over which periodic low-rate
// streams (e.g. 10-20ms VoIP/gaming flows just above T_debounce) scale tail-flush repairs
// continuously from 0% to 100%, eliminating the rate cliff at T_debounce.
func (fc *fecController) idleBurstRampLocked() time.Duration {
	if fc.idleRamp > 0 {
		return fc.idleRamp
	}
	return 50 * time.Millisecond
}

// maxPktIntervalSample ignores long inter-burst silences when estimating active
// inter-packet spacing for the RTT window time cap.
const maxPktIntervalSample = 50 * time.Millisecond

// onIdleBurstEdge fires after T_debounce of source-packet silence (app-limited burst end),
// emitting tight-horizon GF(2^8) tail repairs for non-FIN bursts (WebSocket, RPC, 60fps video,
// HTTP/3 chunks) while adding 0.00% overhead to continuous bulk downloads (gap < 1 ms).
//
// To eliminate the rate cliff right across T_debounce for steady low-rate periodic streams
// (e.g. 10-20ms VoIP packets), repeated stage-1 fires within T_debounce + T_ramp scale
// their emitted tail count smoothly by s = clamp((dt - T_debounce) / T_ramp, 0, 1) via a
// fractional accumulator, and arm a stage-2 check at T_ramp so that if the stream truly
// goes silent, the remaining tail repairs are still emitted once.
func (fc *fecController) onIdleBurstEdge() {
	fc.mu.Lock()
	if fc.closed || !fc.IsActive() {
		fc.idleArmed = false
		fc.pendingTailRemain = 0
		fc.pendingTailBurst = 0
		fc.mu.Unlock()
		return
	}
	now := fc.clock()
	deb := fc.idleBurstDebounceLocked()
	ramp := fc.idleBurstRampLocked()

	// Stage 2: complete an attenuated burst flush if the connection remained truly silent.
	if fc.pendingTailRemain > 0 {
		if wait := (deb + ramp) - now.Sub(fc.lastSourceAt); wait > 0 {
			fc.idleTimer.Reset(wait)
			fc.mu.Unlock()
			return
		}
		kEmit := fc.pendingTailRemain
		bp := fc.pendingTailBurst
		fc.pendingTailRemain = 0
		fc.pendingTailBurst = 0
		fc.idleArmed = false
		fc.mu.Unlock()
		fc.emitBurstTail(bp, kEmit)
		return
	}

	if fc.burstPkts <= 0 {
		fc.idleArmed = false
		fc.mu.Unlock()
		return
	}
	if wait := deb - now.Sub(fc.lastSourceAt); wait > 0 {
		fc.idleTimer.Reset(wait)
		fc.mu.Unlock()
		return
	}
	bp := fc.burstPkts
	br := fc.burstRepairs
	fc.burstPkts = 0
	fc.burstRepairs = 0

	scale := 1.0
	if !fc.lastIdleEdgeAt.IsZero() {
		dt := now.Sub(fc.lastIdleEdgeAt)
		if dt <= deb {
			scale = 0.0
		} else if dt < deb+ramp {
			scale = float64(dt-deb) / float64(ramp)
		}
	}
	fc.lastIdleEdgeAt = now

	kFull := fc.enc.TailFlushCountForBurst(bp, br)
	var kEmit int
	if scale >= 1.0 {
		kEmit = kFull
		fc.tailAcc = 0
		fc.idleArmed = false
	} else {
		fc.tailAcc += scale * float64(kFull)
		kEmit = int(math.Floor(fc.tailAcc))
		fc.tailAcc -= float64(kEmit)
		if kEmit > kFull {
			kEmit = kFull
		}
		if remain := kFull - kEmit; remain > 0 {
			fc.pendingTailRemain = remain
			fc.pendingTailBurst = bp
			fc.idleArmed = true
			fc.idleTimer.Reset(ramp)
		} else {
			fc.idleArmed = false
		}
	}
	if kEmit > 0 {
		fc.oldestUncoveredAt = time.Time{}
	}
	fc.mu.Unlock()

	fc.emitBurstTail(bp, kEmit)
}

func (fc *fecController) emitBurstTail(bp, kEmit int) {
	if kEmit <= 0 || bp <= 0 {
		return
	}
	syms := fc.enc.FlushBurstTailCount(bp, kEmit)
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
		fc.mu.Lock()
		bp := fc.burstPkts + 1
		br := fc.burstRepairs
		fc.mu.Unlock()
		flushTail = fc.enc.TailFlushCountForBurst(bp, br)
		if bp > 255 {
			bp = 255
		}
		tailCap = uint8(bp)
	}
	syms := fc.enc.AddSourcePacketScoped(seq, plaintextFrames, flushTail, tailCap)

	now := fc.clock()
	// Time-triggered repair for sparse active streams (e.g. 4 ms @ 1% loss where
	// packet-count accumulator waits ~80 ms while gap < T_debounce=8ms): if the
	// oldest uncovered packet has waited >= maxUncoveredWait (10-40ms) and FEC is
	// active (not dormant at 0%-loss floor), emit 1 compact short-window repair.
	var sparseRepair []fec.RepairSymbol
	if !isFin && len(syms) == 0 && fc.enc.RedundancyRatio() > 0.035 {
		fc.mu.Lock()
		maxUnc := fc.maxUncoveredWait
		if maxUnc <= 0 {
			maxUnc = 36 * time.Millisecond
		}
		oldest := fc.oldestUncoveredAt
		bpNow := fc.burstPkts + 1
		fc.mu.Unlock()
		if !oldest.IsZero() && now.Sub(oldest) >= maxUnc {
			sparseRepair = fc.enc.FlushBurstTailCount(bpNow, 1)
			if len(sparseRepair) > 0 {
				fc.enc.DebitAccumulator(0.5)
				syms = append(syms, sparseRepair...)
			}
		}
	}

	fc.mu.Lock()
	if !fc.closed {
		if !fc.lastSourceAt.IsZero() {
			if gap := now.Sub(fc.lastSourceAt); gap > 0 && gap <= maxPktIntervalSample {
				if fc.pktInterval == 0 {
					fc.pktInterval = gap
				} else {
					fc.pktInterval += (gap - fc.pktInterval) / 8
				}
			}
		}
		fc.lastSourceAt = now
		if len(syms) > 0 {
			fc.oldestUncoveredAt = time.Time{}
		} else if fc.oldestUncoveredAt.IsZero() {
			fc.oldestUncoveredAt = now
		}
		if isFin {
			// The FIN already carried its tail repairs. Cancel any pending idle flush.
			fc.burstPkts = 0
			fc.burstRepairs = 0
			fc.pendingTailRemain = 0
			fc.pendingTailBurst = 0
		} else {
			fc.burstPkts++
			fc.burstRepairs += len(syms)
			if !fc.idleArmed || fc.pendingTailRemain > 0 {
				fc.pendingTailRemain = 0
				fc.pendingTailBurst = 0
				fc.idleArmed = true
				deb := fc.idleBurstDebounceLocked()
				if fc.idleTimer == nil {
					fc.idleTimer = time.AfterFunc(deb, fc.onIdleBurstEdge)
				} else {
					fc.idleTimer.Reset(deb)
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
		f := fc.queue.PopFront()
		if !fc.hasRepairedAny || int32(f.WinR-fc.maxRepairedSeq) > 0 {
			fc.hasRepairedAny = true
			fc.maxRepairedSeq = f.WinR
		}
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
