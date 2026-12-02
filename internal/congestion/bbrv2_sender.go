package congestion

import (
	"math"
	"sync/atomic"
	"time"

	"github.com/apernet/quic-go/internal/monotime"
	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/internal/utils"
	"github.com/apernet/quic-go/qlog"
	"github.com/apernet/quic-go/qlogwriter"
)

type bbrv2Mode uint8

const (
	bbrStartup bbrv2Mode = iota
	bbrDrain
	bbrProbeBW
	bbrProbeRTT
)

type bbrProbeBWPhase uint8

const (
	probeBWDown bbrProbeBWPhase = iota
	probeBWCruise
	probeBWRefill
	probeBWUp
)

const (
	bbrStartupPacingGain = 2.77
	bbrStartupCwndGain   = 2.0
	bbrDrainPacingGain   = 0.35 // BBRv3 Drain gain (1 / 2.89) drains Startup queue in ~1 RTT
	bbrProbeBWCwndGain   = 2.0
	bbrBeta              = 0.7
	bbrLossThresh        = 0.02 // 2% loss threshold (standard BBRv2)
	bbrMinRTTWindow      = 10 * time.Second
	bbrProbeRTTDuration  = 200 * time.Millisecond
	bbrBWFilterRounds    = 10
	bbrInitialCWND       = 32 // packets
	bbrMinCWND           = 4  // packets
)

type bwSample struct {
	round uint64
	bw    Bandwidth
}

// BBRv2Sender implements a BBRv2 congestion controller for quic-go with native pacer
// integration and optional FEC-aware non-congestion loss tolerance.
type BBRv2Sender struct {
	rttStats        *utils.RTTStats
	pacer           *pacer
	qlogger         qlogwriter.Recorder
	maxDatagramSize protocol.ByteCount
	fecMode         atomic.Bool          // when true, paired with encrypted 1-RTT FEC (uses RTT inflation + ECN, not raw loss)
	clock           func() monotime.Time // monotime.Now, replaceable in tests

	mode        bbrv2Mode
	probePhase  bbrProbeBWPhase
	cycleStart  monotime.Time
	probeRTTEnd monotime.Time
	probeRTTMin time.Duration // lowest RTT sample seen during the current ProbeRTT
	minRTT      time.Duration
	minRTTStamp monotime.Time

	// Bandwidth estimation (windowed max over bbrBWFilterRounds non-app-limited rounds)
	roundCount         uint64
	bwRound            uint64
	nextRoundDelivered uint64
	deliveredBytes     uint64
	deliveredTime      monotime.Time
	lastAckTime        monotime.Time
	lastSentTime       monotime.Time
	lastSentPN         protocol.PacketNumber
	roundEndPN         protocol.PacketNumber
	roundPeakInFlight  protocol.ByteCount

	bwWindow      [bbrBWFilterRounds]bwSample
	bwWindowIdx   int
	maxBW         Bandwidth
	roundMaxBW    Bandwidth
	bwLo          Bandwidth
	inflightHi    protocol.ByteCount
	inflightLo    protocol.ByteCount
	cwnd          protocol.ByteCount
	priorInFlight protocol.ByteCount

	// Startup plateau detection
	fullBW        Bandwidth
	fullBWCount   int
	fullBWReached bool

	// Per-round loss tracking
	roundAcked         uint64
	roundLost          uint64
	backedOffThisRound bool
	ecnEvents          uint64
	wireLossEst        float64 // unbiased physical wire loss rate from sentPacketHandler
	recentMaxQ         time.Duration
	recentMaxQAt       monotime.Time
	pacingGain         float64
	cwndGain           float64
}

var _ SendAlgorithmWithDebugInfos = &BBRv2Sender{}

// NewBBRv2Sender creates a BBRv2 congestion controller.
// Set fecMode=true when paired with encrypted 1-RTT FEC so random link losses recovered
// by FEC do not collapse cwnd (congestion is detected via RTT inflation and ECN).
func NewBBRv2Sender(
	rttStats *utils.RTTStats,
	initialMaxDatagramSize protocol.ByteCount,
	fecMode bool,
	qlogger qlogwriter.Recorder,
) *BBRv2Sender {
	initCwnd := protocol.ByteCount(bbrInitialCWND) * initialMaxDatagramSize
	p := newPacer()
	p.SetMaxDatagramSize(initialMaxDatagramSize)
	b := &BBRv2Sender{
		rttStats:        rttStats,
		pacer:           p,
		qlogger:         qlogger,
		maxDatagramSize: initialMaxDatagramSize,
		clock:           monotime.Now,
		mode:            bbrStartup,
		cwnd:            initCwnd,
		inflightHi:      protocol.MaxByteCount,
		inflightLo:      protocol.MaxByteCount,
		pacingGain:      bbrStartupPacingGain,
		cwndGain:        bbrStartupCwndGain,
	}
	b.fecMode.Store(fecMode)
	if qlogger != nil {
		qlogger.RecordEvent(qlog.CongestionStateUpdated{State: qlog.CongestionStateSlowStart})
	}
	return b
}

func (b *BBRv2Sender) SetMaxDatagramSize(s protocol.ByteCount) {
	b.maxDatagramSize = s
	b.pacer.SetMaxDatagramSize(s)
	minC := protocol.ByteCount(bbrMinCWND) * s
	if b.cwnd < minC {
		b.cwnd = minC
	}
}

func (b *BBRv2Sender) currentMinRTT() time.Duration {
	if b.minRTT > 0 {
		return b.minRTT
	}
	if r := b.rttStats.MinRTT(); r > 0 {
		return r
	}
	if r := b.rttStats.SmoothedRTT(); r > 0 {
		return r
	}
	return 50 * time.Millisecond
}

func (b *BBRv2Sender) effectiveBW() Bandwidth {
	bw := b.maxBW
	if b.bwLo > 0 && b.bwLo < bw {
		bw = b.bwLo
	}
	if bw == 0 {
		// Bootstrap from initial cwnd / RTT (fixed initial window, never recursive b.cwnd!)
		rtt := b.currentMinRTT()
		bw = BandwidthFromDelta(protocol.ByteCount(bbrInitialCWND)*b.maxDatagramSize, rtt)
	}
	return bw
}

func (b *BBRv2Sender) pacingRate() Bandwidth {
	bw := b.effectiveBW()
	if b.mode == bbrStartup && b.bwLo == 0 {
		// During Startup, cwnd is sized at bbrStartupCwndGain * BDP (2.0x), so the
		// implied link Bandwidth is cwnd / (bbrStartupCwndGain * minRTT). Never double-
		// count cwndGain or Startup would overshoot a finite FIFO bottleneck!
		impliedBW := Bandwidth(float64(BandwidthFromDelta(b.cwnd, b.currentMinRTT())) / bbrStartupCwndGain)
		if impliedBW > bw {
			bw = impliedBW
		}
	}
	// Apply pacing gain with 1% headroom (0.99)
	rate := Bandwidth(float64(bw) * b.pacingGain * 0.99)
	// Ensure minimum pacing rate so small windows never stall
	minRate := BandwidthFromDelta(protocol.ByteCount(bbrMinCWND)*b.maxDatagramSize, b.currentMinRTT())
	if rate < minRate {
		rate = minRate
	}
	return rate
}

func (b *BBRv2Sender) bdp(gain float64) protocol.ByteCount {
	bw := b.effectiveBW()
	rtt := b.currentMinRTT()
	// bytes = (bw [bits/s] / 8) * rtt [s] * gain
	bytesPerSec := float64(bw) / float64(BytesPerSecond)
	bdpBytes := protocol.ByteCount(bytesPerSec * rtt.Seconds() * gain)
	minC := protocol.ByteCount(bbrMinCWND) * b.maxDatagramSize
	if bdpBytes < minC {
		return minC
	}
	return bdpBytes
}

func (b *BBRv2Sender) TimeUntilSend(_ protocol.ByteCount) monotime.Time {
	return b.pacer.TimeUntilSend(b.pacingRate())
}

func (b *BBRv2Sender) HasPacingBudget(now monotime.Time) bool {
	return b.pacer.Budget(now, b.pacingRate()) >= b.maxDatagramSize
}

func (b *BBRv2Sender) OnPacketSent(
	sentTime monotime.Time,
	_ protocol.ByteCount,
	packetNumber protocol.PacketNumber,
	bytes protocol.ByteCount,
	isAckEliciting bool,
) {
	// ACK-only packets can be sent while pacing-limited. Charging them here can
	// indefinitely postpone ack-eliciting traffic, including FEC recovery notices.
	if !isAckEliciting {
		return
	}
	b.lastSentTime = sentTime
	b.lastSentPN = packetNumber
	b.pacer.SentPacket(sentTime, bytes, b.pacingRate())
	if b.deliveredTime.IsZero() {
		b.deliveredTime = sentTime
		b.minRTTStamp = sentTime
		b.cycleStart = sentTime
	}
}

func (b *BBRv2Sender) CanSend(bytesInFlight protocol.ByteCount) bool {
	return bytesInFlight < b.GetCongestionWindow()
}

func (b *BBRv2Sender) GetCongestionWindow() protocol.ByteCount {
	minC := protocol.ByteCount(bbrMinCWND) * b.maxDatagramSize
	if b.mode == bbrProbeRTT {
		target := b.bdp(0.5)
		if target < minC {
			return minC
		}
		return target
	}
	if b.cwnd < minC {
		return minC
	}
	return b.cwnd
}

func (b *BBRv2Sender) InSlowStart() bool { return b.mode == bbrStartup }

func (b *BBRv2Sender) InRecovery() bool { return false }

func (b *BBRv2Sender) OnRetransmissionTimeout(_ bool) {}

func (b *BBRv2Sender) MaybeExitSlowStart() {}

// randomLossConfidence evaluates the smooth C^infinity logistic 2D queuing-delay confidence:
//
//	r_q = (latestRTT - minRTT) / max(20ms, 0.10 * minRTT)
//	w_rand = 1 / (1 + exp(6 * (r_q - 0.85)))
//
// Returns ~1.0 when the bottleneck queue is empty (random link erasure) and decays smoothly
// to ~0.0 as queuing delay approaches bottleneck buffer fill (congestion tail-drop).
func randomLossConfidence(latestRTT, minRTT time.Duration) float64 {
	if minRTT <= 0 || latestRTT <= 0 || latestRTT <= minRTT {
		return 1.0
	}
	qDelay := float64(latestRTT - minRTT)
	qScale := math.Max(float64(20*time.Millisecond), float64(minRTT)*0.10)
	rq := qDelay / qScale
	return 1.0 / (1.0 + math.Exp(6.0*(rq-0.85)))
}

func (b *BBRv2Sender) updateBWFilter(sample Bandwidth, isAppLimited bool) {
	if sample == 0 {
		return
	}
	// IETF BBRv2 §4.3.2: an app-limited sample may raise maxBW, but must never
	// lower maxBW or overwrite a pipe-filling Bandwidth measurement.
	if isAppLimited && sample < b.maxBW {
		return
	}
	// Strictly ONE slot per active (non-app-limited) RTT round (true 10-round max filter!).
	slot := int(b.bwRound % bbrBWFilterRounds)
	if b.bwWindow[slot].round != b.bwRound {
		b.bwWindow[slot] = bwSample{round: b.bwRound, bw: sample}
	} else if sample > b.bwWindow[slot].bw {
		b.bwWindow[slot].bw = sample
	}

	var best Bandwidth
	for _, s := range b.bwWindow {
		if s.bw > 0 && b.bwRound-s.round < bbrBWFilterRounds && s.bw > best {
			best = s.bw
		}
	}
	if best > 0 {
		b.maxBW = best
	}
}

// OnPacketAcked updates delivery rate, RTT, and cwnd using the real acknowledged byte count.
func (b *BBRv2Sender) OnPacketAcked(ackedPacketNumber protocol.PacketNumber, ackedBytes, priorInFlight protocol.ByteCount, eventTime monotime.Time) {
	now := eventTime
	if now.IsZero() {
		now = b.clock()
	}
	b.onPacketAckedAt(ackedPacketNumber, ackedBytes, priorInFlight, now)
}

// OnPacketAckedWithSize is retained as an alias for tests and callers without eventTime.
func (b *BBRv2Sender) OnPacketAckedWithSize(ackedPacketNumber protocol.PacketNumber, ackedBytes, priorInFlight protocol.ByteCount) {
	b.onPacketAckedAt(ackedPacketNumber, ackedBytes, priorInFlight, b.clock())
}

func (b *BBRv2Sender) onPacketAckedAt(ackedPacketNumber protocol.PacketNumber, ackedBytes, priorInFlight protocol.ByteCount, now monotime.Time) {
	b.priorInFlight = priorInFlight
	if priorInFlight > b.roundPeakInFlight {
		b.roundPeakInFlight = priorInFlight
	}
	b.roundAcked++

	// Update MinRTT and track peak queuing delay over a 2-RTT hold window so w_rand stays
	// phase-aligned with the lagged WireLossRate() EWMA after a FIFO queue burst drains!
	latestRTT := b.rttStats.LatestRTT()
	if latestRTT > 0 {
		emptyQueueTol := max(5*time.Millisecond, time.Duration(float64(b.minRTT)*0.03))
		// An expired minRTT is deliberately not overwritten here: the sample at hand was
		// taken with the queue still standing. Expiry is left to ProbeRTT, which drains
		// the queue first and then adopts the lowest RTT it measured.
		if b.minRTT == 0 || latestRTT <= b.minRTT {
			b.minRTT = latestRTT
			b.minRTTStamp = now
		} else if latestRTT <= b.minRTT+emptyQueueTol {
			// Queue is demonstrably near-empty; refresh minRTTStamp so uncongested bursty
			// flows do not suffer needless ProbeRTT cwnd drops every 10 seconds.
			b.minRTTStamp = now
		}
		if b.mode == bbrProbeRTT && !b.probeRTTEnd.IsZero() && (b.probeRTTMin == 0 || latestRTT < b.probeRTTMin) {
			b.probeRTTMin = latestRTT
		}
		var qNow time.Duration
		if b.minRTT > 0 && latestRTT > b.minRTT {
			qNow = latestRTT - b.minRTT
		}
		holdWin := max(2*b.currentMinRTT(), 200*time.Millisecond)
		if qNow >= b.recentMaxQ || now.Sub(b.recentMaxQAt) > holdWin {
			b.recentMaxQ = qNow
			b.recentMaxQAt = now
		}
	}

	// Delivery-rate Bandwidth sample over active ACK trains (>= 20ms to avoid micro-burst noise).
	// Anchor a fresh sampling epoch after idle gaps so inter-stage/inter-request silence is never
	// counted as transmission time!
	idleGapThresh := max(b.currentMinRTT()/2, 50*time.Millisecond)
	if b.deliveredTime.IsZero() || (!b.lastAckTime.IsZero() && now.Sub(b.lastAckTime) > idleGapThresh) {
		b.deliveredTime = now
		b.deliveredBytes = 0
	} else {
		b.deliveredBytes += uint64(ackedBytes)
		dt := now.Sub(b.deliveredTime)
		// Under high random loss in FEC mode, a 20ms ACK window has high binomial
		// survival variance, which a 10-round max filter turns into a +5-10% maxBW
		// overestimate (causing creeping queue in Cruise). Average over minRTT/2
		// (capped at 100ms) once random loss exceeds 5% so maxBW stays tight to wire rate.
		minSampleDur := 20 * time.Millisecond
		if b.mode != bbrStartup && b.fecMode.Load() && b.wireLossEst > 0.05 && b.minRTT > 0 {
			minSampleDur = max(minSampleDur, min(b.minRTT/2, 100*time.Millisecond))
		}
		if dt >= minSampleDur && b.deliveredBytes > 0 {
			sample := BandwidthFromDelta(protocol.ByteCount(b.deliveredBytes), dt)
			// In FEC mode, compensate delivery rate ONLY for non-congestion random link loss
			// (gated by phase-aligned 2-RTT peak queue-delay confidence wRand so FIFO congestion
			// tail-drops never inflate the Bandwidth estimate!).
			if b.fecMode.Load() && b.wireLossEst > 0.01 && b.ecnEvents == 0 {
				wRand := randomLossConfidence(b.minRTT+b.recentMaxQ, b.minRTT)
				effRandLoss := min(b.wireLossEst, 0.72) * wRand
				if effRandLoss > 0.01 {
					sample = Bandwidth(float64(sample) / (1.0 - effRandLoss))
				}
			}
			if sample > 0 {
				if sample > b.roundMaxBW {
					b.roundMaxBW = sample
				}
				isAppLimited := priorInFlight < b.cwnd/2 && (b.maxBW == 0 || priorInFlight < b.bdp(0.75))
				b.updateBWFilter(sample, isAppLimited)
			}
			b.deliveredBytes = 0
			b.deliveredTime = now
		}
	}
	b.lastAckTime = now

	// During Startup on high-BDP LFNs (e.g. 250 Mbps / 200 ms = 6.25 MB), grow cwnd at
	// BBRv2/v3's 2.77x Startup gain per RTT (~2x MSS per ACK) so we reach 250 Mbps in ~2 RTTs,
	// but stop inflating cwnd once a standing queue exceeds qThresh so Startup never builds
	// hundreds of milliseconds of bufferbloat.
	startupQThresh := max(24*time.Millisecond, time.Duration(float64(b.minRTT)*0.12))
	if b.minRTT == 0 || latestRTT == 0 || latestRTT <= b.minRTT+startupQThresh {
		b.growStartupWindow(2*ackedBytes, priorInFlight)
	}

	// Check round boundary
	roundAdvanced := false
	if ackedPacketNumber >= b.roundEndPN {
		b.roundCount++
		b.roundEndPN = b.lastSentPN
		roundAdvanced = true
	}

	if roundAdvanced {
		b.onRoundComplete(now, latestRTT)
	}

	if b.mode != bbrStartup {
		b.updateCwnd()
	}
}

func (b *BBRv2Sender) onRoundComplete(now monotime.Time, latestRTT time.Duration) {
	total := b.roundAcked + b.roundLost
	lossRate := 0.0
	if total > 0 {
		lossRate = float64(b.roundLost) / float64(total)
	}

	// RTT inflation congestion signal (crucial when fecMode=true!):
	// Trigger before a finite 50ms FIFO bottleneck overflows (+24ms or +12% of minRTT).
	qDelay := time.Duration(0)
	if b.minRTT > 0 && latestRTT > b.minRTT {
		qDelay = latestRTT - b.minRTT
	}
	qThresh := max(24*time.Millisecond, time.Duration(float64(b.minRTT)*0.12))
	rttInflated := b.minRTT > 0 && latestRTT > 0 && qDelay > qThresh

	roundAppLimited := b.roundPeakInFlight < b.cwnd/2 && (b.maxBW == 0 || b.roundPeakInFlight < b.bdp(0.75))
	if !roundAppLimited {
		b.bwRound++
	}

	switch b.mode {
	case bbrStartup:
		if b.maxBW > Bandwidth(float64(b.fullBW)*1.25) {
			b.fullBW = b.maxBW
			b.fullBWCount = 0
		} else if !roundAppLimited {
			b.fullBWCount++
		}
		// Exit Startup on BW plateau, ECN, RTT inflation (FEC mode), or loss > threshold (non-FEC)
		shouldExit := b.fullBWCount >= 3 || b.ecnEvents > 0
		if b.fecMode.Load() {
			// Exit promptly once a standing queue forms and bandwidth stops accelerating,
			// or immediately if queuing delay exceeds 2*qThresh so Startup never runs away.
			if (rttInflated && b.fullBWCount >= 1) || (b.minRTT > 0 && latestRTT > 0 && qDelay > 2*qThresh) {
				shouldExit = true
			}
		} else if lossRate > bbrLossThresh && b.roundLost >= 3 {
			shouldExit = true
			b.inflightHi = max(b.bdp(1.0), protocol.ByteCount(float64(b.priorInFlight)*bbrBeta))
		}
		if shouldExit {
			b.fullBWReached = true
			b.mode = bbrDrain
			b.pacingGain = bbrDrainPacingGain
			b.cwndGain = bbrStartupCwndGain
			b.cycleStart = now
		}

	case bbrDrain:
		if b.priorInFlight <= b.bdp(1.0) || now.Sub(b.cycleStart) > 2*b.currentMinRTT() {
			b.mode = bbrProbeBW
			b.probePhase = probeBWCruise
			b.pacingGain = 1.0
			b.cwndGain = bbrProbeBWCwndGain
			b.cycleStart = now
		}

	case bbrProbeBW:
		// If the bottleneck queue is standing (RTT inflated) while measured delivery rate
		// fell below effectiveBW, the link capacity stepped down (e.g. Wi-Fi -> 4G handover).
		// Tighten bwLo toward the observed roundMaxBW instead of blasting at a stale 10-round maxBW.
		if rttInflated && !roundAppLimited && b.roundMaxBW > 0 && b.roundMaxBW < b.effectiveBW() {
			b.bwLo = max(b.roundMaxBW, Bandwidth(float64(b.effectiveBW())*bbrBeta))
		}
		// BBRv2 4-phase ProbeBW cycle
		switch b.probePhase {
		case probeBWDown:
			if b.priorInFlight <= b.bdp(1.0) || now.Sub(b.cycleStart) > b.currentMinRTT() {
				b.probePhase = probeBWCruise
				b.pacingGain = 1.0
				b.cycleStart = now
			}
		case probeBWCruise:
			// In FEC mode, if a creeping queue (> 12ms or 6% minRTT) builds during Cruise,
			// drain immediately at 0.90x before the queue reaches fecController's 17ms w_rand
			// knee, without ratcheting bwLo down (true capacity drops still tighten bwLo on
			// rttInflated > qThresh above).
			cruiseQThresh := max(12*time.Millisecond, time.Duration(float64(b.minRTT)*0.06))
			if b.fecMode.Load() && b.minRTT > 0 && latestRTT > 0 && qDelay > cruiseQThresh {
				b.probePhase = probeBWDown
				b.pacingGain = 0.90
				b.cycleStart = now
				break
			}
			// BBRv3 cadence: cruise for at least 1.5s (or 6 RTTs) instead of 2*minRTT so
			// ProbeUp does not repeatedly build self-inflicted queues that suppress w_rand.
			cruiseDur := max(1500*time.Millisecond, 6*b.currentMinRTT())
			if now.Sub(b.cycleStart) > cruiseDur {
				b.probePhase = probeBWRefill
				b.pacingGain = 1.0
				b.inflightLo = protocol.MaxByteCount
				// Only release bwLo back to the 10-round maxBW once the queue is no longer standing;
				// otherwise a sharp Bandwidth drop (e.g. 250M -> 50M) would repeatedly re-blast at 5x rate.
				if !rttInflated {
					b.bwLo = 0
				}
				b.cycleStart = now
			}
		case probeBWRefill:
			b.probePhase = probeBWUp
			b.pacingGain = 1.25
			// Raise inflightHi when probing up so a transient early blackout/jitter never latches cwnd low!
			if b.inflightHi < protocol.MaxByteCount {
				raised := max(protocol.ByteCount(float64(b.inflightHi)*1.5), b.bdp(2.0))
				if raised > b.inflightHi {
					b.inflightHi = raised
				}
			}
			b.cycleStart = now
		case probeBWUp:
			// Grow inflightHi continuously during ProbeUp when no congestion signal is present
			if !rttInflated && b.ecnEvents == 0 && b.inflightHi < protocol.MaxByteCount {
				b.inflightHi = max(protocol.ByteCount(float64(b.inflightHi)*1.25), b.bdp(2.0))
			}
			// In FEC mode, exit ProbeUp gently once queue touches ~14ms (below fecController's
			// 17ms w_rand midpoint) or after 1 RTT so self-probing never falsely looks like
			// bottleneck congestion while real finite FIFO queues still trigger w_rand -> 0.
			probeQThresh := max(14*time.Millisecond, time.Duration(float64(b.minRTT)*0.07))
			probeQHit := b.fecMode.Load() && b.minRTT > 0 && latestRTT > 0 && qDelay >= probeQThresh
			if rttInflated || probeQHit || b.ecnEvents > 0 || (!b.fecMode.Load() && lossRate > bbrLossThresh && b.roundLost >= 2) || now.Sub(b.cycleStart) > b.currentMinRTT() {
				if rttInflated || b.ecnEvents > 0 {
					b.inflightHi = max(b.bdp(1.0), protocol.ByteCount(float64(b.priorInFlight)*bbrBeta))
				}
				b.probePhase = probeBWDown
				b.pacingGain = 0.90
				b.cycleStart = now
			}
		}

		// Periodically enter ProbeRTT if MinRTT hasn't refreshed in 10s
		if now.Sub(b.minRTTStamp) > bbrMinRTTWindow {
			b.mode = bbrProbeRTT
			b.probeRTTEnd = 0 // armed once in-flight drains to the ProbeRTT target window
			b.probeRTTMin = 0
			b.pacingGain = 1.0
			b.cycleStart = now
		}

	case bbrProbeRTT:
		if b.probeRTTEnd.IsZero() {
			if b.priorInFlight <= b.GetCongestionWindow()+b.maxDatagramSize || now.Sub(b.cycleStart) >= b.currentMinRTT() {
				b.probeRTTEnd = now.Add(bbrProbeRTTDuration)
				b.probeRTTMin = 0
			}
		} else if now.After(b.probeRTTEnd) {
			if b.probeRTTMin > 0 {
				b.minRTT = b.probeRTTMin
			}
			b.minRTTStamp = now
			b.mode = bbrProbeBW
			b.probePhase = probeBWCruise
			b.pacingGain = 1.0
			b.cwndGain = bbrProbeBWCwndGain
			b.cycleStart = now
		}
	}

	b.roundAcked = 0
	b.roundLost = 0
	b.backedOffThisRound = false
	b.ecnEvents = 0
	b.roundPeakInFlight = 0
	b.roundMaxBW = 0
}

func (b *BBRv2Sender) growStartupWindow(increment, priorInFlight protocol.ByteCount) {
	// Require meaningful window usage so app-limited flows cannot inflate cwnd
	// indefinitely, while keeping enough headroom (cwnd/3) for a full-window ACK
	// batch to achieve BBRv2's 2.77x per-RTT Startup growth without stalling mid-batch.
	if b.mode == bbrStartup && priorInFlight >= b.cwnd/3 {
		b.cwnd = max(b.cwnd+increment, b.bdp(b.cwndGain)+3*b.maxDatagramSize)
	}
}

func (b *BBRv2Sender) updateCwnd() {
	target := min(b.bdp(b.cwndGain)+3*b.maxDatagramSize, b.inflightHi, b.inflightLo)
	b.cwnd = max(target, bbrMinCWND*b.maxDatagramSize)
}

func (b *BBRv2Sender) OnCongestionEvent(_ protocol.PacketNumber, _ protocol.ByteCount, _ protocol.ByteCount) {
	b.roundLost++
	if b.fecMode.Load() {
		// In Braid-QUIC FEC mode, isolated random drops are recovered by encrypted 1-RTT FEC;
		// do NOT halve cwnd on individual packet loss! Congestion is handled by RTT inflation & ECN.
		return
	}
	// Standard BBRv2: only tighten bwLo / inflightLo when per-round loss exceeds lossThresh (2%)
	total := b.roundAcked + b.roundLost
	if total >= 10 && float64(b.roundLost)/float64(total) > bbrLossThresh {
		b.backOffOncePerRound()
		// IETF BBRv2 §4.3.1.2: exit Startup immediately on sustained loss rather than
		// continuing to pace at 2.77x until roundEndPN arrives, which overflows finite
		// tail-drop buffers and creates excessive stream receive gaps.
		if b.mode == bbrStartup && b.roundLost >= 8 {
			b.fullBWReached = true
			b.mode = bbrDrain
			b.pacingGain = bbrDrainPacingGain
			b.cwndGain = bbrStartupCwndGain
			b.inflightHi = max(b.bdp(1.0), protocol.ByteCount(float64(b.priorInFlight)*bbrBeta))
			b.cycleStart = b.clock()
			b.updateCwnd()
		}
	}
}

func (b *BBRv2Sender) OnECNCongestionEvent(_ protocol.PacketNumber) {
	b.ecnEvents++
	b.backOffOncePerRound()
}

func (b *BBRv2Sender) backOffOncePerRound() {
	if b.backedOffThisRound {
		return
	}
	b.backedOffThisRound = true
	if b.bwLo == 0 {
		b.bwLo = b.maxBW
	}
	b.bwLo = Bandwidth(float64(b.bwLo) * bbrBeta)
	b.inflightLo = max(b.bdp(1.0), protocol.ByteCount(float64(b.cwnd)*bbrBeta))
}

func (b *BBRv2Sender) OnSpuriousLoss(_ protocol.PacketNumber) {
	b.bwLo = 0
	b.inflightLo = protocol.MaxByteCount
}

// SetFECMode enables or disables FEC-aware congestion control (should only be enabled
// after both peers negotiate encrypted 1-RTT FEC during the handshake).
func (b *BBRv2Sender) SetFECMode(enabled bool) {
	b.fecMode.Store(enabled)
}

// FECMode reports whether FEC-aware congestion control is currently active.
func (b *BBRv2Sender) FECMode() bool {
	return b.fecMode.Load()
}

// SetWireLossRate supplies the unbiased physical link loss rate for delivery-rate
// compensation in FEC mode.
func (b *BBRv2Sender) SetWireLossRate(rate float64) {
	if rate >= 0 && rate <= 1 {
		b.wireLossEst = rate
	}
}

// OnFECRecovered accounts for bytes recovered by encrypted 1-RTT FEC during Startup.
func (b *BBRv2Sender) OnFECRecovered(bytes, priorInFlight protocol.ByteCount) {
	if !b.fecMode.Load() {
		return
	}
	b.roundAcked++
	b.roundPeakInFlight = max(b.roundPeakInFlight, priorInFlight)
	b.growStartupWindow(bytes, priorInFlight)
}
