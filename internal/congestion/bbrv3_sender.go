package congestion

import (
	"math"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/utils"
	"github.com/sagernet/quic-go/qlog"
	"github.com/sagernet/quic-go/qlogwriter"
)

type bbrv3Mode uint8

const (
	bbrStartup bbrv3Mode = iota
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
	// IETF BBRv3 (draft-ietf-ccwg-bbr) core constants:
	bbrStartupPacingGain     = 2.77 // 2 / ln(2) rounded down to BBRv3's 2.77
	bbrStartupCwndGain       = 2.0
	bbrDrainPacingGain       = 0.35 // BBRv3 Drain gain (1 / 2.89) drains Startup queue in ~1 RTT
	bbrFastDrainPacingGain   = 0.75 // Classic BBRv2 ProbeBW_DOWN gain for rapid queue/overflow drain
	bbrProbeBWDownPacingGain = 0.90 // BBRv3 ProbeBW_DOWN gain (raised from BBRv3's 0.75)
	bbrProbeBWUpPacingGain   = 1.25
	bbrProbeBWCwndGain       = 2.0
	bbrProbeBWUpCwndGain     = 2.25 // BBRv3 ProbeBW_UP cwnd gain avoids cwnd-capping 1.25x probes
	bbrHeadroom              = 0.15 // BBRv3 15% headroom below inflight_hi in Cruise/Down
	bbrBeta                  = 0.70
	bbrLossThresh            = 0.02 // 2% loss threshold (BBRv3 §4.5.6)
	bbrECNThresh             = 0.50 // 50% ECN marking threshold for Startup/ProbeUp exit
	bbrECNGain               = 1.0 / 16.0
	bbrECNFactor             = 1.0 - bbrBeta // 0.30 (matches bbrBeta at ecnAlpha=1.0; proportional under L4S)
	bbrMaxProbeUpRounds      = 30
	bbrMinRTTWindow          = 10 * time.Second
	bbrProbeRTTDuration      = 200 * time.Millisecond
	bbrBWFilterRounds        = 10
	bbrInitialCWND           = 32 // packets
	bbrMinCWND               = 4  // packets

	// Derived FEC / Policer / Fairness constants (from core BBRv3 & FEC bounds):
	bbrMaxRandLossComp         = 0.72                                    // max FEC-recoverable erasure rate for BW compensation
	bbrGentleProbeUpPacingGain = 1.0 / bbrProbeBWDownPacingGain          // ~1.111x: geometrically symmetric with 0.90x Down gain
	bbrProbePlateauRatio       = 1.0 + (bbrProbeBWUpPacingGain-1.0)/2.0  // 1.125x: half of ProbeBW_UP increment
	bbrPolicerEffThresh        = 1.0 - bbrHeadroom                       // 0.85: between 1/1.25 (0.80) policer efficiency and 1.0
	bbrLowBDPMSS               = 3 * bbrInitialCWND                      // 96 MSS: low-BDP policer protection floor
)

var (
	bbrCruiseAIMDFactor        = math.Cbrt(bbrBeta)              // ~0.888: spreads bbrBeta (0.70) across 3 trims (~6 rounds)
	bbrStartupPolicerSendRatio = math.Sqrt(bbrStartupPacingGain) // ~1.664: geometric midpoint of [1.0, 2.77]
)

type bwSample struct {
	round uint64
	bw    bandwidth
}

// BBRv3Sender implements IETF BBRv3 (draft-ietf-ccwg-bbr) congestion control for quic-go
// with native pacer integration and optional Braid-QUIC FEC-aware non-congestion loss
// tolerance.
type BBRv3Sender struct {
	rttStats        *utils.RTTStats
	pacer           *pacer
	qlogger         qlogwriter.Recorder
	maxDatagramSize protocol.ByteCount
	fecMode         atomic.Bool          // when true, paired with encrypted 1-RTT FEC (uses RTT inflation + ECN, not raw loss)
	clock           func() monotime.Time // monotime.Now, replaceable in tests

	mode        bbrv3Mode
	probePhase  bbrProbeBWPhase
	cycleStart  monotime.Time
	probeRTTEnd monotime.Time
	probeRTTMin time.Duration // lowest RTT sample seen during the current ProbeRTT
	minRTT      time.Duration
	minRTTStamp monotime.Time

	// bandwidth estimation (windowed max over bbrBWFilterRounds non-app-limited rounds)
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
	maxBW         bandwidth
	roundMaxBW    bandwidth
	bwLo          bandwidth
	inflightHi    protocol.ByteCount
	inflightLo    protocol.ByteCount
	cwnd          protocol.ByteCount
	priorInFlight protocol.ByteCount

	// BBRv3 ProbeBW_UP exponential inflight_hi probing & randomized cruise interval
	probeUpRounds      uint32
	probeUpAcked       protocol.ByteCount
	probeUpCnt         protocol.ByteCount
	roundsSinceBWProbe uint32
	bwProbeMaxRounds   uint32
	bwProbeWait        time.Duration
	lastBWProbeTime    monotime.Time
	lastCruiseTrimRd   uint64
	prngState          uint64

	// Startup plateau detection
	fullBW        bandwidth
	fullBWCount   int
	fullBWReached bool

	// Per-round loss, policer & BBRv3 L4S ECN tracking
	roundAcked           uint64
	roundLost            uint64
	roundSentBytes       uint64
	roundAckedBytes      uint64
	roundStartTime       monotime.Time
	roundRawMaxBW        bandwidth
	lastRoundAvgRawBW    bandwidth
	prevRoundAvgRawBW    bandwidth
	prevRoundRawBW       bandwidth
	prevRoundSendBW      bandwidth
	prevRoundWireLoss    float64
	prevRoundRandLoss    float64
	preProbeRawBW        bandwidth
	preProbeMaxBW        bandwidth
	probeUpGrowthRounds  uint32
	probeUpFlatRounds    uint32
	reclaimingRoute      bool
	preProbeWireLoss     float64
	preProbeRandLoss     float64
	probedUpLastRound    bool
	policerConfirmed     bool
	downCapConfirmed     bool
	policerRawCeiling    bandwidth
	startupFlatRawRounds   int
	startupDeepQueueRounds int
	backedOffThisRound   bool
	hasSeenECN           bool
	ecnEvents            uint64
	ecnAlpha             float64 // BBRv3 EWMA ECN marking ratio (init 1.0 for RFC 3168 compatibility)
	wireLossEst          float64 // unbiased physical wire loss rate from sentPacketHandler
	randLossEst          float64 // queue- & policer-decoupled random link erasure estimate
	hasRandLoss          bool
	lastRandLossAt       monotime.Time
	policerHoldUntil     monotime.Time
	recentMaxQ           time.Duration
	recentMaxQAt         monotime.Time
	roundMaxRTTVar       time.Duration // peak RFC 9002 rttVar observed within the current round
	pathJitter           time.Duration // round-timescale EWMA of rttVar (avoids 4-ACK decay on correlated jitter)
	pacingGain           float64
	cwndGain             float64

	// Phase-tagged below-capacity loss sampling (Drain & ProbeBW_DOWN):
	// Measures exact physical wire loss of packets sent strictly while pacing
	// below capacity (zero EWMA lag from Startup/Cruise), breaking the
	// bandwidth-compensation neutral fixed point on shallow FIFOs and AQM.
	downSampleActive  bool
	downSampleSealed  bool
	downPhaseStartPN  protocol.PacketNumber
	downPhaseEndPN    protocol.PacketNumber
	downPhaseSent     uint64
	downPhaseAcked    uint64
	downPhasePreRawBW  bandwidth
	downPhasePreLoss   float64
	downPhasePreQueued bool
	downLossCap        float64 // upper-bound random loss from recent below-capacity sample (-1 if unset)
	downLossCapAt     monotime.Time
	// Below-capacity phases of thin flows carry only a few dozen packets each. Their
	// counts are pooled across consecutive phases until downSampleMinPkts is reached,
	// so a single unlucky phase can never be evaluated on its own.
	downAccSent  uint64
	downAccAcked uint64
	downAccAt    monotime.Time
}

var _ SendAlgorithm = &BBRv3Sender{}

var bbrInstanceSeq atomic.Uint64

// NewBBRv3Sender creates a BBRv3 congestion controller.
// Set fecMode=true when paired with encrypted 1-RTT FEC so random link losses recovered
// by FEC do not collapse cwnd (congestion is detected via RTT inflation and ECN).
func NewBBRv3Sender(
	rttStats *utils.RTTStats,
	initialMaxDatagramSize protocol.ByteCount,
	fecMode bool,
	qlogger qlogwriter.Recorder,
) *BBRv3Sender {
	initCwnd := protocol.ByteCount(bbrInitialCWND) * initialMaxDatagramSize
	p := newPacer(initialMaxDatagramSize)
	b := &BBRv3Sender{
		rttStats:         rttStats,
		pacer:            p,
		qlogger:          qlogger,
		maxDatagramSize:  initialMaxDatagramSize,
		clock:            monotime.Now,
		mode:             bbrStartup,
		cwnd:             initCwnd,
		inflightHi:       protocol.MaxByteCount,
		inflightLo:       protocol.MaxByteCount,
		ecnAlpha:         1.0,
		bwProbeWait:      1500 * time.Millisecond,
		bwProbeMaxRounds: 63,
		prngState:        (uint64(monotime.Now()) + bbrInstanceSeq.Add(1)*0x9e3779b97f4a7c15) ^ 0xbf58476d1ce4e5b9,
		pacingGain:       bbrStartupPacingGain,
		cwndGain:         bbrStartupCwndGain,
		downLossCap:      -1,
	}
	b.fecMode.Store(fecMode)
	if qlogger != nil {
		qlogger.RecordEvent(qlog.CongestionStateUpdated{State: qlog.CongestionStateSlowStart})
	}
	return b
}

func (b *BBRv3Sender) SetMaxDatagramSize(s protocol.ByteCount) {
	b.maxDatagramSize = s
	b.pacer.SetMaxDatagramSize(s)
	minC := protocol.ByteCount(bbrMinCWND) * s
	if b.cwnd < minC {
		b.cwnd = minC
	}
}

func (b *BBRv3Sender) currentMinRTT() time.Duration {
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

func (b *BBRv3Sender) effectiveBW() bandwidth {
	bw := b.maxBW
	if b.bwLo > 0 && b.bwLo < bw {
		bw = b.bwLo
	}
	if bw == 0 {
		// Bootstrap from initial cwnd / RTT (fixed initial window, never recursive b.cwnd!)
		rtt := b.currentMinRTT()
		bw = bandwidthFromDelta(protocol.ByteCount(bbrInitialCWND)*b.maxDatagramSize, rtt)
	}
	return bw
}

// MinRTT returns the windowed minimum RTT tracked by BBRv3 (updated across ProbeRTT
// reroutes), or 0 before the first RTT sample.
func (b *BBRv3Sender) MinRTT() time.Duration {
	return b.minRTT
}

// excessLossUpperBound returns the 3-sigma one-sided binomial upper bound on
// expected loss rate under the null hypothesis of pure random erasure p0 over n packets.
func excessLossUpperBound(p0 float64, n uint64) float64 {
	if n == 0 {
		return 1.0
	}
	p := max(min(p0, 0.99), 0.01)
	sigma := math.Sqrt(p * (1.0 - p) / float64(n))
	return p0 + 3.0*sigma
}

// policerLossDeltaThresh returns the wire-loss jump threshold for zero-queue policer
// detection: max of half the theoretical policer clipping jump (1-p0)*(1-1/gain) and
// the 3-sigma binomial noise floor over n packets.
func policerLossDeltaThresh(baseLoss, gain float64, n uint64) float64 {
	p0 := min(max(baseLoss, 0), bbrMaxRandLossComp)
	physHalf := 0.5 * (1.0 - p0) * (1.0 - 1.0/max(gain, 1.01))
	if n == 0 {
		return physHalf
	}
	p := max(min(p0, 0.99), 0.01)
	statFloor := 3.0 * math.Sqrt(p*(1.0-p)/float64(n))
	return max(physHalf, statFloor)
}

// policerHoldDuration holds a confirmed policer ceiling for at least one full
// bandwidth filter window and one ProbeBW_CRUISE interval so pre-policer maxBW
// samples age out cleanly.
func (b *BBRv3Sender) policerHoldDuration() time.Duration {
	return max(bbrBWFilterRounds*b.currentMinRTT(), b.bwProbeWait)
}

func (b *BBRv3Sender) standingRTT(latestRTT time.Duration) time.Duration {
	if b.rttStats != nil && b.rttStats.MinRTT() > 0 {
		if srtt := b.rttStats.SmoothedRTT(); srtt > 0 {
			if latestRTT > 0 {
				return min(srtt, latestRTT)
			}
			return srtt
		}
	}
	return latestRTT
}

func (b *BBRv3Sender) effectiveJitter() time.Duration {
	if b.pathJitter > 0 {
		return b.pathJitter
	}
	var j time.Duration
	if b.rttStats != nil && b.rttStats.MinRTT() > 0 {
		j = b.rttStats.MeanDeviation()
	}
	if b.roundMaxRTTVar > j {
		j = b.roundMaxRTTVar
	}
	return j
}

// effectiveQueueDelay estimates queuing delay Q(t) = RTT(t) - minRTT - J(t)
// as the max of standing smoothed queue and jitter-subtracted instantaneous queue
// (latestRTT - minRTT - 3*pathJitter), avoiding any hard RTT-regime split.
func (b *BBRv3Sender) effectiveQueueDelay(latestRTT time.Duration) time.Duration {
	if b.minRTT <= 0 {
		return 0
	}
	standRTT := b.standingRTT(latestRTT)
	var qStand time.Duration
	if standRTT > b.minRTT {
		qStand = standRTT - b.minRTT
	}
	var qInst time.Duration
	if latestRTT > b.minRTT {
		jitterEnv := 3 * b.effectiveJitter()
		if raw := latestRTT - b.minRTT; raw > jitterEnv {
			qInst = raw - jitterEnv
		}
	}
	return max(qStand, qInst)
}

// minSampleDuration returns the delivery-rate sampling window lower bound:
// at least one pacer burst (MinPacingDelay + TimerGranularity) to avoid
// single-burst inflation, and minRTT/4 so each round yields multiple samples.
func (b *BBRv3Sender) minSampleDuration() time.Duration {
	pacerBurst := MinPacingDelay + protocol.TimerGranularity
	return max(pacerBurst, b.currentMinRTT()/4)
}

func (b *BBRv3Sender) queueThresh() time.Duration {
	// ProbeBW_DOWN (0.90x) drains (1 - bbrProbeBWDownPacingGain) * minRTT = 0.10 * minRTT
	// of queue per RTT; trigger once queue exceeds this 1-RTT drainable budget (or above
	// the clean-round 3*pathJitter + 2*G noise floor on jittery low-RTT wireless paths).
	drainableQ := time.Duration(float64(b.minRTT) * (1.0 - bbrProbeBWDownPacingGain))
	thresh := max(drainableQ, 2*protocol.TimerGranularity)
	if j := b.effectiveJitter(); j > 0 {
		jitterFloor := 3*j + 2*protocol.TimerGranularity
		if jitterFloor > thresh {
			thresh = jitterFloor
		}
	}
	return thresh
}

func (b *BBRv3Sender) policerActiveAt(now monotime.Time) bool {
	return !b.policerHoldUntil.IsZero() && now.Before(b.policerHoldUntil)
}

// PolicerActive reports whether BBRv3 recently detected a zero-queue rate policer.
// While active, the FEC controller freezes upward redundancy adaptation so policer
// drops are not mistaken for random link erasures.
func (b *BBRv3Sender) PolicerActive() bool {
	return b.policerActiveAt(b.clock())
}

// FreezeFECUp reports whether the FEC controller should temporarily freeze upward
// redundancy updates (during active policer hold, ProbeBW-Up overshooting, or the
// zero-queue ProbeBW-Down feedback lag immediately following ProbeBW-Up).
func (b *BBRv3Sender) FreezeFECUp() bool {
	now := b.clock()
	if b.policerActiveAt(now) {
		return true
	}
	if !b.fecMode.Load() || b.mode != bbrProbeBW {
		return false
	}
	if b.probePhase == probeBWUp {
		return true
	}
	return b.probePhase == probeBWDown && b.recentMaxQ <= b.queueThresh()
}

func (b *BBRv3Sender) clampBWWindow(capBW bandwidth) {
	if capBW == 0 {
		return
	}
	if b.maxBW > capBW {
		b.maxBW = capBW
	}
	for i := range b.bwWindow {
		if b.bwWindow[i].bw > capBW {
			b.bwWindow[i].bw = capBW
		}
	}
}

func (b *BBRv3Sender) pacingRate() bandwidth {
	bw := b.effectiveBW()
	// During Startup, allow cwnd-implied bandwidth only while the bottleneck queue
	// is not standing; otherwise cwnd -> impliedBW -> pacingRate -> queue forms a
	// runaway positive feedback loop on large-buffer links.
	if b.mode == bbrStartup && b.bwLo == 0 && b.recentMaxQ <= b.queueThresh() {
		// During Startup, cwnd is sized at bbrStartupCwndGain * BDP (2.0x), so the
		// implied link bandwidth is cwnd / (bbrStartupCwndGain * minRTT). Never double-
		// count cwndGain or Startup would overshoot a finite FIFO bottleneck!
		impliedBW := bandwidth(float64(bandwidthFromDelta(b.cwnd, b.currentMinRTT())) / bbrStartupCwndGain)
		if impliedBW > bw {
			bw = impliedBW
		}
	}
	// Apply pacing gain with 1% headroom (0.99)
	rate := bandwidth(float64(bw) * b.pacingGain * 0.99)
	// During Drain in FEC mode, ensure pacing drops strictly below the pre-Drain
	// raw delivery rate so phase-tagged downLoss sampling cannot stay trapped above
	// a shallow-buffer or policer ceiling.
	if b.mode == bbrDrain && b.fecMode.Load() && b.downPhasePreRawBW > 0 {
		drainCap := bandwidth(float64(b.downPhasePreRawBW) * bbrBeta)
		if drainCap > 0 && rate > drainCap {
			rate = drainCap
		}
	}
	// Ensure minimum pacing rate so small windows never stall
	minRate := bandwidthFromDelta(protocol.ByteCount(bbrMinCWND)*b.maxDatagramSize, b.currentMinRTT())
	if rate < minRate {
		rate = minRate
	}
	return rate
}

func (b *BBRv3Sender) bdp(gain float64) protocol.ByteCount {
	bw := b.effectiveBW()
	rtt := b.currentMinRTT()
	// bytes = (bw [bits/s] / 8) * rtt [s] * gain
	bytesPerSec := float64(bw) / float64(bytesPerSecond)
	bdpBytes := protocol.ByteCount(bytesPerSec * rtt.Seconds() * gain)
	minC := protocol.ByteCount(bbrMinCWND) * b.maxDatagramSize
	if bdpBytes < minC {
		return minC
	}
	return bdpBytes
}

func (b *BBRv3Sender) TimeUntilSend() monotime.Time {
	return b.pacer.TimeUntilSend(b.pacingRate())
}

func (b *BBRv3Sender) HasPacingBudget(now monotime.Time) bool {
	return b.pacer.Budget(now, b.pacingRate()) >= b.maxDatagramSize
}

func (b *BBRv3Sender) OnPacketSent(
	sentTime monotime.Time,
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
	b.roundSentBytes += uint64(bytes)
	if b.downSampleActive && !b.downSampleSealed && (b.mode == bbrDrain || (b.mode == bbrProbeBW && b.probePhase == probeBWDown)) {
		if b.downPhaseSent == 0 {
			b.downPhaseStartPN = packetNumber
		}
		b.downPhaseEndPN = packetNumber
		b.downPhaseSent++
	}
	if b.roundStartTime.IsZero() {
		b.roundStartTime = sentTime
	}
	b.pacer.SentPacket(sentTime, bytes, b.pacingRate())
	if b.deliveredTime.IsZero() {
		b.deliveredTime = sentTime
		b.minRTTStamp = sentTime
		b.cycleStart = sentTime
		b.lastBWProbeTime = sentTime
	}
}

func (b *BBRv3Sender) CanSend(bytesInFlight protocol.ByteCount) bool {
	return bytesInFlight < b.GetCongestionWindow()
}

func (b *BBRv3Sender) GetCongestionWindow() protocol.ByteCount {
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

func (b *BBRv3Sender) InSlowStart() bool { return b.mode == bbrStartup }

func (b *BBRv3Sender) InRecovery() bool { return false }

func (b *BBRv3Sender) OnRetransmissionTimeout(_ bool) {}

func (b *BBRv3Sender) MaybeExitSlowStart() {}

// randomLossConfidence evaluates the smooth C^infinity logistic queuing-delay confidence:
//
//	r_q = qDelay / qScale
//	w_rand = 1 / (1 + exp(6 * (r_q - 0.85)))
//
// where qScale = max(8ms, queueThresh()) aligns random-loss attribution with the jitter-aware
// 1-RTT drainable queue threshold. Returns ~1.0 when queuing is within the noise/jitter floor
// (random link erasure) and decays smoothly to ~0.0 as queuing exceeds qScale (congestion).
func randomLossConfidence(qDelay, qScale time.Duration) float64 {
	if qScale <= 0 || qDelay <= 0 {
		return 1.0
	}
	rq := float64(qDelay) / float64(qScale)
	return 1.0 / (1.0 + math.Exp(6.0*(rq-0.85)))
}

func (b *BBRv3Sender) updateBWFilter(sample bandwidth, isAppLimited bool) {
	if sample == 0 {
		return
	}
	// IETF BBRv3 §4.3.2: an app-limited sample may raise maxBW, but must never
	// lower maxBW or overwrite a pipe-filling bandwidth measurement.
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

	var best bandwidth
	for _, s := range b.bwWindow {
		if s.bw > 0 && b.bwRound-s.round < bbrBWFilterRounds && s.bw > best {
			best = s.bw
		}
	}
	if best > 0 {
		b.maxBW = best
	}
}

// OnPacketAcked satisfies SendAlgorithm when called without explicit byte count/eventTime.
func (b *BBRv3Sender) OnPacketAcked(ackedPacketNumber protocol.PacketNumber, priorInFlight protocol.ByteCount) {
	b.onPacketAckedAt(ackedPacketNumber, b.maxDatagramSize, priorInFlight, b.clock())
}

// OnPacketAckedEx updates delivery rate, RTT, and cwnd using the real acknowledged byte count.
func (b *BBRv3Sender) OnPacketAckedEx(ackedPacketNumber protocol.PacketNumber, ackedBytes, priorInFlight protocol.ByteCount, eventTime monotime.Time) {
	now := eventTime
	if now.IsZero() {
		now = b.clock()
	}
	b.onPacketAckedAt(ackedPacketNumber, ackedBytes, priorInFlight, now)
}

// OnPacketAckedWithSize is retained as an alias for tests and callers without eventTime.
func (b *BBRv3Sender) OnPacketAckedWithSize(ackedPacketNumber protocol.PacketNumber, ackedBytes, priorInFlight protocol.ByteCount) {
	b.onPacketAckedAt(ackedPacketNumber, ackedBytes, priorInFlight, b.clock())
}

func (b *BBRv3Sender) onPacketAckedAt(ackedPacketNumber protocol.PacketNumber, ackedBytes, priorInFlight protocol.ByteCount, now monotime.Time) {
	b.priorInFlight = priorInFlight
	if priorInFlight > b.roundPeakInFlight {
		b.roundPeakInFlight = priorInFlight
	}
	b.roundAcked++
	b.roundAckedBytes += uint64(ackedBytes)

	if b.downSampleActive {
		if b.downPhaseSent > 0 && ackedPacketNumber >= b.downPhaseStartPN && (!b.downSampleSealed || ackedPacketNumber <= b.downPhaseEndPN) {
			b.downPhaseAcked++
		}
		if b.downSampleSealed && ackedPacketNumber >= b.downPhaseEndPN+3 {
			b.finishDownSample(now)
		}
	}

	// Update MinRTT and track peak queuing delay over a 2-RTT hold window so w_rand stays
	// phase-aligned with the lagged WireLossRate() EWMA after a FIFO queue burst drains!
	latestRTT := b.rttStats.LatestRTT()
	if latestRTT > 0 {
		emptyQueueTol := max(5*time.Millisecond, time.Duration(float64(b.minRTT)*0.03))
		// An expired minRTT is deliberately not overwritten here: the sample at hand was
		// taken with the queue still standing. Expiry is left to ProbeRTT, which drains
		// the queue first and then adopts the lowest RTT it measured.
		if b.minRTT == 0 || latestRTT <= b.minRTT {
			if b.mode == bbrProbeBW && b.roundCount > bbrBWFilterRounds && b.minRTT > 0 && latestRTT < time.Duration(float64(b.minRTT)*bbrPolicerEffThresh) {
				// Base propagation RTT dropped significantly (> bbrHeadroom) on an established
				// flow: symmetric with ProbeRTT route-step-up, release stale caps and reclaim.
				b.inflightHi = protocol.MaxByteCount
				b.resetLowerBounds()
				b.policerConfirmed = false
				b.policerRawCeiling = 0
				b.downCapConfirmed = false
				b.policerHoldUntil = 0
				b.downLossCap = -1
				b.downAccSent, b.downAccAcked = 0, 0
				b.recentMaxQ = 0
				b.recentMaxQAt = now
				b.reclaimingRoute = true
				b.bwProbeWait = latestRTT
			}
			b.minRTT = latestRTT
			b.minRTTStamp = now
		} else if latestRTT <= b.minRTT+emptyQueueTol && b.wireLossEst < 0.005 && b.roundLost == 0 && b.ecnEvents == 0 {
			// Queue is demonstrably near-empty and lossless; refresh minRTTStamp so uncongested
			// bursty flows do not suffer needless ProbeRTT drops, while late-comers on full
			// lossy/ECN queues still enter ProbeRTT to discover the true base propagation RTT.
			b.minRTTStamp = now
		}
		if b.mode == bbrProbeRTT && !b.probeRTTEnd.IsZero() && (b.probeRTTMin == 0 || latestRTT < b.probeRTTMin) {
			b.probeRTTMin = latestRTT
		}
		if b.rttStats != nil && b.rttStats.MinRTT() > 0 {
			if rv := b.rttStats.MeanDeviation(); rv > b.roundMaxRTTVar {
				b.roundMaxRTTVar = rv
			}
		}
		qNow := b.effectiveQueueDelay(latestRTT)
		holdWin := max(2*b.currentMinRTT(), 200*time.Millisecond)
		if qNow >= b.recentMaxQ || now.Sub(b.recentMaxQAt) > holdWin {
			b.recentMaxQ = qNow
			b.recentMaxQAt = now
		}
	}

	// Delivery-rate bandwidth sample over active ACK trains (>= 20ms to avoid micro-burst noise).
	// Anchor a fresh sampling epoch after true application-idle gaps (never across normal 1-RTT
	// turn-around of a cwnd-limited flow!) so inter-request silence is not counted as tx time.
	appIdleGap := priorInFlight < b.cwnd/3 && now.Sub(b.lastAckTime) > max(b.currentMinRTT()/2, 50*time.Millisecond)
	longSilence := now.Sub(b.lastAckTime) > max(b.currentMinRTT()*3/2, 100*time.Millisecond)
	if b.deliveredTime.IsZero() || (!b.lastAckTime.IsZero() && (appIdleGap || longSilence)) {
		b.deliveredTime = now
		b.deliveredBytes = 0
	} else {
		b.deliveredBytes += uint64(ackedBytes)
		dt := now.Sub(b.deliveredTime)
		// Under high random loss on high-rate bulk flows (cwnd >= 64 MSS), a 20ms ACK window
		// has binomial survival variance, which a 10-round max filter turns into a +5-10% maxBW
		// overestimate. Average over minRTT/2 (capped at 100ms) on large windows once loss > 5%,
		// while keeping 20ms resolution on smaller windows so cwnd-limited ACK trains always sample.
		minSampleDur := b.minSampleDuration()
		if b.mode != bbrStartup && b.fecMode.Load() && b.cwnd >= 2*bbrInitialCWND*b.maxDatagramSize && b.minRTT > 0 {
			pEst := min(max(b.randLossEst, b.wireLossEst), bbrMaxRandLossComp)
			winPkts := max(float64(b.cwnd/b.maxDatagramSize)/4.0, 1.0)
			if pEst > bbrLossThresh && math.Sqrt(pEst/((1.0-pEst)*winPkts)) > 2*bbrLossThresh {
				minSampleDur = max(minSampleDur, b.minRTT/2)
			}
		}
		if dt >= minSampleDur && b.deliveredBytes > 0 {
			rawSample := bandwidthFromDelta(protocol.ByteCount(b.deliveredBytes), dt)
			if rawSample > b.roundRawMaxBW {
				b.roundRawMaxBW = rawSample
			}
			sample := rawSample
			// In FEC mode, compensate delivery rate using the queue- & policer-decoupled
			// random link erasure estimate (randLossEst) so transient self-induced queues
			// never zero out the baseline erasure estimate and policer drops never inflate maxBW.
			// ECN-CE marks packets without dropping them, so wireless loss compensation stays
			// active while ECN congestion rate control operates orthogonally via bwLo/inflightLo.
			if b.fecMode.Load() && b.randLossEst > 0.01 {
				effRandLoss := min(b.randLossEst, bbrMaxRandLossComp)
				if effRandLoss > 0.01 {
					sample = bandwidth(float64(sample) / (1.0 - effRandLoss))
				}
			}
			if b.policerActiveAt(now) && b.bwLo > 0 && sample > b.bwLo {
				sample = b.bwLo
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
	// BBRv3's 2.77x Startup gain per RTT (~2x MSS per ACK) so we reach 250 Mbps in ~2 RTTs,
	// but stop inflating cwnd once a standing queue exceeds qThresh so Startup never builds
	// hundreds of milliseconds of bufferbloat.
	startupQThresh := b.queueThresh()
	startupWall := b.fecMode.Load() && b.startupFlatRawRounds >= 1 && b.wireLossEst > 0.20
	if !startupWall && (b.minRTT == 0 || latestRTT == 0 || b.effectiveQueueDelay(latestRTT) <= startupQThresh) {
		b.growStartupWindow(2*ackedBytes, priorInFlight)
	}

	// BBRv3 §4.3.3.4: raise inflight_hi incrementally during ProbeBW_UP as packets are
	// acknowledged while cwnd-limited, following the exponential slope 1, 2, 4, 8... MSS/round.
	if b.mode == bbrProbeBW && b.probePhase == probeBWUp && b.inflightHi < protocol.MaxByteCount && b.probeUpCnt > 0 {
		if priorInFlight >= b.cwnd-b.maxDatagramSize || priorInFlight >= b.inflightHi-b.maxDatagramSize {
			b.probeUpAcked += ackedBytes
			stepBytes := b.probeUpCnt * b.maxDatagramSize
			if b.probeUpAcked >= stepBytes {
				delta := (b.probeUpAcked / stepBytes) * b.maxDatagramSize
				b.probeUpAcked %= stepBytes
				b.inflightHi += delta
			}
		}
	}

	// Mid-round ProbeBW-Up stop-loss: if smoothedRTT (immune to single-packet reorder jitter)
	// already shows a standing queue above queueThresh, transition to ProbeBW-Down immediately
	// rather than finishing the full round and overflowing a finite 50ms FIFO buffer.
	if b.fecMode.Load() && b.mode == bbrProbeBW && b.probePhase == probeBWUp && b.minRTT > 0 {
		if smoothed := b.rttStats.SmoothedRTT(); smoothed > b.minRTT+b.queueThresh() {
			b.inflightHi = max(b.bdp(1.0), protocol.ByteCount(float64(priorInFlight)*bbrBeta))
			b.probePhase = probeBWDown
			b.pacingGain = bbrProbeBWDownPacingGain
			b.cwndGain = bbrProbeBWCwndGain
			b.probeUpCnt = 0
			b.probedUpLastRound = true
			b.cycleStart = now
		}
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

func (b *BBRv3Sender) nextRandUint32() uint32 {
	// xorshift64* — lock-free per-connection jitter for BBRv3 ProbeBW desynchronization.
	x := b.prngState
	if x == 0 {
		x = 0x9e3779b97f4a7c15
	}
	x ^= x >> 12
	x ^= x << 25
	x ^= x >> 27
	b.prngState = x
	return uint32((x * 0x2545f4914f6cdd1d) >> 32)
}

// pickProbeWait selects BBRv3's randomized ProbeBW_CRUISE duration and Reno-coexistence
// round budget so competing flows at a shared bottleneck do not phase-lock their probes.
func (b *BBRv3Sender) pickProbeWait(now monotime.Time) {
	rtt := b.currentMinRTT()
	frac := float64(b.nextRandUint32()%1000) / 1000.0
	bdpPkts := uint32(max(b.bdp(1.0)/b.maxDatagramSize, 4))
	var wait time.Duration
	if bdpPkts >= 320 {
		// High-BDP LFN elephant flows keep BBRv3's full [1.5s, 2.5s] Cruise window so
		// periodic ProbeBW_DOWN dips do not erode sustained high-loss Shannon efficiency.
		jitterMs := time.Duration(frac * 1000.0 * float64(time.Millisecond))
		wait = max(1500*time.Millisecond+jitterMs, 6*rtt)
	} else {
		// Moderate/small-BDP flows use RTT-proportional [3.5, 6.5]*minRTT Cruise windows
		// so N-flow bottlenecks and cross-RTT competitions converge within seconds.
		wait = time.Duration(float64(rtt) * (3.5 + 3.0*frac))
		wait = max(160*time.Millisecond, min(2000*time.Millisecond, wait))
		if bdpPkts < 48 || (rtt >= 80*time.Millisecond && bdpPkts < 160) {
			smallWait := max(2*rtt, 120*time.Millisecond) + time.Duration(frac*float64(rtt))
			if smallWait < wait {
				wait = smallWait
			}
		}
	}
	b.bwProbeWait = wait
	// Reno-coexistence round cap in [2, 63] (BBRv3 §4.3.3.3).
	renoRounds := min(uint32(63), max(uint32(3), bdpPkts/2))
	b.bwProbeMaxRounds = renoRounds - (b.nextRandUint32() % 2)
	b.roundsSinceBWProbe = 0
	b.lastBWProbeTime = now
}

// raiseInflightHiSlope updates BBRv3's exponential ProbeBW_UP slope (1, 2, 4, 8... MSS/RTT).
func (b *BBRv3Sender) raiseInflightHiSlope() {
	growthPkts := protocol.ByteCount(1) << min(b.probeUpRounds, bbrMaxProbeUpRounds)
	b.probeUpRounds = min(b.probeUpRounds+1, bbrMaxProbeUpRounds)
	cwndPkts := max(b.cwnd/b.maxDatagramSize, 1)
	b.probeUpCnt = max(cwndPkts/growthPkts, 1)
}

// inflightWithHeadroom returns BBRv3's 15%-headroom-bounded inflight_hi used during
// ProbeBW_CRUISE and ProbeBW_DOWN to leave room for competing flows and micro-bursts.
func (b *BBRv3Sender) inflightWithHeadroom() protocol.ByteCount {
	if b.inflightHi == protocol.MaxByteCount {
		return protocol.MaxByteCount
	}
	headroom := protocol.ByteCount(float64(b.inflightHi) * bbrHeadroom)
	if b.inflightHi <= headroom {
		return bbrMinCWND * b.maxDatagramSize
	}
	return max(b.inflightHi-headroom, bbrMinCWND*b.maxDatagramSize)
}

func (b *BBRv3Sender) resetLowerBounds() {
	b.bwLo = 0
	b.inflightLo = protocol.MaxByteCount
}

func (b *BBRv3Sender) confirmPolicerCeiling(rawCeiling bandwidth) {
	b.policerConfirmed = true
	b.downCapConfirmed = true
	if rawCeiling > 0 {
		b.policerRawCeiling = rawCeiling
	}
}

func (b *BBRv3Sender) beginDownSample() {
	if !b.fecMode.Load() || b.downSampleActive {
		return
	}
	b.downSampleActive = true
	b.downSampleSealed = false
	b.downPhaseStartPN = b.lastSentPN + 1
	b.downPhaseEndPN = protocol.InvalidPacketNumber
	b.downPhaseSent = 0
	b.downPhaseAcked = 0
	b.downPhasePreRawBW = max(b.roundRawMaxBW, b.prevRoundRawBW)
	b.downPhasePreLoss = max(b.randLossEst, b.wireLossEst)
	b.downPhasePreQueued = b.minRTT > 0 && b.recentMaxQ > b.queueThresh()
}

func (b *BBRv3Sender) sealDownSample() {
	if !b.downSampleActive || b.downSampleSealed {
		return
	}
	if b.downPhaseSent == 0 {
		b.downSampleActive = false
		return
	}
	b.downSampleSealed = true
}

// downSampleMinPkts is the minimum number of below-capacity packets evaluated as one
// sample (2*bbrInitialCWND = 64, locked by CLT N*p*(1-p) >= 10 and 3*sigma <= 0.20).
const downSampleMinPkts = 2 * bbrInitialCWND

// downSampleMaxAge bounds how long pooled below-capacity counts and the resulting
// downLossCap stay valid. A flow that stops producing fresh samples (app-limited,
// too few packets per phase) must not be pinned to a stale cap while the physical
// random loss of the path rises.
func (b *BBRv3Sender) downSampleMaxAge() time.Duration {
	return max(10*time.Second, 64*b.currentMinRTT())
}

// activeDownLossCap returns downLossCap, or -1 once it has expired.
func (b *BBRv3Sender) activeDownLossCap(now monotime.Time) float64 {
	if b.downLossCap >= 0 && now.Sub(b.downLossCapAt) > b.downSampleMaxAge() {
		b.downLossCap = -1
		b.downCapConfirmed = false
	}
	return b.downLossCap
}

func (b *BBRv3Sender) finishDownSample(now monotime.Time) {
	sent := b.downPhaseSent
	acked := min(b.downPhaseAcked, sent)
	preRawBW := b.downPhasePreRawBW
	preLoss := b.downPhasePreLoss
	preQueued := b.downPhasePreQueued
	b.downSampleActive = false
	b.downSampleSealed = false
	if sent == 0 || !b.fecMode.Load() {
		return
	}
	if b.downAccSent > 0 && now.Sub(b.downAccAt) > b.downSampleMaxAge() {
		b.downAccSent, b.downAccAcked = 0, 0
	}
	if b.downAccSent == 0 {
		b.downAccAt = now
	}
	b.downAccSent += sent
	b.downAccAcked += acked
	if b.downAccSent < downSampleMinPkts {
		return
	}
	sent, acked = b.downAccSent, b.downAccAcked
	b.downAccSent, b.downAccAcked = 0, 0
	downLoss := 1.0 - float64(acked)/float64(sent)
	// Conservative 2-sigma upper bound on the finite below-capacity sample prevents
	// normal binomial variance on 40-60% BEC links from falsely lowering randLossEst.
	sigma := math.Sqrt(max(downLoss, 0.01) * (1.0 - downLoss) / float64(sent))
	downUpper := downLoss + 2.0*sigma
	b.downLossCap = downUpper
	b.downLossCapAt = now
	if !b.hasRandLoss {
		return
	}
	// If a confirmed rate-dependent bottleneck later sees genuine physical random loss
	// even while pacing below capacity, update randLossEst upward cleanly from downLoss.
	if (b.downCapConfirmed || b.policerConfirmed) && downLoss > b.randLossEst+0.03 {
		b.randLossEst = downLoss
		return
	}
	// Resetting randLossEst and confirming a rate-dependent bottleneck is the costly
	// decision (it cuts FEC redundancy and clamps bandwidth), so it uses a 3-sigma
	// bound. Bulk flows sample thousands of packets and are unaffected; a 64-packet
	// sample on a clean 20% BEC link now misfires in < 0.1% of the evaluations.
	decisionUpper := downLoss + 3.0*sigma
	// Compare against max(randLossEst, preLoss) so shallow buffers sitting near the w_rand
	// inflection knee (e.g. 8ms @ 100ms RTT or 10ms @ 120ms RTT, where w_rand^2 ~ 0.30 slows
	// Startup randLossEst growth while preLoss=wireLossEst is already 30-45%) still lock
	// downCapConfirmed during Drain instead of slowly ratcheting upward across Cruise!
	lossRef := max(b.randLossEst, preLoss)
	if lossRef <= decisionUpper+0.06 || decisionUpper >= preLoss*0.70 {
		return
	}
	// Below-capacity loss is provably far lower than Startup/Cruise/Probe loss: immediately
	// lower randLossEst to the clean physical floor, and if the loss occurred without a
	// visible standing queue (> qThresh) or ECN (i.e. shallow buffer or zero-queue policer),
	// confirm rate-dependent policing and anchor the bottleneck raw ceiling.
	b.randLossEst = downLoss
	if !b.hasSeenECN && !preQueued {
		ceilBW := preRawBW
		if avgPre := max(b.lastRoundAvgRawBW, b.prevRoundAvgRawBW); avgPre > 0 && (ceilBW == 0 || avgPre < ceilBW) {
			ceilBW = avgPre
		}
		b.confirmPolicerCeiling(ceilBW)
		if preRawBW > 0 {
			capBW := bandwidth(float64(preRawBW) / (1.0 - min(downLoss, bbrMaxRandLossComp)))
			if capBW > 0 && b.maxBW > bandwidth(float64(capBW)*bbrGentleProbeUpPacingGain) {
				b.bwLo = capBW
				b.clampBWWindow(capBW)
				b.policerHoldUntil = now.Add(b.policerHoldDuration())
				b.updateCwnd()
			}
		}
	}
}

func (b *BBRv3Sender) onRoundComplete(now monotime.Time, latestRTT time.Duration) {
	total := b.roundAcked + b.roundLost
	lossRate := 0.0
	ecnRatio := 0.0
	if total > 0 {
		lossRate = float64(b.roundLost) / float64(total)
		ecnRatio = min(1.0, float64(b.ecnEvents)/float64(total))
	}
	// BBRv3 §4.5.6.3: update L4S/DCTCP ECN alpha EWMA once per round when ECN was observed.
	// Scale EWMA gain by minRTT / 25ms (capped at 0.5) so high-RTT flows decay initial
	// ecnAlpha=1.0 at the same wall-clock speed as short-RTT flows on shared CoDel/L4S queues.
	if b.ecnEvents > 0 || (total > 0 && b.ecnAlpha < 1.0) {
		ecnGain := bbrECNGain
		if b.minRTT > 25*time.Millisecond {
			ecnGain = min(0.5, bbrECNGain*(float64(b.minRTT)/float64(25*time.Millisecond)))
		}
		b.ecnAlpha += ecnGain * (ecnRatio - b.ecnAlpha)
		if b.ecnAlpha < 0 {
			b.ecnAlpha = 0
		} else if b.ecnAlpha > 1 {
			b.ecnAlpha = 1
		}
	}
	ecnTooHigh := (total > 0 && ecnRatio >= bbrECNThresh) || (total == 0 && b.ecnEvents > 0)

	// RTT inflation congestion signal (crucial when fecMode=true!):
	// effectiveQueueDelay combines standing smoothed queue with jitter-subtracted
	// instantaneous queue so wireless jitter does not false-trigger while finite FIFOs do.
	qDelay := b.effectiveQueueDelay(latestRTT)
	qThresh := b.queueThresh()
	rttInflated := b.minRTT > 0 && latestRTT > 0 && qDelay > qThresh

	var roundSendBW, roundAvgRawBW bandwidth
	if !b.roundStartTime.IsZero() {
		minRoundDur := b.minSampleDuration()
		if rDur := now.Sub(b.roundStartTime); rDur >= minRoundDur {
			if b.roundSentBytes > 0 {
				roundSendBW = bandwidthFromDelta(protocol.ByteCount(b.roundSentBytes), rDur)
			}
			if b.roundAckedBytes > 0 && rDur >= max(minRoundDur, b.currentMinRTT()/2) {
				roundAvgRawBW = bandwidthFromDelta(protocol.ByteCount(b.roundAckedBytes), rDur)
			}
		}
	}
	b.lastRoundAvgRawBW = roundAvgRawBW
	measuredRawBW := roundAvgRawBW
	if measuredRawBW == 0 {
		measuredRawBW = b.roundRawMaxBW
	}

	bdpThresh := b.bdp(0.75)
	if b.fecMode.Load() && b.randLossEst > 0 {
		bdpThresh = max(bbrMinCWND*b.maxDatagramSize, protocol.ByteCount(float64(bdpThresh)*(1.0-min(b.randLossEst, bbrMaxRandLossComp))))
	}
	roundAppLimited := b.roundPeakInFlight < b.cwnd/2 && (b.maxBW == 0 || b.roundPeakInFlight < bdpThresh || (b.mode == bbrStartup && b.roundPeakInFlight < 2*bbrInitialCWND*b.maxDatagramSize))
	if !roundAppLimited {
		b.bwRound++
	}

	// Zero-queue token-bucket policer detector (F4):
	// Detects rate-dependent policing via three orthogonal rate-vs-loss slope signatures
	// when queuing delay is absent (recentMaxQ <= qThresh):
	//  1. Probe-Up clipping (during ProbeBW-Up or 1-RTT lagged first round of ProbeBW-Down):
	//     raw delivery did not grow above pre-probe ceiling while wireLoss jumped past
	//     policerLossDeltaThresh and delivery efficiency fell < bbrPolicerEffThresh.
	//  2. Drain/Down unmasking (Drain or ProbeBW-Down): sendBW drops past bbrPolicerEffThresh,
	//     yet raw delivery stays flat while wireLoss drops past policerLossDeltaThresh.
	//  3. Startup zero-queue ceiling early-exit (4-barrier guard): 2 consecutive flat rawBW
	//     rounds + actively climbing wireLoss + sendBW > sqrt(2.77)x expected wire capacity.
	policerDetected := false
	policerLifted := false
	minPolicerBytes := uint64(48 * b.maxDatagramSize)
	sentPkts := max(total, b.roundSentBytes/uint64(max(b.maxDatagramSize, 1)))
	if b.fecMode.Load() && !b.hasSeenECN && !rttInflated && b.recentMaxQ <= qThresh && b.ecnEvents == 0 &&
		b.roundSentBytes >= minPolicerBytes && b.roundRawMaxBW > 0 && b.prevRoundRawBW > 0 && roundSendBW > 0 {
		if b.mode == bbrStartup {
			if !roundAppLimited && b.roundRawMaxBW <= bandwidth(float64(b.prevRoundRawBW)*bbrProbePlateauRatio) {
				b.startupFlatRawRounds++
			} else {
				b.startupFlatRawRounds = 0
			}
			baseLoss := min(b.prevRoundRandLoss, bbrMaxRandLossComp)
			expectedWire := float64(b.roundRawMaxBW) / (1.0 - baseLoss)
			startupDelta := policerLossDeltaThresh(baseLoss, bbrStartupPolicerSendRatio, sentPkts)
			startupPolicer := !roundAppLimited &&
				b.startupFlatRawRounds >= 2 &&
				b.wireLossEst >= baseLoss+startupDelta &&
				b.wireLossEst-b.prevRoundWireLoss >= startupDelta/2 &&
				float64(roundSendBW) > expectedWire*bbrStartupPolicerSendRatio
			if startupPolicer {
				policerDetected = true
				b.confirmPolicerCeiling(measuredRawBW)
				policerBW := bandwidth(float64(measuredRawBW) * bbrProbePlateauRatio)
				if policerBW > 0 {
					b.bwLo = policerBW
					b.clampBWWindow(policerBW)
				}
				b.policerHoldUntil = now.Add(b.policerHoldDuration())
				b.fullBWReached = true
				b.mode = bbrDrain
				b.pacingGain = bbrDrainPacingGain
				b.cwndGain = bbrStartupCwndGain
				b.inflightHi = b.bdp(1.5)
				b.beginDownSample()
				b.cycleStart = now
				b.updateCwnd()
			}
		} else {
			refRawBW := b.prevRoundRawBW
			refWireLoss := b.prevRoundWireLoss
			refRandLoss := b.prevRoundRandLoss
			if b.probedUpLastRound && b.preProbeRawBW > 0 {
				refRawBW = b.preProbeRawBW
				refWireLoss = b.preProbeWireLoss
				refRandLoss = b.preProbeRandLoss
			}
			rawDidNotGrow := b.roundRawMaxBW <= bandwidth(float64(refRawBW)*bbrProbePlateauRatio)
			baseLoss := min(refRandLoss, bbrMaxRandLossComp)
			expectedRaw := float64(roundSendBW) * (1.0 - baseLoss)
			lowEfficiency := expectedRaw > 0 && float64(b.roundRawMaxBW) < expectedRaw*bbrPolicerEffThresh

			// Physics-based policer/shallow-ceiling lift check (zero magic-gap overfitting):
			// A confirmed rate ceiling has genuinely widened iff a non-app-limited probe round:
			//  1. Exceeds the anchored bottleneck raw ceiling (using full-round average delivery
			//     bounded by link byte conservation, not 20ms burst max vs headroom-reduced Cruise);
			//  2. Delivers >= 90% of expected surviving probe send rate;
			//  3. Incurs no excess loss above the below-capacity baseline (no tail/policer clipping);
			//  4. Builds no standing queue (probe bytes crossed the bottleneck rather than buffering).
			if b.policerConfirmed && !roundAppLimited && b.mode == bbrProbeBW && (b.probePhase == probeBWUp || b.probedUpLastRound) {
				ceilRef := b.policerRawCeiling
				if ceilRef == 0 {
					ceilRef = refRawBW
				}
				probeSend := roundSendBW
				if b.probedUpLastRound && b.prevRoundSendBW > 0 {
					probeSend = b.prevRoundSendBW
				}
				cleanLoss := b.randLossEst + 0.025
				if capLoss := b.activeDownLossCap(now); capLoss >= 0 && capLoss+0.015 > cleanLoss {
					cleanLoss = capLoss + 0.015
				}
				cleanQ := max(5*time.Millisecond, time.Duration(float64(b.minRTT)*0.04))
				highProbeEff := probeSend == 0 || float64(measuredRawBW) >= float64(probeSend)*(1.0-baseLoss)*0.90
				if ceilRef > 0 &&
					measuredRawBW >= bandwidth(float64(ceilRef)*1.05) &&
					highProbeEff &&
					lossRate <= cleanLoss && b.wireLossEst <= cleanLoss+0.025 &&
					qDelay <= cleanQ && !ecnTooHigh {
					b.policerConfirmed = false
					b.policerRawCeiling = 0
					policerLifted = true
					if b.probePhase == probeBWUp {
						b.pacingGain = bbrProbeBWUpPacingGain
						b.probeUpFlatRounds = 0
						b.cycleStart = now
					}
				}
			}

			probeDelta := policerLossDeltaThresh(baseLoss, bbrProbeBWUpPacingGain, sentPkts)
			probeUpClip := !roundAppLimited && b.mode == bbrProbeBW && b.probePhase == probeBWUp &&
				rawDidNotGrow && lowEfficiency &&
				b.wireLossEst > baseLoss+probeDelta && b.wireLossEst-refWireLoss >= probeDelta

			laggedProbeClip := b.mode == bbrProbeBW && b.probePhase == probeBWDown && b.probedUpLastRound &&
				rawDidNotGrow &&
				b.wireLossEst > baseLoss+probeDelta && b.wireLossEst-refWireLoss >= probeDelta

			sendRatio := float64(b.prevRoundSendBW) / float64(max(roundSendBW, 1))
			drainDelta := policerLossDeltaThresh(baseLoss, sendRatio, sentPkts)
			drainUnmask := (b.mode == bbrDrain || (b.mode == bbrProbeBW && b.probePhase == probeBWDown)) &&
				b.roundAcked >= bbrInitialCWND &&
				b.prevRoundSendBW > 0 && roundSendBW <= bandwidth(float64(b.prevRoundSendBW)*bbrPolicerEffThresh) &&
				b.roundRawMaxBW >= bandwidth(float64(b.prevRoundRawBW)*bbrPolicerEffThresh) &&
				b.prevRoundWireLoss-b.wireLossEst >= drainDelta

			if probeUpClip || laggedProbeClip || drainUnmask {
				policerDetected = true
				b.confirmPolicerCeiling(measuredRawBW)
				var policerBW bandwidth
				if drainUnmask {
					// Startup may have inflated randLossEst above true random loss; drop just above
					// raw delivery so policer drops fall to ~0 and F1's downward bound reveals true eps_rand.
					policerBW = bandwidth(float64(measuredRawBW) * bbrProbePlateauRatio)
				} else {
					policerBW = bandwidth(float64(measuredRawBW) / (1.0 - baseLoss))
				}
				if policerBW > 0 {
					b.bwLo = policerBW
					b.clampBWWindow(policerBW)
				}
				if (probeUpClip || laggedProbeClip) && b.randLossEst > baseLoss {
					b.randLossEst = baseLoss
				}
				if b.bdp(1.0) < bbrLowBDPMSS*b.maxDatagramSize {
					b.policerHoldUntil = now.Add(2 * b.currentMinRTT())
				} else {
					b.policerHoldUntil = now.Add(b.policerHoldDuration())
				}
				if b.mode == bbrProbeBW {
					b.probePhase = probeBWDown
					b.pacingGain = bbrProbeBWDownPacingGain
					b.cwndGain = bbrProbeBWCwndGain
					b.probeUpCnt = 0
					b.inflightHi = b.bdp(1.5)
					b.cycleStart = now
				}
				b.updateCwnd()
			}
		}
	} else if b.mode == bbrStartup {
		b.startupFlatRawRounds = 0
	}
	b.probedUpLastRound = false

	if !policerDetected {
		switch b.mode {
		case bbrStartup:
			// In FEC mode, detect Startup plateau on RAW delivered bandwidth rather than
			// loss-compensated maxBW: otherwise a shallow-buffer neutral fixed point
			// (rawBW flat at C while 1/(1-p) grows with self-induced drops) keeps
			// resetting fullBWCount=0 until hitting the 72% loss ceiling.
			plateauBW := b.maxBW
			if b.fecMode.Load() && b.roundRawMaxBW > 0 {
				plateauBW = b.roundRawMaxBW
			}
			if plateauBW > bandwidth(float64(b.fullBW)*1.25) {
				b.fullBW = plateauBW
				b.fullBWCount = 0
			} else if !roundAppLimited && (b.roundMaxBW > 0 || b.roundRawMaxBW > 0) {
				b.fullBWCount++
			}
			// Exit Startup on BW plateau, ECN >= threshold (after initial rounds so high-RTT flows
			// joining an active ECN AQM do not abort Startup at initial cwnd), RTT inflation (FEC mode),
			// or loss > threshold (non-FEC).
			minECNStartupRounds := uint64(3)
			if b.minRTT >= 100*time.Millisecond {
				minECNStartupRounds = 5
			}
			shouldExit := b.fullBWCount >= 3 || (ecnTooHigh && b.roundCount >= minECNStartupRounds)
			if b.fecMode.Load() {
				// Exit promptly once a standing queue forms and bandwidth stops accelerating
				// or statistically significant excess loss occurs, or if effective queuing delay
				// exceeds 2*qThresh for two consecutive rounds (preventing single-round jitter
				// spikes from aborting Startup while still braking on real finite FIFOs).
				excessStartupLoss := total >= bbrInitialCWND && b.wireLossEst > excessLossUpperBound(b.prevRoundRandLoss, total)
				deepQueue := b.minRTT > 0 && latestRTT > 0 && qDelay > 2*qThresh
				if deepQueue {
					b.startupDeepQueueRounds++
				} else {
					b.startupDeepQueueRounds = 0
				}
				if (rttInflated && (b.fullBWCount >= 1 || excessStartupLoss)) ||
					b.startupDeepQueueRounds >= 2 {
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
				queueExit := b.fecMode.Load() && (rttInflated || b.startupDeepQueueRounds >= 2)
				if queueExit {
					// Startup hit a finite FIFO queue wall: undo any tail-drop inflation of
					// randLossEst and maxBW so Drain/Cruise do not keep blasting at 3x link rate.
					if b.prevRoundRandLoss < b.randLossEst {
						b.randLossEst = b.prevRoundRandLoss
					}
					if rawCap := max(b.roundRawMaxBW, b.prevRoundRawBW); rawCap > 0 {
						effCap := bandwidth(float64(rawCap) / (1.0 - min(b.randLossEst, bbrMaxRandLossComp)))
						if effCap > 0 && b.maxBW > effCap {
							b.clampBWWindow(effCap)
						}
					}
					b.inflightHi = max(b.bdp(1.0), protocol.ByteCount(float64(b.priorInFlight)*bbrBeta))
				}
				b.beginDownSample()
				b.cycleStart = now
				b.updateCwnd()
			}

		case bbrDrain:
			// In FEC mode, keep Drain active long enough to send a clean below-capacity
			// batch (>= 32 pkts over >= minRTT/2) so inflated maxBW cannot make
			// priorInFlight <= bdp(1.0) exit Drain before the shallow queue empties.
			downReady := !b.fecMode.Load() || !b.downSampleActive || b.downSampleSealed ||
				(b.downPhaseSent >= 32 && now.Sub(b.cycleStart) >= b.currentMinRTT()/2)
			if (b.priorInFlight <= b.bdp(1.0) && downReady) || now.Sub(b.cycleStart) > 2*b.currentMinRTT() {
				b.sealDownSample()
				b.mode = bbrProbeBW
				b.probePhase = probeBWCruise
				b.pacingGain = 1.0
				b.cwndGain = bbrProbeBWCwndGain
				b.cycleStart = now
				b.pickProbeWait(now)
			}

		case bbrProbeBW:
			// Break shallow-FIFO self-induced loss positive feedback using a 3-sigma binomial
			// excess-loss test (p0 + 3*sigma) paired with byte conservation (raw delivery below
			// expected surviving rate effectiveBW*(1-p0)).
			p0 := min(b.randLossEst, bbrMaxRandLossComp)
			lossUpper := excessLossUpperBound(p0, total)
			statExcessLoss := total >= bbrInitialCWND && lossRate > lossUpper && b.wireLossEst > lossUpper
			expectedRawBW := bandwidth(float64(b.effectiveBW()) * (1.0 - p0))
			rawClipped := b.roundRawMaxBW > 0 && expectedRawBW > 0 && b.roundRawMaxBW < bandwidth(float64(expectedRawBW)*(1.0-bbrLossThresh))
			if b.fecMode.Load() && !b.hasSeenECN && b.probePhase != probeBWDown && statExcessLoss && rawClipped && (rttInflated || b.probePhase == probeBWCruise) {
				if rttInflated {
					b.randLossEst *= bbrBeta
					if b.randLossEst < bbrLossThresh/2 {
						b.randLossEst = 0
					}
				}
				capBW := bandwidth(float64(b.roundRawMaxBW) / (1.0 - min(b.randLossEst, bbrMaxRandLossComp)))
				if capBW > 0 && b.maxBW > capBW {
					b.clampBWWindow(capBW)
				}
				b.bwLo = capBW
				b.inflightHi = max(b.bdp(1.0), protocol.ByteCount(float64(b.priorInFlight)*bbrBeta))
				b.probePhase = probeBWDown
				b.pacingGain = bbrFastDrainPacingGain
				b.cwndGain = bbrProbeBWCwndGain
				b.beginDownSample()
				b.cycleStart = now
				b.updateCwnd()
			}
			// If the bottleneck queue is standing (RTT inflated) while measured delivery rate
			// fell below effectiveBW, the link capacity stepped down (e.g. Wi-Fi -> 4G handover).
			// Tighten bwLo toward the observed roundMaxBW instead of blasting at a stale 10-round maxBW.
			if rttInflated && !roundAppLimited && b.roundMaxBW > 0 && b.roundMaxBW < b.effectiveBW() {
				b.bwLo = max(b.roundMaxBW, bandwidth(float64(b.effectiveBW())*bbrBeta))
			}
			// When a standing queue (> qThresh) persists during Cruise or Down (e.g. N competing flows
			// sharing a buffer), apply gentle Chiu-Jain AIMD (bbrBeta^(1/3) + 2*MSS) on bwLo & inflightHi
			// so oversized flows cannot phase-dodge congestion trims by oscillating Cruise <-> Down.
			if (b.probePhase == probeBWCruise || b.probePhase == probeBWDown) &&
				rttInflated && !roundAppLimited && b.roundCount >= b.lastCruiseTrimRd+2 {
				b.lastCruiseTrimRd = b.roundCount
				addQuantum := bandwidthFromDelta(2*b.maxDatagramSize, b.currentMinRTT())
				trimmedBW := bandwidth(float64(b.effectiveBW())*bbrCruiseAIMDFactor) + addQuantum
				if trimmedBW < b.maxBW && (b.bwLo == 0 || trimmedBW < b.bwLo) {
					b.bwLo = trimmedBW
				}
				if b.priorInFlight > bbrMinCWND*b.maxDatagramSize {
					aimdCap := max(b.bdp(bbrPolicerEffThresh), protocol.ByteCount(float64(b.priorInFlight)*bbrCruiseAIMDFactor)+2*b.maxDatagramSize)
					if aimdCap < b.inflightHi {
						b.inflightHi = aimdCap
					}
				}
			}
			// IETF BBRv3 4-phase ProbeBW cycle
			switch b.probePhase {
			case probeBWDown:
				if b.priorInFlight <= b.bdp(1.0) || b.priorInFlight <= b.inflightWithHeadroom() || now.Sub(b.cycleStart) > b.currentMinRTT() {
					wasPostProbeUp := b.downSampleActive && !b.downSampleSealed
					b.sealDownSample()
					b.probePhase = probeBWCruise
					b.pacingGain = 1.0
					b.cwndGain = bbrProbeBWCwndGain
					b.cycleStart = now
					if wasPostProbeUp || b.lastBWProbeTime.IsZero() {
						b.pickProbeWait(now)
					}
				}
			case probeBWCruise:
				b.roundsSinceBWProbe++
				probeDue := !b.policerActiveAt(now) &&
					((!b.lastBWProbeTime.IsZero() && now.Sub(b.lastBWProbeTime) > b.bwProbeWait) ||
						(b.lastBWProbeTime.IsZero() && now.Sub(b.cycleStart) > b.bwProbeWait) ||
						(b.bwProbeMaxRounds > 0 && b.roundsSinceBWProbe >= b.bwProbeMaxRounds))
				cruiseQThresh := qThresh * 3 / 4
				if !probeDue && (rttInflated || (b.fecMode.Load() && b.minRTT > 0 && latestRTT > 0 && qDelay > cruiseQThresh)) {
					b.probePhase = probeBWDown
					b.pacingGain = bbrProbeBWDownPacingGain
					b.cwndGain = bbrProbeBWCwndGain
					b.cycleStart = now
					break
				}
				// BBRv3 randomized time / Reno-coexistence round trigger for ProbeBW_REFILL.
				if probeDue {
					b.probePhase = probeBWRefill
					b.pacingGain = 1.0
					b.cwndGain = bbrProbeBWCwndGain
					b.inflightLo = protocol.MaxByteCount
					// Anchor maxBW to any congestion-trimmed bwLo before upward probing so oversized
					// flows on N-flow bottlenecks step down monotonically instead of snapping back up.
					if !rttInflated {
						if b.bwLo > 0 && b.bwLo < b.maxBW {
							b.clampBWWindow(max(b.bwLo, b.roundMaxBW))
						}
						b.bwLo = 0
					} else if b.bwLo > 0 {
						capBW := bandwidth(float64(max(b.bwLo, b.roundMaxBW)) * 1.05)
						if capBW < b.maxBW {
							b.clampBWWindow(capBW)
						}
					}
					b.lastBWProbeTime = now
					b.roundsSinceBWProbe = 0
					b.cycleStart = now
				}
			case probeBWRefill:
				b.probePhase = probeBWUp
				if b.reclaimingRoute {
					b.pacingGain = 2.0
					b.cwndGain = 2.5
				} else if b.policerConfirmed && b.bdp(1.0) >= bbrLowBDPMSS*b.maxDatagramSize {
					// Gentle 1/bbrProbeBWDownPacingGain (~1.111x) probe on confirmed zero-queue
					// policers avoids fresh drop bursts while detecting lifted rate limits.
					b.pacingGain = bbrGentleProbeUpPacingGain
					b.cwndGain = bbrProbeBWUpCwndGain
				} else {
					b.pacingGain = bbrProbeBWUpPacingGain
					b.cwndGain = bbrProbeBWUpCwndGain
				}
				if b.roundRawMaxBW > 0 {
					b.preProbeRawBW = b.roundRawMaxBW
				} else {
					b.preProbeRawBW = b.prevRoundRawBW
				}
				b.preProbeMaxBW = b.effectiveBW()
				b.probeUpGrowthRounds = 0
				b.probeUpFlatRounds = 0
				b.preProbeWireLoss = b.wireLossEst
				b.preProbeRandLoss = b.randLossEst
				if b.fecMode.Load() && b.inflightHi < b.bdp(2.0) {
					b.inflightHi = b.bdp(2.0)
				}
				b.probeUpRounds = 0
				b.probeUpAcked = 0
				b.raiseInflightHiSlope()
				b.cycleStart = now
			case probeBWUp:
				// In FEC mode, congestion is signaled by RTT inflation / ECN (not raw loss).
				// In standard BBRv3 (non-FEC), congestion is signaled by loss > 2% or ECN,
				// so a pure routing-delay increase never collapses inflight_hi before ProbeRTT.
				fecCongested := b.fecMode.Load() && rttInflated
				probeQThresh := qThresh * 7 / 8
				probeQHit := b.fecMode.Load() && b.minRTT > 0 && latestRTT > 0 && qDelay >= probeQThresh
				lossTooHigh := !b.fecMode.Load() && lossRate > bbrLossThresh && b.roundLost >= 2
				// Check whether delivered bandwidth is actively growing into unused link capacity
				// without building a queue or triggering ECN/loss.
				bwGrowing := !roundAppLimited && !fecCongested && !probeQHit && !ecnTooHigh && !lossTooHigh &&
					b.preProbeMaxBW > 0 && b.roundMaxBW >= bandwidth(float64(b.preProbeMaxBW)*1.10)
				// BBRv3 §4.3.3.4: advance exponential inflight_hi slope (1, 2, 4, 8... MSS/round)
				// while probing upward without congestion.
				if !rttInflated && !ecnTooHigh && b.inflightHi < protocol.MaxByteCount {
					b.raiseInflightHiSlope()
					// On high-BDP uncongested FEC links, ensure inflightHi can recover out of a
					// transient early dip toward 2x BDP without stalling ProbeUp.
					if b.fecMode.Load() && b.probeUpRounds >= 2 && b.inflightHi < b.bdp(2.0) {
						b.inflightHi = min(b.bdp(2.0), b.inflightHi+max(b.bdp(0.25), protocol.ByteCount(1<<b.probeUpRounds)*b.maxDatagramSize))
					}
				}
				if bwGrowing {
					b.preProbeMaxBW = max(b.preProbeMaxBW, b.roundMaxBW)
					b.probeUpGrowthRounds++
					b.probeUpFlatRounds = 0
				} else if !roundAppLimited {
					b.probeUpFlatRounds++
				}
				stillReclaiming := b.reclaimingRoute && !fecCongested && !probeQHit && !ecnTooHigh && !lossTooHigh && b.probeUpFlatRounds < 3
				keepProbing := bwGrowing || stillReclaiming || policerLifted
				probedEnough := !keepProbing && now.Sub(b.cycleStart) > b.currentMinRTT() && (b.inflightHi == protocol.MaxByteCount || b.priorInFlight >= b.bdp(1.25))
				maxProbeDur := 2 * b.currentMinRTT()
				if keepProbing {
					maxProbeDur = 16 * b.currentMinRTT()
				} else if b.inflightHi < b.bdp(1.25) {
					maxProbeDur = 8 * b.currentMinRTT()
				}
				if fecCongested || probeQHit || ecnTooHigh || lossTooHigh || probedEnough || now.Sub(b.cycleStart) > maxProbeDur {
					if fecCongested || ecnTooHigh || lossTooHigh {
						b.inflightHi = max(b.bdp(1.0), protocol.ByteCount(float64(b.priorInFlight)*bbrBeta))
					}
					b.reclaimingRoute = false
					b.probePhase = probeBWDown
					// When randLossEst > bbrLossThresh under low queue without a fresh below-capacity
					// downLossCap confirming the physical erasure floor, pace strictly below
					// uncompensated capacity C (g_down * C/(1-p) < C => g_down < 1-p) to break any
					// neutral fixed point. Once a fresh downLossCap confirms physical BEC loss,
					// stay at standard bbrProbeBWDownPacingGain (0.90x) to preserve wire utilization.
					downCap := b.activeDownLossCap(now)
					needDeepDown := downCap < 0 || b.randLossEst > downCap
					if b.fecMode.Load() && b.randLossEst > bbrLossThresh && b.recentMaxQ <= b.queueThresh() && !b.policerConfirmed && needDeepDown {
						p0 := min(b.randLossEst, bbrMaxRandLossComp)
						b.pacingGain = min(bbrProbeBWDownPacingGain, max(bbrDrainPacingGain, bbrProbeBWDownPacingGain*(1.0-p0)))
					} else {
						b.pacingGain = bbrProbeBWDownPacingGain
					}
					b.cwndGain = bbrProbeBWCwndGain
					b.probeUpCnt = 0
					b.probedUpLastRound = true
					b.beginDownSample()
					b.cycleStart = now
				}
			}

			// Periodically enter ProbeRTT if MinRTT hasn't refreshed in 10s
			if now.Sub(b.minRTTStamp) > bbrMinRTTWindow {
				b.mode = bbrProbeRTT
				b.probeRTTEnd = 0 // armed once in-flight drains to the ProbeRTT target window
				b.probeRTTMin = 0
				b.pacingGain = 1.0
				b.cwndGain = bbrProbeBWCwndGain
				b.cycleStart = now
			}

		case bbrProbeRTT:
			if b.probeRTTEnd.IsZero() {
				if b.priorInFlight <= b.GetCongestionWindow()+b.maxDatagramSize || now.Sub(b.cycleStart) >= b.currentMinRTT() {
					b.probeRTTEnd = now.Add(bbrProbeRTTDuration)
					b.probeRTTMin = 0
				}
			} else if now.After(b.probeRTTEnd) {
				routeSteppedUp := false
				if b.probeRTTMin > 0 {
					if b.probeRTTMin > b.minRTT {
						// Base propagation RTT increased (e.g. WAN reroute): clear recentMaxQ
						// immediately so old-route vs new-route delta is not treated as queue.
						b.recentMaxQ = 0
						b.recentMaxQAt = now
						if b.minRTT > 0 && b.probeRTTMin > time.Duration(float64(b.minRTT)*1.20) {
							// Pre-reroute inflightHi and policer/down-sample caps belonged to a
							// significantly shorter network path: release them so the new route is probed cleanly!
							b.inflightHi = protocol.MaxByteCount
							b.policerConfirmed = false
							b.policerRawCeiling = 0
							b.downCapConfirmed = false
							b.policerHoldUntil = 0
							b.downLossCap = -1
							b.downAccSent, b.downAccAcked = 0, 0
							b.reclaimingRoute = true
							routeSteppedUp = true
						}
					}
					b.minRTT = b.probeRTTMin
				}
				b.minRTTStamp = now
				b.resetLowerBounds()
				b.mode = bbrProbeBW
				b.probePhase = probeBWCruise
				b.pacingGain = 1.0
				b.cwndGain = bbrProbeBWCwndGain
				b.cycleStart = now
				b.pickProbeWait(now)
				if routeSteppedUp {
					b.probePhase = probeBWRefill
					b.bwProbeWait = b.currentMinRTT()
					b.bwProbeMaxRounds = 1
				}
			}
		}
	}

	if !roundAppLimited && b.roundRawMaxBW > 0 {
		b.prevRoundRawBW = b.roundRawMaxBW
		if roundAvgRawBW > 0 {
			b.prevRoundAvgRawBW = roundAvgRawBW
		}
		if roundSendBW > 0 {
			b.prevRoundSendBW = roundSendBW
		}
		b.prevRoundWireLoss = b.wireLossEst
		if !policerDetected && !b.policerActiveAt(now) {
			b.prevRoundRandLoss = b.randLossEst
		}
	}

	b.roundAcked = 0
	b.roundLost = 0
	b.roundSentBytes = 0
	b.roundAckedBytes = 0
	b.roundStartTime = now
	b.roundRawMaxBW = 0
	b.backedOffThisRound = false
	b.ecnEvents = 0
	b.roundPeakInFlight = 0
	b.roundMaxBW = 0
	if b.roundMaxRTTVar > 0 {
		// Only absorb rttVar into pathJitter during steady-rate ProbeBW_CRUISE rounds
		// (excluding Startup/Drain/ProbeUp/ProbeDown queue-ramp swings), using symmetric
		// RFC 9002 3/4 EWMA so FIFO swings never blind queueThresh() while wireless jitter
		// is learned without chicken-and-egg deadlock.
		if b.mode == bbrProbeBW && b.probePhase == probeBWCruise {
			if b.pathJitter == 0 {
				b.pathJitter = b.roundMaxRTTVar
			} else {
				b.pathJitter = (3*b.pathJitter + b.roundMaxRTTVar) / 4
			}
		}
		b.roundMaxRTTVar = 0
	}
}

func (b *BBRv3Sender) growStartupWindow(increment, priorInFlight protocol.ByteCount) {
	// Require meaningful window usage so app-limited flows cannot inflate cwnd
	// indefinitely, while keeping enough headroom (cwnd/3) for a full-window ACK
	// batch to achieve BBRv3's 2.77x per-RTT Startup growth without stalling mid-batch.
	if b.mode == bbrStartup && priorInFlight >= b.cwnd/3 {
		b.cwnd = max(b.cwnd+increment, b.bdp(b.cwndGain)+3*b.maxDatagramSize)
	}
}

func (b *BBRv3Sender) updateCwnd() {
	hiCap := b.inflightHi
	// BBRv3 §4.3.3.6: enforce 15% headroom below inflight_hi during ProbeBW_CRUISE
	// and ProbeBW_DOWN; release headroom in ProbeBW_REFILL and ProbeBW_UP to probe.
	if b.mode == bbrProbeBW && (b.probePhase == probeBWCruise || b.probePhase == probeBWDown) {
		hiCap = b.inflightWithHeadroom()
	}
	target := min(b.bdp(b.cwndGain)+3*b.maxDatagramSize, hiCap, b.inflightLo)
	b.cwnd = max(target, bbrMinCWND*b.maxDatagramSize)
}

func (b *BBRv3Sender) OnCongestionEvent(_ protocol.PacketNumber) {
	b.roundLost++
	if b.fecMode.Load() {
		// In Braid-QUIC FEC mode, isolated random drops are recovered by encrypted 1-RTT FEC;
		// do NOT halve cwnd on individual packet loss! Congestion is handled by RTT inflation & ECN.
		return
	}
	// Standard BBRv3: only tighten bwLo / inflightLo when per-round loss exceeds lossThresh (2%)
	total := b.roundAcked + b.roundLost
	if total >= 10 && float64(b.roundLost)/float64(total) > bbrLossThresh {
		b.backOffOncePerRound(bbrBeta)
		// IETF BBRv3 §4.3.1.2: exit Startup immediately on sustained loss rather than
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

func (b *BBRv3Sender) OnECNCongestionEvent(_ protocol.PacketNumber) {
	b.hasSeenECN = true
	b.ecnEvents++
	minECNStartupRounds := uint64(3)
	if b.minRTT >= 100*time.Millisecond {
		minECNStartupRounds = 5
	}
	if b.mode == bbrStartup && b.fecMode.Load() && b.roundCount < minECNStartupRounds {
		// Allow high-RTT flows joining an already-active ECN bottleneck to complete initial
		// Startup bandwidth discovery before clamping bwLo/inflightLo.
		return
	}
	// BBRv3 §4.5.6.3: proportional L4S/DCTCP ECN backoff using ecnAlpha:
	//   factor = 1 - bbrECNFactor * ecnAlpha
	// At ecnAlpha == 1.0 (initial / classic RFC 3168 ECN), factor == bbrBeta (0.70);
	// under L4S low-mark steady state, backoff softens smoothly toward 1.0.
	factor := max(bbrBeta, 1.0-bbrECNFactor*b.ecnAlpha)
	// Cross-RTT fairness under shared AQM/ECN: a high-RTT flow (e.g. 160ms vs 20ms) takes
	// proportionally longer per recovery round, so soften per-round ECN cut slightly on
	// long-RTT paths when already below fair-share window while still yielding promptly when large.
	if rtt := b.currentMinRTT(); rtt > 80*time.Millisecond && b.fecMode.Load() {
		rttRatio := min(4.0, float64(rtt)/float64(40*time.Millisecond))
		softFactor := math.Pow(factor, 1.0/math.Sqrt(rttRatio))
		if softFactor > factor {
			factor = softFactor
		}
	}
	b.backOffOncePerRound(factor)
	if b.fecMode.Load() && b.minRTT > 60*time.Millisecond && b.bwLo > 0 && b.maxBW > 0 {
		// RTT-compensated Chiu-Jain additive term prevents short-RTT flows (e.g. 20ms) from
		// compounding a long-RTT flow's (e.g. 160ms) bwLo to zero across multi-round CoDel marks.
		quantum := bandwidthFromDelta(3*b.maxDatagramSize, 25*time.Millisecond)
		b.bwLo = min(b.maxBW, b.bwLo+quantum)
		minFloorInflight := b.bdp(1.0)
		if b.inflightLo < minFloorInflight {
			b.inflightLo = minFloorInflight
		}
	}
	if b.mode == bbrProbeBW && b.probePhase == probeBWUp {
		b.inflightHi = max(b.bdp(1.0), protocol.ByteCount(float64(b.priorInFlight)*factor))
		b.probePhase = probeBWDown
		b.pacingGain = bbrProbeBWDownPacingGain
		b.cwndGain = bbrProbeBWCwndGain
		b.probeUpCnt = 0
		b.probedUpLastRound = true
		b.beginDownSample()
		b.cycleStart = b.clock()
	}
	b.updateCwnd()
}

func (b *BBRv3Sender) backOffOncePerRound(factor float64) {
	if b.backedOffThisRound {
		return
	}
	b.backedOffThisRound = true
	if b.bwLo == 0 {
		b.bwLo = b.maxBW
	}
	b.bwLo = bandwidth(float64(b.bwLo) * factor)
	b.inflightLo = max(b.bdp(1.0), protocol.ByteCount(float64(b.cwnd)*factor))
}

func (b *BBRv3Sender) OnSpuriousLoss(_ protocol.PacketNumber) {
	if b.fecMode.Load() {
		// In FEC mode, packet loss never sets bwLo/inflightLo; preserve ECN/policer bounds.
		return
	}
	b.resetLowerBounds()
}

// SetFECMode enables or disables FEC-aware congestion control (should only be enabled
// after both peers negotiate encrypted 1-RTT FEC during the handshake).
func (b *BBRv3Sender) SetFECMode(enabled bool) {
	b.fecMode.Store(enabled)
}

// FECMode reports whether FEC-aware congestion control is currently active.
func (b *BBRv3Sender) FECMode() bool {
	return b.fecMode.Load()
}

// SetWireLossRate supplies the unbiased physical link loss rate for delivery-rate
// compensation in FEC mode and updates the queue- & policer-decoupled random erasure estimate.
func (b *BBRv3Sender) SetWireLossRate(rate float64) {
	if rate < 0 || rate > 1 {
		return
	}
	b.wireLossEst = rate
	b.updateRandLossEst(rate, b.clock())
}

func (b *BBRv3Sender) updateRandLossEst(wireLoss float64, now monotime.Time) {
	qScale := max(8*time.Millisecond, b.queueThresh())
	wRand := randomLossConfidence(b.recentMaxQ, qScale)
	policer := b.policerActiveAt(now)
	if !b.hasRandLoss {
		if !policer {
			b.randLossEst = wireLoss * wRand
			b.hasRandLoss = true
			b.lastRandLossAt = now
		}
		return
	}
	dt := now.Sub(b.lastRandLossAt)
	if dt < 0 {
		dt = 0
	}
	b.lastRandLossAt = now
	rtt := max(b.currentMinRTT(), 50*time.Millisecond)
	if wireLoss < b.randLossEst {
		// Physical upper-bound property: total wire loss >= random link erasure.
		tau := 0.35 * rtt.Seconds()
		alpha := 1.0 - math.Exp(-dt.Seconds()/tau)
		b.randLossEst += alpha * (wireLoss - b.randLossEst)
		return
	}
	if policer || (b.mode == bbrProbeBW && (b.probePhase == probeBWUp || b.probePhase == probeBWDown)) {
		return
	}
	// Once a below-capacity Drain/Down sample has confirmed a rate-dependent bottleneck
	// (shallow FIFO, AQM, or policer), do not let Cruise self-induced drops ratchet
	// randLossEst above the clean below-capacity cap (only future Drain/Down samples may).
	targetLoss := wireLoss
	if lossCap := b.activeDownLossCap(now); (b.downCapConfirmed || b.policerConfirmed) && lossCap >= 0 && targetLoss > lossCap {
		targetLoss = lossCap
		if targetLoss <= b.randLossEst {
			return
		}
	}
	// Upward updates are gated by wRand^2 so queuing tail-drops never inflate
	// the baseline random-loss estimate while holding the learned baseline intact.
	wEff := wRand * wRand
	tau := 0.50 * rtt.Seconds()
	alpha := 1.0 - math.Exp(-dt.Seconds()*wEff/tau)
	b.randLossEst += alpha * (targetLoss - b.randLossEst)
}

// RandLossEst returns the current queue- and policer-decoupled random erasure estimate,
// or -1 before the first wire-loss sample has been absorbed.
func (b *BBRv3Sender) RandLossEst() float64 {
	if !b.hasRandLoss {
		return -1
	}
	return b.randLossEst
}

// OnFECRecovered accounts for bytes recovered by encrypted 1-RTT FEC during Startup.
func (b *BBRv3Sender) OnFECRecovered(bytes, priorInFlight protocol.ByteCount) {
	if !b.fecMode.Load() {
		return
	}
	b.roundAcked++
	b.roundPeakInFlight = max(b.roundPeakInFlight, priorInFlight)
	b.growStartupWindow(bytes, priorInFlight)
}
