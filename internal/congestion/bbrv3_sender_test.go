package congestion

import (
	"testing"
	"time"

	"github.com/apernet/quic-go/internal/monotime"
	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/internal/utils"

	"github.com/stretchr/testify/require"
)

// bbrTestDriver sends and acknowledges one packet per step on a fake clock.
type bbrTestDriver struct {
	b        *BBRv3Sender
	rttStats *utils.RTTStats
	now      monotime.Time
	pn       protocol.PacketNumber
}

func newBBRTestDriver(fecMode bool) *bbrTestDriver {
	d := &bbrTestDriver{rttStats: utils.NewRTTStats(), now: monotime.Time(time.Hour)}
	d.b = NewBBRv3Sender(d.rttStats, 1200, fecMode, nil)
	d.b.clock = func() monotime.Time { return d.now }
	return d
}

// step sends one packet, advances the clock by interval and acknowledges the packet
// with the given RTT sample. The window is reported as full, so no round is app-limited.
func (d *bbrTestDriver) step(interval, rtt time.Duration, size protocol.ByteCount) {
	d.pn++
	d.b.OnPacketSent(d.now, 0, d.pn, size, true)
	d.now = d.now.Add(interval)
	d.rttStats.UpdateRTT(rtt, 0)
	d.b.OnPacketAcked(d.pn, size, d.b.GetCongestionWindow(), d.now)
}

// A minRTT that has not been confirmed for bbrMinRTTWindow must send the controller into
// ProbeRTT, and the new minRTT must come from samples taken while the queue is drained.
// Before the fix the expired value was overwritten in place with a standing-queue sample,
// which also refreshed the timestamp, so ProbeRTT could never be entered.
func TestBBRv3ProbeRTTRefreshesExpiredMinRTT(t *testing.T) {
	const interval = 25 * time.Millisecond
	d := newBBRTestDriver(false)

	for range 40 {
		d.step(interval, 50*time.Millisecond, 1200)
	}
	require.Equal(t, 50*time.Millisecond, d.b.minRTT)
	require.Equal(t, bbrProbeBW, d.b.mode, "steady delivery rate should have ended Startup and Drain")

	// The path now shows a persistently higher RTT, well outside the empty-queue tolerance.
	enteredProbeRTT := false
	for range int(2 * bbrMinRTTWindow / interval) {
		d.step(interval, 80*time.Millisecond, 1200)
		if d.b.mode == bbrProbeRTT {
			enteredProbeRTT = true
			break
		}
		require.Equal(t, 50*time.Millisecond, d.b.minRTT, "a standing-queue sample must not replace minRTT")
	}
	require.True(t, enteredProbeRTT, "ProbeRTT was never entered after minRTT expired")
	require.Less(t, d.b.GetCongestionWindow(), d.b.cwnd, "ProbeRTT must shrink the usable window")

	// Samples taken during ProbeRTT define the new minRTT.
	for range 100 {
		if d.b.mode != bbrProbeRTT {
			break
		}
		d.step(interval, 70*time.Millisecond, 1200)
	}
	require.Equal(t, bbrProbeBW, d.b.mode)
	require.Equal(t, 70*time.Millisecond, d.b.minRTT)
}

// The delivery-rate estimate must count the bytes that were acknowledged. Counting a
// full-sized datagram per ACK overestimates a flow of small packets several times over.
func TestBBRv3BandwidthCountsAckedBytes(t *testing.T) {
	const interval = 25 * time.Millisecond
	large, small := newBBRTestDriver(false), newBBRTestDriver(false)
	for range 20 {
		large.step(interval, 50*time.Millisecond, 1200)
		small.step(interval, 50*time.Millisecond, 120)
	}
	require.NotZero(t, small.b.maxBW)
	require.InDelta(t, float64(large.b.maxBW)/10, float64(small.b.maxBW), float64(large.b.maxBW)/100)
}

func TestBBRv3OneBackoffPerRound(t *testing.T) {
	d := newBBRTestDriver(false)
	b := d.b
	b.mode = bbrProbeBW
	b.maxBW = BandwidthFromDelta(10_000_000, time.Second)
	b.roundAcked = 20
	for pn := range protocol.PacketNumber(20) {
		b.OnCongestionEvent(pn, 1200, b.cwnd)
	}
	b.OnECNCongestionEvent(19)
	afterBurst := Bandwidth(float64(b.maxBW) * bbrBeta)
	require.Equal(t, afterBurst, b.bwLo)
	b.onRoundComplete(d.now, 0)
	expectedFactor := max(bbrBeta, 1.0-bbrECNFactor*b.ecnAlpha)
	b.OnECNCongestionEvent(20)
	require.Equal(t, Bandwidth(float64(afterBurst)*expectedFactor), b.bwLo)
}

func TestBBRv3StartupGrowthRequiresWindowUsage(t *testing.T) {
	d := newBBRTestDriver(true)
	initial := d.b.GetCongestionWindow()
	d.rttStats.UpdateRTT(100*time.Millisecond, 0)
	for i := range 1000 {
		d.pn++
		d.b.OnPacketSent(d.now, 0, d.pn, 100, true)
		d.now = d.now.Add(100 * time.Millisecond)
		if i%2 == 0 {
			d.b.OnPacketAcked(d.pn, 100, 100, d.now)
		} else {
			d.b.OnFECRecovered(100, 100)
		}
		d.now = d.now.Add(100 * time.Millisecond)
	}
	require.Equal(t, initial, d.b.GetCongestionWindow())
	d.step(25*time.Millisecond, 100*time.Millisecond, 1200)
	require.Greater(t, d.b.GetCongestionWindow(), initial)
}

func TestBBRv3AckOnlyPacketsPreservePacingBudget(t *testing.T) {
	d := newBBRTestDriver(true)
	b := d.b
	mss := b.maxDatagramSize

	// ACK-only traffic before the first data packet must leave the initial burst available.
	for pn := range protocol.PacketNumber(2 * maxBurstSizePackets) {
		b.OnPacketSent(d.now, 0, pn, mss, false)
	}
	require.True(t, b.HasPacingBudget(d.now))
	require.Zero(t, b.deliveredTime)

	const firstDataPN protocol.PacketNumber = 100
	burst := protocol.PacketNumber(b.pacer.Budget(d.now, b.pacingRate()) / mss)
	for i := range burst {
		b.OnPacketSent(d.now, 0, firstDataPN+i, mss, true)
	}
	require.False(t, b.HasPacingBudget(d.now))
	deadline := b.TimeUntilSend(0)
	require.Greater(t, deadline, d.now)

	// Sending ACKs while paced must not postpone the next data or FEC feedback packet.
	beforeDeadline := d.now.Add(deadline.Sub(d.now) / 2)
	b.OnPacketSent(beforeDeadline, 0, firstDataPN+burst, mss, false)
	require.Equal(t, deadline, b.TimeUntilSend(0))
	require.Equal(t, firstDataPN+burst-1, b.lastSentPN)
	require.True(t, b.HasPacingBudget(deadline))
}

func TestBBRv3DrainResetsCycleStart(t *testing.T) {
	d := newBBRTestDriver(true)
	b := d.b
	// Advance time well past 2*minRTT during Startup so an unreset cycleStart would
	// falsely trigger immediate Drain exit.
	for range 3 {
		d.step(50*time.Millisecond, 50*time.Millisecond, 1200)
	}
	b.maxBW = BandwidthFromDelta(10_000_000, time.Second)
	b.fullBW = b.maxBW
	b.fullBWCount = 3
	b.roundPeakInFlight = b.GetCongestionWindow()
	b.priorInFlight = b.bdp(2.0)

	b.onRoundComplete(d.now, 50*time.Millisecond)
	require.Equal(t, bbrDrain, b.mode)
	require.Equal(t, d.now, b.cycleStart)

	// One round later, inflight is still above 1.0*BDP and elapsed < 2*minRTT: must stay in Drain.
	d.now = d.now.Add(50 * time.Millisecond)
	b.priorInFlight = b.bdp(1.5)
	b.onRoundComplete(d.now, 50*time.Millisecond)
	require.Equal(t, bbrDrain, b.mode, "Drain must not exit prematurely while inflight > BDP")
}

func TestBBRv3ProbeRTTWaitsForDrainBeforeSampling(t *testing.T) {
	const rtt = 250 * time.Millisecond
	d := newBBRTestDriver(false)
	b := d.b
	b.mode = bbrProbeBW
	b.minRTT = rtt
	b.minRTTStamp = d.now.Add(-bbrMinRTTWindow - time.Second)
	b.maxBW = BandwidthFromDelta(10_000_000, time.Second)
	b.cwnd = b.bdp(2.0)

	// Enter ProbeRTT with standing queue (priorInFlight >> ProbeRTT cwnd).
	b.priorInFlight = b.bdp(2.0)
	b.onRoundComplete(d.now, rtt+60*time.Millisecond)
	require.Equal(t, bbrProbeRTT, b.mode)
	require.True(t, b.probeRTTEnd.IsZero(), "ProbeRTT timer must wait until inflight drains")

	// Pre-drain sample (queued) arrives before inflight drains: must be ignored.
	d.now = d.now.Add(50 * time.Millisecond)
	d.rttStats.UpdateRTT(rtt+60*time.Millisecond, 0)
	d.pn++
	b.OnPacketSent(d.now, 0, d.pn, 1200, true)
	b.OnPacketAcked(d.pn, 1200, b.bdp(1.8), d.now)
	require.Equal(t, bbrProbeRTT, b.mode)
	require.Zero(t, b.probeRTTMin)

	// Once inflight drains to the ProbeRTT target, timer arms and drained samples count.
	d.now = d.now.Add(50 * time.Millisecond)
	d.rttStats.UpdateRTT(rtt+10*time.Millisecond, 0)
	d.pn++
	b.OnPacketSent(d.now, 0, d.pn, 1200, true)
	b.OnPacketAcked(d.pn, 1200, b.GetCongestionWindow(), d.now)
	require.False(t, b.probeRTTEnd.IsZero())

	d.now = b.probeRTTEnd.Add(10 * time.Millisecond)
	d.rttStats.UpdateRTT(rtt+10*time.Millisecond, 0)
	d.pn++
	b.OnPacketSent(d.now, 0, d.pn, 1200, true)
	b.OnPacketAcked(d.pn, 1200, b.GetCongestionWindow(), d.now)
	require.Equal(t, bbrProbeBW, b.mode)
	require.Equal(t, rtt+10*time.Millisecond, b.minRTT)
}

func TestBBRv3HighWireLossCompensationClamped(t *testing.T) {
	d := newBBRTestDriver(true)
	d.b.SetWireLossRate(0.80) // > 0.75 transient spike must clamp to 0.72, not turn off compensation
	for range 20 {
		d.step(25*time.Millisecond, 50*time.Millisecond, 1200)
	}
	raw := BandwidthFromDelta(1200, 25*time.Millisecond)
	expected := Bandwidth(float64(raw) / (1.0 - 0.72))
	require.InDelta(t, float64(expected), float64(d.b.maxBW), float64(expected)*0.05)
}

func TestBBRv3StartupExitsImmediatelyOnSustainedLoss(t *testing.T) {
	d := newBBRTestDriver(false)
	b := d.b
	b.maxBW = BandwidthFromDelta(30_000_000, time.Second)
	b.roundAcked = 20
	b.priorInFlight = b.bdp(2.0)
	for pn := range protocol.PacketNumber(8) {
		b.OnCongestionEvent(pn, 1200, b.priorInFlight)
	}
	require.Equal(t, bbrDrain, b.mode, "Startup must exit immediately to Drain on sustained loss instead of pacing at 2.77x for the rest of the round")
	require.Equal(t, bbrDrainPacingGain, b.pacingGain)
}

func TestBBRv3AdaptsToSuddenBandwidthDropWithRTTInflation(t *testing.T) {
	d := newBBRTestDriver(true)
	b := d.b
	b.mode = bbrProbeBW
	b.probePhase = probeBWCruise
	b.minRTT = 50 * time.Millisecond
	b.minRTTStamp = d.now
	b.maxBW = BandwidthFromDelta(30_000_000, time.Second) // 240 Mbps
	b.cwnd = b.bdp(2.0)

	// Link drops to ~48 Mbps with standing queue (+80 ms RTT inflation).
	b.roundPeakInFlight = b.cwnd
	b.roundMaxBW = BandwidthFromDelta(6_000_000, time.Second)
	b.onRoundComplete(d.now, 130*time.Millisecond)
	require.Less(t, b.effectiveBW(), b.maxBW, "effectiveBW must tighten toward observed delivery rate when RTT is inflated")
	require.GreaterOrEqual(t, b.effectiveBW(), BandwidthFromDelta(6_000_000, time.Second))
}

func TestBBRv3HeadroomAppliedInCruiseAndReleasedInRefill(t *testing.T) {
	d := newBBRTestDriver(false)
	b := d.b
	b.mode = bbrProbeBW
	b.minRTT = 100 * time.Millisecond
	b.maxBW = BandwidthFromDelta(10_000_000, time.Second) // BDP = 1 MB
	b.inflightHi = 200_000
	b.cwndGain = bbrProbeBWCwndGain

	b.probePhase = probeBWCruise
	b.updateCwnd()
	expectedCruise := protocol.ByteCount(float64(b.inflightHi) * (1.0 - bbrHeadroom))
	require.Equal(t, expectedCruise, b.cwnd, "ProbeBW_CRUISE must apply BBRv3 15% headroom below inflightHi")

	b.probePhase = probeBWRefill
	b.updateCwnd()
	require.Equal(t, b.inflightHi, b.cwnd, "ProbeBW_REFILL must release headroom up to full inflightHi")
}

func TestBBRv3ProbeUpExponentialInflightHiGrowth(t *testing.T) {
	d := newBBRTestDriver(false)
	b := d.b
	b.mode = bbrProbeBW
	b.probePhase = probeBWRefill
	b.minRTT = 50 * time.Millisecond
	b.minRTTStamp = d.now
	b.maxBW = BandwidthFromDelta(2_400_000, time.Second) // BDP = 120 KB = 100 MSS
	b.inflightHi = 120_000
	b.cwnd = 120_000
	b.cycleStart = d.now

	// Refill -> ProbeUp sets cwndGain = 2.25 and slope 1 MSS/round.
	b.onRoundComplete(d.now, 50*time.Millisecond)
	require.Equal(t, probeBWUp, b.probePhase)
	require.Equal(t, bbrProbeBWUpPacingGain, b.pacingGain)
	require.Equal(t, bbrProbeBWUpCwndGain, b.cwndGain)
	require.Equal(t, uint32(1), b.probeUpRounds)
	firstCnt := b.probeUpCnt

	// Acknowledge one full cwnd while cwnd-limited: inflightHi increases by ~1 MSS.
	before := b.inflightHi
	for range 100 {
		d.pn++
		b.OnPacketSent(d.now, 0, d.pn, 1200, true)
		d.now = d.now.Add(time.Millisecond)
		d.rttStats.UpdateRTT(50*time.Millisecond, 0)
		b.OnPacketAcked(d.pn, 1200, b.cwnd, d.now)
	}
	require.Greater(t, b.inflightHi, before, "ProbeBW_UP must grow inflightHi as cwnd-limited ACKs arrive")

	// Next ProbeUp round doubles the growth slope (halves probeUpCnt).
	b.raiseInflightHiSlope()
	require.Less(t, b.probeUpCnt, firstCnt, "BBRv3 ProbeBW_UP must double inflightHi growth slope each round")
}

func TestBBRv3ECNAlphaProportionalBackoff(t *testing.T) {
	d := newBBRTestDriver(false)
	b := d.b
	b.mode = bbrProbeBW
	b.probePhase = probeBWCruise
	b.minRTT = 50 * time.Millisecond
	b.minRTTStamp = d.now
	b.maxBW = BandwidthFromDelta(10_000_000, time.Second)

	// Simulate 40 rounds of low L4S ECN marking (~5% CE marks).
	for range 40 {
		b.roundAcked = 95
		b.roundLost = 0
		b.ecnEvents = 5
		b.onRoundComplete(d.now, 50*time.Millisecond)
	}
	require.Less(t, b.ecnAlpha, 0.25, "ecnAlpha must track sustained low L4S ECN ratio")

	// Under low ecnAlpha, an ECN event backs off gently (~3-7%) instead of a hard 30% cut.
	b.bwLo = 0
	b.OnECNCongestionEvent(1)
	require.Greater(t, b.bwLo, Bandwidth(float64(b.maxBW)*0.90), "L4S ECN backoff must be proportional to ecnAlpha")
	require.Less(t, b.bwLo, b.maxBW)
}

func TestBBRv3ProbeRTTExitResetsLowerBounds(t *testing.T) {
	const rtt = 100 * time.Millisecond
	d := newBBRTestDriver(false)
	b := d.b
	b.mode = bbrProbeRTT
	b.minRTT = rtt
	b.maxBW = BandwidthFromDelta(10_000_000, time.Second)
	b.bwLo = BandwidthFromDelta(5_000_000, time.Second)
	b.inflightLo = 50_000
	b.probeRTTEnd = d.now
	b.probeRTTMin = rtt

	d.now = d.now.Add(10 * time.Millisecond)
	b.onRoundComplete(d.now, rtt)
	require.Equal(t, bbrProbeBW, b.mode)
	require.Zero(t, b.bwLo, "exiting ProbeRTT must reset bwLo per BBRv3 §4.3.4.5")
	require.Equal(t, protocol.MaxByteCount, b.inflightLo, "exiting ProbeRTT must reset inflightLo per BBRv3 §4.3.4.5")
}

func TestBBRv3StartupSuppressesImpliedBWWhenQueued(t *testing.T) {
	d := newBBRTestDriver(true)
	b := d.b
	b.minRTT = 100 * time.Millisecond
	b.maxBW = BandwidthFromDelta(10_000_000, time.Second)
	b.cwnd = b.bdp(8.0) // huge cwnd overshoot

	// With standing queue > queueThresh, pacingRate must NOT use cwnd-implied BW.
	b.recentMaxQ = 60 * time.Millisecond
	b.recentMaxQAt = d.now
	expected := Bandwidth(float64(b.maxBW) * b.pacingGain * 0.99)
	require.InDelta(t, float64(expected), float64(b.pacingRate()), float64(expected)*0.02)
}

func TestBBRv3ZeroQueuePolicerDetectionAndGentleProbing(t *testing.T) {
	d := newBBRTestDriver(true)
	b := d.b
	b.mode = bbrProbeBW
	b.probePhase = probeBWUp
	b.minRTT = 70 * time.Millisecond
	b.minRTTStamp = d.now
	b.maxBW = BandwidthFromDelta(25_000_000, time.Second)
	b.cwnd = b.bdp(2.0)
	b.priorInFlight = b.cwnd
	b.roundPeakInFlight = b.cwnd

	// Prior cruise round delivered ~18 MB/s raw at 8% random loss.
	b.prevRoundRawBW = BandwidthFromDelta(18_000_000, time.Second)
	b.prevRoundWireLoss = 0.08
	b.prevRoundRandLoss = 0.08
	b.randLossEst = 0.08
	b.hasRandLoss = true
	b.lastRandLossAt = d.now

	// ProbeBW-Up sends 26 MB/s with 0ms queue, but policer clips raw delivery at 18 MB/s and wireLoss jumps to 30%.
	b.roundStartTime = d.now.Add(-70 * time.Millisecond)
	b.roundSentBytes = uint64(26_000_000 * 70 / 1000)
	b.roundRawMaxBW = BandwidthFromDelta(18_000_000, time.Second)
	b.wireLossEst = 0.30
	b.recentMaxQ = 0

	b.onRoundComplete(d.now, 70*time.Millisecond)
	require.True(t, b.PolicerActive(), "zero-queue ProbeBW-Up clip must trigger policer hold")
	require.True(t, b.FreezeFECUp(), "FEC upward updates must freeze during policer hold")
	require.True(t, b.policerConfirmed)
	require.Equal(t, probeBWDown, b.probePhase)
	require.Less(t, b.maxBW, BandwidthFromDelta(22_000_000, time.Second), "maxBW window must clamp to policer rate")

	// After policer hold expires, Refill -> ProbeBW-Up must use gentle symmetric pacing gain.
	d.now = b.policerHoldUntil.Add(time.Second)
	b.probePhase = probeBWRefill
	b.roundRawMaxBW = BandwidthFromDelta(18_000_000, time.Second)
	b.onRoundComplete(d.now, 70*time.Millisecond)
	require.Equal(t, probeBWUp, b.probePhase)
	require.InDelta(t, bbrGentleProbeUpPacingGain, b.pacingGain, 1e-9, "confirmed policer must use gentle symmetric probe gain")
}

// finishDown feeds one sealed below-capacity phase with the given counts.
func (d *bbrTestDriver) finishDown(sent, acked uint64) {
	d.b.downSampleActive = true
	d.b.downSampleSealed = true
	d.b.downPhaseSent = sent
	d.b.downPhaseAcked = acked
	d.b.downPhasePreLoss = max(d.b.randLossEst, d.b.wireLossEst)
	d.b.finishDownSample(d.now)
}

// A thin flow sends only a few dozen packets per ProbeBW_DOWN phase. One such phase with
// an unusually low loss count (1 of 16 on a 30% BEC link happens in 2.6% of the phases)
// must not be read as a rate-dependent bottleneck: phases are pooled to 64 packets first.
func TestBBRv3DownSamplePoolsSmallPhases(t *testing.T) {
	d := newBBRTestDriver(true)
	d.rttStats.UpdateRTT(200*time.Millisecond, 0)
	d.b.hasRandLoss = true
	d.b.randLossEst = 0.30
	d.b.wireLossEst = 0.30

	d.finishDown(16, 15)
	require.Equal(t, 0.30, d.b.randLossEst)
	require.False(t, d.b.policerConfirmed)
	require.Equal(t, -1.0, d.b.downLossCap)

	// Three more ordinary phases complete the pooled sample: 64 sent, 19 lost (29.7%).
	for range 3 {
		d.now = d.now.Add(2 * time.Second)
		d.finishDown(16, 10)
	}
	require.Equal(t, 0.30, d.b.randLossEst)
	require.False(t, d.b.policerConfirmed)
	require.InDelta(t, 0.411, d.b.downLossCap, 0.005)
	require.Zero(t, d.b.downAccSent)
}

// A large clean sample far below the estimate still resets randLossEst at once.
func TestBBRv3DownSampleLowersInflatedEstimate(t *testing.T) {
	d := newBBRTestDriver(true)
	d.rttStats.UpdateRTT(200*time.Millisecond, 0)
	d.b.hasRandLoss = true
	d.b.randLossEst = 0.45
	d.b.wireLossEst = 0.45

	d.finishDown(2000, 1960)
	require.InDelta(t, 0.02, d.b.randLossEst, 1e-9)
	require.True(t, d.b.policerConfirmed)
}

// Pooled counts that are too old are dropped instead of being mixed into a new sample.
func TestBBRv3DownSamplePoolExpires(t *testing.T) {
	d := newBBRTestDriver(true)
	d.rttStats.UpdateRTT(200*time.Millisecond, 0)
	d.b.hasRandLoss = true
	d.b.randLossEst = 0.30

	d.finishDown(40, 40)
	d.now = d.now.Add(d.b.downSampleMaxAge() + time.Second)
	d.finishDown(40, 28)
	require.Equal(t, uint64(40), d.b.downAccSent)
	require.Equal(t, uint64(28), d.b.downAccAcked)
	require.Equal(t, -1.0, d.b.downLossCap)
}

// Once no fresh below-capacity sample arrives, the cap must stop pinning randLossEst:
// otherwise an app-limited flow on a path whose random loss rises stays under-provisioned.
func TestBBRv3DownLossCapExpires(t *testing.T) {
	d := newBBRTestDriver(true)
	d.rttStats.UpdateRTT(200*time.Millisecond, 0)
	d.b.minRTT = 200 * time.Millisecond
	d.b.hasRandLoss = true
	d.b.randLossEst = 0.05
	d.b.policerConfirmed = true
	d.b.downLossCap = 0.06
	d.b.downLossCapAt = d.now
	d.b.lastRandLossAt = d.now

	for range 20 {
		d.now = d.now.Add(100 * time.Millisecond)
		d.b.updateRandLossEst(0.25, d.now)
	}
	require.LessOrEqual(t, d.b.randLossEst, 0.06+1e-9)

	d.now = d.now.Add(d.b.downSampleMaxAge())
	for range 20 {
		d.now = d.now.Add(100 * time.Millisecond)
		d.b.updateRandLossEst(0.25, d.now)
	}
	require.Equal(t, -1.0, d.b.downLossCap)
	require.Greater(t, d.b.randLossEst, 0.20)
}

func TestBBRv3PolicerLiftRejectsSubWindowSpikeAndPreservesDownCap(t *testing.T) {
	d := newBBRTestDriver(true)
	b := d.b
	b.mode = bbrProbeBW
	b.probePhase = probeBWUp
	b.minRTT = 100 * time.Millisecond
	b.minRTTStamp = d.now
	b.maxBW = BandwidthFromDelta(18_000_000, time.Second)
	b.cwnd = b.bdp(2.25)
	b.priorInFlight = b.cwnd
	b.roundPeakInFlight = b.cwnd

	// Anchor a confirmed 18 MB/s raw ceiling with clean 0% below-capacity loss cap.
	b.confirmPolicerCeiling(BandwidthFromDelta(18_000_000, time.Second))
	b.downLossCap = 0.02
	b.downLossCapAt = d.now
	b.hasRandLoss = true
	b.randLossEst = 0.01
	b.lastRandLossAt = d.now
	b.prevRoundRawBW = BandwidthFromDelta(16_000_000, time.Second) // headroom-reduced Cruise
	b.pacingGain = 1.10

	// Case 1 (Anti-Overfitting): A 20ms burst spike hits 18.2 MB/s (+13.7% above Cruise 16 MB/s,
	// which would falsely clear both 1.05x and 1.08x magic thresholds!), while full-round
	// conserved delivery stays at 17.8 MB/s (<= 18 MB/s ceiling) and probe sends 19.8 MB/s.
	b.roundStartTime = d.now.Add(-100 * time.Millisecond)
	b.roundSentBytes = 1_980_000
	b.roundAckedBytes = 1_780_000
	b.roundAcked = 1270
	b.roundLost = 140 // ~10% shallow-buffer tail drops
	b.roundRawMaxBW = BandwidthFromDelta(18_200_000, time.Second)
	b.wireLossEst = 0.09
	b.onRoundComplete(d.now, 102*time.Millisecond)
	require.True(t, b.policerConfirmed, "sub-window burst at unchanged ceiling with probe drops must NOT lift policerConfirmed")

	// Case 2 (Genuine Widening): Bottleneck widens above 20 MB/s; next 1.10x probe sends 19.8 MB/s
	// and delivers 19.6 MB/s full-round (>= 18 * 1.05, >= 90% efficiency) with 0 excess drops and 0 queue.
	d.now = d.now.Add(100 * time.Millisecond)
	b.probePhase = probeBWUp
	b.pacingGain = 1.10
	b.cwnd = b.bdp(2.25)
	b.priorInFlight = b.cwnd
	b.roundPeakInFlight = b.cwnd
	b.prevRoundRawBW = BandwidthFromDelta(17_800_000, time.Second)
	b.roundStartTime = d.now.Add(-100 * time.Millisecond)
	b.roundSentBytes = 1_980_000
	b.roundAckedBytes = 1_960_000
	b.roundAcked = 1400
	b.roundLost = 0
	b.roundRawMaxBW = BandwidthFromDelta(19_600_000, time.Second)
	b.wireLossEst = 0.01
	b.onRoundComplete(d.now, 101*time.Millisecond)
	require.False(t, b.policerConfirmed, "genuine lossless capacity breakthrough must lift policerConfirmed")
	require.InDelta(t, bbrProbeBWUpPacingGain, b.pacingGain, 1e-9, "probe must upgrade immediately to 1.25x")
	require.True(t, b.downCapConfirmed, "below-capacity downLossCap guard must stay decoupled from probe gain toggle")

	// Even with policerConfirmed=false, Cruise self-induced drops remain capped by downLossCap!
	b.probePhase = probeBWCruise
	for range 10 {
		d.now = d.now.Add(100 * time.Millisecond)
		b.updateRandLossEst(0.25, d.now)
	}
	require.LessOrEqual(t, b.randLossEst, 0.02+1e-9, "decoupled downCapConfirmed must prevent Cruise 1/(1-p) spiral")
}
