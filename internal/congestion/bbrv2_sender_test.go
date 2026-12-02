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
	b        *BBRv2Sender
	rttStats *utils.RTTStats
	now      monotime.Time
	pn       protocol.PacketNumber
}

func newBBRTestDriver(fecMode bool) *bbrTestDriver {
	d := &bbrTestDriver{rttStats: utils.NewRTTStats(), now: monotime.Time(time.Hour)}
	d.b = NewBBRv2Sender(d.rttStats, 1200, fecMode, nil)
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
func TestBBRv2ProbeRTTRefreshesExpiredMinRTT(t *testing.T) {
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
func TestBBRv2BandwidthCountsAckedBytes(t *testing.T) {
	const interval = 25 * time.Millisecond
	large, small := newBBRTestDriver(false), newBBRTestDriver(false)
	for range 20 {
		large.step(interval, 50*time.Millisecond, 1200)
		small.step(interval, 50*time.Millisecond, 120)
	}
	require.NotZero(t, small.b.maxBW)
	require.InDelta(t, float64(large.b.maxBW)/10, float64(small.b.maxBW), float64(large.b.maxBW)/100)
}

func TestBBRv2OneBackoffPerRound(t *testing.T) {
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
	b.OnECNCongestionEvent(20)
	require.Equal(t, Bandwidth(float64(afterBurst)*bbrBeta), b.bwLo)
}

func TestBBRv2StartupGrowthRequiresWindowUsage(t *testing.T) {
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

func TestBBRv2AckOnlyPacketsPreservePacingBudget(t *testing.T) {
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

func TestBBRv2DrainResetsCycleStart(t *testing.T) {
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

func TestBBRv2ProbeRTTWaitsForDrainBeforeSampling(t *testing.T) {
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

func TestBBRv2HighWireLossCompensationClamped(t *testing.T) {
	d := newBBRTestDriver(true)
	d.b.SetWireLossRate(0.80) // > 0.75 transient spike must clamp to 0.72, not turn off compensation
	for range 20 {
		d.step(25*time.Millisecond, 50*time.Millisecond, 1200)
	}
	raw := BandwidthFromDelta(1200, 25*time.Millisecond)
	expected := Bandwidth(float64(raw) / (1.0 - 0.72))
	require.InDelta(t, float64(expected), float64(d.b.maxBW), float64(expected)*0.05)
}

func TestBBRv2StartupExitsImmediatelyOnSustainedLoss(t *testing.T) {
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

func TestBBRv2AdaptsToSuddenBandwidthDropWithRTTInflation(t *testing.T) {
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
