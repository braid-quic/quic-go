package quic

import (
	"testing"
	"time"

	"github.com/apernet/quic-go/internal/fec"
	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

// The codec state is large. It must not exist before the handshake has confirmed that
// the peer negotiated FEC, or every incoming connection attempt would pay for it.
func TestFECControllerAllocatesOnlyOnActivate(t *testing.T) {
	fc := newFECController(nil)
	require.False(t, fc.IsActive())
	require.Nil(t, fc.enc)
	require.Nil(t, fc.dec)
	require.Nil(t, fc.seqToPN)

	// Everything reachable before activation must be a safe no-op.
	fc.MapSeqToPN(1, 1)
	_, ok := fc.LookupPN(1)
	require.False(t, ok)
	require.Nil(t, fc.PeekRepair())
	require.False(t, fc.HasPendingRecovered())
	require.Nil(t, fc.PopRecoveredFrame(1200, protocol.Version1))
	fc.OnSourcePacked(0, []byte("data"), true)
	rec, had := fc.OnSourceReceived(0, []byte("data"))
	require.Nil(t, rec)
	require.False(t, had)
	require.Nil(t, fc.OnRepairReceived(&wire.FECRepairFrame{WinLen: 1, FlagsDeg: 1, Data: []byte{0, 0}}))
	fc.Close()

	fc = newFECController(nil)
	fc.Activate(make([]byte, 32))
	require.True(t, fc.IsActive())
	require.NotNil(t, fc.enc)
	require.NotNil(t, fc.dec)
	require.Len(t, fc.seqToPN, seqToPNRingSize)

	enc := fc.enc
	fc.Activate(make([]byte, 32))
	require.Same(t, enc, fc.enc, "a second Activate must not discard codec state")
	fc.Close()
}

func TestFECControllerSeqPeekMatchesReserve(t *testing.T) {
	fc := newFECController(nil)
	fc.Activate(nil)
	defer fc.Close()
	for range 5 {
		peeked := fc.PeekSourceSeq()
		require.Equal(t, peeked, fc.PeekSourceSeq(), "peeking must not consume a sequence number")
		require.Equal(t, peeked, fc.ReserveSourceSeq())
	}
}

// Sequence numbers that do not fit into the packet must stay queued for the next one.
func TestFECControllerRecoveredFrameRespectsSpace(t *testing.T) {
	const v = protocol.Version1
	fc := newFECController(nil)
	fc.Activate(nil)
	defer fc.Close()

	recs := make([]fec.RecoveredPacket, 10)
	for i := range recs {
		recs[i].Seq = uint32(i)
	}
	fc.enqueueRecoveredSeqs(recs)

	oneSeq := (&wire.FECRecoveredFrame{Seqs: []uint32{0}}).Length(v)
	threeSeqs := (&wire.FECRecoveredFrame{Seqs: []uint32{0, 1, 2}}).Length(v)

	// Not even one sequence number fits: nothing is dequeued.
	require.Nil(t, fc.PopRecoveredFrame(oneSeq-1, v))
	require.Len(t, fc.pendingRecovered, 10)

	f := fc.PopRecoveredFrame(threeSeqs, v)
	require.NotNil(t, f)
	require.Equal(t, []uint32{0, 1, 2}, f.Seqs)
	require.LessOrEqual(t, f.Length(v), threeSeqs)
	require.True(t, fc.HasPendingRecovered())

	f = fc.PopRecoveredFrame(1200, v)
	require.NotNil(t, f)
	require.Equal(t, []uint32{3, 4, 5, 6, 7, 8, 9}, f.Seqs)
	require.False(t, fc.HasPendingRecovered())

	// A full queue is drained in frames of at most maxRecoveredSeqsPerFrame.
	many := make([]fec.RecoveredPacket, maxRecoveredSeqsPerFrame+5)
	for i := range many {
		many[i].Seq = uint32(i)
	}
	fc.enqueueRecoveredSeqs(many)
	require.Len(t, fc.PopRecoveredFrame(1200, v).Seqs, maxRecoveredSeqsPerFrame)
	require.Len(t, fc.PopRecoveredFrame(1200, v).Seqs, 5)
}

func fecRepairQueueLen(fc *fecController) int {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	return fc.queue.Len()
}

// The burst-tail timer is not reset per packet: it re-arms itself when it fires too
// early. A steady flow lasting several debounce intervals must still not be flushed in
// the middle, and the silence after it must be flushed exactly once.
func TestFECControllerIdleFlushWaitsForSilence(t *testing.T) {
	const debounce = 100 * time.Millisecond
	fc := newFECController(nil)
	fc.Activate(make([]byte, 32))
	defer fc.Close()
	fc.enc.SetRedundancy(0.01) // low enough that 30 packets produce no regular repair
	fc.mu.Lock()
	fc.idleDebounce = debounce
	fc.mu.Unlock()

	payload := make([]byte, 100)
	for i := 0; i < 30; i++ { // 300 ms of traffic, three debounce intervals
		fc.OnSourcePacked(fc.ReserveSourceSeq(), payload, false)
		require.Zero(t, fecRepairQueueLen(fc), "tail repairs were flushed in the middle of a burst")
		time.Sleep(10 * time.Millisecond)
	}

	require.Eventually(t, func() bool { return fecRepairQueueLen(fc) > 0 }, 2*time.Second, 5*time.Millisecond)
	flushed := fecRepairQueueLen(fc)
	time.Sleep(3 * debounce)
	require.Equal(t, flushed, fecRepairQueueLen(fc), "the same silence was flushed more than once")

	// The next burst arms the timer again.
	for fc.PeekRepair() != nil {
		fc.PopRepair()
	}
	fc.OnSourcePacked(fc.ReserveSourceSeq(), payload, false)
	require.Eventually(t, func() bool { return fecRepairQueueLen(fc) > 0 }, 2*time.Second, 5*time.Millisecond)
}

// A FIN carries its own tail repairs, so the idle timer must not add a second set.
func TestFECControllerNoIdleFlushAfterFIN(t *testing.T) {
	const debounce = 50 * time.Millisecond
	fc := newFECController(nil)
	fc.Activate(make([]byte, 32))
	defer fc.Close()
	fc.enc.SetRedundancy(0.01)
	fc.mu.Lock()
	fc.idleDebounce = debounce
	fc.mu.Unlock()

	payload := make([]byte, 100)
	for i := 0; i < 3; i++ {
		fc.OnSourcePacked(fc.ReserveSourceSeq(), payload, false)
	}
	fc.OnSourcePacked(fc.ReserveSourceSeq(), payload, true)
	withFIN := fecRepairQueueLen(fc)
	require.NotZero(t, withFIN, "the FIN packet should have produced tail repairs")
	time.Sleep(5 * debounce)
	require.Equal(t, withFIN, fecRepairQueueLen(fc))
}

// Closing the controller while the timer is pending must not flush or panic later.
func TestFECControllerCloseWithPendingIdleTimer(t *testing.T) {
	fc := newFECController(nil)
	fc.Activate(make([]byte, 32))
	fc.enc.SetRedundancy(0.01)
	fc.mu.Lock()
	fc.idleDebounce = 20 * time.Millisecond
	fc.mu.Unlock()
	fc.OnSourcePacked(fc.ReserveSourceSeq(), make([]byte, 100), false)
	fc.Close()
	time.Sleep(100 * time.Millisecond)
	require.Zero(t, fecRepairQueueLen(fc))
}

func TestFECControllerRandLossDecoupledFromTransientQueueAndBurstExcess(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	fc := newFECController(nil)
	fc.clock = func() time.Time { return now }
	fc.Activate(make([]byte, 32))
	defer fc.Close()

	// Learn 40% random loss on an uncongested 200ms link.
	fc.UpdateObservedLoss(0.40, 256, 0, 200*time.Millisecond, 200*time.Millisecond, 200*time.Millisecond, false, false, -1)
	require.InDelta(t, 0.40, fc.randLossEst, 0.01)

	// Transient self-induced queue (+60ms RTT) arrives: randLossEst must hold baseline (~0.40),
	// NOT collapse to 0 or inflate from congestion tail-drops.
	now = now.Add(200 * time.Millisecond)
	fc.UpdateObservedLoss(0.55, 256, 0.12, 260*time.Millisecond, 260*time.Millisecond, 200*time.Millisecond, false, false, -1)
	require.InDelta(t, 0.40, fc.randLossEst, 0.02, "transient queue must not zero out or inflate learned random loss")
	require.Less(t, fc.burstExcessEst, 0.01, "transient queue must not inflate burstExcessEst")

	// When real loss drops to 5% on a clean link, downward tracking adapts unconditionally.
	for range 10 {
		now = now.Add(200 * time.Millisecond)
		fc.UpdateObservedLoss(0.05, 256, 0, 200*time.Millisecond, 200*time.Millisecond, 200*time.Millisecond, false, false, -1)
	}
	require.Less(t, fc.randLossEst, 0.07)

	// On a bursty channel with 8% mean loss and 6% excess burst std, design redundancy must rise above plain BEC.
	for range 10 {
		now = now.Add(200 * time.Millisecond)
		fc.UpdateObservedLoss(0.08, 256, 0.06, 200*time.Millisecond, 200*time.Millisecond, 200*time.Millisecond, false, false, -1)
	}
	redBursty := fc.UpdateObservedLoss(0.08, 256, 0.06, 200*time.Millisecond, 200*time.Millisecond, 200*time.Millisecond, false, false, -1)
	require.Greater(t, redBursty, fec.OptimalRedundancy(0.08)*1.3, "burstExcess must add burst headroom over plain BEC")

	// When Policer activates, burstExcessEst clears immediately and randLossEst caps to policerLossCap.
	now = now.Add(200 * time.Millisecond)
	fc.UpdateObservedLoss(0.35, 256, 0.15, 200*time.Millisecond, 200*time.Millisecond, 200*time.Millisecond, true, true, 0.08)
	require.Zero(t, fc.burstExcessEst, "policer activation must clear burstExcessEst")
	require.LessOrEqual(t, fc.randLossEst, 0.08+1e-9, "policer activation must cap randLossEst")
}

func TestFECControllerTimeBudgetWindowCap(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	fc := newFECController(nil)
	fc.clock = func() time.Time { return now }
	fc.Activate(make([]byte, 32))
	defer fc.Close()

	// Feed a 4 ms periodic interactive stream (250 pps).
	payload := make([]byte, 100)
	for range 40 {
		fc.OnSourcePacked(fc.ReserveSourceSeq(), payload, false)
		now = now.Add(4 * time.Millisecond)
	}
	// At 200 ms RTT: budget = 0.65 * 200ms = 130ms -> 130ms / 4ms = 32 packets (vs uncapped 91).
	redCapped := fc.UpdateObservedLoss(0.20, 256, 0, 200*time.Millisecond, 200*time.Millisecond, 200*time.Millisecond, false, false, -1)
	require.Greater(t, redCapped, fec.OptimalRedundancy(0.20), "time-capped window must raise Formula 2 CLT redundancy consistently")
	// Check that subsequent source packets produce repairs with WinLen <= 32.
	for fc.PeekRepair() != nil {
		fc.PopRepair()
	}
	for range 10 {
		fc.OnSourcePacked(fc.ReserveSourceSeq(), payload, false)
		now = now.Add(4 * time.Millisecond)
	}
	var maxWin uint8
	for f := fc.PeekRepair(); f != nil; f = fc.PeekRepair() {
		if f.WinLen > maxWin {
			maxWin = f.WinLen
		}
		fc.PopRepair()
	}
	require.LessOrEqual(t, maxWin, uint8(32), "interactive 4ms stream window must stay within RTT time budget")

	// Transition to bulk 0.05 ms spacing: EWMA decays quickly and uncaps window back to ~91.
	for range 80 {
		fc.OnSourcePacked(fc.ReserveSourceSeq(), payload, false)
		now = now.Add(50 * time.Microsecond)
	}
	redUncapped := fc.UpdateObservedLoss(0.20, 256, 0, 200*time.Millisecond, 200*time.Millisecond, 200*time.Millisecond, false, false, -1)
	require.InDelta(t, fec.OptimalRedundancy(0.20), redUncapped, 0.03, "bulk download must remain uncapped at full window")
}

func TestFECControllerSmoothTailFlushNoRateCliff(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	fc := newFECController(nil)
	fc.clock = func() time.Time { return now }
	fc.Activate(make([]byte, 32))
	defer fc.Close()
	fc.enc.SetLossRate(0.20) // kFull = 4 tail repairs at 20% loss
	fc.mu.Lock()
	fc.idleDebounce = 8 * time.Millisecond
	fc.idleRamp = 50 * time.Millisecond
	fc.mu.Unlock()

	payload := make([]byte, 100)
	// Simulate 20 packets spaced 10 ms apart (just above T_debounce=8ms):
	// Previously emitted 4 tail repairs PER PACKET (80 repairs = 5x traffic cliff).
	// With smooth attenuation s = (10-8)/50 = 0.04, steady-state tail repairs stay tiny.
	tailRepairs := 0
	for i := range 20 {
		fc.OnSourcePacked(fc.ReserveSourceSeq(), payload, false)
		// Drain proactive repairs so we count only tail-flush repairs.
		for fc.PeekRepair() != nil {
			fc.PopRepair()
		}
		now = now.Add(8 * time.Millisecond)
		fc.onIdleBurstEdge()
		for fc.PeekRepair() != nil {
			fc.PopRepair()
			tailRepairs++
		}
		if i < 19 {
			now = now.Add(2 * time.Millisecond) // total period = 10 ms
		}
	}
	// First burst flushes kFull=4; remaining 19 periodic 10ms intervals add ~19*0.16 = 3 repairs (< 12 total vs 80 before!).
	require.Less(t, tailRepairs, 12, "10ms periodic stream must not suffer T_debounce tail-flush explosion (got %d)", tailRepairs)

	// Now let the stream stay truly silent past idleDebounce + idleRamp: stage 2 must flush the remaining tail once!
	now = now.Add(55 * time.Millisecond)
	fc.onIdleBurstEdge()
	stage2 := 0
	for fc.PeekRepair() != nil {
		fc.PopRepair()
		stage2++
	}
	require.Greater(t, stage2, 0, "stage-2 silence guard must protect the final packet when stream actually stops")
}

func TestFECControllerSparseTimeTriggeredRepair(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	fc := newFECController(nil)
	fc.clock = func() time.Time { return now }
	fc.Activate(make([]byte, 32))
	defer fc.Close()

	// 1% random loss on 200ms RTT: proactive c ~ 5% emits only 1 repair every ~20 pkts (~80ms @ 4ms).
	// maxUncoveredWait = 0.18 * 200ms = 36ms must trigger a compact repair by ~9-10 packets (~36ms)!
	fc.UpdateObservedLoss(0.01, 256, 0, 200*time.Millisecond, 200*time.Millisecond, 200*time.Millisecond, false, false, 0.01)
	payload := make([]byte, 200)
	emitted := 0
	for range 12 {
		fc.OnSourcePacked(fc.ReserveSourceSeq(), payload, false)
		for fc.PeekRepair() != nil {
			fc.PopRepair()
			emitted++
		}
		now = now.Add(4 * time.Millisecond)
	}
	require.GreaterOrEqual(t, emitted, 1, "sparse 1%% stream must emit a time-triggered repair within maxUncoveredWait")

	// When dormant (0% loss -> c = 3% <= 3.5%), sparse timer must NOT emit extra repairs.
	fc.UpdateObservedLoss(0.0, 256, 0, 200*time.Millisecond, 200*time.Millisecond, 200*time.Millisecond, false, false, 0.0)
	emittedDormant := 0
	for range 12 {
		fc.OnSourcePacked(fc.ReserveSourceSeq(), payload, false)
		for fc.PeekRepair() != nil {
			fc.PopRepair()
			emittedDormant++
		}
		now = now.Add(4 * time.Millisecond)
	}
	require.Zero(t, emittedDormant, "dormant 0%% lossless link must not fire sparse time-triggered repairs")
}

func BenchmarkFECControllerOnSourcePacked(b *testing.B) {
	fc := newFECController(nil)
	fc.Activate(make([]byte, 32))
	defer fc.Close()
	payload := make([]byte, 1200)
	b.ReportAllocs()
	for b.Loop() {
		fc.OnSourcePacked(fc.ReserveSourceSeq(), payload, false)
		for fc.PeekRepair() != nil {
			fc.PopRepair()
		}
	}
}
