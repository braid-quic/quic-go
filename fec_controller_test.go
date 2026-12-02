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
