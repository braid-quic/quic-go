package fec

import (
	"bytes"
	mrand "math/rand"
	"sync"
	"testing"
)

// ============================================================================
// Braid-QUIC Extended Codec Stress Variants
// Covers rapid mid-stream redundancy thrashing, extreme variable payload lengths
// (SIMD tail alignment), adversarial malformed/noise injection, and multi-goroutine
// race torture.
// ============================================================================

func TestBraidCodecVar_1_RapidRedundancyThrashing_GEBurst(t *testing.T) {
	const totalPkts = 30_000
	rng := mrand.New(mrand.NewSource(9101))
	ch := &chanSim{
		kind: chGE,
		rng:  mrand.New(mrand.NewSource(9102)),
		pG2B: 0.04,
		pB2G: 0.20,
		epsG: 0.05,
		epsB: 0.65,
	}

	enc := NewEncoder(DefaultConfig(0.20))
	dec := NewDecoder(4)
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i*19 + 7)
	}
	enc.SetSecret(secret)
	dec.SetSecret(secret)

	ratios := []float64{0.03, 0.45, 1.80, 0.12, 2.80, 0.35, 0.95, 0.05}
	originals := make(map[uint32][]byte, 1024)
	lostSet := make(map[uint32]bool)
	recoveredSet := make(map[uint32]bool)
	var totalLost, totalRecovered int

	verify := func(recs []RecoveredPacket) {
		for _, r := range recs {
			orig, ok := originals[r.Seq]
			if !ok {
				continue
			}
			if !bytes.Equal(orig, r.Data) {
				t.Fatalf("byte corruption on seq=%d (got len=%d want len=%d)", r.Seq, len(r.Data), len(orig))
			}
			if lostSet[r.Seq] && !recoveredSet[r.Seq] {
				recoveredSet[r.Seq] = true
				totalRecovered++
			}
		}
	}

	for i := 0; i < totalPkts; i++ {
		if i%40 == 0 {
			enc.SetRedundancy(ratios[(i/40)%len(ratios)])
		}
		seq := enc.ReserveSeq()
		sz := 16 + rng.Intn(1184)
		data := fillPayload(seq, sz)
		originals[seq] = data
		if seq >= 2048 {
			delete(originals, seq-2048)
		}
		reps := enc.AddSourcePacket(seq, data, 0)
		if ch.shouldDrop() {
			lostSet[seq] = true
			totalLost++
		} else {
			recs, had := dec.OnSourcePacket(seq, data)
			if had && !recoveredSet[seq] {
				t.Fatalf("seq=%d falsely flagged alreadyHad before recovery", seq)
			}
			verify(recs)
		}
		for _, r := range reps {
			if !ch.shouldDrop() {
				verify(dec.OnRepairSymbol(r))
			}
		}
	}

	recPct := 100.0 * float64(totalRecovered) / float64(max(1, totalLost))
	t.Logf("Redundancy thrashing (0.03<->2.80 every 40 pkts, GE burst): lost=%d recovered=%d (%.2f%%) overflowDrops=%d",
		totalLost, totalRecovered, recPct, dec.OverflowDrops)
	if totalLost == 0 || recPct < 75.0 {
		t.Fatalf("unexpectedly low recovery during redundancy thrashing: %.2f%% (%d/%d)", recPct, totalRecovered, totalLost)
	}
}

func TestBraidCodecVar_2_ExtremePacketSizeAlternation(t *testing.T) {
	// Exercise every vector alignment edge (1..33B tails for 16B NEON / 32B AVX2) mixed
	// with full MTU frames inside the same Gaussian elimination pivots.
	sizes := []int{1, 2, 3, 7, 15, 16, 17, 31, 32, 33, 48, 63, 64, 65, 127, 128, 255, 512, 1199, 1200, 1400}
	const totalPkts = 12_000
	rng := mrand.New(mrand.NewSource(9201))

	enc := NewEncoder(DefaultConfig(0.95))
	dec := NewDecoder(4)

	type pendingEvent struct {
		deliverAt int
		isRepair  bool
		seq       uint32
		data      []byte
		rep       RepairSymbol
	}

	var queue []pendingEvent
	originals := make(map[uint32][]byte, 2048)
	lostSet := make(map[uint32]bool)
	recSet := make(map[uint32]bool)
	var lostCnt, recCnt int

	checkRecs := func(recs []RecoveredPacket) {
		for _, r := range recs {
			orig, ok := originals[r.Seq]
			if !ok {
				continue
			}
			if !bytes.Equal(orig, r.Data) {
				t.Fatalf("size-alternation corruption on seq=%d: got %d bytes, want %d bytes", r.Seq, len(r.Data), len(orig))
			}
			if lostSet[r.Seq] && !recSet[r.Seq] {
				recSet[r.Seq] = true
				recCnt++
			}
		}
	}

	drainReady := func(tick int) {
		n := 0
		for _, ev := range queue {
			if ev.deliverAt <= tick {
				if ev.isRepair {
					checkRecs(dec.OnRepairSymbol(ev.rep))
				} else {
					recs, _ := dec.OnSourcePacket(ev.seq, ev.data)
					checkRecs(recs)
				}
			} else {
				queue[n] = ev
				n++
			}
		}
		queue = queue[:n]
	}

	for i := 0; i < totalPkts; i++ {
		seq := enc.ReserveSeq()
		sz := sizes[i%len(sizes)]
		data := fillPayload(seq, sz)
		originals[seq] = data
		if seq >= 2048 {
			delete(originals, seq-2048)
		}
		reps := enc.AddSourcePacket(seq, data, 0)
		if rng.Float64() < 0.35 {
			lostSet[seq] = true
			lostCnt++
		} else {
			delay := 0
			if rng.Float64() < 0.15 {
				delay = 1 + rng.Intn(24)
			}
			queue = append(queue, pendingEvent{deliverAt: i + delay, seq: seq, data: data})
			// 5% duplicate delivery
			if rng.Float64() < 0.05 {
				queue = append(queue, pendingEvent{deliverAt: i + delay + 1 + rng.Intn(10), seq: seq, data: data})
			}
		}
		for _, r := range reps {
			if rng.Float64() >= 0.35 {
				delay := 0
				if rng.Float64() < 0.15 {
					delay = 1 + rng.Intn(24)
				}
				queue = append(queue, pendingEvent{deliverAt: i + delay, isRepair: true, rep: r})
			}
		}
		drainReady(i)
	}
	drainReady(totalPkts + 100)

	recPct := 100.0 * float64(recCnt) / float64(max(1, lostCnt))
	t.Logf("Extreme size alternation (1B..1400B, 35%% loss + 15%% reorder + 5%% dup): lost=%d recovered=%d (%.2f%%)",
		lostCnt, recCnt, recPct)
	if recPct < 98.0 {
		t.Fatalf("expected >=98%% recovery on extreme size alternation, got %.2f%%", recPct)
	}
}

func TestBraidCodecVar_3_AdversarialMalformedAndNoiseInjection(t *testing.T) {
	rng := mrand.New(mrand.NewSource(9301))
	enc := NewEncoder(DefaultConfig(0.45))
	dec := NewDecoder(4)

	originals := make(map[uint32][]byte)
	var lost, recovered int

	check := func(recs []RecoveredPacket) {
		for _, r := range recs {
			if orig, ok := originals[r.Seq]; ok {
				if !bytes.Equal(orig, r.Data) {
					t.Fatalf("noise injection caused byte mismatch on seq=%d", r.Seq)
				}
				recovered++
			}
		}
	}

	for i := 0; i < 6_000; i++ {
		seq := enc.ReserveSeq()
		data := fillPayload(seq, 120+(i%500))
		originals[seq] = data
		reps := enc.AddSourcePacket(seq, data, 0)

		// Inject malformed symbols that must be rejected cleanly without corrupting state
		if i%17 == 0 {
			dec.OnRepairSymbol(RepairSymbol{WinR: seq + 50000, WinLen: 0, FlagsDeg: 4, Payload: []byte{1, 2, 3}})
			dec.OnRepairSymbol(RepairSymbol{WinR: seq + 50000, WinLen: 8, FlagsDeg: 0, Payload: []byte{1, 2, 3}})
			dec.OnRepairSymbol(RepairSymbol{WinR: seq + 50000, WinLen: 4, FlagsDeg: 9, Payload: []byte{1, 2, 3}})
			dec.OnRepairSymbol(RepairSymbol{WinR: seq + 50000, WinLen: 4, FlagsDeg: 0x80, Payload: []byte{1, 2, 3}})
			dec.OnRepairSymbol(RepairSymbol{WinR: seq + 50000, WinLen: 4, FlagsDeg: 4, Payload: []byte{1}})
		}

		if rng.Float64() < 0.20 {
			lost++
		} else {
			recs, _ := dec.OnSourcePacket(seq, data)
			check(recs)
		}
		for _, r := range reps {
			if rng.Float64() >= 0.20 {
				check(dec.OnRepairSymbol(r))
			}
		}
	}
	recPct := 100.0 * float64(recovered) / float64(max(1, lost))
	t.Logf("Adversarial malformed noise interleaved with 20%% loss: lost=%d recovered=%d (%.2f%%)", lost, recovered, recPct)
	if recPct < 98.0 {
		t.Fatalf("malformed symbols degraded valid recovery: %.2f%%", recPct)
	}
}

func TestBraidCodecVar_4_ConcurrentMultiConnRaceTorture(t *testing.T) {
	const workers = 12
	const pktsPerWorker = 1_500

	var wg sync.WaitGroup
	errCh := make(chan string, workers)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			rng := mrand.New(mrand.NewSource(int64(9400 + id)))
			enc := NewEncoder(DefaultConfig(0.45))
			dec := NewDecoder(4)
			sec := make([]byte, 32)
			for k := range sec {
				sec[k] = byte(id*31 + k)
			}
			enc.SetSecret(sec)
			dec.SetSecret(sec)

			// Exercise concurrent control mutations (SetRedundancy / FlushBurstTail) alongside encoding.
			stopMut := make(chan struct{})
			var mutWG sync.WaitGroup
			mutWG.Add(1)
			go func() {
				defer mutWG.Done()
				ratios := []float64{0.35, 0.55, 0.45, 0.65}
				for step := 0; ; step++ {
					select {
					case <-stopMut:
						return
					default:
						enc.SetRedundancy(ratios[step%len(ratios)])
						_ = enc.AdaptiveTailFlushCount()
					}
				}
			}()

			originals := make(map[uint32][]byte, pktsPerWorker)
			for i := 0; i < pktsPerWorker; i++ {
				seq := enc.ReserveSeq()
				data := fillPayload(seq^uint32(id<<20), 64+rng.Intn(900))
				originals[seq] = data
				flush := 0
				if i%100 == 99 {
					flush = 2
				}
				reps := enc.AddSourcePacket(seq, data, flush)
				if i%150 == 149 {
					reps = append(reps, enc.FlushBurstTail(8)...)
				}
				if rng.Float64() >= 0.20 {
					recs, _ := dec.OnSourcePacket(seq, data)
					for _, r := range recs {
						if !bytes.Equal(originals[r.Seq], r.Data) {
							errCh <- "byte mismatch on source cascade"
							close(stopMut)
							mutWG.Wait()
							return
						}
					}
				}
				for _, r := range reps {
					if rng.Float64() >= 0.20 {
						for _, rec := range dec.OnRepairSymbol(r) {
							if !bytes.Equal(originals[rec.Seq], rec.Data) {
								errCh <- "byte mismatch on repair decode"
								close(stopMut)
								mutWG.Wait()
								return
							}
						}
					}
				}
			}
			close(stopMut)
			mutWG.Wait()
		}(w)
	}
	wg.Wait()
	close(errCh)
	for msg := range errCh {
		t.Fatal(msg)
	}
}
