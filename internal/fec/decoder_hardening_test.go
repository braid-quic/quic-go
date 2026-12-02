package fec

import (
	"bytes"
	mrand "math/rand"
	"runtime"
	"slices"
	"testing"
	"time"
)

// A peer controls the sequence numbers it puts into FEC_SOURCE and FEC_REPAIR frames.
// A jump far beyond the ring must be handled in bounded time: stepping the eviction
// cursor one sequence number at a time would take up to 2^31 iterations per frame.
func TestDecoder_HugeSeqJumpIsBounded(t *testing.T) {
	enc := NewEncoder(DefaultConfig(0.30))
	dec := NewDecoder(4)
	for i := 0; i < 300; i++ {
		seq := enc.ReserveSeq()
		data := fillPayload(seq, 200)
		reps := enc.AddSourcePacket(seq, data, 0)
		dec.OnSourcePacket(seq, data)
		for _, r := range reps {
			dec.OnRepairSymbol(r)
		}
	}

	junk := make([]byte, 64)
	seq := uint32(299)
	start := time.Now()
	for i := 0; i < 64; i++ {
		seq += 1<<31 - 1000 // as far ahead as a wrap-safe comparison still calls "newer"
		dec.OnSourcePacket(seq, junk)
		dec.OnRepairSymbol(RepairSymbol{
			WinR:     seq + 1<<30,
			WinLen:   8,
			FlagsDeg: 8,
			Seed16:   uint16(i),
			Payload:  junk,
		})
		seq += 1 << 30
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("128 far-jumping frames took %v; eviction must not scale with the jump distance", d)
	}

	// The decoder must still work normally from wherever the peer left the window.
	base := dec.maxSeenSeq + 1
	enc2 := NewEncoder(DefaultConfig(0.30))
	enc2.nextSeq = base
	originals := make(map[uint32][]byte)
	dropped, recovered := 0, 0
	check := func(recs []RecoveredPacket) {
		for _, r := range recs {
			if !bytes.Equal(r.Data, originals[r.Seq]) {
				t.Fatalf("seq %d recovered with wrong bytes after window reset", r.Seq)
			}
			recovered++
		}
	}
	for i := 0; i < 600; i++ {
		s := enc2.ReserveSeq()
		data := fillPayload(s, 200)
		originals[s] = data
		reps := enc2.AddSourcePacket(s, data, 0)
		if i%10 == 3 {
			dropped++
		} else {
			recs, _ := dec.OnSourcePacket(s, data)
			check(recs)
		}
		for _, r := range reps {
			check(dec.OnRepairSymbol(r))
		}
	}
	if recovered < dropped*9/10 {
		t.Fatalf("after window reset only %d of %d dropped packets were recovered", recovered, dropped)
	}
}

// A malformed repair symbol must not move the decoder's window.
func TestDecoder_MalformedRepairDoesNotAdvanceWindow(t *testing.T) {
	dec := NewDecoder(4)
	dec.OnSourcePacket(10, []byte("hello"))
	before := dec.maxSeenSeq
	// Degree larger than the window length is invalid.
	dec.OnRepairSymbol(RepairSymbol{WinR: 1 << 20, WinLen: 4, FlagsDeg: 9, Payload: make([]byte, 16)})
	// Degree zero is invalid.
	dec.OnRepairSymbol(RepairSymbol{WinR: 1 << 20, WinLen: 4, FlagsDeg: 0, Payload: make([]byte, 16)})
	if dec.maxSeenSeq != before {
		t.Fatalf("malformed repair moved maxSeenSeq from %d to %d", before, dec.maxSeenSeq)
	}
}

// With full-size packets the codec's live heap must track the coding horizon, not the
// number of packets ever processed and not the full ring width.
func TestCodec_SteadyStateMemoryAtMTU(t *testing.T) {
	const (
		numPackets = 60_000 // several times around both rings
		packetLen  = 1200
		lossRate   = 0.15
		limitMB    = 5.0
	)
	rng := mrand.New(mrand.NewSource(4242))
	payload := make([]byte, packetLen)

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)

	enc := NewEncoder(DefaultConfig(0.28))
	dec := NewDecoder(4)
	for i := 0; i < numPackets; i++ {
		seq := enc.ReserveSeq()
		payload[0], payload[1], payload[2] = byte(seq), byte(seq>>8), byte(seq>>16)
		reps := enc.AddSourcePacket(seq, payload, 0)
		if rng.Float64() >= lossRate {
			dec.OnSourcePacket(seq, payload)
		}
		for _, r := range reps {
			if rng.Float64() >= lossRate {
				dec.OnRepairSymbol(r)
			}
		}
	}

	runtime.GC()
	runtime.ReadMemStats(&after)
	liveMB := (float64(after.HeapAlloc) - float64(before.HeapAlloc)) / (1 << 20)
	// Without these the codec is already unreachable when the heap is measured.
	runtime.KeepAlive(enc)
	runtime.KeepAlive(dec)

	t.Logf("live heap held by one encoder + one decoder after %d packets of %d bytes: %.2f MB", numPackets, packetLen, liveMB)
	if liveMB > limitMB {
		t.Fatalf("codec holds %.2f MB of live heap, want at most %.1f MB", liveMB, limitMB)
	}
}

// The first packet of a connection can be lost like any other. The decoder must not
// treat the first sequence number it happens to see as the start of the stream.
func TestDecoder_RecoversPacketsBeforeFirstSeen(t *testing.T) {
	enc := NewEncoder(DefaultConfig(0.5))
	dec := NewDecoder(4)
	var originals [][]byte
	var repairs []RepairSymbol
	for i := 0; i < 6; i++ {
		seq := enc.ReserveSeq()
		data := fillPayload(seq, 100+i)
		originals = append(originals, data)
		repairs = append(repairs, enc.AddSourcePacket(seq, data, 0)...)
	}
	repairs = append(repairs, enc.FlushBurstTail(6)...)
	if len(repairs) < 2 {
		t.Fatalf("expected at least two repair symbols, got %d", len(repairs))
	}

	// Sequence number 0 is lost; 1 arrives first.
	var recovered []RecoveredPacket
	for seq := uint32(1); seq < 6; seq++ {
		recs, had := dec.OnSourcePacket(seq, originals[seq])
		if had {
			t.Fatalf("seq %d reported as duplicate", seq)
		}
		recovered = append(recovered, recs...)
	}
	for _, r := range repairs {
		recovered = append(recovered, dec.OnRepairSymbol(r)...)
	}
	if len(recovered) != 1 || recovered[0].Seq != 0 || !bytes.Equal(recovered[0].Data, originals[0]) {
		t.Fatalf("lost first packet was not recovered: got %d recovered packets", len(recovered))
	}
}

// A packet that arrives before the first-seen sequence number, without being recovered,
// is new data and must be accepted.
func TestDecoder_AcceptsReorderedPacketBeforeFirstSeen(t *testing.T) {
	dec := NewDecoder(4)
	dec.OnSourcePacket(5, []byte("five"))
	if _, had := dec.OnSourcePacket(3, []byte("three")); had {
		t.Fatal("a never-seen earlier packet was reported as a duplicate")
	}
	if _, had := dec.OnSourcePacket(3, []byte("three")); !had {
		t.Fatal("the second copy of the earlier packet was not reported as a duplicate")
	}
}

// Once a packet was delivered through FEC recovery, its late original must be reported
// as a duplicate even after the payload ring has long evicted it. A late original that
// was never recovered is still new to the application.
func TestDecoder_DedupOutlivesPayloadEviction(t *testing.T) {
	enc := NewEncoder(DefaultConfig(0.5))
	dec := NewDecoder(4)

	const lostRecovered, lostForGood = 0, 3
	originals := make(map[uint32][]byte)
	recoveredSeqs := make(map[uint32]bool)
	send := func(drop func(uint32) bool, dropRepairs bool) {
		seq := enc.ReserveSeq()
		data := fillPayload(seq, 120)
		originals[seq] = data
		reps := enc.AddSourcePacket(seq, data, 0)
		if !drop(seq) {
			recs, _ := dec.OnSourcePacket(seq, data)
			for _, r := range recs {
				recoveredSeqs[r.Seq] = true
			}
		}
		if dropRepairs {
			return
		}
		for _, r := range reps {
			for _, rec := range dec.OnRepairSymbol(r) {
				recoveredSeqs[rec.Seq] = true
			}
		}
	}
	// Seq 0 is lost and repaired. Seq 3 is lost while its repairs are lost too.
	for i := 0; i < 3; i++ {
		send(func(s uint32) bool { return s == lostRecovered }, false)
	}
	for _, r := range enc.FlushBurstTail(3) {
		for _, rec := range dec.OnRepairSymbol(r) {
			recoveredSeqs[rec.Seq] = true
		}
	}
	if !recoveredSeqs[lostRecovered] {
		t.Fatal("setup: seq 0 should have been recovered")
	}
	for i := 0; i < 700; i++ {
		send(func(s uint32) bool { return s == lostForGood }, true)
	}
	if recoveredSeqs[lostForGood] {
		t.Fatal("setup: seq 3 should not have been recovered")
	}
	if !seqLt(lostForGood, dec.minActiveSeq) {
		t.Fatalf("setup: seq 3 should be evicted by now (minActiveSeq=%d)", dec.minActiveSeq)
	}

	if _, had := dec.OnSourcePacket(lostRecovered, originals[lostRecovered]); !had {
		t.Fatal("late original of an FEC-recovered packet was not reported as a duplicate after eviction")
	}
	if _, had := dec.OnSourcePacket(lostForGood, originals[lostForGood]); had {
		t.Fatal("late original of a never-recovered packet was wrongly reported as a duplicate")
	}
}

// The recovery log is a ring: bits must not leak into the next lap.
func TestDecoder_RecoveryLogDoesNotAliasAcrossLaps(t *testing.T) {
	dec := NewDecoder(4)
	dec.OnSourcePacket(1000, []byte("x"))
	dec.recLog[(1000&recLogMask)>>6] |= 1 << (1000 & 63) // as if seq 1000 had been recovered
	if !dec.wasRecovered(1000) {
		t.Fatal("setup failed")
	}
	next := uint32(1000 + recLogSize) // same bit position, one lap later
	dec.OnSourcePacket(next-1, []byte("y"))
	if !dec.wasRecovered(1000) {
		t.Fatal("the oldest sequence number still inside the log's range was forgotten")
	}
	dec.OnSourcePacket(next, []byte("z"))
	if dec.wasRecovered(1000) {
		t.Fatal("a sequence number outside the log's range still reads as recovered")
	}
	if dec.wasRecovered(next) {
		t.Fatal("a stale bit from the previous lap was read for a new sequence number")
	}
}

func TestEncoderFullSequenceCycle(t *testing.T) {
	enc := NewEncoder(DefaultConfig(1))
	enc.AddSourcePacket(enc.ReserveSeq(), []byte("first"), 0)
	// Skip the middle of a long-lived connection, then refill the entire ring.
	const last = ^uint32(0)
	enc.nextSeq = last - encRingSize
	dec := NewDecoder(4)
	for range encRingSize {
		seq := enc.ReserveSeq()
		data := fillPayload(seq, 32)
		enc.AddSourcePacket(seq, data, 0)
		dec.OnSourcePacket(seq, data)
	}
	missing := fillPayload(last, 32)
	if repairs := enc.AddSourcePacket(enc.ReserveSeq(), missing, 0); len(repairs) == 0 {
		t.Fatal("missing proactive repair at the last sequence number")
	}
	if repairs := enc.FlushBurstTail(2); len(repairs) == 0 || repairs[0].WinLen != 2 {
		t.Fatal("missing two-source tail repair before rollover")
	}
	next := fillPayload(0, 32)
	repairs := enc.AddSourcePacket(enc.ReserveSeq(), next, 0)
	if len(repairs) == 0 || repairs[0].WinLen <= 1 {
		t.Fatal("proactive window collapsed at rollover")
	}
	dec.OnSourcePacket(0, next)
	for _, repair := range enc.FlushBurstTail(2) {
		for _, recovered := range dec.OnRepairSymbol(repair) {
			if recovered.Seq == last && bytes.Equal(recovered.Data, missing) {
				return
			}
		}
	}
	t.Fatal("could not recover the last pre-rollover packet from post-rollover repairs")
}

func TestEncoder_DegreeClampedTo7Bits(t *testing.T) {
	cfg := Config{
		WindowSize:      200,
		RedundancyRatio: 1.0,
		XORFrac:         0.5,
		XORDegree:       128, // 0x80 would truncate to 0 without clamping
		GFDegree:        128,
		LocalFrac:       0.25,
		LocalWindow:     128,
		EdgeCount:       4,
	}
	enc := NewEncoder(cfg)
	dec := NewDecoder(cfg.EdgeCount)
	for i := 0; i < 160; i++ {
		seq := enc.ReserveSeq()
		data := fillPayload(seq, 64)
		reps := enc.AddSourcePacketScoped(seq, data, 1, 200)
		if len(reps) == 0 {
			t.Fatalf("seq %d: expected repair symbols", seq)
		}
		for _, r := range reps {
			if r.Deg() == 0 || r.Deg() > r.WinLen || r.Deg() > maxRepairDegree {
				t.Fatalf("seq %d: invalid FlagsDeg=0x%02x (deg=%d winLen=%d)", seq, r.FlagsDeg, r.Deg(), r.WinLen)
			}
		}
		if i != 159 {
			dec.OnSourcePacket(seq, data)
		} else {
			var got []byte
			for _, r := range reps {
				for _, rec := range dec.OnRepairSymbol(r) {
					if rec.Seq == seq {
						got = rec.Data
					}
				}
			}
			if !bytes.Equal(got, data) {
				t.Fatalf("failed to recover packet %d with clamped 7-bit degree", seq)
			}
		}
	}
}

func TestCodec_SetSecretUsesAll32Bytes(t *testing.T) {
	s1 := make([]byte, 32)
	s2 := make([]byte, 32)
	s2[24] = 0x42
	e1, e2 := NewEncoder(DefaultConfig(0.2)), NewEncoder(DefaultConfig(0.2))
	e1.SetSecret(s1)
	e2.SetSecret(s2)
	if e1.secret == e2.secret {
		t.Fatal("SetSecret ignored bytes [16:32] of the 32-byte TLS exported secret")
	}
	d2 := NewDecoder(4)
	d2.SetSecret(s2)
	if d2.secret != e2.secret {
		t.Fatal("Encoder and Decoder derived different secrets for the same 32-byte input")
	}
}

func TestFormula3_ExactBisectionInverse(t *testing.T) {
	for _, eps := range []float64{0.01, 0.05, 0.10, 0.20, 0.35, 0.50, 0.60, 0.65} {
		c := OptimalRedundancy(eps)
		got := InferLossFromRedundancy(c)
		diff := got - eps
		if diff < 0 {
			diff = -diff
		}
		if diff > 1e-4 {
			t.Fatalf("eps=%.2f -> c=%.4f -> InferLossFromRedundancy=%.6f (err=%.6f > 1e-4)", eps, c, got, diff)
		}
	}
	if got := InferLossFromRedundancy(maxRedundancy); got != maxSupportedLoss {
		t.Fatalf("expected maxSupportedLoss (%.2f) at cap %.2f, got %.4f", maxSupportedLoss, maxRedundancy, got)
	}
}

func TestConfigForLossWithMaxWindow(t *testing.T) {
	uncapped := ConfigForLoss(0.20)
	if uncapped.WindowSize != 91 || uncapped.LocalWindow != 28 {
		t.Fatalf("unexpected uncapped 20%% geometry: W=%d W_loc=%d", uncapped.WindowSize, uncapped.LocalWindow)
	}
	capped32 := ConfigForLossWithMaxWindow(0.20, 32)
	if capped32.WindowSize != 32 {
		t.Fatalf("expected capped W=32, got %d", capped32.WindowSize)
	}
	if capped32.RedundancyRatio <= uncapped.RedundancyRatio {
		t.Fatalf("smaller window must increase Formula 2 CLT redundancy: capped=%.4f uncapped=%.4f", capped32.RedundancyRatio, uncapped.RedundancyRatio)
	}
	if capped32.GFDegree > 32 || capped32.XORDegree > 16 || capped32.LocalWindow > 32 {
		t.Fatalf("invalid capped32 degrees: %+v", capped32)
	}
	capped16 := ConfigForLossWithMaxWindow(0.40, 10) // clamped to minLocalWindow=16
	if capped16.WindowSize != 16 || capped16.LocalWindow != 16 || capped16.LocalFrac != 0 {
		t.Fatalf("unexpected capped16 geometry: %+v", capped16)
	}
	if capped16.XORDegree > 8 || capped16.GFDegree > 16 {
		t.Fatalf("invalid capped16 degrees: %+v", capped16)
	}
}

// TestAblation_XORDegreeHighLoss compares three XOR strategies at 20% and 40% loss:
//   (A) Current hybrid: d_XOR = W/(2+3.5*eps), f_XOR = 0.65 - 0.35*eps
//   (B) Pure GF(2^8): f_XOR = 0
//   (C) Low-degree peeling XOR: d_XOR = max(4, round(1.5/eps)), f_XOR = 0.65 - 0.35*eps
func TestAblation_XORDegreeHighLoss(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping XOR ablation benchmark in -short mode")
	}
	const (
		totalPkts = 20000
		pktLen    = 1400
	)
	for _, eps := range []float64{0.20, 0.40} {
		base := ConfigForLoss(eps)
		variants := []struct {
			name string
			cfg  Config
		}{
			{"A-CurrentHybrid", base},
			{"B-PureGF256", func() Config { c := base; c.XORFrac = 0; return c }()},
			{"C-PeelingDeg1.5/eps", func() Config {
				c := base
				d := uint8(max(4, int(1.5/eps+0.5)))
				c.XORDegree = d
				return c
			}()},
		}
		for _, v := range variants {
			enc := NewEncoder(v.cfg)
			dec := NewDecoder(v.cfg.EdgeCount)
			rng := uint64(0x9e3779b97f4a7c15) ^ uint64(eps*1000)
			nextRand := func() float64 {
				rng ^= rng >> 12
				rng ^= rng << 25
				rng ^= rng >> 27
				return float64((rng*0x2545f4914f6cdd1d)>>11) / float64(1<<53)
			}
			lostCount := 0
			recCount := 0
			spans := make([]int, 0, int(float64(totalPkts)*eps))
			var encNs, decNs int64
			payload := make([]byte, pktLen)
			for i := range totalPkts {
				seq := enc.ReserveSeq()
				payload[0] = byte(seq)
				payload[1] = byte(seq >> 8)
				t0 := timeNowNano()
				reps := enc.AddSourcePacket(seq, payload, 0)
				encNs += timeNowNano() - t0
				if nextRand() >= eps {
					t1 := timeNowNano()
					recs, _ := dec.OnSourcePacket(seq, payload)
					decNs += timeNowNano() - t1
					for _, r := range recs {
						recCount++
						spans = append(spans, int(seq-r.Seq))
					}
				} else {
					lostCount++
				}
				for _, sym := range reps {
					if nextRand() >= eps {
						t1 := timeNowNano()
						recs := dec.OnRepairSymbol(sym)
						decNs += timeNowNano() - t1
						for _, r := range recs {
							recCount++
							spans = append(spans, int(seq-r.Seq))
						}
					}
				}
				_ = i
			}
			recPct := 100.0 * float64(recCount) / float64(max(1, lostCount))
			encGbps := float64(totalPkts*pktLen*8) / float64(max(1, encNs))
			decGbps := float64(totalPkts*pktLen*8) / float64(max(1, decNs))
			var sumSpan int
			for _, sp := range spans {
				sumSpan += sp
			}
			avgSpan := float64(sumSpan) / float64(max(1, len(spans)))
			p99Span := 0
			if len(spans) > 0 {
				// Quick partial sort via stdlib-free simple selection/copy? Actually slices is Go 1.21+.
				p99Span = percentileInt(spans, 0.99)
			}
			t.Logf("[XOR-ABLATION eps=%.0f%% %-19s] dXOR=%2d fXOR=%.2f | Rec=%.3f%% (%d/%d) | AvgSpan=%.1f P99Span=%d pkts | Enc=%.2f Dec=%.2f Gbps",
				eps*100, v.name, v.cfg.XORDegree, v.cfg.XORFrac, recPct, recCount, lostCount, avgSpan, p99Span, encGbps, decGbps)
		}
	}
}

func timeNowNano() int64 { return time.Now().UnixNano() }

func percentileInt(s []int, q float64) int {
	cp := append([]int(nil), s...)
	slices.Sort(cp)
	idx := min(len(cp)-1, int(float64(len(cp)-1)*q))
	return cp[idx]
}
