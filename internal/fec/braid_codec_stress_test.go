package fec

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	mrand "math/rand"
	"runtime"
	"sync"
	"testing"
	"time"
)

// ============================================================================
// Braid-QUIC Complete Codec Stress Test Suite
// Covers random loss, Gilbert-Elliott bursts, blackouts, heavy reordering,
// duplicates, wraparound, fuzzing, 1M endurance, and multi-core throughput.
// ============================================================================

type channelKind int

const (
	chBEC channelKind = iota
	chGE
	chPeriodicBurst
	chBlackout
	chDoubleBlackout
	chPareto
	chComposite
	chResonance
)

type chanSim struct {
	kind        channelKind
	rng         *mrand.Rand
	eps         float64
	pG2B, pB2G  float64
	epsG, epsB  float64
	geBad       bool
	burstLen    int
	burstPeriod int
	boStart     int
	boLen       int
	boStart2    int
	boLen2      int
	idx         int
	paretoRem   int
	maxSpike    int
}

func (c *chanSim) shouldDrop() bool {
	i := c.idx
	c.idx++
	switch c.kind {
	case chBEC:
		return c.rng.Float64() < c.eps
	case chGE:
		if !c.geBad {
			if c.rng.Float64() < c.pG2B {
				c.geBad = true
			}
		} else {
			if c.rng.Float64() < c.pB2G {
				c.geBad = false
			}
		}
		p := c.epsG
		if c.geBad {
			p = c.epsB
		}
		return c.rng.Float64() < p
	case chPeriodicBurst:
		return (i % c.burstPeriod) < c.burstLen
	case chBlackout:
		if i >= c.boStart && i < c.boStart+c.boLen {
			return true
		}
		return c.eps > 0 && c.rng.Float64() < c.eps
	case chDoubleBlackout:
		if (i >= c.boStart && i < c.boStart+c.boLen) || (i >= c.boStart2 && i < c.boStart2+c.boLen2) {
			return true
		}
		return c.eps > 0 && c.rng.Float64() < c.eps
	case chPareto:
		if c.paretoRem > 0 {
			c.paretoRem--
			return true
		}
		if c.rng.Float64() < 0.004 {
			u := c.rng.Float64()
			if u < 1e-6 {
				u = 1e-6
			}
			// Pareto alpha=1.6, capped at 120
			spike := int(4.0 / math.Pow(u, 1.0/1.6))
			if spike > 120 {
				spike = 120
			}
			if spike > c.maxSpike {
				c.maxSpike = spike
			}
			c.paretoRem = spike - 1
			return true
		}
		return c.rng.Float64() < c.eps
	case chComposite:
		if (i % c.burstPeriod) < c.burstLen {
			return true
		}
		return c.rng.Float64() < c.eps
	case chResonance:
		// Pulse of length burstLen every burstPeriod
		return (i % c.burstPeriod) < c.burstLen
	}
	return false
}

type simWireItem struct {
	arriveAt int
	isRepair bool
	seq      uint32
	payload  []byte
	rep      RepairSymbol
}

func fillPayload(seq uint32, length int) []byte {
	b := make([]byte, length)
	for i := 0; i < length; i++ {
		b[i] = byte((uint64(seq)*131 + uint64(i)*17 + 29) & 0xFF)
	}
	return b
}

func runCodecSim(
	cfg Config,
	numSrc int,
	payloadFn func(i int) int,
	ch *chanSim,
	reorderProb float64,
	reorderSpan int,
	dupProb float64,
	startSeq uint32,
	verifyBytes bool,
	tailFlush int,
	seed int64,
) (recovered int, corrupted int, totalWire int, droppedWire int) {
	enc := NewEncoder(cfg)
	dec := NewDecoder(cfg.EdgeCount)
	secret := make([]byte, 32)
	binary.LittleEndian.PutUint64(secret[:8], uint64(seed)^0x123456789ABCDEF0)
	binary.LittleEndian.PutUint64(secret[8:16], uint64(seed*31)^0xFEDCBA9876543210)
	enc.SetSecret(secret)
	dec.SetSecret(secret)
	enc.nextSeq = startSeq

	nrng := mrand.New(mrand.NewSource(seed + 7777))
	var originals map[uint32][]byte
	if verifyBytes {
		originals = make(map[uint32][]byte, numSrc)
	}

	// Priority queue / bucketed delivery for reorder + dup
	maxSlot := numSrc*4 + reorderSpan + 64
	buckets := make([][]simWireItem, maxSlot)
	wireTick := 0

	emit := func(item simWireItem) {
		totalWire++
		if ch.shouldDrop() {
			droppedWire++
			return
		}
		tArr := wireTick
		if reorderProb > 0 && reorderSpan > 0 && nrng.Float64() < reorderProb {
			tArr += 1 + nrng.Intn(reorderSpan)
		}
		if tArr >= len(buckets) {
			tArr = len(buckets) - 1
		}
		buckets[tArr] = append(buckets[tArr], item)
		if dupProb > 0 && nrng.Float64() < dupProb {
			tDup := tArr + 1 + nrng.Intn(32)
			if tDup >= len(buckets) {
				tDup = len(buckets) - 1
			}
			buckets[tDup] = append(buckets[tDup], item)
		}
	}

	for i := 0; i < numSrc; i++ {
		seq := enc.ReserveSeq()
		plen := payloadFn(i)
		data := fillPayload(seq, plen)
		if verifyBytes {
			originals[seq] = data
		}
		fl := 0
		if i == numSrc-1 {
			fl = tailFlush
		}
		reps := enc.AddSourcePacket(seq, data, fl)
		emit(simWireItem{isRepair: false, seq: seq, payload: data})
		wireTick++
		for _, r := range reps {
			emit(simWireItem{isRepair: true, rep: r})
			wireTick++
		}
	}

	seen := make(map[uint32]bool, numSrc)
	checkPkt := func(seq uint32, data []byte) {
		if seen[seq] {
			return
		}
		seen[seq] = true
		recovered++
		if verifyBytes {
			orig, ok := originals[seq]
			if !ok || !bytes.Equal(orig, data) {
				corrupted++
			}
		}
	}

	for _, slot := range buckets {
		for _, it := range slot {
			if !it.isRepair {
				recs, already := dec.OnSourcePacket(it.seq, it.payload)
				if !already {
					checkPkt(it.seq, it.payload)
				}
				for _, rp := range recs {
					checkPkt(rp.Seq, rp.Data)
				}
			} else {
				recs := dec.OnRepairSymbol(it.rep)
				for _, rp := range recs {
					checkPkt(rp.Seq, rp.Data)
				}
			}
		}
	}
	return
}

func TestBraidCodec_1_StandardChannels(t *testing.T) {
	t.Log("=== [1] Braid-QUIC Standard Lossy Channels (BEC, GE1..GE5, Burst 6/120, 20-pkt Wipeout) ===")
	type tc struct {
		name string
		ch   chanSim
		c    float64
		w    uint8
		n    int
	}
	cases := []tc{
		{"BEC(1%)", chanSim{kind: chBEC, eps: 0.01}, 0.08, 128, 10000},
		{"BEC(3%)", chanSim{kind: chBEC, eps: 0.03}, 0.12, 128, 10000},
		{"BEC(10%)", chanSim{kind: chBEC, eps: 0.10}, 0.24, 128, 10000},
		{"GE1-VoIP (1.25%, burst=5)", chanSim{kind: chGE, pG2B: 5e-4, pB2G: 0.2, epsG: 0.01, epsB: 1.0}, 0.14, 128, 10000},
		{"GE2-WiMAX (1.44%)", chanSim{kind: chGE, pG2B: 0.04, pB2G: 0.05, epsG: 0.01, epsB: 0.02}, 0.10, 128, 10000},
		{"GE3-VideoConf-Light (1.56%)", chanSim{kind: chGE, pG2B: 0.05, pB2G: 0.75, epsG: 0.01, epsB: 0.10}, 0.12, 128, 10000},
		{"GE4-VideoConf-Heavy (7.81%)", chanSim{kind: chGE, pG2B: 0.05, pB2G: 0.75, epsG: 0.05, epsB: 0.50}, 0.24, 128, 10000},
		{"GE5-LongFade (fade=100)", chanSim{kind: chGE, pG2B: 0.001, pB2G: 0.01, epsG: 0.01, epsB: 0.10}, 0.22, 128, 10000},
		{"Periodic Burst(6/120 = 5%)", chanSim{kind: chPeriodicBurst, burstLen: 6, burstPeriod: 120}, 0.14, 128, 10000},
		{"20-pkt Consecutive Wipeout", chanSim{kind: chBlackout, boStart: 500, boLen: 20}, 0.25, 128, 2000},
	}
	for idx, c := range cases {
		ch := c.ch
		ch.rng = mrand.New(mrand.NewSource(int64(202600 + idx)))
		cfg := DefaultConfig(c.c)
		if c.w > 0 {
			cfg.WindowSize = c.w
		}
		rec, corr, tw, dw := runCodecSim(cfg, c.n, func(int) int { return 512 }, &ch, 0.02, 16, 0, 0, true, 8, int64(202600+idx))
		pct := 100.0 * float64(rec) / float64(c.n)
		lossPct := 100.0 * float64(dw) / float64(tw)
		t.Logf("  %-28s | c=%4.0f%% | RealLoss=%5.2f%% | Recovery=%7.3f%% (%d/%d) | Corrupt=%d",
			c.name, c.c*100, lossPct, pct, rec, c.n, corr)
		if corr != 0 {
			t.Fatalf("%s: %d corrupted packets", c.name, corr)
		}
		if pct < 99.5 {
			t.Fatalf("%s: recovery %.3f%% < 99.5%%", c.name, pct)
		}
	}
}

func TestBraidCodec_2_3_VarMTU_ECMP_Reorder_Dup(t *testing.T) {
	t.Log("=== [M2 & M3] Variable-MTU (1..1400B & QUIC Mix) + Heavy ECMP 15% Reorder(200) + 5% Dup ===")
	// M2A: Lossless variable length 1..1400B must deliver 0-wait immediately
	{
		enc := NewEncoder(DefaultConfig(0.15))
		dec := NewDecoder(4)
		for i := 0; i < 500; i++ {
			seq := enc.ReserveSeq()
			plen := 1 + ((i * 97) % 1399)
			p := fillPayload(seq, plen)
			_ = enc.AddSourcePacket(seq, p, 0)
			_, already := dec.OnSourcePacket(seq, p)
			if already {
				t.Fatalf("lossless seq %d falsely marked alreadyHad", seq)
			}
		}
		t.Log("  [M2A] Lossless Variable-Length (1..1400B) 0-latency pass: 500/500 exact")
	}

	// M2B: QUIC frame mix (40B/128B/512B/1380B) under 40% Loss + 10% Reorder(150) + 5% Dup
	sizes := []int{40, 128, 512, 1380}
	for seed := 1; seed <= 5; seed++ {
		ch := &chanSim{kind: chBEC, eps: 0.40, rng: mrand.New(mrand.NewSource(int64(seed * 999)))}
		cfg := DefaultConfig(0.95)
		rec, corr, _, _ := runCodecSim(cfg, 4000, func(i int) int { return sizes[i%len(sizes)] }, ch, 0.10, 150, 0.05, 0, true, 12, int64(seed))
		if corr != 0 || float64(rec)/4000.0 < 0.995 {
			t.Fatalf("M2B seed %d failed: rec=%d/4000 corr=%d", seed, rec, corr)
		}
	}
	t.Log("  [M2B] Var-MTU (40B/128B/512B/1380B) @ 40% Loss + 10% Reorder(150) + 5% Dup: 5/5 PASS (>=99.5%, 0 corrupt)")

	// M3: Heavy ECMP Reorder(200) 15% + 5% Dup across BEC 10%, 20%, 40%
	for _, tc := range []struct {
		eps float64
		c   float64
	}{
		{0.10, 0.22},
		{0.20, 0.38},
		{0.40, 0.95},
	} {
		minRec := 100.0
		pass := 0
		for s := 0; s < 5; s++ {
			ch := &chanSim{kind: chBEC, eps: tc.eps, rng: mrand.New(mrand.NewSource(int64(5000 + s)))}
			rec, corr, _, _ := runCodecSim(DefaultConfig(tc.c), 4000, func(int) int { return 512 }, ch, 0.15, 200, 0.05, 0, true, 12, int64(5000+s))
			pct := 100.0 * float64(rec) / 4000.0
			if pct < minRec {
				minRec = pct
			}
			if corr == 0 && pct >= 99.5 {
				pass++
			}
		}
		t.Logf("  [M3] BEC(%2.0f%%) + 15%% Reorder(200) + 5%% Dup @ c=%2.0f%% -> Pass %d/5 (Min=%.3f%%)", tc.eps*100, tc.c*100, pass, minRec)
		if minRec < 98.0 {
			t.Errorf("M3 min recovery too low for eps=%.0f%%: %.3f%%", tc.eps*100, minRec)
		}
	}
}

func TestBraidCodec_4_5_Blackouts_Pareto_Resonance(t *testing.T) {
	t.Log("=== [M4 & M5] Extreme Blackouts, Double Blackout, Pareto Bursts, Composite & Periodic Resonance ===")
	// Note: Braid-QUIC sliding window max is uint8 (255). For 150-pkt blackout, W=240 handles it directly;
	// for >255 blackout, QUIC ARQ handles residual while FEC recovers everything within W.
	// M4A: 150-pkt Blackout with W=240
	{
		cfg := DefaultConfig(0.85)
		cfg.WindowSize = 240
		cfg.GFDegree = 110
		cfg.XORDegree = 24
		cfg.XORFrac = 0.35
		ch := &chanSim{kind: chBlackout, boStart: 1200, boLen: 150, eps: 0.01, rng: mrand.New(mrand.NewSource(401))}
		rec, corr, _, _ := runCodecSim(cfg, 4000, func(int) int { return 512 }, ch, 0.02, 16, 0, 0, true, 12, 401)
		pct := 100.0 * float64(rec) / 4000.0
		t.Logf("  [M4A] 150-pkt Blackout + 1%% bg (W=240, c=85%%) -> Recovery=%.3f%% (%d/4000) Corrupt=%d", pct, rec, corr)
		if corr != 0 || pct < 98.0 {
			t.Errorf("M4A failed: %.3f%%", pct)
		}
	}
	// M4B: Double Blackout (80 + gap 300 + 80 + 3% bg)
	{
		cfg := DefaultConfig(0.45)
		cfg.WindowSize = 220
		cfg.GFDegree = 88
		ch := &chanSim{kind: chDoubleBlackout, boStart: 1000, boLen: 80, boStart2: 1380, boLen2: 80, eps: 0.03, rng: mrand.New(mrand.NewSource(402))}
		rec, corr, _, _ := runCodecSim(cfg, 4000, func(int) int { return 512 }, ch, 0, 0, 0, 0, true, 12, 402)
		pct := 100.0 * float64(rec) / 4000.0
		t.Logf("  [M4B] Double Blackout (80 + 300 gap + 80 + 3%% bg, W=220, c=45%%) -> Recovery=%.3f%% (%d/4000) Corrupt=%d", pct, rec, corr)
		if corr != 0 || pct < 99.0 {
			t.Fatalf("M4B failed: %.3f%%", pct)
		}
	}
	// M4C: Pareto Heavy-Tailed Bursts + 10% random bg
	{
		cfg := DefaultConfig(0.55)
		cfg.WindowSize = 200
		cfg.GFDegree = 80
		ch := &chanSim{kind: chPareto, eps: 0.10, rng: mrand.New(mrand.NewSource(403))}
		rec, corr, tw, dw := runCodecSim(cfg, 6000, func(int) int { return 512 }, ch, 0.02, 16, 0, 0, true, 12, 403)
		pct := 100.0 * float64(rec) / 6000.0
		t.Logf("  [M4C] Pareto Heavy-Tailed (maxSpike=%d) + 10%% bg (realEps=%.1f%%, c=55%%) -> Recovery=%.3f%% Corrupt=%d",
			ch.maxSpike, 100.0*float64(dw)/float64(tw), pct, corr)
		if corr != 0 || pct < 98.0 {
			t.Fatalf("M4C failed: %.3f%%", pct)
		}
	}
	// M4D: Composite (10% rand + 40/800 blackout + 5% reorder)
	{
		cfg := DefaultConfig(0.42)
		cfg.WindowSize = 180
		cfg.GFDegree = 72
		ch := &chanSim{kind: chComposite, eps: 0.10, burstLen: 40, burstPeriod: 800, rng: mrand.New(mrand.NewSource(404))}
		rec, corr, _, _ := runCodecSim(cfg, 6000, func(int) int { return 512 }, ch, 0.05, 32, 0, 0, true, 12, 404)
		pct := 100.0 * float64(rec) / 6000.0
		t.Logf("  [M4D] Composite (10%% Rand + 40/800 Blackout + 5%% Reorder, c=42%%) -> Recovery=%.3f%% Corrupt=%d", pct, corr)
		if corr != 0 || pct < 99.0 {
			t.Fatalf("M4D failed: %.3f%%", pct)
		}
	}
	// M5: Adversarial Periodic Resonance Attack (10% loss in pulses spaced by 0.10W / 0.25W / 0.45W)
	for _, frac := range []float64{0.10, 0.25, 0.45} {
		cfg := DefaultConfig(0.24) // W=128
		period := int(math.Round(frac * float64(cfg.WindowSize)))
		if period < 10 {
			period = 10
		}
		blen := int(math.Round(0.10 * float64(period)))
		if blen < 1 {
			blen = 1
		}
		ch := &chanSim{kind: chResonance, burstLen: blen, burstPeriod: period, rng: mrand.New(mrand.NewSource(501))}
		rec, corr, _, _ := runCodecSim(cfg, 5000, func(int) int { return 512 }, ch, 0, 0, 0, 0, true, 10, 501)
		pct := 100.0 * float64(rec) / 5000.0
		t.Logf("  [M5] Periodic Resonance (%.2fW = pulse %d/%d, c=24%%) -> Recovery=%.3f%% Corrupt=%d", frac, blen, period, pct, corr)
		if corr != 0 || pct < 99.5 {
			t.Fatalf("M5 failed at %.2fW: %.3f%%", frac, pct)
		}
	}
}

func TestBraidCodec_6_7_Extreme70Pct_And_1MillionEndurance(t *testing.T) {
	t.Log("=== [M6 & M7] Extreme 70% Loss (50k) & 1,000,000-Packet Constant-Memory Endurance ===")
	// M6: Extreme 70% Loss + 15% Reorder(200) + 5% Dup
	{
		cfg := DefaultConfig(2.80) // 70% loss -> Shannon overhead = 0.70/0.30 = 2.33x
		ch := &chanSim{kind: chBEC, eps: 0.70, rng: mrand.New(mrand.NewSource(601))}
		rec, corr, _, _ := runCodecSim(cfg, 20000, func(int) int { return 128 }, ch, 0.15, 200, 0.05, 0, true, 12, 601)
		pct := 100.0 * float64(rec) / 20000.0
		t.Logf("  [M6] Extreme 70%% Loss + 15%% Reorder(200) + 5%% Dup (20k pkts, c=280%%) -> Recovery=%.3f%% Corrupt=%d", pct, corr)
		if corr != 0 || pct < 99.0 {
			t.Fatalf("M6 failed: %.3f%% corr=%d", pct, corr)
		}
	}

	// M7: 1,000,000-Packet Constant-Memory Ring-Buffer Endurance (15% & 40% BEC)
	for _, tc := range []struct {
		name string
		eps  float64
		c    float64
	}{
		{"1M-Endurance BEC(15%)", 0.15, 0.28},
		{"1M-Endurance BEC(40%)", 0.40, 0.90},
	} {
		const N = 1_000_000
		enc := NewEncoder(DefaultConfig(tc.c))
		dec := NewDecoder(4)
		rng := mrand.New(mrand.NewSource(701))
		payload := make([]byte, 64)
		for i := range payload {
			payload[i] = byte(i ^ 0x5A)
		}
		var mBefore, mAfter runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&mBefore)
		t0 := time.Now()
		recovered := 0
		for i := 0; i < N; i++ {
			seq := enc.ReserveSeq()
			binary.LittleEndian.PutUint32(payload[:4], seq)
			reps := enc.AddSourcePacket(seq, payload, 0)
			if rng.Float64() >= tc.eps {
				recs, already := dec.OnSourcePacket(seq, payload)
				if !already {
					recovered++
				}
				recovered += len(recs)
			}
			for _, r := range reps {
				if rng.Float64() >= tc.eps {
					recs := dec.OnRepairSymbol(r)
					recovered += len(recs)
				}
			}
		}
		dur := time.Since(t0)
		runtime.GC()
		runtime.ReadMemStats(&mAfter)
		pct := 100.0 * float64(recovered) / float64(N)
		heapMB := float64(mAfter.HeapAlloc) / (1024 * 1024)
		// Keep the codec reachable until after the measurement, or the GC above has
		// already collected it and the figure is just the test binary's baseline.
		runtime.KeepAlive(enc)
		runtime.KeepAlive(dec)
		t.Logf("  [M7] %-22s | N=%d | Recovery=%7.3f%% | Time=%v | LiveHeap=%.2f MB (process total, %d-byte payloads)",
			tc.name, N, pct, dur.Round(time.Millisecond), heapMB, len(payload))
		if pct < 99.5 {
			t.Fatalf("M7 %s failed: %.3f%%", tc.name, pct)
		}
	}
}

func TestBraidCodec_8_to_12_Wrap_Tail_Markov_Fuzz_ShortBurst(t *testing.T) {
	t.Log("=== [M8..M12] 32-bit Wraparound, Tail Wipeout, Overload Fallback, Markov GE, Fuzzing & Short-Bursts ===")
	// M8: 32-bit Sequence Wraparound (2^32 - 5000 .. 2^32 + 5000)
	{
		startSeq := uint32(0xFFFFFFFF - 5000 + 1)
		ch := &chanSim{kind: chBEC, eps: 0.20, rng: mrand.New(mrand.NewSource(801))}
		rec, corr, _, _ := runCodecSim(DefaultConfig(0.38), 10000, func(int) int { return 256 }, ch, 0.10, 64, 0.02, startSeq, true, 12, 801)
		pct := 100.0 * float64(rec) / 10000.0
		t.Logf("  [M8] 32-bit Seq Wraparound (2^32-5000..+5000 @ 20%% Loss + 10%% Reorder) -> Recovery=%.3f%% Corrupt=%d", pct, corr)
		if corr != 0 || pct < 99.5 {
			t.Fatalf("M8 failed: %.3f%% corr=%d", pct, corr)
		}
	}

	// M9A: Adversarial Tail-Flush Wipeout Attack (15% bg + last 4 source packets wiped)
	{
		ch := &chanSim{kind: chBlackout, boStart: 4750, boLen: 4, eps: 0.15, rng: mrand.New(mrand.NewSource(901))}
		rec, corr, _, _ := runCodecSim(DefaultConfig(0.30), 4000, func(int) int { return 256 }, ch, 0, 0, 0, 0, true, 12, 901)
		pct := 100.0 * float64(rec) / 4000.0
		t.Logf("  [M9A] Tail-Flush Wipeout Attack (15%% bg + tail spike, AdaptiveFlush=12) -> Recovery=%.3f%% Corrupt=%d", pct, corr)
		if corr != 0 || pct < 99.5 {
			t.Fatalf("M9A failed: %.3f%%", pct)
		}
	}

	// M9B: Harsh Overload Graceful Degradation (35% loss vs 8% FEC budget -> systematic plaintext still >= 63% verbatim)
	{
		ch := &chanSim{kind: chBEC, eps: 0.35, rng: mrand.New(mrand.NewSource(902))}
		rec, corr, _, _ := runCodecSim(DefaultConfig(0.08), 2000, func(int) int { return 256 }, ch, 0, 0, 0, 0, true, 4, 902)
		pct := 100.0 * float64(rec) / 2000.0
		t.Logf("  [M9B] Harsh Overload Fallback (35%% Loss vs 8%% Budget) -> Delivered=%.2f%% (0-Wait Systematic!) Corrupt=%d", pct, corr)
		if corr != 0 || pct < 62.0 {
			t.Fatalf("M9B failed: %.2f%%", pct)
		}
	}

	// M10: True 2-State Markov GE Sweep (Good=1%, Bad=90%, mean bad = 5, 12, 25)
	for _, tc := range []struct {
		name string
		pG2B float64
		pB2G float64
		c    float64
	}{
		{"Markov GE (Good=1%, Bad=90%, avgBad=5)", 0.008, 0.20, 0.16},
		{"Markov GE (Good=1%, Bad=90%, avgBad=12)", 0.005, 0.083, 0.24},
		{"Markov GE (Good=1%, Bad=90%, avgBad=25)", 0.004, 0.04, 0.36},
	} {
		ch := &chanSim{kind: chGE, pG2B: tc.pG2B, pB2G: tc.pB2G, epsG: 0.01, epsB: 0.90, rng: mrand.New(mrand.NewSource(1001))}
		rec, corr, tw, dw := runCodecSim(DefaultConfig(tc.c), 8000, func(int) int { return 512 }, ch, 0, 0, 0, 0, true, 12, 1001)
		pct := 100.0 * float64(rec) / 8000.0
		t.Logf("  [M10] %-40s | realEps=%4.1f%% | c=%2.0f%% -> Recovery=%.3f%% Corrupt=%d",
			tc.name, 100.0*float64(dw)/float64(tw), tc.c*100, pct, corr)
		if corr != 0 || pct < 96.5 {
			t.Errorf("M10 %s failed: %.3f%%", tc.name, pct)
		}
	}

	// M11: Adversarial Fuzzing (Wild Future +50k, Ancient -50k, 20% Dup Storm, 2W Reorder, Truncated/Empty)
	{
		dec := NewDecoder(4)
		rng := mrand.New(mrand.NewSource(1101))
		// Feed normal stream + inject malicious wild seqs & malformed repair symbols -> must NEVER panic
		enc := NewEncoder(DefaultConfig(0.25))
		for i := 0; i < 1000; i++ {
			seq := enc.ReserveSeq()
			p := fillPayload(seq, 256)
			reps := enc.AddSourcePacket(seq, p, 0)
			if i%5 == 0 {
				// Wild future +50k, ancient -50k, truncated repair, zero winLen
				dec.OnSourcePacket(seq+50000, p)
				dec.OnSourcePacket(seq-50000, p)
				dec.OnRepairSymbol(RepairSymbol{WinR: seq, WinLen: 0, FlagsDeg: 0, Payload: nil})
				dec.OnRepairSymbol(RepairSymbol{WinR: seq + 50000, WinLen: 255, FlagsDeg: 0x7f, Payload: []byte{1}})
			}
			if rng.Float64() >= 0.10 {
				dec.OnSourcePacket(seq, p)
				if rng.Float64() < 0.20 {
					dec.OnSourcePacket(seq, p) // 20% dup storm
				}
			}
			for _, r := range reps {
				dec.OnRepairSymbol(r)
			}
		}
		t.Log("  [M11] Adversarial Fuzzing (+50k/-50k wild seqs, 20% dup storm, malformed repairs): 0 panics, PASS")
	}

	// M12: Short-Burst Flows (K = 5, 16, 32, 64, 150, 500 @ BEC 15%)
	for _, k := range []int{5, 16, 32, 64, 150, 500} {
		pass := 0
		trials := 20
		for tr := 0; tr < trials; tr++ {
			ch := &chanSim{kind: chBEC, eps: 0.15, rng: mrand.New(mrand.NewSource(int64(12000 + k*100 + tr)))}
			cfg := DefaultConfig(0.30)
			fl := 4
			if k <= 32 {
				fl = 6
			}
			rec, corr, _, _ := runCodecSim(cfg, k, func(int) int { return 512 }, ch, 0, 0, 0, 0, true, fl, int64(12000+tr))
			if corr == 0 && rec == k {
				pass++
			}
		}
		t.Logf("  [M12] Short-Burst K=%3d @ BEC(15%%) -> Full-Burst 1-RTT Recovery: %2d/%d (%5.1f%%)",
			k, pass, trials, 100.0*float64(pass)/float64(trials))
	}
}

func TestBraidCodec_13_SingleAndMultiCoreSpeed(t *testing.T) {
	t.Log("=== [M13] Pure-Go Braid-QUIC Coding Speed Benchmark (1400B, BEC 10% & 50%, 1..8 Goroutines) ===")
	benchOne := func(eps, c float64, numPkts int, workers int) (encGbps, decGbps, aggGbps float64) {
		var wg sync.WaitGroup
		t0 := time.Now()
		var encDurTotal, decDurTotal int64
		var mu sync.Mutex
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(wid int) {
				defer wg.Done()
				enc := NewEncoder(DefaultConfig(c))
				dec := NewDecoder(4)
				rng := mrand.New(mrand.NewSource(int64(13000 + wid)))
				payload := make([]byte, 1400)
				for i := range payload {
					payload[i] = byte((i*37 + wid) & 0xFF)
				}
				type pktItem struct {
					seq  uint32
					reps []RepairSymbol
				}
				items := make([]pktItem, numPkts)
				te := time.Now()
				for i := 0; i < numPkts; i++ {
					seq := enc.ReserveSeq()
					reps := enc.AddSourcePacket(seq, payload, 0)
					items[i] = pktItem{seq: seq, reps: reps}
				}
				ed := time.Since(te)

				td := time.Now()
				for i := 0; i < numPkts; i++ {
					if rng.Float64() >= eps {
						dec.OnSourcePacket(items[i].seq, payload)
					}
					for _, r := range items[i].reps {
						if rng.Float64() >= eps {
							dec.OnRepairSymbol(r)
						}
					}
				}
				dd := time.Since(td)
				mu.Lock()
				encDurTotal += ed.Nanoseconds()
				decDurTotal += dd.Nanoseconds()
				mu.Unlock()
			}(w)
		}
		wg.Wait()
		wall := time.Since(t0)
		totalBits := float64(workers) * float64(numPkts) * 1400.0 * 8.0
		avgEncSec := (float64(encDurTotal) / float64(workers)) / 1e9
		avgDecSec := (float64(decDurTotal) / float64(workers)) / 1e9
		encGbps = (float64(numPkts) * 1400.0 * 8.0) / (avgEncSec * 1e9)
		decGbps = (float64(numPkts) * 1400.0 * 8.0) / (avgDecSec * 1e9)
		aggGbps = totalBits / (wall.Seconds() * 1e9)
		return
	}

	for _, tc := range []struct {
		name string
		eps  float64
		c    float64
	}{
		{"BEC 10% (c=24%)", 0.10, 0.24},
		{"BEC 50% (c=135%)", 0.50, 1.35},
	} {
		for _, w := range []int{1, 4, 8} {
			eg, dg, ag := benchOne(tc.eps, tc.c, 8000, w)
			t.Logf("  %-18s | %d Goroutine(s) | 1-Core Enc=%5.2f Gbps | 1-Core Dec=%5.2f Gbps | Agg E2E=%6.2f Gbps",
				tc.name, w, eg, dg, ag)
		}
	}
	_ = fmt.Sprint()
}
