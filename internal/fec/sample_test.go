package fec

import (
	mrand "math/rand"
	"slices"
	"testing"
)

// sampleEdgeIDsRef is the original selection routine, kept verbatim. Sender and receiver
// derive the coding coefficients' positions from it, so the optimized sampleEdgeIDs must
// reproduce its output exactly, element for element.
func sampleEdgeIDsRef(seed uint64, wl, wr uint32, deg, edgeCnt uint8, out []uint32) []uint32 {
	out = out[:0]
	span := uint32(wr-wl) + 1
	if uint32(deg) >= span {
		for k := uint32(0); k < span; k++ {
			out = append(out, wl+k)
		}
		return out
	}
	ec := edgeCnt
	if ec > deg {
		ec = deg
	}
	for k := uint8(0); k < ec; k++ {
		out = append(out, wr-uint32(k))
	}
	remSpan := span - uint32(ec)
	h := seed
	for k := ec; k < deg; k++ {
		h = splitmix64(h)
		id := wl + uint32(h%uint64(remSpan))
		for containsU32(out, id) {
			if uint32(id-wl)+1 >= remSpan {
				id = wl
			} else {
				id++
			}
		}
		out = append(out, id)
	}
	return out
}

func TestSampleEdgeIDsMatchesOriginal(t *testing.T) {
	rng := mrand.New(mrand.NewSource(11))
	check := func(seed uint64, wl uint32, winLen int, deg, edgeCnt uint8) {
		t.Helper()
		wr := wl + uint32(winLen) - 1
		want := sampleEdgeIDsRef(seed, wl, wr, deg, edgeCnt, nil)
		got := sampleEdgeIDs(seed, wl, wr, deg, edgeCnt, nil)
		if !slices.Equal(got, want) {
			t.Fatalf("seed=%#x wl=%d winLen=%d deg=%d edgeCnt=%d:\n got %v\nwant %v", seed, wl, winLen, deg, edgeCnt, got, want)
		}
	}
	// Every window length a frame can carry, with degrees from sparse to one short of full.
	for winLen := 1; winLen <= 255; winLen++ {
		for _, deg := range []int{1, 2, 3, winLen / 4, winLen / 2, winLen * 3 / 4, winLen - 2, winLen - 1, winLen} {
			if deg < 1 || deg > 127 {
				continue
			}
			for _, edgeCnt := range []uint8{0, 1, 4, 8, 127} {
				check(rng.Uint64(), rng.Uint32(), winLen, uint8(deg), edgeCnt)
			}
		}
	}
	// Windows that straddle the 32-bit sequence number wrap.
	for i := 0; i < 2000; i++ {
		winLen := 1 + rng.Intn(255)
		wl := uint32(0) - uint32(rng.Intn(winLen+1))
		check(rng.Uint64(), wl, winLen, uint8(1+rng.Intn(127)), uint8(rng.Intn(9)))
	}
	// Fully random parameters.
	for i := 0; i < 50_000; i++ {
		check(rng.Uint64(), rng.Uint32(), 1+rng.Intn(255), uint8(rng.Intn(128)), uint8(rng.Intn(256)))
	}
	// Spans beyond what a frame can express still have to behave as before.
	for i := 0; i < 200; i++ {
		check(rng.Uint64(), rng.Uint32(), 300+rng.Intn(3000), uint8(1+rng.Intn(127)), uint8(rng.Intn(9)))
	}
}

func BenchmarkSampleEdgeIDs(b *testing.B) {
	for _, tc := range []struct {
		name string
		fn   func(uint64, uint32, uint32, uint8, uint8, []uint32) []uint32
	}{{"bitmap", sampleEdgeIDs}, {"original", sampleEdgeIDsRef}} {
		b.Run(tc.name, func(b *testing.B) {
			buf := make([]uint32, 0, 256)
			seed := uint64(1)
			for b.Loop() {
				seed++
				buf = tc.fn(seed, 1000, 1127, 100, 4, buf)
			}
		})
	}
}
