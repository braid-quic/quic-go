package fec

import (
	"math"
	"testing"
)

// TestTailFlushCountForBurstExactBinomial checks that every burst size reaches the same
// 0.5% residual-failure target, instead of the ~2-3% a 1.85-sigma CLT gives at small n.
func TestTailFlushCountForBurstExactBinomial(t *testing.T) {
	cases := []struct {
		eps  float64
		n    int
		want int
	}{
		{0.05, 1, 1}, {0.20, 1, 3}, {0.40, 1, 5}, {0.60, 1, 10},
		{0.20, 2, 4}, {0.20, 3, 4}, {0.20, 5, 6}, {0.20, 8, 7},
		{0.40, 2, 7}, {0.40, 3, 9}, {0.40, 5, 11},
		{0.10, 3, 3}, {0.10, 16, 6},
	}
	for _, tc := range cases {
		enc := NewEncoder(ConfigForLoss(tc.eps))
		got := enc.TailFlushCountForBurst(tc.n, 0)
		if got != tc.want {
			t.Errorf("eps=%.2f n=%d: got %d tail repairs, want %d", tc.eps, tc.n, got, tc.want)
		}
		if got < 11 {
			if p := binomialTailAbove(tc.n+got, got, tc.eps); p > tailFailureTarget {
				t.Errorf("eps=%.2f n=%d k=%d: residual failure %.4f > %.3f", tc.eps, tc.n, got, p, tailFailureTarget)
			}
			if got > 0 {
				if p := binomialTailAbove(tc.n+got-1, got-1, tc.eps); p <= tailFailureTarget {
					t.Errorf("eps=%.2f n=%d: k=%d is not minimal", tc.eps, tc.n, got)
				}
			}
		}
	}
}

func TestTailFlushCountForBurstDeficitAndCaps(t *testing.T) {
	enc := NewEncoder(ConfigForLoss(0.20))
	// Repairs already emitted during the burst are credited, down to zero.
	if got := enc.TailFlushCountForBurst(3, 1); got != 3 {
		t.Errorf("3-pkt burst with 1 emitted repair: got %d, want 3", got)
	}
	if got := enc.TailFlushCountForBurst(3, 4); got != 0 {
		t.Errorf("fully covered burst: got %d, want 0", got)
	}
	if got := enc.TailFlushCountForBurst(1, 5); got != 0 {
		t.Errorf("fully covered single packet: got %d, want 0", got)
	}
	// Large bursts at high loss saturate at the 12-repair cap.
	enc = NewEncoder(ConfigForLoss(0.60))
	if got := enc.TailFlushCountForBurst(8, 0); got != 12 {
		t.Errorf("capped burst: got %d, want 12", got)
	}
	if got := enc.TailFlushCountForBurst(0, 0); got != 0 {
		t.Errorf("empty burst: got %d, want 0", got)
	}
}

func TestBinomialTailAboveSinglePacket(t *testing.T) {
	// n = 1: source and all k repairs lost = eps^(k+1).
	for _, eps := range []float64{0.05, 0.2, 0.4, 0.72} {
		for k := 0; k < 6; k++ {
			want := math.Pow(eps, float64(k+1))
			if got := binomialTailAbove(1+k, k, eps); math.Abs(got-want) > 1e-12 {
				t.Errorf("eps=%.2f k=%d: got %g, want %g", eps, k, got, want)
			}
		}
	}
}
