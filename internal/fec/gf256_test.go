package fec

import (
	"bytes"
	mrand "math/rand"
	"testing"
)

// gfMulSlow multiplies in GF(2^8) bit by bit, independently of every lookup table.
func gfMulSlow(a, b byte) byte {
	var p byte
	for i := 0; i < 8; i++ {
		if b&1 != 0 {
			p ^= a
		}
		carry := a & 0x80
		a <<= 1
		if carry != 0 {
			a ^= 0x1d
		}
		b >>= 1
	}
	return p
}

func TestGFTablesMatchBitwiseMultiply(t *testing.T) {
	for a := 0; a < 256; a++ {
		for b := 0; b < 256; b++ {
			if got, want := mulGF(byte(a), byte(b)), gfMulSlow(byte(a), byte(b)); got != want {
				t.Fatalf("mulGF(%#x, %#x) = %#x, want %#x", a, b, got, want)
			}
		}
		if a != 0 && mulGF(byte(a), invGF(byte(a))) != 1 {
			t.Fatalf("invGF(%#x) is not the inverse", a)
		}
	}
}

// The region routines pick a vector kernel where the CPU has one. Every coefficient,
// every length around the block boundaries and every alignment must give the same bytes
// as the bit-by-bit definition, and nothing outside the region may be touched.
func TestGFRegionsMatchReference(t *testing.T) {
	rng := mrand.New(mrand.NewSource(1))
	lengths := []int{0, 1, 2, 7, 15, 16, 17, 31, 32, 33, 47, 48, 63, 64, 65, 95, 96, 97, 127, 128, 129, 255, 1199, 1200, 1202, 1500}
	const guard = 8
	for coeff := 0; coeff < 256; coeff++ {
		for _, n := range lengths {
			off := rng.Intn(9) // unaligned starts
			srcBuf := make([]byte, off+n+guard)
			dstBuf := make([]byte, off+n+guard)
			rng.Read(srcBuf)
			rng.Read(dstBuf)
			src, dst := srcBuf[off:off+n], dstBuf[off:off+n]

			wantMac := bytes.Clone(dstBuf)
			wantMul := bytes.Clone(dstBuf)
			for i := 0; i < n; i++ {
				wantMac[off+i] ^= gfMulSlow(byte(coeff), src[i])
				wantMul[off+i] = gfMulSlow(byte(coeff), dst[i])
			}

			mulBuf := bytes.Clone(dstBuf)
			gfMacRegion(dst, src, byte(coeff))
			if !bytes.Equal(dstBuf, wantMac) {
				t.Fatalf("gfMacRegion wrong for coeff=%#x len=%d off=%d", coeff, n, off)
			}
			gfMulRegion(mulBuf[off:off+n], byte(coeff))
			if !bytes.Equal(mulBuf, wantMul) {
				t.Fatalf("gfMulRegion wrong for coeff=%#x len=%d off=%d", coeff, n, off)
			}
		}
	}
}

// The codec passes slices of different lengths; only the common prefix is touched.
func TestGFRegionsUseShorterLength(t *testing.T) {
	src := bytes.Repeat([]byte{0xa7}, 100)
	for _, dn := range []int{0, 5, 40, 100, 160} {
		dst := make([]byte, dn)
		gfMacRegion(dst, src, 0x53)
		xorRegion(dst, src)
		n := min(dn, len(src))
		want := gfMulSlow(0x53, 0xa7) ^ 0xa7
		for i, b := range dst {
			if i < n && b != want || i >= n && b != 0 {
				t.Fatalf("dst len %d: byte %d = %#x", dn, i, b)
			}
		}
	}
}
