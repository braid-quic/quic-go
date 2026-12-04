package fec

import "crypto/subtle"

// GF(2^8) arithmetic with irreducible polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d).
var (
	gfExp [512]byte
	gfLog [256]byte
	gfMul [256][256]byte
	gfInv [256]byte
	// gfNib[c] holds two 16-entry tables: c times every low nibble, then c times every
	// high nibble. c*x is the XOR of one lookup in each, which is what lets a vector
	// byte shuffle multiply 16 or 32 bytes at once.
	gfNib [256][32]byte
)

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11d
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
	for a := 1; a < 256; a++ {
		gfInv[a] = gfExp[255-int(gfLog[a])]
		for b := 1; b < 256; b++ {
			gfMul[a][b] = gfExp[int(gfLog[a])+int(gfLog[b])]
		}
	}
	for c := 0; c < 256; c++ {
		for n := 0; n < 16; n++ {
			gfNib[c][n] = gfMul[c][n]
			gfNib[c][16+n] = gfMul[c][n<<4]
		}
	}
}

func mulGF(a, b byte) byte {
	return gfMul[a][b]
}

func invGF(a byte) byte {
	return gfInv[a]
}

// xorRegion computes dst[i] ^= src[i] over the shorter of the two slices.
func xorRegion(dst, src []byte) {
	n := min(len(dst), len(src))
	subtle.XORBytes(dst[:n], dst[:n], src[:n])
}

// gfMacRegion computes dst[i] ^= mulGF(coeff, src[i]) over the shorter of the two slices.
func gfMacRegion(dst, src []byte, coeff byte) {
	if coeff == 0 {
		return
	}
	if coeff == 1 {
		xorRegion(dst, src)
		return
	}
	n := min(len(dst), len(src))
	dst, src = dst[:n], src[:n]
	if done := gfMacVec(dst, src, coeff); done > 0 {
		dst, src = dst[done:], src[done:]
	}
	gfMacGeneric(dst, src, coeff)
}

// gfMulRegion computes dst[i] = mulGF(coeff, dst[i]) in-place.
func gfMulRegion(dst []byte, coeff byte) {
	if coeff == 1 {
		return
	}
	if done := gfMulVec(dst, coeff); done > 0 {
		dst = dst[done:]
	}
	gfMulGeneric(dst, coeff)
}

// gfMacGeneric is the portable multiply-accumulate. len(src) must not exceed len(dst).
func gfMacGeneric(dst, src []byte, coeff byte) {
	row := &gfMul[coeff]
	dst = dst[:len(src)]
	for i, s := range src {
		dst[i] ^= row[s]
	}
}

func gfMulGeneric(dst []byte, coeff byte) {
	row := &gfMul[coeff]
	for i := range dst {
		dst[i] = row[dst[i]]
	}
}
