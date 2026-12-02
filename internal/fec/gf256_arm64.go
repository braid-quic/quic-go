//go:build arm64 && !purego

package fec

// Every arm64 CPU has NEON, so no feature detection is needed.

const gfVecBlock = 16

//go:noescape
func gfMacBlocksNEON(tab *[32]byte, dst, src *byte, blocks int)

//go:noescape
func gfMulBlocksNEON(tab *[32]byte, dst *byte, blocks int)

// gfMacVec handles the leading whole vector blocks of src and returns how many bytes
// it processed. len(dst) must equal len(src).
func gfMacVec(dst, src []byte, coeff byte) int {
	blocks := len(src) / gfVecBlock
	if blocks == 0 {
		return 0
	}
	gfMacBlocksNEON(&gfNib[coeff], &dst[0], &src[0], blocks)
	return blocks * gfVecBlock
}

func gfMulVec(dst []byte, coeff byte) int {
	blocks := len(dst) / gfVecBlock
	if blocks == 0 {
		return 0
	}
	gfMulBlocksNEON(&gfNib[coeff], &dst[0], blocks)
	return blocks * gfVecBlock
}
