//go:build amd64 && !purego

package fec

import "golang.org/x/sys/cpu"

const gfVecBlock = 32

var gfHasAVX2 = cpu.X86.HasAVX2

//go:noescape
func gfMacBlocksAVX2(tab *[32]byte, dst, src *byte, blocks int)

//go:noescape
func gfMulBlocksAVX2(tab *[32]byte, dst *byte, blocks int)

// gfMacVec handles the leading whole vector blocks of src and returns how many bytes
// it processed. len(dst) must equal len(src).
func gfMacVec(dst, src []byte, coeff byte) int {
	blocks := len(src) / gfVecBlock
	if blocks == 0 || !gfHasAVX2 {
		return 0
	}
	gfMacBlocksAVX2(&gfNib[coeff], &dst[0], &src[0], blocks)
	return blocks * gfVecBlock
}

func gfMulVec(dst []byte, coeff byte) int {
	blocks := len(dst) / gfVecBlock
	if blocks == 0 || !gfHasAVX2 {
		return 0
	}
	gfMulBlocksAVX2(&gfNib[coeff], &dst[0], blocks)
	return blocks * gfVecBlock
}
