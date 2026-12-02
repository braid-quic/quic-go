//go:build (!arm64 && !amd64) || purego

package fec

func gfMacVec(dst, src []byte, coeff byte) int { return 0 }

func gfMulVec(dst []byte, coeff byte) int { return 0 }
