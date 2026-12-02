//go:build arm64 && !purego

#include "textflag.h"

// func gfMacBlocksNEON(tab *[32]byte, dst, src *byte, blocks int)
// dst[i] ^= tab.lo[src[i] & 15] ^ tab.hi[src[i] >> 4] for blocks*16 bytes.
TEXT ·gfMacBlocksNEON(SB), NOSPLIT, $0-32
	MOVD tab+0(FP), R0
	MOVD dst+8(FP), R1
	MOVD src+16(FP), R2
	MOVD blocks+24(FP), R3
	VLD1 (R0), [V0.B16, V1.B16]
	MOVD $15, R4
	VDUP R4, V2.B16

macloop:
	VLD1.P 16(R2), [V3.B16]
	VLD1   (R1), [V4.B16]
	VAND   V2.B16, V3.B16, V5.B16
	VUSHR  $4, V3.B16, V6.B16
	VTBL   V5.B16, [V0.B16], V5.B16
	VTBL   V6.B16, [V1.B16], V6.B16
	VEOR   V5.B16, V6.B16, V5.B16
	VEOR   V5.B16, V4.B16, V4.B16
	VST1.P [V4.B16], 16(R1)
	SUBS   $1, R3, R3
	BNE    macloop
	RET

// func gfMulBlocksNEON(tab *[32]byte, dst *byte, blocks int)
// dst[i] = tab.lo[dst[i] & 15] ^ tab.hi[dst[i] >> 4] for blocks*16 bytes.
TEXT ·gfMulBlocksNEON(SB), NOSPLIT, $0-24
	MOVD tab+0(FP), R0
	MOVD dst+8(FP), R1
	MOVD blocks+16(FP), R3
	VLD1 (R0), [V0.B16, V1.B16]
	MOVD $15, R4
	VDUP R4, V2.B16

mulloop:
	VLD1   (R1), [V3.B16]
	VAND   V2.B16, V3.B16, V5.B16
	VUSHR  $4, V3.B16, V6.B16
	VTBL   V5.B16, [V0.B16], V5.B16
	VTBL   V6.B16, [V1.B16], V6.B16
	VEOR   V5.B16, V6.B16, V5.B16
	VST1.P [V5.B16], 16(R1)
	SUBS   $1, R3, R3
	BNE    mulloop
	RET
