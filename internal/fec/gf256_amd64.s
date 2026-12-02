//go:build amd64 && !purego

#include "textflag.h"

// func gfMacBlocksAVX2(tab *[32]byte, dst, src *byte, blocks int)
// dst[i] ^= tab.lo[src[i] & 15] ^ tab.hi[src[i] >> 4] for blocks*32 bytes.
TEXT ·gfMacBlocksAVX2(SB), NOSPLIT, $0-32
	MOVQ tab+0(FP), AX
	MOVQ dst+8(FP), DI
	MOVQ src+16(FP), SI
	MOVQ blocks+24(FP), CX
	VBROADCASTI128 (AX), Y0
	VBROADCASTI128 16(AX), Y1
	MOVL $15, DX
	MOVQ DX, X2
	VPBROADCASTB X2, Y2

macloop:
	VMOVDQU (SI), Y3
	VPSRLQ  $4, Y3, Y4
	VPAND   Y2, Y3, Y3
	VPAND   Y2, Y4, Y4
	VPSHUFB Y3, Y0, Y3
	VPSHUFB Y4, Y1, Y4
	VPXOR   Y3, Y4, Y3
	VPXOR   (DI), Y3, Y3
	VMOVDQU Y3, (DI)
	ADDQ    $32, SI
	ADDQ    $32, DI
	DECQ    CX
	JNZ     macloop
	VZEROUPPER
	RET

// func gfMulBlocksAVX2(tab *[32]byte, dst *byte, blocks int)
// dst[i] = tab.lo[dst[i] & 15] ^ tab.hi[dst[i] >> 4] for blocks*32 bytes.
TEXT ·gfMulBlocksAVX2(SB), NOSPLIT, $0-24
	MOVQ tab+0(FP), AX
	MOVQ dst+8(FP), DI
	MOVQ blocks+16(FP), CX
	VBROADCASTI128 (AX), Y0
	VBROADCASTI128 16(AX), Y1
	MOVL $15, DX
	MOVQ DX, X2
	VPBROADCASTB X2, Y2

mulloop:
	VMOVDQU (DI), Y3
	VPSRLQ  $4, Y3, Y4
	VPAND   Y2, Y3, Y3
	VPAND   Y2, Y4, Y4
	VPSHUFB Y3, Y0, Y3
	VPSHUFB Y4, Y1, Y4
	VPXOR   Y3, Y4, Y3
	VMOVDQU Y3, (DI)
	ADDQ    $32, DI
	DECQ    CX
	JNZ     mulloop
	VZEROUPPER
	RET
