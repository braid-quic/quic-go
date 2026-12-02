package ackhandler

import (
	"testing"

	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/internal/wire"
	"github.com/stretchr/testify/require"
)

func TestWireLossEstimatorRateAndEffSamples(t *testing.T) {
	var wl wireLossEstimator
	r, n := wl.rateAndEffSamples()
	require.Equal(t, -1.0, r)
	require.Zero(t, n)

	// Cold start: activates at wireLossMinActiveSamples (12) without waiting for 64.
	for i := range wireLossMinActiveSamples {
		wl.record(protocol.PacketNumber(i+1), i%4 == 0) // 3/12 = 25%
	}
	r, n = wl.rateAndEffSamples()
	require.InDelta(t, 0.25, r, 1e-9)
	require.InDelta(t, float64(wireLossMinActiveSamples), n, 1e-9)

	// Fill 4 full windows at 20% loss.
	var pn protocol.PacketNumber = 100
	for range 4 {
		for j := range wireLossWindowSize {
			pn++
			wl.record(pn, j%5 == 0)
		}
		wl.flush()
	}
	r, n = wl.rateAndEffSamples()
	require.InDelta(t, 0.20, r, 0.02)
	require.Greater(t, n, float64(wireLossWindowSize))

	// Reordered ACK clears an earlier loss sample without inflating resolved count.
	var wl2 wireLossEstimator
	for i := 1; i <= wireLossMinActiveSamples; i++ {
		wl2.record(protocol.PacketNumber(i), i == 3 || i == 7)
	}
	r, _ = wl2.rateAndEffSamples()
	require.InDelta(t, 2.0/float64(wireLossMinActiveSamples), r, 1e-9)

	wl2.acknowledge(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 3, Largest: 3}}})
	r, _ = wl2.rateAndEffSamples()
	require.InDelta(t, 1.0/float64(wireLossMinActiveSamples), r, 1e-9)

	// Partial active window blends smoothly into sealed EWMA once >= 12 samples.
	for j := range 24 {
		pn++
		wl.record(pn, j < 12) // 50% in active window
	}
	rAfter, _ := wl.rateAndEffSamples()
	require.Greater(t, rAfter, 0.22, "active unsealed window should blend promptly into reported rate")
}
