package ackhandler

import (
	"math/rand/v2"
	"testing"

	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/wire"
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

func TestWireLossBurstExcessSeparatesBECFromBurstyChannels(t *testing.T) {
	// 1. Lossless channel: burstExcess must be strictly 0.
	var wlZero wireLossEstimator
	for pn := protocol.PacketNumber(1); pn <= 512; pn++ {
		wlZero.record(pn, false)
		if pn%64 == 0 {
			wlZero.flush()
		}
	}
	require.Equal(t, 0.0, wlZero.burstExcess())

	// 2. Stationary i.i.d. BEC 10%: average burstExcess across 20 trials must stay near 0 (< 0.012).
	rng := rand.New(rand.NewPCG(42, 99))
	var becSum float64
	const becTrials = 20
	for range becTrials {
		var wlBEC wireLossEstimator
		for pn := protocol.PacketNumber(1); pn <= 1024; pn++ {
			wlBEC.record(pn, rng.Float64() < 0.10)
			if pn%64 == 0 {
				wlBEC.flush()
			}
		}
		becSum += wlBEC.burstExcess()
	}
	becExcess := becSum / becTrials
	require.Less(t, becExcess, 0.012, "stationary i.i.d. BEC should have negligible expected excess burst variance")

	// 3. Gilbert-Elliott Heavy bursty channel (1% Good / 50% Bad, p_gb=0.05, p_bg=0.30 -> ~7.8% avg):
	// burstExcess must be substantially larger than BEC so FEC adds burst headroom.
	rngGE := rand.New(rand.NewPCG(7, 13))
	var wlGE wireLossEstimator
	inBad := false
	for pn := protocol.PacketNumber(1); pn <= 1024; pn++ {
		if inBad {
			if rngGE.Float64() < 0.30 {
				inBad = false
			}
		} else {
			if rngGE.Float64() < 0.05 {
				inBad = true
			}
		}
		p := 0.01
		if inBad {
			p = 0.50
		}
		wlGE.record(pn, rngGE.Float64() < p)
		if pn%64 == 0 {
			wlGE.flush()
		}
	}
	geExcess := wlGE.burstExcess()
	require.Greater(t, geExcess, 0.03, "Gilbert-Elliott bursty loss must produce clear excess burst signal")
	require.Greater(t, geExcess, becExcess*3, "GE burstExcess must clearly exceed stationary BEC")

	// 4. Periodic consecutive burst (6 lost out of every 120 = 5% avg):
	// micro lag-1 adjacent-loss overdispersion must detect it even when macro windows look regular.
	var wlPer wireLossEstimator
	for pn := protocol.PacketNumber(1); pn <= 1024; pn++ {
		wlPer.record(pn, pn%120 < 6)
		if pn%64 == 0 {
			wlPer.flush()
		}
	}
	require.Greater(t, wlPer.burstExcess(), 0.02, "periodic consecutive-packet bursts must produce positive burstExcess")
}
