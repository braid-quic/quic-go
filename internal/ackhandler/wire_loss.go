package ackhandler

import (
	"math"
	"slices"

	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/wire"
)

const (
	wireLossWindowSize       = 64
	wireLossMinActiveSamples = 12
)

type wireLossWindow struct {
	resolved         int
	sealed           bool
	lost             []protocol.PacketNumber
	minLost, maxLost protocol.PacketNumber
}

// Keep the packet numbers behind recent loss samples. FEC can deliver the
// contents of a reordered packet before its ordinary ACK reaches the sender.
// Only estimates with a retained sample can contribute to the reported rate.
type wireLossEstimator struct {
	windows [16]wireLossWindow
	current int
}

func (e *wireLossEstimator) record(pn protocol.PacketNumber, lost bool) {
	w := &e.windows[e.current]
	if w.sealed {
		e.current = (e.current + 1) % len(e.windows)
		w = &e.windows[e.current]
		w.resolved = 0
		w.sealed = false
		w.lost = w.lost[:0]
	}
	w.resolved++
	if lost {
		if len(w.lost) == 0 {
			w.minLost, w.maxLost = pn, pn
		} else {
			w.minLost = min(w.minLost, pn)
			w.maxLost = max(w.maxLost, pn)
		}
		w.lost = append(w.lost, pn)
	}
}

// flush seals the current window once it has accumulated at least wireLossWindowSize
// samples. Calling flush at ACK/recovery batch boundaries keeps acked and newly-lost
// packets from the same ACK together instead of splitting a loss sweep into artificial
// 0% and 100% windows.
func (e *wireLossEstimator) flush() {
	w := &e.windows[e.current]
	if w.resolved >= wireLossWindowSize && !w.sealed {
		slices.Sort(w.lost)
		w.sealed = true
	}
}

// An ACK changes an existing loss sample to delivered without recording a
// second observation or notifying frame handlers a second time.
func (e *wireLossEstimator) acknowledge(ack *wire.AckFrame) {
	low, high := ack.LowestAcked(), ack.LargestAcked()
	for i := range e.windows {
		w := &e.windows[i]
		if len(w.lost) == 0 || w.maxLost < low || w.minLost > high {
			continue
		}
		if len(ack.AckRanges) == 1 && low <= w.minLost && high >= w.maxLost {
			w.lost = w.lost[:0]
			continue
		}
		w.lost = slices.DeleteFunc(w.lost, ack.AcksPacket)
	}
}

// rateAndEffSamples returns the unbiased physical wire-loss EWMA p_hat and the exact
// variance-equivalent effective sample size N_eff = 1 / sum(w_i^2 / n_i) behind it,
// so adaptive FEC can add a closed-form statistical estimation margin z_est * sqrt(p(1-p)/N_eff)
// without biasing BBRv3's unbiased delivery-rate compensation.
func (e *wireLossEstimator) rateAndEffSamples() (float64, float64) {
	const alpha = 0.35
	var rate float64
	var varFactor float64
	fullWindows := 0
	for i := 1; i <= len(e.windows); i++ {
		w := &e.windows[(e.current+i)%len(e.windows)]
		if !w.sealed || w.resolved == 0 {
			continue
		}
		sample := float64(len(w.lost)) / float64(w.resolved)
		invN := 1.0 / float64(w.resolved)
		if fullWindows == 0 {
			rate = sample
			varFactor = invN
		} else {
			rate += alpha * (sample - rate)
			varFactor = (1.0-alpha)*(1.0-alpha)*varFactor + alpha*alpha*invN
		}
		fullWindows++
	}
	if fullWindows > 0 {
		// Blend the active unsealed window proportionally once it has enough samples
		// so low-rate interactive streams react promptly without waiting a full 64 packets,
		// and with zero discontinuity when the window seals at wireLossWindowSize.
		cur := &e.windows[e.current]
		if !cur.sealed && cur.resolved >= wireLossMinActiveSamples {
			curSample := float64(len(cur.lost)) / float64(cur.resolved)
			a := alpha * min(1.0, float64(cur.resolved)/float64(wireLossWindowSize))
			rate += a * (curSample - rate)
			varFactor = (1.0-a)*(1.0-a)*varFactor + a*a/float64(cur.resolved)
		}
		if varFactor <= 0 {
			return rate, float64(wireLossWindowSize)
		}
		return rate, 1.0 / varFactor
	}
	w := &e.windows[e.current]
	if w.resolved < wireLossMinActiveSamples {
		return -1, 0
	}
	return float64(len(w.lost)) / float64(w.resolved), float64(w.resolved)
}

func (e *wireLossEstimator) rate() float64 {
	r, _ := e.rateAndEffSamples()
	return r
}

// burstExcess estimates excess loss variability beyond stationary i.i.d. Bernoulli (BEC)
// by combining two zero-allocation overdispersion statistics across sealed windows:
//  1. Macro window-to-window excess standard deviation:
//     std_macro = sqrt(max(0, s^2 - 1.15 * p*(1-p)/n_bar))
//  2. Micro lag-1 adjacent-loss overdispersion:
//     p_adj = #{pn : pn-1 also lost} / totalLost
//     micro = 0.50 * p * max(0, p_adj - p - 0.03)
//
// Both terms vanish on stationary i.i.d. BEC and lossless channels while rising cleanly
// on Gilbert-Elliott / Markov fades and periodic consecutive-drop bursts.
func (e *wireLossEstimator) burstExcess() float64 {
	var (
		rates     [16]float64
		count     int
		sumRate   float64
		sumN      float64
		totalLost int
		adjLost   int
	)
	for i := range e.windows {
		w := &e.windows[i]
		if !w.sealed || w.resolved == 0 {
			continue
		}
		r := float64(len(w.lost)) / float64(w.resolved)
		rates[count] = r
		count++
		sumRate += r
		sumN += float64(w.resolved)
		totalLost += len(w.lost)
		for j := 1; j < len(w.lost); j++ {
			if w.lost[j] == w.lost[j-1]+1 {
				adjLost++
			}
		}
	}
	if count < 3 {
		return 0
	}
	meanP := sumRate / float64(count)
	if meanP <= 0.005 || meanP >= 0.995 {
		return 0
	}
	meanN := sumN / float64(count)
	var sumSq float64
	for i := range count {
		d := rates[i] - meanP
		sumSq += d * d
	}
	sampleVar := sumSq / float64(count-1)
	becVar := meanP * (1.0 - meanP) / meanN
	var stdMacro float64
	if excessVar := sampleVar - 1.15*becVar; excessVar > 0 {
		stdMacro = math.Sqrt(excessVar)
	}
	var micro float64
	if totalLost >= 8 {
		pAdj := float64(adjLost) / float64(totalLost)
		if diff := pAdj - meanP - 0.03; diff > 0 {
			micro = 0.50 * meanP * diff
		}
	}
	return stdMacro + micro
}
