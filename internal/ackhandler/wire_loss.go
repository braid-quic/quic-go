package ackhandler

import (
	"slices"

	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/internal/wire"
)

const wireLossWindowSize = 64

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
	if e.windows[e.current].resolved >= wireLossWindowSize {
		e.windows[e.current].sealed = true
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

func (e *wireLossEstimator) rate() float64 {
	var rate float64
	fullWindows := 0
	for i := 1; i <= len(e.windows); i++ {
		w := &e.windows[(e.current+i)%len(e.windows)]
		if !w.sealed || w.resolved == 0 {
			continue
		}
		sample := float64(len(w.lost)) / float64(w.resolved)
		if fullWindows == 0 {
			rate = sample
		} else {
			rate += 0.35 * (sample - rate)
		}
		fullWindows++
	}
	if fullWindows > 0 {
		return rate
	}
	w := &e.windows[e.current]
	if w.resolved < 24 {
		return -1
	}
	return float64(len(w.lost)) / float64(w.resolved)
}
