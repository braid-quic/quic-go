package fec

import (
	mrand "math/rand"
	"testing"
)

const benchPacketLen = 1200

func benchPayload(n int) []byte {
	b := make([]byte, n)
	rng := mrand.New(mrand.NewSource(99))
	rng.Read(b)
	return b
}

func BenchmarkXorRegion(b *testing.B) {
	dst, src := benchPayload(benchPacketLen), benchPayload(benchPacketLen)
	b.SetBytes(benchPacketLen)
	for b.Loop() {
		xorRegion(dst, src)
	}
}

func BenchmarkGFMacRegion(b *testing.B) {
	dst, src := benchPayload(benchPacketLen), benchPayload(benchPacketLen)
	b.SetBytes(benchPacketLen)
	for b.Loop() {
		gfMacRegion(dst, src, 0x53)
	}
}

func BenchmarkGFMulRegion(b *testing.B) {
	dst := benchPayload(benchPacketLen)
	b.SetBytes(benchPacketLen)
	for b.Loop() {
		gfMulRegion(dst, 0x53)
	}
}

// BenchmarkEncoder measures the cost per source packet on the send path, including the
// repair symbols it triggers. Throughput is reported in source bytes.
func BenchmarkEncoder(b *testing.B) {
	for _, tc := range []struct {
		name string
		c    float64
	}{
		{"c=0.03", 0.03},
		{"c=0.25", 0.25},
		{"c=0.90", 0.90},
	} {
		b.Run(tc.name, func(b *testing.B) {
			enc := NewEncoder(DefaultConfig(tc.c))
			payload := benchPayload(benchPacketLen)
			b.SetBytes(benchPacketLen)
			b.ReportAllocs()
			for b.Loop() {
				seq := enc.ReserveSeq()
				_ = enc.AddSourcePacket(seq, payload, 0)
			}
		})
	}
}

type benchEvent struct {
	isRepair bool
	seq      uint32
	repair   RepairSymbol
}

// benchStream pre-generates what a receiver sees for numSrc source packets at the given
// redundancy and loss rate, so the decoder benchmark measures decoding alone.
func benchStream(numSrc int, c, loss float64) (events []benchEvent, payload []byte) {
	enc := NewEncoder(DefaultConfig(c))
	payload = benchPayload(benchPacketLen)
	rng := mrand.New(mrand.NewSource(7))
	for i := 0; i < numSrc; i++ {
		seq := enc.ReserveSeq()
		reps := enc.AddSourcePacket(seq, payload, 0)
		if rng.Float64() >= loss {
			events = append(events, benchEvent{seq: seq})
		}
		for _, r := range reps {
			if rng.Float64() >= loss {
				events = append(events, benchEvent{isRepair: true, repair: r})
			}
		}
	}
	return events, payload
}

// BenchmarkDecoder measures the cost per received frame (source or repair) on the
// receive path. Throughput is reported in received payload bytes.
func BenchmarkDecoder(b *testing.B) {
	for _, tc := range []struct {
		name    string
		c, loss float64
	}{
		{"loss=0%/c=0.03", 0.03, 0},
		{"loss=10%/c=0.25", 0.25, 0.10},
		{"loss=40%/c=0.90", 0.90, 0.40},
	} {
		b.Run(tc.name, func(b *testing.B) {
			events, payload := benchStream(20_000, tc.c, tc.loss)
			dec := NewDecoder(4)
			b.SetBytes(benchPacketLen)
			b.ReportAllocs()
			i := 0
			for b.Loop() {
				if i == len(events) {
					// Sequence numbers start over, so the decoder has to as well.
					i = 0
					dec = NewDecoder(4)
				}
				if ev := &events[i]; ev.isRepair {
					_ = dec.OnRepairSymbol(ev.repair)
				} else {
					_, _ = dec.OnSourcePacket(ev.seq, payload)
				}
				i++
			}
		})
	}
}
