package wire

import (
	"encoding/binary"
	"errors"
	"io"
	"math"

	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/quicvarint"
)

var errFECSeqOverflow = errors.New("FEC sequence number exceeds 32-bit range")

// FECSourceFrame tags a 1-RTT encrypted QUIC packet's remaining frames with a
// 32-bit FEC source sequence number. Placed strictly inside the AEAD ciphertext.
type FECSourceFrame struct {
	FECSeq uint32
}

func parseFECSourceFrame(b []byte, _ protocol.Version) (*FECSourceFrame, int, error) {
	val, n, err := quicvarint.Parse(b)
	if err != nil {
		return nil, 0, replaceUnexpectedEOF(err)
	}
	if val > math.MaxUint32 {
		return nil, 0, errFECSeqOverflow
	}
	return &FECSourceFrame{FECSeq: uint32(val)}, n, nil
}

func (f *FECSourceFrame) Append(b []byte, _ protocol.Version) ([]byte, error) {
	b = quicvarint.Append(b, uint64(FrameTypeFECSource))
	b = quicvarint.Append(b, uint64(f.FECSeq))
	return b, nil
}

func (f *FECSourceFrame) Length(_ protocol.Version) protocol.ByteCount {
	return protocol.ByteCount(quicvarint.Len(uint64(FrameTypeFECSource)) + quicvarint.Len(uint64(f.FECSeq)))
}

// FECRepairFrame carries a Braid-QUIC repair symbol (8-byte compact metadata
// + dynamic-length payload) strictly inside a QUIC 1-RTT AEAD-encrypted packet.
type FECRepairFrame struct {
	WinR     uint32
	WinLen   uint8
	FlagsDeg uint8 // bit 7: isXOR, bits 0..6: degree
	Seed16   uint16
	Data     []byte // dynamic length = max(2 + len(src_i)) over referenced packets
}

func parseFECRepairFrame(b []byte, _ protocol.Version) (*FECRepairFrame, int, error) {
	if len(b) < 8 {
		return nil, 0, io.EOF
	}
	f := &FECRepairFrame{
		WinR:     binary.BigEndian.Uint32(b[0:4]),
		WinLen:   b[4],
		FlagsDeg: b[5],
		Seed16:   binary.BigEndian.Uint16(b[6:8]),
	}
	consumed := 8
	dataLen, n, err := quicvarint.Parse(b[consumed:])
	if err != nil {
		return nil, 0, replaceUnexpectedEOF(err)
	}
	consumed += n
	if uint64(len(b)-consumed) < dataLen {
		return nil, 0, io.EOF
	}
	// Data aliases the packet buffer. The receive path hands it to the FEC decoder while
	// the packet is still being processed, and the decoder works on its own copy.
	f.Data = b[consumed : consumed+int(dataLen) : consumed+int(dataLen)]
	consumed += int(dataLen)
	return f, consumed, nil
}

func (f *FECRepairFrame) Append(b []byte, _ protocol.Version) ([]byte, error) {
	b = quicvarint.Append(b, uint64(FrameTypeFECRepair))
	b = binary.BigEndian.AppendUint32(b, f.WinR)
	b = append(b, f.WinLen, f.FlagsDeg)
	b = binary.BigEndian.AppendUint16(b, f.Seed16)
	b = quicvarint.Append(b, uint64(len(f.Data)))
	b = append(b, f.Data...)
	return b, nil
}

func (f *FECRepairFrame) Length(_ protocol.Version) protocol.ByteCount {
	return protocol.ByteCount(
		quicvarint.Len(uint64(FrameTypeFECRepair)) +
			8 +
			quicvarint.Len(uint64(len(f.Data))) +
			len(f.Data),
	)
}

// FECRecoveredFrame notifies the sender (inside 1-RTT AEAD ciphertext) which lost
// FEC source sequence numbers were recovered by the receiver's FEC decoder, so the
// sender's loss recovery & congestion controller suppress spurious QUIC retransmissions
// and false congestion events.
type FECRecoveredFrame struct {
	Seqs []uint32
}

func parseFECRecoveredFrame(b []byte, _ protocol.Version) (*FECRecoveredFrame, int, error) {
	count, consumed, err := quicvarint.Parse(b)
	if err != nil {
		return nil, 0, replaceUnexpectedEOF(err)
	}
	if count > 128 {
		return nil, 0, io.ErrUnexpectedEOF
	}
	seqs := make([]uint32, 0, count)
	for i := uint64(0); i < count; i++ {
		v, n, err := quicvarint.Parse(b[consumed:])
		if err != nil {
			return nil, 0, replaceUnexpectedEOF(err)
		}
		if v > math.MaxUint32 {
			return nil, 0, errFECSeqOverflow
		}
		consumed += n
		seqs = append(seqs, uint32(v))
	}
	return &FECRecoveredFrame{Seqs: seqs}, consumed, nil
}

func (f *FECRecoveredFrame) Append(b []byte, _ protocol.Version) ([]byte, error) {
	b = quicvarint.Append(b, uint64(FrameTypeFECRecovered))
	b = quicvarint.Append(b, uint64(len(f.Seqs)))
	for _, s := range f.Seqs {
		b = quicvarint.Append(b, uint64(s))
	}
	return b, nil
}

func (f *FECRecoveredFrame) Length(_ protocol.Version) protocol.ByteCount {
	l := quicvarint.Len(uint64(FrameTypeFECRecovered)) + quicvarint.Len(uint64(len(f.Seqs)))
	for _, s := range f.Seqs {
		l += quicvarint.Len(uint64(s))
	}
	return protocol.ByteCount(l)
}
