package wire

import (
	"testing"

	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/qerr"
	"github.com/sagernet/quic-go/quicvarint"

	"github.com/stretchr/testify/require"
)

func fecTestFrames() []Frame {
	return []Frame{
		&FECSourceFrame{FECSeq: 0},
		&FECSourceFrame{FECSeq: 1<<32 - 1},
		&FECRepairFrame{WinR: 0xdeadbeef, WinLen: 77, FlagsDeg: 0x80 | 12, Seed16: 0xcafe, Data: []byte("repair payload")},
		&FECRepairFrame{WinR: 1, WinLen: 1, FlagsDeg: 1, Data: []byte{}},
		&FECRecoveredFrame{Seqs: []uint32{}},
		&FECRecoveredFrame{Seqs: []uint32{0, 63, 16383, 1 << 30, 1<<32 - 1}},
	}
}

func TestFECFramesRoundTrip(t *testing.T) {
	parser := NewFrameParser(false, false, false)
	parser.SetSupportsFEC(true)
	for _, f := range fecTestFrames() {
		b, err := f.Append(nil, protocol.Version1)
		require.NoError(t, err)
		require.Equal(t, int(f.Length(protocol.Version1)), len(b), "Length must match the serialized size of %#v", f)

		typ, l, err := parser.ParseType(b, protocol.Encryption1RTT)
		require.NoError(t, err)
		parsed, n, err := parser.ParseLessCommonFrame(typ, b[l:], protocol.Version1)
		require.NoError(t, err)
		require.Equal(t, len(b), l+n)
		require.Equal(t, f, parsed)

		// Every truncation must be reported as an error, never read out of bounds.
		for cut := l; cut < len(b); cut++ {
			_, _, err := parser.ParseLessCommonFrame(typ, b[l:cut], protocol.Version1)
			var terr *qerr.TransportError
			require.ErrorAs(t, err, &terr, "frame %#v truncated to %d bytes", f, cut)
			require.Equal(t, qerr.FrameEncodingError, terr.ErrorCode)
		}
	}
}

func TestFECRecoveredFrameRejectsOversizedCount(t *testing.T) {
	b := quicvarint.Append(nil, 129)
	for range 129 {
		b = quicvarint.Append(b, 1)
	}
	_, _, err := parseFECRecoveredFrame(b, protocol.Version1)
	require.Error(t, err)
}

func TestFECFramesRequireNegotiation(t *testing.T) {
	parser := NewFrameParser(false, false, false)
	for _, f := range fecTestFrames() {
		b, err := f.Append(nil, protocol.Version1)
		require.NoError(t, err)
		_, _, err = parser.ParseType(b, protocol.Encryption1RTT)
		var terr *qerr.TransportError
		require.ErrorAs(t, err, &terr)
		require.Equal(t, qerr.FrameEncodingError, terr.ErrorCode)
	}
}

// The extension is defined for 1-RTT packets only. The frame parser must enforce that
// itself, instead of leaving it to the connection to ignore the frames.
func TestFECFramesOnlyAllowedIn1RTT(t *testing.T) {
	parser := NewFrameParser(false, false, false)
	parser.SetSupportsFEC(true)
	for _, f := range fecTestFrames() {
		b, err := f.Append(nil, protocol.Version1)
		require.NoError(t, err)
		for _, encLevel := range []protocol.EncryptionLevel{
			protocol.EncryptionInitial,
			protocol.EncryptionHandshake,
			protocol.Encryption0RTT,
		} {
			_, _, err := parser.ParseType(b, encLevel)
			var terr *qerr.TransportError
			require.ErrorAs(t, err, &terr, "%T at %s", f, encLevel)
			require.Equal(t, qerr.FrameEncodingError, terr.ErrorCode)
		}
		_, _, err = parser.ParseType(b, protocol.Encryption1RTT)
		require.NoError(t, err)
	}
}

func TestFECFramesRejectOver32BitSeq(t *testing.T) {
	parser := NewFrameParser(false, false, false)
	parser.SetSupportsFEC(true)

	over := uint64(1) << 32
	srcPayload := quicvarint.Append(nil, over)
	_, _, err := parser.ParseLessCommonFrame(FrameTypeFECSource, srcPayload, protocol.Version1)
	var terr *qerr.TransportError
	require.ErrorAs(t, err, &terr)
	require.Equal(t, qerr.FrameEncodingError, terr.ErrorCode)

	recPayload := quicvarint.Append(nil, 1)
	recPayload = quicvarint.Append(recPayload, over)
	_, _, err = parser.ParseLessCommonFrame(FrameTypeFECRecovered, recPayload, protocol.Version1)
	require.ErrorAs(t, err, &terr)
	require.Equal(t, qerr.FrameEncodingError, terr.ErrorCode)
}
