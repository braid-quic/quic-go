package quic

import (
	"context"
	"crypto/tls"
	"fmt"
	"testing"
	"time"

	"github.com/apernet/quic-go/internal/fec"
	"github.com/apernet/quic-go/internal/monotime"
	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// A repair frame that fits into a packet on its own must not be discarded just because
// a recovery notice took some of this packet's space. It has to go out in the next
// packet, and FECRepairsSent must only count frames that were actually written.
func TestPackFECRepairCrowdedOutByRecoveryNoticeIsKept(t *testing.T) {
	const v = protocol.Version1
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveServer)
	fc := newFECController(0.2, nil)
	fc.Activate(nil)
	defer fc.Close()
	tp.packer.fec = fc

	repair := &wire.FECRepairFrame{WinR: 7, WinLen: 4, FlagsDeg: 4, Seed16: 1, Data: make([]byte, 200)}
	fc.queue.PushBack(repair)
	fc.enqueueRecoveredSeqs([]fec.RecoveredPacket{{Seq: 3}})

	sealer := newMockShortHeaderSealer(mockCtrl)
	hdrLen := wire.ShortHeaderLen(protocol.ParseConnectionID([]byte{1, 2, 3, 4}), protocol.PacketNumberLen2)
	// Room for the repair frame plus 3 bytes: not enough for the recovery notice as well.
	maxPacketSize := hdrLen + repair.Length(v) + 3 + protocol.ByteCount(sealer.Overhead())

	expectPacket := func(pn protocol.PacketNumber) {
		tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), false)
		tp.pnManager.EXPECT().PeekPacketNumber(protocol.PacketNumberSpaceAppData).Return(pn, protocol.PacketNumberLen2)
		tp.pnManager.EXPECT().PopPacketNumber(protocol.PacketNumberSpaceAppData).Return(pn)
		tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil)
		tp.framer.EXPECT().HasData()
	}

	expectPacket(0x42)
	p, err := tp.packer.AppendPacket(getPacketBuffer(), maxPacketSize, monotime.Now(), v)
	require.NoError(t, err)
	require.Len(t, p.Frames, 1)
	require.Equal(t, &wire.FECRecoveredFrame{Seqs: []uint32{3}}, p.Frames[0].Frame)
	require.Zero(t, fc.repairsSent.Load(), "a repair frame that was not written must not count as sent")
	require.Same(t, repair, fc.PeekRepair(), "the repair frame must stay queued")

	expectPacket(0x43)
	p, err = tp.packer.AppendPacket(getPacketBuffer(), maxPacketSize, monotime.Now(), v)
	require.NoError(t, err)
	require.Len(t, p.Frames, 1)
	require.Same(t, repair, p.Frames[0].Frame)
	require.EqualValues(t, 1, fc.repairsSent.Load())
	require.Nil(t, fc.PeekRepair())
}

// A repair frame larger than any packet can carry is dropped, without counting as sent.
func TestPackFECRepairLargerThanPacketIsDropped(t *testing.T) {
	const v = protocol.Version1
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveServer)
	fc := newFECController(0.2, nil)
	fc.Activate(nil)
	defer fc.Close()
	tp.packer.fec = fc

	fc.queue.PushBack(&wire.FECRepairFrame{WinLen: 1, FlagsDeg: 1, Data: make([]byte, 600)})
	sealer := newMockShortHeaderSealer(mockCtrl)
	tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), false)
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.PacketNumberSpaceAppData).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen2)
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil)
	tp.framer.EXPECT().HasData()
	_, err := tp.packer.AppendPacket(getPacketBuffer(), 500, monotime.Now(), v)
	require.ErrorIs(t, err, errNothingToPack)
	require.Nil(t, fc.PeekRepair())
	require.Zero(t, fc.repairsSent.Load())
}

// SendDatagram and the packer must agree on how large a datagram can be. With FEC
// negotiated the packer keeps fecPayloadHeadroom free in every source packet, so the
// largest datagram SendDatagram accepts has to shrink by the same amount. Otherwise the
// call succeeds and the datagram is silently dropped at packing time.
func TestFECDatagramSizeLimitMatchesPacker(t *testing.T) {
	for _, idLen := range []int{protocol.DefaultConnectionIDLength, protocol.MaxConnIDLen} {
		t.Run(fmt.Sprintf("CID%d", idLen), func(t *testing.T) {
			testFECDatagramSizeLimit(t, idLen)
		})
	}
}

func TestFECDatagramBudgetWithFourBytePacketNumber(t *testing.T) {
	const mtu = 1200
	tp := newTestPacketPacker(t, gomock.NewController(t), protocol.PerspectiveClient)
	fc := newFECController(0.2, nil)
	fc.Activate(nil)
	defer fc.Close()
	tp.packer.fec = fc
	c := &Conn{
		version:       protocol.Version1,
		config:        &Config{EnableDatagrams: true},
		fec:           fc,
		datagramQueue: tp.datagramQueue,
		peerParams:    &wire.TransportParameters{EnableFEC: true, MaxDatagramFrameSize: wire.MaxDatagramSize},
	}
	c.maxPayloadSizeEstimate.Store(uint32(estimateMaxPayloadSize(mtu)))
	var limit *DatagramTooLargeError
	require.ErrorAs(t, c.SendDatagram(make([]byte, mtu)), &limit)
	require.NoError(t, c.SendDatagram(make([]byte, limit.MaxDatagramPayloadSize)))
	cid := protocol.ParseConnectionID(make([]byte, protocol.MaxConnIDLen))
	budget := mtu - wire.ShortHeaderLen(cid, protocol.PacketNumberLen4) - 16
	tp.framer.EXPECT().HasData().Return(false).Times(3)
	tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), true).Times(2)
	for _, format := range []appDataPacketFormat{longHeader0RTT, coalesced1RTT} {
		pl := tp.packer.composeNextPacket(budget-128, false, format, monotime.Now(), c.version)
		require.Zero(t, pl.numDatagramFrames)
		require.NotNil(t, tp.datagramQueue.Peek())
	}
	pl := tp.packer.composeNextPacket(budget, false, standalone1RTT, monotime.Now(), c.version)
	require.Equal(t, 1, pl.numDatagramFrames)
	require.NotNil(t, pl.fecSource)
}

func testFECDatagramSizeLimit(t *testing.T, idLen int) {
	t.Helper()
	maxSizes := make(map[bool]int64)
	for _, enableFEC := range []bool{false, true} {
		srvConn := newLossyPacketConn(t, 0, 0, 1, false)
		defer srvConn.Close()
		cliConn := newLossyPacketConn(t, 0, 0, 2, false)
		defer cliConn.Close()
		srvTr := &Transport{Conn: srvConn, ConnectionIDLength: idLen}
		defer srvTr.Close()
		cliTr := &Transport{Conn: cliConn, ConnectionIDLength: idLen}
		defer cliTr.Close()

		cfg := &Config{
			EnableDatagrams:         true,
			EnableFEC:               enableFEC,
			FECRedundancy:           0.2,
			InitialPacketSize:       1200,
			DisablePathMTUDiscovery: true,
		}
		ln, err := srvTr.Listen(generateTestTLSConfig(t), cfg)
		require.NoError(t, err)
		defer ln.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		received := make(chan int, 16)
		go func() {
			conn, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			for {
				msg, err := conn.ReceiveDatagram(ctx)
				if err != nil {
					return
				}
				received <- len(msg)
			}
		}()

		conn, err := cliTr.Dial(ctx, srvConn.LocalAddr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}, cfg)
		require.NoError(t, err)
		defer conn.CloseWithError(0, "")
		require.Equal(t, enableFEC, conn.ConnectionState().SupportsFEC.Remote)

		var tooLarge *DatagramTooLargeError
		require.ErrorAs(t, conn.SendDatagram(make([]byte, 5000)), &tooLarge)
		maxSize := tooLarge.MaxDatagramPayloadSize
		maxSizes[enableFEC] = maxSize
		require.ErrorAs(t, conn.SendDatagram(make([]byte, maxSize+1)), &tooLarge)

		// Every datagram of the largest accepted size must actually arrive.
		const count = 3
		for range count {
			require.NoError(t, conn.SendDatagram(make([]byte, maxSize)))
		}
		for i := range count {
			select {
			case n := <-received:
				require.EqualValues(t, maxSize, n)
			case <-time.After(3 * time.Second):
				t.Fatalf("FEC=%t: datagram %d of the largest accepted size (%d bytes) never arrived", enableFEC, i, maxSize)
			}
		}
	}
	require.Equal(t, maxSizes[false]-int64(fecPayloadHeadroom), maxSizes[true])
}

// Nested FEC_SOURCE or FEC_REPAIR frames inside an FEC-recovered payload must be
// rejected with PROTOCOL_VIOLATION instead of triggering recursive recovery.
func TestFECRecoveredPayloadRejectsNestedFECFrames(t *testing.T) {
	for _, tc := range []struct {
		name  string
		frame wire.Frame
	}{
		{name: "FEC_SOURCE", frame: &wire.FECSourceFrame{FECSeq: 1}},
		{name: "FEC_REPAIR", frame: &wire.FECRepairFrame{WinR: 1, WinLen: 1, FlagsDeg: 1, Data: []byte{0, 0}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &Conn{
				version:     protocol.Version1,
				frameParser: *wire.NewFrameParser(false, false, false),
				fec:         newFECController(0.2, nil),
			}
			c.frameParser.SetSupportsFEC(true)
			c.fec.Activate(make([]byte, 32))
			defer c.fec.Close()

			payload, err := tc.frame.Append(nil, protocol.Version1)
			require.NoError(t, err)
			_, _, _, err = c.handleFramesWithFECFlag(payload, protocol.ConnectionID{}, protocol.Encryption1RTT, nil, monotime.Now(), true)
			var terr *TransportError
			require.ErrorAs(t, err, &terr)
			require.Equal(t, ProtocolViolation, terr.ErrorCode)
		})
	}
}
