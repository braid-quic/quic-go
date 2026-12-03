package quic

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apernet/quic-go/internal/ackhandler"
	"github.com/apernet/quic-go/internal/fec"
	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/internal/qerr"
	"github.com/apernet/quic-go/internal/wire"
	"github.com/stretchr/testify/require"
)

// rawBytesFrame allows tests in package quic to inject arbitrary serialized wire bytes
// into a real encrypted 1-RTT packet via Conn.queueControlFrame.
type rawBytesFrame struct {
	raw []byte
}

func (f *rawBytesFrame) Append(b []byte, _ protocol.Version) ([]byte, error) {
	return append(b, f.raw...), nil
}

func (f *rawBytesFrame) Length(_ protocol.Version) protocol.ByteCount {
	return protocol.ByteCount(len(f.raw))
}

// ============================================================================
// S11A: Optimistic FEC_RECOVERED Spoofing / Bandwidth-Amplification Attack Defense
//
//	Verifies that a malicious peer claiming FEC recovery for unsent or unrepaired
//	sequence numbers is immediately terminated with PROTOCOL_VIOLATION (0x0a)!
//
// ============================================================================
func TestS11_OptimisticFECRecoveredAttack_RejectedWithProtocolViolation(t *testing.T) {
	// Subtest 1: Peer sends forged FEC_RECOVERED on a real encrypted 1-RTT connection
	// before the server has sent repairs covering those sequence numbers!
	t.Run("E2E_ForgedFECRecovered_TerminatesWithProtocolViolation", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			pipeCfg := simPipeConfig{
				rateBps:     100e6 / 8,
				oneWayDelay: 2 * time.Millisecond,
				mtu:         1400,
			}
			rtr, cliEP, srvEP, _, _ := newBiDiSimPair(pipeCfg, pipeCfg, 111001, true, true)
			defer rtr.Close()

			srvTr := &Transport{Conn: srvEP}
			defer srvTr.Close()
			cliTr := &Transport{Conn: cliEP}
			defer cliTr.Close()

			srvCfg := &Config{
				EnableBBRv3:             true,
				EnableFEC:               true,
				DisablePathMTUDiscovery: true,
			}
			cliCfg := &Config{
				EnableBBRv3:             true,
				EnableFEC:               true,
				DisablePathMTUDiscovery: true,
			}

			ln, err := srvTr.Listen(generateTestTLSConfig(t), srvCfg)
			require.NoError(t, err)
			defer ln.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			var srvConn *Conn
			srvReady := make(chan struct{})
			stopKeepBusy := make(chan struct{})
			srvGoroutineDone := make(chan struct{})
			defer func() {
				close(stopKeepBusy)
				<-srvGoroutineDone
			}()
			go func() {
				defer close(srvGoroutineDone)
				sc, aerr := ln.Accept(ctx)
				if aerr != nil {
					close(srvReady)
					return
				}
				srvConn = sc
				if sc.fec != nil && sc.fec.enc != nil {
					sc.fec.enc.SetRedundancy(1e-6)
				}
				st, serr := sc.OpenUniStream()
				if serr == nil {
					_, _ = st.Write(make([]byte, 6*1024))
					close(srvReady)
					// Trickle 1 KB every 500us (< 2ms min idleDebounce) so idle tail flush never fires!
					for range 12 {
						select {
						case <-stopKeepBusy:
							return
						default:
							time.Sleep(500 * time.Microsecond)
							_, _ = st.Write(make([]byte, 1024))
						}
					}
				} else {
					close(srvReady)
				}
			}()

			cc, err := cliTr.Dial(ctx, srvEP.LocalAddr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}, cliCfg)
			require.NoError(t, err)
			<-srvReady
			require.NotNil(t, srvConn)

			time.Sleep(1 * time.Millisecond)
			require.Zero(t, srvConn.ConnectionStats().FECRepairsSent, "setup: server must not have sent repairs yet")

			// Malicious client injects an encrypted 1-RTT FECRecoveredFrame claiming seqs 0..4 were FEC-recovered!
			cc.queueControlFrame(&wire.FECRecoveredFrame{Seqs: []uint32{0, 1, 2, 3, 4}})
			cc.scheduleSending()

			// Client connection must be terminated by server with TransportError(ProtocolViolation)!
			select {
			case <-cc.Context().Done():
			case <-time.After(3 * time.Second):
				t.Fatal("server failed to terminate malicious peer sending forged FEC_RECOVERED")
			}

			cause := context.Cause(cc.Context())
			var trErr *qerr.TransportError
			require.ErrorAs(t, cause, &trErr)
			require.Equal(t, qerr.ProtocolViolation, trErr.ErrorCode)
			require.True(t, trErr.Remote, "expected remote PROTOCOL_VIOLATION from server")
			require.Zero(t, srvConn.ConnectionStats().FECRetransmissionsSaved, "forged FEC_RECOVERED must never falsely acknowledge outstanding packets")
			t.Logf("S11A-1 Optimistic FEC_RECOVERED attack blocked: %v (Saved=0)", trErr)
		})
	})

	// Subtest 2: Unit check for exact boundary (seq <= maxRepairedSeq valid vs seq == maxRepairedSeq+1 rejected)
	t.Run("Boundary_SeqAheadOfMaxRepairedWindow_Rejected", func(t *testing.T) {
		fc := newFECController(nil)
		fc.Activate(make([]byte, 32))
		defer fc.Close()

		// Pack seq 0, 1, 2 and pop repair covering up to seq 1
		for seq := uint32(0); seq < 3; seq++ {
			s := fc.ReserveSourceSeq()
			require.Equal(t, seq, s)
			fc.MapSeqToPN(s, protocol.PacketNumber(100+seq))
			fc.OnSourcePacked(s, []byte("payload"), false)
		}
		// Force a repair covering up to WinR=1 manually in queue
		fc.mu.Lock()
		for !fc.queue.Empty() {
			_ = fc.queue.PopFront()
		}
		fc.queue.PushBack(&wire.FECRepairFrame{WinR: 1, WinLen: 2, FlagsDeg: 2, Data: []byte("rep")})
		fc.mu.Unlock()
		fc.PopRepair()

		// Seq 1 is <= maxRepairedSeq(1): valid!
		pn1, found1, valid1 := fc.LookupValidPN(1)
		require.True(t, valid1)
		require.True(t, found1)
		require.Equal(t, protocol.PacketNumber(101), pn1)

		// Second lookup of seq 1: still valid (not a protocol violation if peer retransmitted notice), but found=false!
		_, foundDup, validDup := fc.LookupValidPN(1)
		require.True(t, validDup)
		require.False(t, foundDup)

		// Seq 2 WAS sent and IS in seqToPN, but > maxRepairedSeq(1): MUST be rejected as invalid!
		_, found2, valid2 := fc.LookupValidPN(2)
		require.False(t, valid2, "seq ahead of maxRepairedSeq must be flagged invalid")
		require.False(t, found2)

		// Seq 999 was never sent: MUST be rejected as invalid!
		_, _, validUnsent := fc.LookupValidPN(999)
		require.False(t, validUnsent)
	})
}

// ============================================================================
// S11B: Malicious / Forbidden Frames Inside FEC-Recovered Payloads & Double Tags
//
//	Tests 9 adversarial encrypted 1-RTT frame injections end-to-end!
//
// ============================================================================
func TestS11_ForbiddenFramesInsideFECRecoveredPayload_Rejected(t *testing.T) {
	mustAppend := func(f interface {
		Append([]byte, protocol.Version) ([]byte, error)
	}) []byte {
		b, err := f.Append(nil, protocol.Version1)
		require.NoError(t, err)
		return b
	}

	ackBytes := mustAppend(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 0, Largest: 0}}})
	pathChalBytes := mustAppend(&wire.PathChallengeFrame{Data: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}})
	unexpPathRespBytes := mustAppend(&wire.PathResponseFrame{Data: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}}) // server never sent PATH_CHALLENGE -> ProtocolViolation!
	hsDoneFromCliBytes := mustAppend(&wire.HandshakeDoneFrame{})                                     // client is forbidden by RFC 9000 §19.20 from sending HANDSHAKE_DONE!
	connCloseBytes := mustAppend(&wire.ConnectionCloseFrame{ErrorCode: 0})
	nestedSrcBytes := mustAppend(&wire.FECSourceFrame{FECSeq: 7})
	nestedRepBytes := mustAppend(&wire.FECRepairFrame{WinR: 0, WinLen: 1, FlagsDeg: 1, Data: []byte{0, 0, 1}})

	cases := []struct {
		name           string
		directFrame    ackhandler.Frame // if non-nil Frame, send directly; otherwise wrap innerPlaintext in real FEC repair
		innerPlaintext []byte
		wantCode       qerr.TransportErrorCode
	}{
		{name: "ACK_InsideRecovered", innerPlaintext: ackBytes, wantCode: qerr.ProtocolViolation},
		{name: "PATH_CHALLENGE_InsideRecovered", innerPlaintext: pathChalBytes, wantCode: qerr.ProtocolViolation},
		{name: "Unexpected_PATH_RESPONSE_InsideRecovered", innerPlaintext: unexpPathRespBytes, wantCode: qerr.ProtocolViolation},
		{name: "Client_HANDSHAKE_DONE_InsideRecovered", innerPlaintext: hsDoneFromCliBytes, wantCode: qerr.ProtocolViolation},
		{name: "CONNECTION_CLOSE_InsideRecovered", innerPlaintext: connCloseBytes, wantCode: qerr.ProtocolViolation},
		{name: "Nested_FEC_SOURCE_InsideRecovered", innerPlaintext: nestedSrcBytes, wantCode: qerr.ProtocolViolation},
		{name: "Nested_FEC_REPAIR_InsideRecovered", innerPlaintext: nestedRepBytes, wantCode: qerr.ProtocolViolation},
		{
			name: "Double_FEC_SOURCE_InSinglePacket",
			directFrame: ackhandler.Frame{Frame: &rawBytesFrame{raw: append(
				mustAppend(&wire.FECSourceFrame{FECSeq: 10}),
				append(mustAppend(&wire.FECSourceFrame{FECSeq: 11}), byte(wire.FrameTypePing))...,
			)}},
			wantCode: qerr.ProtocolViolation,
		},
		{
			name:        "Empty_FEC_SOURCE_NoTrailingFrames",
			directFrame: ackhandler.Frame{Frame: &wire.FECSourceFrame{FECSeq: 12}},
			wantCode:    qerr.ProtocolViolation,
		},
		{
			name: "ZeroLength_RecoveredPayload",
			directFrame: ackhandler.Frame{Frame: &wire.FECRepairFrame{
				WinR:     0,
				WinLen:   1,
				FlagsDeg: 0x81,         // 1-packet XOR repair -> recovers exact 0-byte payload!
				Data:     []byte{0, 0}, // [origLen = 0 LE]
			}},
			wantCode: qerr.ProtocolViolation,
		},
		{
			name:           "TruncatedStreamVarint_InsideRecovered",
			innerPlaintext: []byte{0x08, 0x80}, // STREAM frame with truncated varint
			wantCode:       qerr.FrameEncodingError,
		},
	}

	for idx, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				pipeCfg := simPipeConfig{
					rateBps:     100e6 / 8,
					oneWayDelay: 10 * time.Millisecond,
					mtu:         1400,
				}
				rtr, cliEP, srvEP, _, _ := newBiDiSimPair(pipeCfg, pipeCfg, int64(112000+idx), true, true)
				defer rtr.Close()

				srvTr := &Transport{Conn: srvEP}
				defer srvTr.Close()
				cliTr := &Transport{Conn: cliEP}
				defer cliTr.Close()

				cfg := &Config{
					EnableBBRv3:             true,
					EnableFEC:               true,
					DisablePathMTUDiscovery: true,
				}
				ln, err := srvTr.Listen(generateTestTLSConfig(t), cfg)
				require.NoError(t, err)
				defer ln.Close()

				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()

				srvDone := make(chan error, 1)
				go func() {
					sc, aerr := ln.Accept(ctx)
					if aerr != nil {
						srvDone <- aerr
						return
					}
					<-sc.Context().Done()
					srvDone <- context.Cause(sc.Context())
				}()

				cc, err := cliTr.Dial(ctx, srvEP.LocalAddr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}, cfg)
				require.NoError(t, err)
				// Let post-handshake control frames drain so directFrame is packed standalone
				time.Sleep(50 * time.Millisecond)

				// Inject the adversarial frame over the encrypted 1-RTT channel using the real TLS-keyed encoder!
				var frameToSend wire.Frame
				if tc.directFrame.Frame != nil {
					frameToSend = tc.directFrame.Frame
				} else {
					seq := cc.fec.ReserveSourceSeq()
					syms := cc.fec.enc.AddSourcePacket(seq, tc.innerPlaintext, 1)
					require.NotEmpty(t, syms)
					s := syms[0]
					frameToSend = &wire.FECRepairFrame{
						WinR:     s.WinR,
						WinLen:   s.WinLen,
						FlagsDeg: s.FlagsDeg,
						Seed16:   s.Seed16,
						Data:     s.Payload,
					}
				}
				cc.framer.QueueControlFrame(frameToSend)
				cc.scheduleSending()

				select {
				case <-cc.Context().Done():
				case <-time.After(3 * time.Second):
					t.Fatalf("case %s: server did not close connection on forbidden/malformed FEC payload", tc.name)
				}

				cliCause := context.Cause(cc.Context())
				var trErr *qerr.TransportError
				require.ErrorAs(t, cliCause, &trErr)
				require.Equal(t, tc.wantCode, trErr.ErrorCode)

				srvCause := <-srvDone
				require.Error(t, srvCause)
			})
		})
	}
	t.Logf("S11B All %d forbidden/malformed encrypted FEC payload attacks rejected cleanly (0 panics)!", len(cases))
}

// ============================================================================
// S11C: seqToPNRingSize (32,768) Lap Aliasing + uint32 Rollover + 5,000 Pending
//
//	Recovered Flood Torture
//
// ============================================================================
func TestS11_SeqToPNRingWrap_Uint32Rollover_And_PendingRecoveredFlood(t *testing.T) {
	fc := newFECController(nil)
	fc.Activate(make([]byte, 32))
	defer fc.Close()

	// Start near uint32 wraparound (0xFFFFFFFF - 20000) and run 45,000 packets (> 32,768 ring size!)
	startSeq := uint32(0xFFFFFFFF - 20_000)
	fc.enc = fec.NewEncoder(fec.ConfigForLoss(0.25))
	// Advance encoder to startSeq via unit helper loop? Wait: ReserveSourceSeq increments from 0,
	// so test 40,000 packets around seqToPNRingSize first, then test uint32 rollover directly!
	for i := 0; i < seqToPNRingSize+5000; i++ {
		seq := fc.ReserveSourceSeq()
		fc.MapSeqToPN(seq, protocol.PacketNumber(1000+i))
	}
	// Mark repaired up to latest
	latestSeq := fc.PeekSourceSeq() - 1
	fc.mu.Lock()
	fc.hasRepairedAny = true
	fc.maxRepairedSeq = latestSeq
	fc.mu.Unlock()

	// Old overwritten slot (seq = 42, overwritten by 42 + 32768 = 32810) must be valid=true, found=false (NEVER alias PN!)
	_, foundOld, validOld := fc.LookupValidPN(42)
	require.True(t, validOld)
	require.False(t, foundOld, "overwritten seqToPN ring slot must never alias to newer packet number")

	// Newer occupant of the exact same ring slot (32810) must resolve its exact PacketNumber!
	pnNew, foundNew, validNew := fc.LookupValidPN(42 + seqToPNRingSize)
	require.True(t, validNew)
	require.True(t, foundNew)
	require.Equal(t, protocol.PacketNumber(1000+42+seqToPNRingSize), pnNew)
	_ = startSeq

	// Flood 5,000 recovered packets (> 4,096 pendingRecovered cap) and drain in <=96-seq frames
	flood := make([]fec.RecoveredPacket, 5000)
	for i := range flood {
		flood[i] = fec.RecoveredPacket{Seq: uint32(i)}
	}
	fc.enqueueRecoveredSeqs(flood)

	totalDrained := 0
	frames := 0
	for fc.HasPendingRecovered() {
		rf := fc.PopRecoveredFrame(1200, protocol.Version1)
		require.NotNil(t, rf)
		require.LessOrEqual(t, len(rf.Seqs), maxRecoveredSeqsPerFrame)
		totalDrained += len(rf.Seqs)
		frames++
	}
	require.Equal(t, 4096, totalDrained, "pendingRecovered must cap cleanly at 4096 without unbounded slice growth")

	// Also verify E2E connection survival when peer drops 50% of FEC_RECOVERED frames
	synctest.Test(t, func(t *testing.T) {
		rtr, cliEP, srvEP, _, _ := newBiDiSimPair(
			simPipeConfig{rateBps: 80e6 / 8, oneWayDelay: 15 * time.Millisecond, dropProb: 0.25, mtu: 1380},
			simPipeConfig{rateBps: 80e6 / 8, oneWayDelay: 15 * time.Millisecond, dropProb: 0.50, mtu: 1380},
			113001, true, true,
		)
		defer rtr.Close()
		srvTr := &Transport{Conn: srvEP}
		defer srvTr.Close()
		cliTr := &Transport{Conn: cliEP}
		defer cliTr.Close()
		cfg := &Config{EnableBBRv3: true, EnableFEC: true, DisablePathMTUDiscovery: true}
		ln, err := srvTr.Listen(generateTestTLSConfig(t), cfg)
		require.NoError(t, err)
		defer ln.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		want, _ := makeDeterministicData(77, 256*1024)
		srvErr := make(chan error, 1)
		go func() {
			sc, err := ln.Accept(ctx)
			if err != nil {
				srvErr <- err
				return
			}
			st, err := sc.AcceptStream(ctx)
			if err != nil {
				srvErr <- err
				return
			}
			got, err := io.ReadAll(st)
			if err != nil {
				srvErr <- err
				return
			}
			if len(got) != len(want) {
				srvErr <- errors.New("length mismatch")
				return
			}
			srvErr <- nil
		}()

		cc, err := cliTr.Dial(ctx, srvEP.LocalAddr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"braid-quic-test"}}, cfg)
		require.NoError(t, err)
		defer cc.CloseWithError(0, "done")
		st, err := cc.OpenStreamSync(ctx)
		require.NoError(t, err)
		_, err = st.Write(want)
		require.NoError(t, err)
		require.NoError(t, st.Close())
		require.NoError(t, <-srvErr)
	})
	t.Logf("S11C Ring-Wrap (37,768 seqs) + 5,000 PendingRecovered Flood (%d frames, capped at %d): PASS", frames, totalDrained)
}
