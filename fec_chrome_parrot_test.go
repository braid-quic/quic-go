package quic

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestFECChromeParrotPostHandshakeActivation verifies the stealth Hysteria 2 path:
//  1. Client enables ChromeParrot + EnableFEC (omitting 0xff0f from ClientHello).
//  2. Server enables EnableFEC + OmitFECTransportParam (omitting 0xff0f from EncryptedExtensions).
//  3. After handshake completion, neither peer advertised 0xff0f, so FEC is initially inactive.
//  4. Both peers call Conn.ActivateFEC (simulating 1-RTT /auth header negotiation):
//     uTLS and crypto/tls derive the exact same EXPORTER-braid-quic-v1 32-byte secret.
//  5. Bulk stream traffic + datagrams over a 15% lossy link recover lost packets via FEC.
func TestFECChromeParrotPostHandshakeActivation(t *testing.T) {
	srvConn := newLossyPacketConn(t, 0.15, 10*time.Millisecond, 101, false)
	defer srvConn.Close()
	cliConn := newLossyPacketConn(t, 0.15, 10*time.Millisecond, 202, false)
	defer cliConn.Close()

	srvTr := &Transport{Conn: srvConn}
	defer srvTr.Close()
	cliTr := &Transport{Conn: cliConn}
	defer cliTr.Close()

	srvCfg := &Config{
		EnableDatagrams:          true,
		OmitMaxDatagramFrameSize: true,
		EnableFEC:                true,
		OmitFECTransportParam:    true,
		FECRedundancy:            0.35,
		EnableBBRv2:              true,
	}
	cliCfg := &Config{
		ChromeParrot:    true,
		EnableDatagrams: true,
		EnableFEC:       true,
		FECRedundancy:   0.35,
		EnableBBRv2:     true,
	}

	ln, err := srvTr.Listen(generateTestTLSConfig(t), srvCfg)
	require.NoError(t, err)
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	payload := make([]byte, 512*1024)
	_, err = rand.Read(payload)
	require.NoError(t, err)

	srvErrCh := make(chan error, 1)
	srvConnCh := make(chan *Conn, 1)
	go func() {
		conn, err := ln.Accept(ctx)
		if err != nil {
			srvErrCh <- err
			return
		}
		// Neither side sent 0xff0f in transport parameters.
		if conn.peerParams.EnableFEC {
			srvErrCh <- io.ErrUnexpectedEOF
			return
		}
		if conn.ConnectionState().SupportsFEC.Remote {
			srvErrCh <- io.ErrUnexpectedEOF
			return
		}
		// Simulate 1-RTT /auth negotiation: read 4-byte trigger, activate FEC, reply OK.
		authStream, err := conn.AcceptStream(ctx)
		if err != nil {
			srvErrCh <- err
			return
		}
		var req [4]byte
		if _, err := io.ReadFull(authStream, req[:]); err != nil {
			srvErrCh <- err
			return
		}
		if err := conn.ActivateFEC(0); err != nil {
			srvErrCh <- err
			return
		}
		if _, err := authStream.Write([]byte("OK\n")); err != nil {
			srvErrCh <- err
			return
		}
		_ = authStream.Close()
		srvConnCh <- conn

		// Echo bulk data on a second stream.
		dataStream, err := conn.AcceptStream(ctx)
		if err != nil {
			srvErrCh <- err
			return
		}
		_, err = io.Copy(dataStream, dataStream)
		if err == nil {
			err = dataStream.Close()
		}
		srvErrCh <- err
	}()

	cliQConn, err := cliTr.Dial(ctx, srvConn.LocalAddr(), &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"braid-quic-test"},
	}, cliCfg)
	require.NoError(t, err)
	defer cliQConn.CloseWithError(0, "")

	// Verify 0xff0f was omitted on both sides during handshake.
	require.False(t, cliQConn.peerParams.EnableFEC, "server must not emit 0xff0f when OmitFECTransportParam is set")
	require.False(t, cliQConn.ConnectionState().SupportsFEC.Remote, "FEC must not be active before 1-RTT activation")
	require.True(t, cliQConn.ConnectionState().SupportsFEC.Local)

	// Simulate 1-RTT /auth exchange.
	authStream, err := cliQConn.OpenStreamSync(ctx)
	require.NoError(t, err)
	_, err = authStream.Write([]byte("FEC1"))
	require.NoError(t, err)
	require.NoError(t, authStream.Close())
	resp, err := io.ReadAll(authStream)
	require.NoError(t, err)
	require.Equal(t, "OK\n", string(resp))

	require.NoError(t, cliQConn.ActivateFEC(0))
	require.True(t, cliQConn.ConnectionState().SupportsFEC.Remote)

	srvQConn := <-srvConnCh
	require.True(t, srvQConn.ConnectionState().SupportsFEC.Remote)

	// Verify uTLS and crypto/tls exported identical 32-byte Braid secrets!
	cliSecret, err := cliQConn.exportFECSecret()
	require.NoError(t, err)
	srvSecret, err := srvQConn.exportFECSecret()
	require.NoError(t, err)
	require.Len(t, cliSecret, 32)
	require.Equal(t, srvSecret, cliSecret, "uTLS ChromeParrot and crypto/tls must export identical RFC 8446 secrets")

	// Transfer 512 KB bidirectionally over 15% packet loss.
	dataStream, err := cliQConn.OpenStreamSync(ctx)
	require.NoError(t, err)

	readErrCh := make(chan error, 1)
	var echoed bytes.Buffer
	go func() {
		_, err := io.Copy(&echoed, dataStream)
		readErrCh <- err
	}()

	_, err = dataStream.Write(payload)
	require.NoError(t, err)
	require.NoError(t, dataStream.Close())

	require.NoError(t, <-readErrCh)
	require.NoError(t, <-srvErrCh)
	require.Equal(t, payload, echoed.Bytes())

	cliStats := cliQConn.ConnectionStats()
	srvStats := srvQConn.ConnectionStats()
	t.Logf("ChromeParrot+FEC client stats: repairsSent=%d repairsRecv=%d recovered=%d retxSaved=%d",
		cliStats.FECRepairsSent, cliStats.FECRepairsReceived, cliStats.FECRecoveredPackets, cliStats.FECRetransmissionsSaved)
	t.Logf("ChromeParrot+FEC server stats: repairsSent=%d repairsRecv=%d recovered=%d retxSaved=%d",
		srvStats.FECRepairsSent, srvStats.FECRepairsReceived, srvStats.FECRecoveredPackets, srvStats.FECRetransmissionsSaved)
	require.Greater(t, cliStats.FECRecoveredPackets, uint64(0), "client must recover lost packets via FEC")
	require.Greater(t, srvStats.FECRecoveredPackets, uint64(0), "server must recover lost packets via FEC")
}
