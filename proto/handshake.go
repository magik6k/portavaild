// Package proto implements the PortAvail wire protocol: Noise_NK handshake,
// framed encrypted transport, and TCP proxy logic.
package proto

import (
	"encoding/binary"
	"fmt"
	"net"

	"github.com/flynn/noise"
)

const (
	// ProtocolVersion is the wire protocol version byte.
	ProtocolVersion byte = 0x01

	// Message types (client -> server in handshake payload).
	MsgConnect byte = 0x01
	MsgPing    byte = 0x02

	// Status codes (server -> client in handshake response).
	StatusOK             byte = 0x00
	StatusPortNotAllowed byte = 0x01
	StatusConnectFailed  byte = 0x02
	StatusProtocolError  byte = 0x03
)

// CipherSuiteInstance is the Noise cipher suite used by PortAvail:
// Noise_NK_25519_ChaChaPoly_SHA256.
var CipherSuiteInstance = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256)

// HandshakeResult holds the outcome of a successful handshake.
type HandshakeResult struct {
	// Send is the CipherState for encrypting outgoing messages.
	Send *noise.CipherState
	// Recv is the CipherState for decrypting incoming messages.
	Recv *noise.CipherState
	// MsgType is the handshake message type (MsgConnect or MsgPing).
	MsgType byte
	// TargetPort is the requested target port (only meaningful for MsgConnect).
	TargetPort uint16
	// Status is the server's response status code.
	Status byte
}

// ClientHandshake performs the client side of the Noise_NK handshake.
// serverPub is the 32-byte server static public key.
// msgType is MsgConnect or MsgPing.
// targetPort is the port to request (0 for ping).
func ClientHandshake(conn net.Conn, serverPub [32]byte, msgType byte, targetPort uint16) (*HandshakeResult, error) {
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: CipherSuiteInstance,
		Pattern:     noise.HandshakeNK,
		Initiator:   true,
		PeerStatic:  serverPub[:],
	})
	if err != nil {
		return nil, fmt.Errorf("client handshake init: %w", err)
	}

	// Build payload: msg_type (1 byte) + target_port (2 bytes BE).
	payload := make([]byte, 3)
	payload[0] = msgType
	binary.BigEndian.PutUint16(payload[1:3], targetPort)

	// Write message 1: version byte + noise handshake message.
	msg1, _, _, err := hs.WriteMessage(nil, payload)
	if err != nil {
		return nil, fmt.Errorf("client handshake write msg1: %w", err)
	}

	// Send: [version(1)] [msg1...]
	buf := make([]byte, 1+len(msg1))
	buf[0] = ProtocolVersion
	copy(buf[1:], msg1)
	if _, err := conn.Write(buf); err != nil {
		return nil, fmt.Errorf("client handshake send msg1: %w", err)
	}

	// Read message 2.
	// NK message 2: 32 (ephemeral) + 0 (no static) + 1 (payload) + 16 (tag on payload) + 16 (handshake tag)
	// = 32 + 1 + 16 + 16 = 65.
	// Actually: the server ephemeral (32 clear) + encrypted payload (1 byte + 16 tag) = 32 + 17 = 49.
	// But there might be an additional MAC. Let's read generously and let noise parse.
	msg2 := make([]byte, 65535) // will read exact bytes from TCP
	n, err := conn.Read(msg2)
	if err != nil {
		return nil, fmt.Errorf("client handshake read msg2: %w", err)
	}
	msg2 = msg2[:n]

	respPayload, cs0, cs1, err := hs.ReadMessage(nil, msg2)
	if err != nil {
		return nil, fmt.Errorf("client handshake read msg2 decrypt: %w", err)
	}

	if len(respPayload) < 1 {
		return nil, fmt.Errorf("client handshake: empty server response payload")
	}

	return &HandshakeResult{
		Send:       cs0,
		Recv:       cs1,
		MsgType:    msgType,
		TargetPort: targetPort,
		Status:     respPayload[0],
	}, nil
}

// PendingHandshake represents a server-side handshake after reading msg1 but
// before sending msg2. This allows the caller to inspect the request (port,
// message type) and attempt the target connection before completing the
// handshake with the appropriate status code.
type PendingHandshake struct {
	hs   *noise.HandshakeState
	conn net.Conn

	// MsgType is the parsed message type from the client.
	MsgType byte
	// TargetPort is the requested target port.
	TargetPort uint16
}

// ServerHandshakeRead performs the first half of the server-side Noise_NK
// handshake: it reads and decrypts msg1, returning a PendingHandshake that
// the caller can inspect before completing.
func ServerHandshakeRead(conn net.Conn, staticKey noise.DHKey) (*PendingHandshake, error) {
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   CipherSuiteInstance,
		Pattern:       noise.HandshakeNK,
		Initiator:     false,
		StaticKeypair: staticKey,
	})
	if err != nil {
		return nil, fmt.Errorf("server handshake init: %w", err)
	}

	// Read message 1: [version(1)] [noise msg...]
	msg1Buf := make([]byte, 65535)
	n, err := conn.Read(msg1Buf)
	if err != nil {
		return nil, fmt.Errorf("server handshake read msg1: %w", err)
	}
	if n < 1 {
		return nil, fmt.Errorf("server handshake: empty message")
	}
	version := msg1Buf[0]
	if version != ProtocolVersion {
		return nil, fmt.Errorf("server handshake: unsupported version 0x%02x", version)
	}
	msg1 := msg1Buf[1:n]

	payload, _, _, err := hs.ReadMessage(nil, msg1)
	if err != nil {
		return nil, fmt.Errorf("server handshake read msg1 decrypt: %w", err)
	}

	if len(payload) < 3 {
		return nil, fmt.Errorf("server handshake: payload too short (%d bytes)", len(payload))
	}

	msgType := payload[0]
	if msgType != MsgConnect && msgType != MsgPing {
		// Still complete the handshake with an error status so the client
		// gets a clean rejection rather than a broken pipe.
		ph := &PendingHandshake{hs: hs, conn: conn, MsgType: msgType, TargetPort: 0}
		_, _ = ph.Complete(StatusProtocolError)
		return nil, fmt.Errorf("server handshake: unknown msg_type 0x%02x", msgType)
	}

	targetPort := binary.BigEndian.Uint16(payload[1:3])

	return &PendingHandshake{
		hs:         hs,
		conn:       conn,
		MsgType:    msgType,
		TargetPort: targetPort,
	}, nil
}

// Complete finishes the server-side handshake by sending msg2 with the given
// status code. On success it returns a HandshakeResult with usable CipherStates.
func (ph *PendingHandshake) Complete(status byte) (*HandshakeResult, error) {
	respPayload := []byte{status}
	msg2, cs0, cs1, err := ph.hs.WriteMessage(nil, respPayload)
	if err != nil {
		return nil, fmt.Errorf("server handshake write msg2: %w", err)
	}

	if _, err := ph.conn.Write(msg2); err != nil {
		return nil, fmt.Errorf("server handshake send msg2: %w", err)
	}

	// Server's send/recv are swapped compared to client.
	return &HandshakeResult{
		Send:       cs1,
		Recv:       cs0,
		MsgType:    ph.MsgType,
		TargetPort: ph.TargetPort,
		Status:     status,
	}, nil
}
