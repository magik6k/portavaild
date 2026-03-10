package proto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	"github.com/flynn/noise"
)

const (
	// FlagData indicates a frame carrying TCP payload data.
	FlagData byte = 0x00
	// FlagFIN indicates a half-close signal (write side done).
	FlagFIN byte = 0x01

	// MaxPayloadSize is the maximum plaintext payload per DATA frame.
	MaxPayloadSize = 16351
	// overhead: 1 (flag) + 16 (AEAD tag) = 17 bytes
	// max frame_length = 1 + 16351 + 16 = 16368

	// frameLenSize is the size of the frame length header.
	frameLenSize = 2
)

// EncryptedConn wraps a net.Conn with Noise transport encryption and framing.
// It provides ReadFrame/WriteFrame for the proxy layer.
type EncryptedConn struct {
	conn net.Conn
	send *noise.CipherState
	recv *noise.CipherState

	// Guards concurrent writes (two goroutines: data + FIN).
	writeMu sync.Mutex
	// Guards concurrent reads (should be single-reader, but safety first).
	readMu sync.Mutex
}

// NewEncryptedConn creates an encrypted connection from a completed handshake.
func NewEncryptedConn(conn net.Conn, send, recv *noise.CipherState) *EncryptedConn {
	return &EncryptedConn{
		conn: conn,
		send: send,
		recv: recv,
	}
}

// Frame is a decrypted transport frame.
type Frame struct {
	Flag    byte
	Payload []byte
}

// WriteDataFrame encrypts and sends a DATA frame with the given payload.
func (ec *EncryptedConn) WriteDataFrame(payload []byte) error {
	if len(payload) > MaxPayloadSize {
		return fmt.Errorf("payload too large: %d > %d", len(payload), MaxPayloadSize)
	}
	return ec.writeFrame(FlagData, payload)
}

// WriteFINFrame sends a FIN (half-close) frame.
func (ec *EncryptedConn) WriteFINFrame() error {
	return ec.writeFrame(FlagFIN, nil)
}

func (ec *EncryptedConn) writeFrame(flag byte, payload []byte) error {
	ec.writeMu.Lock()
	defer ec.writeMu.Unlock()

	// Build plaintext: flag + payload.
	plaintext := make([]byte, 1+len(payload))
	plaintext[0] = flag
	copy(plaintext[1:], payload)

	// Encrypt.
	ciphertext, err := ec.send.Encrypt(nil, nil, plaintext)
	if err != nil {
		return fmt.Errorf("encrypt frame: %w", err)
	}

	// Frame: [2-byte length][ciphertext].
	frameLen := len(ciphertext)
	if frameLen > 65535 {
		return fmt.Errorf("encrypted frame too large: %d", frameLen)
	}

	header := make([]byte, frameLenSize)
	binary.BigEndian.PutUint16(header, uint16(frameLen))

	// Write header + ciphertext atomically (under writeMu).
	if _, err := ec.conn.Write(header); err != nil {
		return fmt.Errorf("write frame header: %w", err)
	}
	if _, err := ec.conn.Write(ciphertext); err != nil {
		return fmt.Errorf("write frame body: %w", err)
	}
	return nil
}

// ReadFrame reads and decrypts one frame from the connection.
func (ec *EncryptedConn) ReadFrame() (*Frame, error) {
	ec.readMu.Lock()
	defer ec.readMu.Unlock()

	// Read 2-byte length header.
	header := make([]byte, frameLenSize)
	if _, err := io.ReadFull(ec.conn, header); err != nil {
		return nil, fmt.Errorf("read frame header: %w", err)
	}
	frameLen := binary.BigEndian.Uint16(header)
	if frameLen == 0 {
		return nil, errors.New("read frame: zero-length frame")
	}

	// Read ciphertext.
	ciphertext := make([]byte, frameLen)
	if _, err := io.ReadFull(ec.conn, ciphertext); err != nil {
		return nil, fmt.Errorf("read frame body: %w", err)
	}

	// Decrypt.
	plaintext, err := ec.recv.Decrypt(nil, nil, ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decrypt frame: %w", err)
	}

	if len(plaintext) < 1 {
		return nil, errors.New("decrypted frame: missing flag byte")
	}

	return &Frame{
		Flag:    plaintext[0],
		Payload: plaintext[1:],
	}, nil
}

// Close closes the underlying connection.
func (ec *EncryptedConn) Close() error {
	return ec.conn.Close()
}

// LocalAddr returns the local network address of the underlying connection.
func (ec *EncryptedConn) LocalAddr() net.Addr {
	return ec.conn.LocalAddr()
}

// RemoteAddr returns the remote network address of the underlying connection.
func (ec *EncryptedConn) RemoteAddr() net.Addr {
	return ec.conn.RemoteAddr()
}
