package proto

import (
	"bytes"
	"net"
	"sync"
	"testing"

	"github.com/flynn/noise"

	"github.com/magik6k/portavaild/identity"
)

// setupEncryptedPair does a full handshake over net.Pipe and returns two
// EncryptedConn instances — one for each side.
func setupEncryptedPair(t *testing.T) (client *EncryptedConn, server *EncryptedConn) {
	t.Helper()

	kp, err := identity.Generate()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	serverKey := noise.DHKey{Private: kp.Private[:], Public: kp.Public[:]}

	c, s := net.Pipe()

	var cr, sr *HandshakeResult
	var ce, se error
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		cr, ce = ClientHandshake(c, kp.Public, MsgConnect, 22)
	}()
	go func() {
		defer wg.Done()
		ph, err := ServerHandshakeRead(s, serverKey)
		if err != nil {
			se = err
			return
		}
		sr, se = ph.Complete(StatusOK)
	}()
	wg.Wait()

	if ce != nil {
		t.Fatalf("client handshake: %v", ce)
	}
	if se != nil {
		t.Fatalf("server handshake: %v", se)
	}

	return NewEncryptedConn(c, cr.Send, cr.Recv), NewEncryptedConn(s, sr.Send, sr.Recv)
}

func TestTransportDataRoundtrip(t *testing.T) {
	client, server := setupEncryptedPair(t)
	defer client.Close()
	defer server.Close()

	original := []byte("hello, encrypted world!")

	var wg sync.WaitGroup
	wg.Add(1)

	var frame *Frame
	var readErr error
	go func() {
		defer wg.Done()
		frame, readErr = server.ReadFrame()
	}()

	if err := client.WriteDataFrame(original); err != nil {
		t.Fatalf("write: %v", err)
	}

	wg.Wait()
	if readErr != nil {
		t.Fatalf("read: %v", readErr)
	}
	if frame.Flag != FlagData {
		t.Errorf("flag = 0x%02x, want DATA", frame.Flag)
	}
	if !bytes.Equal(frame.Payload, original) {
		t.Errorf("payload = %q, want %q", frame.Payload, original)
	}
}

func TestTransportMultipleFrames(t *testing.T) {
	client, server := setupEncryptedPair(t)
	defer client.Close()
	defer server.Close()

	messages := make([][]byte, 10)
	for i := range messages {
		messages[i] = []byte{byte(i), byte(i + 1), byte(i + 2)}
	}

	var wg sync.WaitGroup
	wg.Add(1)

	var received [][]byte
	var readErr error
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			frame, err := server.ReadFrame()
			if err != nil {
				readErr = err
				return
			}
			received = append(received, append([]byte(nil), frame.Payload...))
		}
	}()

	for _, msg := range messages {
		if err := client.WriteDataFrame(msg); err != nil {
			t.Fatalf("write: %v", err)
		}
	}

	wg.Wait()
	if readErr != nil {
		t.Fatalf("read: %v", readErr)
	}
	if len(received) != 10 {
		t.Fatalf("received %d messages, want 10", len(received))
	}
	for i, msg := range received {
		if !bytes.Equal(msg, messages[i]) {
			t.Errorf("message %d: got %v, want %v", i, msg, messages[i])
		}
	}
}

func TestTransportFINFrame(t *testing.T) {
	client, server := setupEncryptedPair(t)
	defer client.Close()
	defer server.Close()

	var wg sync.WaitGroup
	wg.Add(1)

	var frame *Frame
	var readErr error
	go func() {
		defer wg.Done()
		frame, readErr = server.ReadFrame()
	}()

	if err := client.WriteFINFrame(); err != nil {
		t.Fatalf("write FIN: %v", err)
	}

	wg.Wait()
	if readErr != nil {
		t.Fatalf("read: %v", readErr)
	}
	if frame.Flag != FlagFIN {
		t.Errorf("flag = 0x%02x, want FIN", frame.Flag)
	}
	if len(frame.Payload) != 0 {
		t.Errorf("FIN frame has payload of %d bytes", len(frame.Payload))
	}
}

func TestTransportMaxSizeFrame(t *testing.T) {
	client, server := setupEncryptedPair(t)
	defer client.Close()
	defer server.Close()

	payload := make([]byte, MaxPayloadSize)
	for i := range payload {
		payload[i] = byte(i % 251) // prime-ish pattern
	}

	var wg sync.WaitGroup
	wg.Add(1)

	var frame *Frame
	var readErr error
	go func() {
		defer wg.Done()
		frame, readErr = server.ReadFrame()
	}()

	if err := client.WriteDataFrame(payload); err != nil {
		t.Fatalf("write max frame: %v", err)
	}

	wg.Wait()
	if readErr != nil {
		t.Fatalf("read: %v", readErr)
	}
	if !bytes.Equal(frame.Payload, payload) {
		t.Error("max-size frame payload mismatch")
	}
}

func TestTransportOversizePayload(t *testing.T) {
	client, _ := setupEncryptedPair(t)
	defer client.Close()

	oversized := make([]byte, MaxPayloadSize+1)
	err := client.WriteDataFrame(oversized)
	if err == nil {
		t.Error("expected error for oversized payload")
	}
}

func TestTransportZeroLengthPayload(t *testing.T) {
	client, server := setupEncryptedPair(t)
	defer client.Close()
	defer server.Close()

	var wg sync.WaitGroup
	wg.Add(1)

	var frame *Frame
	var readErr error
	go func() {
		defer wg.Done()
		frame, readErr = server.ReadFrame()
	}()

	if err := client.WriteDataFrame([]byte{}); err != nil {
		t.Fatalf("write empty: %v", err)
	}

	wg.Wait()
	if readErr != nil {
		t.Fatalf("read: %v", readErr)
	}
	if frame.Flag != FlagData {
		t.Errorf("flag = 0x%02x, want DATA", frame.Flag)
	}
	if len(frame.Payload) != 0 {
		t.Errorf("expected empty payload, got %d bytes", len(frame.Payload))
	}
}

func TestTransportBidirectional(t *testing.T) {
	client, server := setupEncryptedPair(t)
	defer client.Close()
	defer server.Close()

	msgFromClient := []byte("client says hi")
	msgFromServer := []byte("server says hello")

	var wg sync.WaitGroup
	wg.Add(4)

	var clientFrame *Frame
	var serverFrame *Frame
	var clientReadErr, serverReadErr error

	// Client writes, server reads.
	go func() {
		defer wg.Done()
		serverFrame, serverReadErr = server.ReadFrame()
	}()
	go func() {
		defer wg.Done()
		if err := client.WriteDataFrame(msgFromClient); err != nil {
			t.Errorf("client write: %v", err)
		}
	}()

	// Server writes, client reads.
	go func() {
		defer wg.Done()
		clientFrame, clientReadErr = client.ReadFrame()
	}()
	go func() {
		defer wg.Done()
		if err := server.WriteDataFrame(msgFromServer); err != nil {
			t.Errorf("server write: %v", err)
		}
	}()

	wg.Wait()
	if serverReadErr != nil {
		t.Fatalf("server read: %v", serverReadErr)
	}
	if clientReadErr != nil {
		t.Fatalf("client read: %v", clientReadErr)
	}
	if !bytes.Equal(serverFrame.Payload, msgFromClient) {
		t.Errorf("server got %q, want %q", serverFrame.Payload, msgFromClient)
	}
	if !bytes.Equal(clientFrame.Payload, msgFromServer) {
		t.Errorf("client got %q, want %q", clientFrame.Payload, msgFromServer)
	}
}

func TestTransportTamperedFrame(t *testing.T) {
	// For this test we need to tamper with bytes on the wire.
	// We'll use a wrapper that flips a byte after the header.
	kp, err := identity.Generate()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	serverKey := noise.DHKey{Private: kp.Private[:], Public: kp.Public[:]}

	c, s := net.Pipe()

	var cr *HandshakeResult
	var sr *HandshakeResult
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		var e error
		cr, e = ClientHandshake(c, kp.Public, MsgConnect, 22)
		if e != nil {
			t.Errorf("client handshake: %v", e)
		}
	}()
	go func() {
		defer wg.Done()
		ph, e := ServerHandshakeRead(s, serverKey)
		if e != nil {
			t.Errorf("server handshake: %v", e)
			return
		}
		var e2 error
		sr, e2 = ph.Complete(StatusOK)
		if e2 != nil {
			t.Errorf("server complete: %v", e2)
		}
	}()
	wg.Wait()

	if cr == nil || sr == nil {
		c.Close()
		s.Close()
		t.Fatal("handshake failed, cannot continue tamper test")
	}

	clientEnc := NewEncryptedConn(c, cr.Send, cr.Recv)
	defer clientEnc.Close()

	// Instead of using EncryptedConn on server side, read raw bytes and tamper.
	// Write a frame from client.
	go func() {
		clientEnc.WriteDataFrame([]byte("secret data"))
	}()

	// Read raw from server pipe and tamper.
	header := make([]byte, 2)
	if _, err := s.Read(header); err != nil {
		t.Fatalf("read header: %v", err)
	}
	frameLen := int(header[0])<<8 | int(header[1])
	ciphertext := make([]byte, frameLen)
	n := 0
	for n < frameLen {
		nn, err := s.Read(ciphertext[n:])
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		n += nn
	}

	// Flip a byte.
	ciphertext[5] ^= 0xFF

	// Try to decrypt.
	_, err = sr.Recv.Decrypt(nil, nil, ciphertext)
	if err == nil {
		t.Error("expected AEAD auth error on tampered frame")
	}

	s.Close()
}

func TestTransportConnectionClosed(t *testing.T) {
	client, server := setupEncryptedPair(t)

	// Close the underlying connection from the client side.
	client.Close()

	// Server should get an error on read.
	_, err := server.ReadFrame()
	if err == nil {
		t.Error("expected error on read from closed connection")
	}
	server.Close()
}
