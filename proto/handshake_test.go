package proto

import (
	"net"
	"sync"
	"testing"

	"github.com/flynn/noise"

	"github.com/magik6k/portavaild/identity"
)

// testSetup generates a server keypair and returns the Noise DHKey and the
// 32-byte public key for the client.
func testSetup(t *testing.T) (noise.DHKey, [32]byte) {
	t.Helper()
	kp, err := identity.Generate()
	if err != nil {
		t.Fatalf("generate keypair: %v", err)
	}
	dhKey := noise.DHKey{
		Private: kp.Private[:],
		Public:  kp.Public[:],
	}
	return dhKey, kp.Public
}

// handshakePair runs the client and server handshake over a net.Pipe.
func handshakePair(
	t *testing.T,
	serverKey noise.DHKey,
	clientPub [32]byte,
	allowedPorts map[uint16]bool,
	msgType byte,
	targetPort uint16,
	serverComplete func(ph *PendingHandshake) (*HandshakeResult, error),
) (clientResult *HandshakeResult, serverResult *HandshakeResult, clientErr error, serverErr error) {
	t.Helper()
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		clientResult, clientErr = ClientHandshake(c, clientPub, msgType, targetPort)
	}()

	go func() {
		defer wg.Done()
		ph, err := ServerHandshakeRead(s, serverKey)
		if err != nil {
			serverErr = err
			return
		}
		if serverComplete != nil {
			serverResult, serverErr = serverComplete(ph)
		} else {
			// Default: check port allowlist and complete.
			status := StatusOK
			if ph.MsgType == MsgConnect && allowedPorts != nil && !allowedPorts[ph.TargetPort] {
				status = StatusPortNotAllowed
			}
			serverResult, serverErr = ph.Complete(status)
		}
	}()

	wg.Wait()
	return
}

func TestHandshakeConnect(t *testing.T) {
	serverKey, clientPub := testSetup(t)
	allowed := map[uint16]bool{22: true, 80: true}

	cr, sr, ce, se := handshakePair(t, serverKey, clientPub, allowed, MsgConnect, 22, nil)
	if ce != nil {
		t.Fatalf("client handshake: %v", ce)
	}
	if se != nil {
		t.Fatalf("server handshake: %v", se)
	}
	if cr.Status != StatusOK {
		t.Errorf("client got status 0x%02x, want 0x%02x", cr.Status, StatusOK)
	}
	if sr.Status != StatusOK {
		t.Errorf("server got status 0x%02x, want 0x%02x", sr.Status, StatusOK)
	}
	if sr.TargetPort != 22 {
		t.Errorf("server target port = %d, want 22", sr.TargetPort)
	}
	if cr.Send == nil || cr.Recv == nil {
		t.Error("client cipher states are nil")
	}
	if sr.Send == nil || sr.Recv == nil {
		t.Error("server cipher states are nil")
	}
}

func TestHandshakePing(t *testing.T) {
	serverKey, clientPub := testSetup(t)

	cr, sr, ce, se := handshakePair(t, serverKey, clientPub, nil, MsgPing, 0, nil)
	if ce != nil {
		t.Fatalf("client: %v", ce)
	}
	if se != nil {
		t.Fatalf("server: %v", se)
	}
	if cr.Status != StatusOK {
		t.Errorf("status = 0x%02x, want OK", cr.Status)
	}
	if sr.MsgType != MsgPing {
		t.Errorf("server msg type = 0x%02x, want MsgPing", sr.MsgType)
	}
}

func TestHandshakePortNotAllowed(t *testing.T) {
	serverKey, clientPub := testSetup(t)
	allowed := map[uint16]bool{22: true}

	cr, sr, ce, se := handshakePair(t, serverKey, clientPub, allowed, MsgConnect, 80, nil)
	if ce != nil {
		t.Fatalf("client: %v", ce)
	}
	if se != nil {
		t.Fatalf("server: %v", se)
	}
	if cr.Status != StatusPortNotAllowed {
		t.Errorf("client status = 0x%02x, want PortNotAllowed", cr.Status)
	}
	if sr.Status != StatusPortNotAllowed {
		t.Errorf("server status = 0x%02x, want PortNotAllowed", sr.Status)
	}
}

func TestHandshakeWrongServerKey(t *testing.T) {
	serverKey, _ := testSetup(t)
	// Generate a different key for the client — wrong server key.
	_, wrongPub := testSetup(t)

	c, s := net.Pipe()

	var wg sync.WaitGroup
	wg.Add(2)

	var clientErr error
	go func() {
		defer wg.Done()
		defer c.Close()
		_, clientErr = ClientHandshake(c, wrongPub, MsgConnect, 22)
	}()

	var serverErr error
	go func() {
		defer wg.Done()
		defer s.Close()
		ph, err := ServerHandshakeRead(s, serverKey)
		if err != nil {
			serverErr = err
			return
		}
		_, serverErr = ph.Complete(StatusOK)
	}()

	wg.Wait()

	// The server will fail to decrypt msg1 because the client encrypted to
	// the wrong static key. Once the server goroutine closes its pipe end,
	// the client will get a read/write error too.
	if clientErr == nil && serverErr == nil {
		t.Error("expected at least one side to fail with wrong server key")
	}
}

func TestHandshakeBadVersion(t *testing.T) {
	serverKey, _ := testSetup(t)

	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()

	var wg sync.WaitGroup
	wg.Add(2)

	var serverErr error
	go func() {
		defer wg.Done()
		// Send a message with bad version byte.
		msg := []byte{0xFF, 0x00, 0x00}
		c.Write(msg)
	}()

	go func() {
		defer wg.Done()
		_, serverErr = ServerHandshakeRead(s, serverKey)
	}()

	wg.Wait()

	if serverErr == nil {
		t.Error("expected server to reject bad version")
	}
}

func TestHandshakeTruncatedMsg1(t *testing.T) {
	serverKey, _ := testSetup(t)

	c, s := net.Pipe()

	var wg sync.WaitGroup
	wg.Add(2)

	var serverErr error
	go func() {
		defer wg.Done()
		// Send version byte + truncated noise data, then close.
		c.Write([]byte{ProtocolVersion, 0x01, 0x02, 0x03})
		c.Close()
	}()

	go func() {
		defer wg.Done()
		_, serverErr = ServerHandshakeRead(s, serverKey)
		s.Close()
	}()

	wg.Wait()

	if serverErr == nil {
		t.Error("expected server to error on truncated msg1")
	}
}

func TestHandshakeTamperedMsg1(t *testing.T) {
	serverKey, clientPub := testSetup(t)

	c, s := net.Pipe()
	defer s.Close()

	var wg sync.WaitGroup
	wg.Add(2)

	var serverErr error
	go func() {
		defer wg.Done()
		// Do a normal client handshake start, but intercept and tamper.
		hs, err := noise.NewHandshakeState(noise.Config{
			CipherSuite: CipherSuiteInstance,
			Pattern:     noise.HandshakeNK,
			Initiator:   true,
			PeerStatic:  clientPub[:],
		})
		if err != nil {
			return
		}
		payload := []byte{MsgConnect, 0x00, 0x16} // port 22
		msg1, _, _, err := hs.WriteMessage(nil, payload)
		if err != nil {
			return
		}
		// Flip a byte in the encrypted portion.
		if len(msg1) > 40 {
			msg1[40] ^= 0xFF
		}
		buf := make([]byte, 1+len(msg1))
		buf[0] = ProtocolVersion
		copy(buf[1:], msg1)
		c.Write(buf)
		c.Close()
	}()

	go func() {
		defer wg.Done()
		_, serverErr = ServerHandshakeRead(s, serverKey)
	}()

	wg.Wait()

	if serverErr == nil {
		t.Error("expected server to detect tampered msg1")
	}
}

func TestHandshakeConnectFailed(t *testing.T) {
	serverKey, clientPub := testSetup(t)

	cr, sr, ce, se := handshakePair(t, serverKey, clientPub, nil, MsgConnect, 9999,
		func(ph *PendingHandshake) (*HandshakeResult, error) {
			// Simulate target connection failure.
			return ph.Complete(StatusConnectFailed)
		},
	)
	if ce != nil {
		t.Fatalf("client: %v", ce)
	}
	if se != nil {
		t.Fatalf("server: %v", se)
	}
	if cr.Status != StatusConnectFailed {
		t.Errorf("client status = 0x%02x, want ConnectFailed", cr.Status)
	}
	if sr.Status != StatusConnectFailed {
		t.Errorf("server status = 0x%02x, want ConnectFailed", sr.Status)
	}
}

// TestHandshakeCipherStatesWork verifies that the cipher states from a
// successful handshake can actually encrypt/decrypt data between the two sides.
func TestHandshakeCipherStatesWork(t *testing.T) {
	serverKey, clientPub := testSetup(t)

	cr, sr, ce, se := handshakePair(t, serverKey, clientPub, nil, MsgConnect, 22, nil)
	if ce != nil {
		t.Fatalf("client: %v", ce)
	}
	if se != nil {
		t.Fatalf("server: %v", se)
	}

	// Client encrypts, server decrypts.
	plaintext := []byte("hello from client")
	ciphertext, err := cr.Send.Encrypt(nil, nil, plaintext)
	if err != nil {
		t.Fatalf("client encrypt: %v", err)
	}
	decrypted, err := sr.Recv.Decrypt(nil, nil, ciphertext)
	if err != nil {
		t.Fatalf("server decrypt: %v", err)
	}
	if string(decrypted) != string(plaintext) {
		t.Errorf("decrypted = %q, want %q", decrypted, plaintext)
	}

	// Server encrypts, client decrypts.
	plaintext2 := []byte("hello from server")
	ciphertext2, err := sr.Send.Encrypt(nil, nil, plaintext2)
	if err != nil {
		t.Fatalf("server encrypt: %v", err)
	}
	decrypted2, err := cr.Recv.Decrypt(nil, nil, ciphertext2)
	if err != nil {
		t.Fatalf("client decrypt: %v", err)
	}
	if string(decrypted2) != string(plaintext2) {
		t.Errorf("decrypted = %q, want %q", decrypted2, plaintext2)
	}
}
