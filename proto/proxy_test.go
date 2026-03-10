package proto

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/flynn/noise"

	"github.com/magik6k/portavaild/identity"
)

// tcpPair creates a pair of connected TCP connections using real TCP sockets.
func tcpPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	var serverConn net.Conn
	var acceptErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		serverConn, acceptErr = ln.Accept()
	}()

	clientConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}

	wg.Wait()
	if acceptErr != nil {
		t.Fatalf("accept: %v", acceptErr)
	}

	return clientConn.(*net.TCPConn), serverConn.(*net.TCPConn)
}

// runProxiedPipeline sets up the full proxied pipeline and returns the two
// "user" TCP endpoints. Data written to userA arrives at userB and vice versa,
// going through: userA <-> proxy <-> encrypted tunnel <-> proxy <-> userB.
func runProxiedPipeline(t *testing.T, ctx context.Context) (userA *net.TCPConn, userB *net.TCPConn, done func()) {
	t.Helper()

	kp, err := identity.Generate()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	serverDH := noise.DHKey{Private: kp.Private[:], Public: kp.Public[:]}

	// Encrypted tunnel.
	tunnelC, tunnelS := net.Pipe()
	var cr, sr *HandshakeResult
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		var e error
		cr, e = ClientHandshake(tunnelC, kp.Public, MsgConnect, 22)
		if e != nil {
			t.Errorf("handshake: %v", e)
		}
	}()
	go func() {
		defer wg.Done()
		ph, e := ServerHandshakeRead(tunnelS, serverDH)
		if e != nil {
			t.Errorf("handshake read: %v", e)
			return
		}
		var e2 error
		sr, e2 = ph.Complete(StatusOK)
		if e2 != nil {
			t.Errorf("complete: %v", e2)
		}
	}()
	wg.Wait()
	if cr == nil || sr == nil {
		tunnelC.Close()
		tunnelS.Close()
		t.Fatal("handshake failed")
	}

	encClient := NewEncryptedConn(tunnelC, cr.Send, cr.Recv)
	encServer := NewEncryptedConn(tunnelS, sr.Send, sr.Recv)

	// Two TCP pairs for the proxy endpoints.
	proxyClientA, userA2 := tcpPair(t) // proxy reads/writes proxyClientA; user uses userA2
	proxyServerA, userB2 := tcpPair(t) // proxy reads/writes proxyServerA; user uses userB2

	var proxyWg sync.WaitGroup
	proxyWg.Add(2)
	go func() {
		defer proxyWg.Done()
		Proxy(ctx, proxyClientA, encClient)
	}()
	go func() {
		defer proxyWg.Done()
		Proxy(ctx, proxyServerA, encServer)
	}()

	return userA2, userB2, func() { proxyWg.Wait() }
}

func TestProxyBidirectionalData(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	userA, userB, waitDone := runProxiedPipeline(t, ctx)

	// Write from A, read from B.
	msgAB := []byte("hello from A to B")
	go func() { userA.Write(msgAB) }()

	buf := make([]byte, 1024)
	n, err := userB.Read(buf)
	if err != nil {
		t.Fatalf("read from B: %v", err)
	}
	if !bytes.Equal(buf[:n], msgAB) {
		t.Errorf("B got %q, want %q", buf[:n], msgAB)
	}

	// Write from B, read from A.
	msgBA := []byte("hello from B to A")
	go func() { userB.Write(msgBA) }()

	n, err = userA.Read(buf)
	if err != nil {
		t.Fatalf("read from A: %v", err)
	}
	if !bytes.Equal(buf[:n], msgBA) {
		t.Errorf("A got %q, want %q", buf[:n], msgBA)
	}

	userA.Close()
	userB.Close()
	cancel()
	waitDone()
}

func TestProxyHalfCloseClientSide(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	userA, userB, waitDone := runProxiedPipeline(t, ctx)
	defer func() { cancel(); waitDone() }()

	// A sends data then closes write.
	userA.Write([]byte("from A"))
	userA.CloseWrite()

	// B should receive data then EOF.
	all, err := io.ReadAll(userB)
	if err != nil {
		t.Fatalf("read all from B: %v", err)
	}
	if !bytes.Equal(all, []byte("from A")) {
		t.Errorf("B got %q, want %q", all, "from A")
	}

	// B can still send data back to A.
	userB.Write([]byte("from B"))
	userB.CloseWrite()

	all, err = io.ReadAll(userA)
	if err != nil {
		t.Fatalf("read all from A: %v", err)
	}
	if !bytes.Equal(all, []byte("from B")) {
		t.Errorf("A got %q, want %q", all, "from B")
	}
}

func TestProxyHalfCloseServerSide(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	userA, userB, waitDone := runProxiedPipeline(t, ctx)
	defer func() { cancel(); waitDone() }()

	// B sends data then closes write.
	userB.Write([]byte("from B"))
	userB.CloseWrite()

	all, err := io.ReadAll(userA)
	if err != nil {
		t.Fatalf("read all from A: %v", err)
	}
	if !bytes.Equal(all, []byte("from B")) {
		t.Errorf("A got %q, want %q", all, "from B")
	}

	// A can still send back.
	userA.Write([]byte("from A"))
	userA.CloseWrite()

	all, err = io.ReadAll(userB)
	if err != nil {
		t.Fatalf("read all from B: %v", err)
	}
	if !bytes.Equal(all, []byte("from A")) {
		t.Errorf("B got %q, want %q", all, "from A")
	}
}

func TestProxyBothSidesGraceful(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	userA, userB, waitDone := runProxiedPipeline(t, ctx)

	// Both sides close write simultaneously.
	userA.CloseWrite()
	userB.CloseWrite()

	// Both should get EOF.
	_, errA := io.ReadAll(userA)
	_, errB := io.ReadAll(userB)
	if errA != nil {
		t.Errorf("A read error: %v", errA)
	}
	if errB != nil {
		t.Errorf("B read error: %v", errB)
	}

	userA.Close()
	userB.Close()
	waitDone()
}

func TestProxyLocalReadError(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	userA, userB, waitDone := runProxiedPipeline(t, ctx)

	// Abruptly close A.
	userA.Close()

	// B should eventually get an error or EOF.
	buf := make([]byte, 1024)
	userB.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err := userB.Read(buf)
	if err == nil {
		t.Error("expected error or EOF on B after A was closed")
	}

	userB.Close()
	cancel()
	waitDone()
}

func TestProxyLargeTransfer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	userA, userB, waitDone := runProxiedPipeline(t, ctx)
	defer func() { cancel(); waitDone() }()

	// Send 1MB of data from A to B.
	dataSize := 1 << 20 // 1MB
	data := make([]byte, dataSize)
	for i := range data {
		data[i] = byte(i % 251)
	}
	expectedHash := sha256.Sum256(data)

	writeErrCh := make(chan error, 1)
	go func() {
		_, err := userA.Write(data)
		userA.CloseWrite()
		writeErrCh <- err
	}()

	received, err := io.ReadAll(userB)
	if err != nil {
		t.Fatalf("read from B: %v", err)
	}
	if writeErr := <-writeErrCh; writeErr != nil {
		t.Fatalf("write from A: %v", writeErr)
	}
	if len(received) != dataSize {
		t.Fatalf("received %d bytes, want %d", len(received), dataSize)
	}
	gotHash := sha256.Sum256(received)
	if gotHash != expectedHash {
		t.Error("SHA-256 mismatch: data corruption during transfer")
	}

	userA.Close()
	userB.Close()
}

func TestProxyConcurrentConns(t *testing.T) {
	const numConns = 20
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	for i := 0; i < numConns; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			userA, userB, waitDone := runProxiedPipeline(t, ctx)

			msg := []byte{byte(i), byte(i + 1), byte(i + 2)}
			userA.Write(msg)
			userA.CloseWrite()

			got, err := io.ReadAll(userB)
			if err != nil {
				t.Errorf("conn %d: read error: %v", i, err)
				userA.Close()
				userB.Close()
				waitDone()
				return
			}
			if !bytes.Equal(got, msg) {
				t.Errorf("conn %d: got %v, want %v", i, got, msg)
			}

			userB.CloseWrite()
			io.ReadAll(userA)
			userA.Close()
			userB.Close()
			waitDone()
		}(i)
	}
	wg.Wait()
}
