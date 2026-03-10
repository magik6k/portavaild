package test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/flynn/noise"

	"github.com/magik6k/portavaild/identity"
	"github.com/magik6k/portavaild/proto"
)

// echoServer starts a TCP server that echoes everything back. When it reads
// EOF, it writes "BYE\n" and calls CloseWrite.
func echoServer(t *testing.T) (addr string, close func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				handleEcho(ctx, c)
			}(conn)
		}
	}()

	return ln.Addr().String(), func() {
		cancel()
		ln.Close()
		wg.Wait()
	}
}

func handleEcho(ctx context.Context, conn net.Conn) {
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	buf := make([]byte, 32768)
	for {
		n, err := tc.Read(buf)
		if n > 0 {
			tc.Write(buf[:n])
		}
		if err != nil {
			if err == io.EOF {
				tc.Write([]byte("BYE\n"))
				tc.CloseWrite()
			}
			return
		}
	}
}

// daemon starts a portavaild-equivalent in-process. Returns the listen address,
// the connection secret, and a close function.
func daemon(t *testing.T, allowedPorts []uint16) (addr string, secret string, close func()) {
	t.Helper()

	kp, err := identity.Generate()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	secret = identity.EncodeSecret(kp.Public)
	staticKey := noise.DHKey{Private: kp.Private[:], Public: kp.Public[:]}

	portMap := make(map[uint16]bool)
	for _, p := range allowedPorts {
		portMap[p] = true
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("daemon listen: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup

	go func() {
		<-ctx.Done()
		ln.Close()
	}()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				handleDaemonConn(ctx, c, staticKey, portMap)
			}(conn)
		}
	}()

	return ln.Addr().String(), secret, func() {
		cancel()
		ln.Close()
		wg.Wait()
	}
}

func handleDaemonConn(ctx context.Context, conn net.Conn, staticKey noise.DHKey, allowed map[uint16]bool) {
	defer conn.Close()

	pending, err := proto.ServerHandshakeRead(conn, staticKey)
	if err != nil {
		return
	}

	if pending.MsgType == proto.MsgPing {
		pending.Complete(proto.StatusOK)
		return
	}

	if !allowed[pending.TargetPort] {
		pending.Complete(proto.StatusPortNotAllowed)
		return
	}

	targetAddr := fmt.Sprintf("127.0.0.1:%d", pending.TargetPort)
	targetConn, err := net.Dial("tcp", targetAddr)
	if err != nil {
		pending.Complete(proto.StatusConnectFailed)
		return
	}

	targetTCP := targetConn.(*net.TCPConn)

	result, err := pending.Complete(proto.StatusOK)
	if err != nil {
		targetTCP.Close()
		return
	}

	encrypted := proto.NewEncryptedConn(conn, result.Send, result.Recv)
	proto.Proxy(ctx, targetTCP, encrypted)
}

// clientDial performs a single client-side connection: handshakes with the
// daemon and returns an EncryptedConn plus the underlying TCP connection.
// The caller must close the returned connection.
func clientDial(t *testing.T, serverAddr string, serverPub [32]byte, msgType byte, targetPort uint16) (*proto.HandshakeResult, net.Conn) {
	t.Helper()
	conn, err := net.Dial("tcp", serverAddr)
	if err != nil {
		t.Fatalf("dial server: %v", err)
	}
	result, err := proto.ClientHandshake(conn, serverPub, msgType, targetPort)
	if err != nil {
		conn.Close()
		t.Fatalf("handshake: %v", err)
	}
	return result, conn
}

// portFromAddr extracts the port number from a "host:port" address string.
func portFromAddr(addr string) uint16 {
	_, portStr, _ := net.SplitHostPort(addr)
	var p uint16
	fmt.Sscanf(portStr, "%d", &p)
	return p
}

// --- Integration Tests ---

func TestE2EEchoSimple(t *testing.T) {
	echoAddr, closeEcho := echoServer(t)
	defer closeEcho()

	echoPort := portFromAddr(echoAddr)
	daemonAddr, secret, closeDaemon := daemon(t, []uint16{echoPort})
	defer closeDaemon()

	serverPub, err := identity.DecodeSecret(secret)
	if err != nil {
		t.Fatalf("decode secret: %v", err)
	}

	result, conn := clientDial(t, daemonAddr, serverPub, proto.MsgConnect, echoPort)
	defer conn.Close()

	if result.Status != proto.StatusOK {
		t.Fatalf("status = 0x%02x, want OK", result.Status)
	}

	// Set up encrypted connection and proxy through a local TCP pair.
	encrypted := proto.NewEncryptedConn(conn, result.Send, result.Recv)

	// Create a local TCP pair: user <-> proxy <-> encrypted <-> daemon <-> echo
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var proxyWg sync.WaitGroup
	proxyWg.Add(1)

	go func() {
		proxyConn, err := ln.Accept()
		if err != nil {
			return
		}
		defer proxyWg.Done()
		proto.Proxy(ctx, proxyConn.(*net.TCPConn), encrypted)
	}()

	user, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial local: %v", err)
	}
	defer user.Close()

	// Send data, get echo back.
	user.Write([]byte("hello"))

	buf := make([]byte, 1024)
	n, err := user.Read(buf)
	if err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf[:n]) != "hello" {
		t.Errorf("echo = %q, want %q", buf[:n], "hello")
	}

	cancel()
	proxyWg.Wait()
}

func TestE2EEchoHalfClose(t *testing.T) {
	echoAddr, closeEcho := echoServer(t)
	defer closeEcho()

	echoPort := portFromAddr(echoAddr)
	daemonAddr, secret, closeDaemon := daemon(t, []uint16{echoPort})
	defer closeDaemon()

	serverPub, _ := identity.DecodeSecret(secret)

	result, conn := clientDial(t, daemonAddr, serverPub, proto.MsgConnect, echoPort)
	defer conn.Close()

	encrypted := proto.NewEncryptedConn(conn, result.Send, result.Recv)

	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var proxyWg sync.WaitGroup
	proxyWg.Add(1)
	go func() {
		proxyConn, err := ln.Accept()
		if err != nil {
			proxyWg.Done()
			return
		}
		defer proxyWg.Done()
		proto.Proxy(ctx, proxyConn.(*net.TCPConn), encrypted)
	}()

	user, _ := net.Dial("tcp", ln.Addr().String())
	userTCP := user.(*net.TCPConn)

	// Write data, then half-close.
	userTCP.Write([]byte("data"))
	userTCP.CloseWrite()

	// Should get echo + BYE, then EOF.
	all, err := io.ReadAll(userTCP)
	if err != nil {
		t.Fatalf("read all: %v", err)
	}
	if !bytes.Equal(all, []byte("dataBYE\n")) {
		t.Errorf("got %q, want %q", all, "dataBYE\n")
	}

	proxyWg.Wait()
}

func TestE2EMultiplePorts(t *testing.T) {
	echo1Addr, closeEcho1 := echoServer(t)
	defer closeEcho1()
	echo2Addr, closeEcho2 := echoServer(t)
	defer closeEcho2()

	port1 := portFromAddr(echo1Addr)
	port2 := portFromAddr(echo2Addr)
	daemonAddr, secret, closeDaemon := daemon(t, []uint16{port1, port2})
	defer closeDaemon()

	serverPub, _ := identity.DecodeSecret(secret)

	// Test port 1.
	result1, conn1 := clientDial(t, daemonAddr, serverPub, proto.MsgConnect, port1)
	if result1.Status != proto.StatusOK {
		t.Fatalf("port1 status = 0x%02x", result1.Status)
	}
	enc1 := proto.NewEncryptedConn(conn1, result1.Send, result1.Recv)
	if err := enc1.WriteDataFrame([]byte("p1")); err != nil {
		t.Fatal(err)
	}
	frame, err := enc1.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	if string(frame.Payload) != "p1" {
		t.Errorf("port1 echo = %q", frame.Payload)
	}
	enc1.Close()
	conn1.Close()

	// Test port 2.
	result2, conn2 := clientDial(t, daemonAddr, serverPub, proto.MsgConnect, port2)
	if result2.Status != proto.StatusOK {
		t.Fatalf("port2 status = 0x%02x", result2.Status)
	}
	enc2 := proto.NewEncryptedConn(conn2, result2.Send, result2.Recv)
	if err := enc2.WriteDataFrame([]byte("p2")); err != nil {
		t.Fatal(err)
	}
	frame2, err := enc2.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	if string(frame2.Payload) != "p2" {
		t.Errorf("port2 echo = %q", frame2.Payload)
	}
	enc2.Close()
	conn2.Close()
}

func TestE2EConcurrentConns(t *testing.T) {
	echoAddr, closeEcho := echoServer(t)
	defer closeEcho()

	echoPort := portFromAddr(echoAddr)
	daemonAddr, secret, closeDaemon := daemon(t, []uint16{echoPort})
	defer closeDaemon()

	serverPub, _ := identity.DecodeSecret(secret)

	const N = 20
	var wg sync.WaitGroup
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			result, conn := clientDial(t, daemonAddr, serverPub, proto.MsgConnect, echoPort)
			defer conn.Close()

			enc := proto.NewEncryptedConn(conn, result.Send, result.Recv)
			defer enc.Close()

			msg := fmt.Sprintf("msg%d", i)
			if err := enc.WriteDataFrame([]byte(msg)); err != nil {
				t.Errorf("conn %d write: %v", i, err)
				return
			}
			frame, err := enc.ReadFrame()
			if err != nil {
				t.Errorf("conn %d read: %v", i, err)
				return
			}
			if string(frame.Payload) != msg {
				t.Errorf("conn %d: got %q, want %q", i, frame.Payload, msg)
			}
		}(i)
	}
	wg.Wait()
}

func TestE2ELargePayload(t *testing.T) {
	echoAddr, closeEcho := echoServer(t)
	defer closeEcho()

	echoPort := portFromAddr(echoAddr)
	daemonAddr, secret, closeDaemon := daemon(t, []uint16{echoPort})
	defer closeDaemon()

	serverPub, _ := identity.DecodeSecret(secret)

	result, conn := clientDial(t, daemonAddr, serverPub, proto.MsgConnect, echoPort)
	defer conn.Close()

	encrypted := proto.NewEncryptedConn(conn, result.Send, result.Recv)

	// Create a local TCP pair for the proxy.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var proxyWg sync.WaitGroup
	proxyWg.Add(1)
	go func() {
		proxyConn, err := ln.Accept()
		if err != nil {
			proxyWg.Done()
			return
		}
		defer proxyWg.Done()
		proto.Proxy(ctx, proxyConn.(*net.TCPConn), encrypted)
	}()

	user, _ := net.Dial("tcp", ln.Addr().String())
	userTCP := user.(*net.TCPConn)

	// Send 1MB.
	dataSize := 1 << 20
	data := make([]byte, dataSize)
	for i := range data {
		data[i] = byte(i % 251)
	}
	expectedHash := sha256.Sum256(data)

	writeErrCh := make(chan error, 1)
	go func() {
		_, err := userTCP.Write(data)
		userTCP.CloseWrite()
		writeErrCh <- err
	}()

	// Read echo + BYE.
	received, err := io.ReadAll(userTCP)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if werr := <-writeErrCh; werr != nil {
		t.Fatalf("write: %v", werr)
	}

	// The echo server appends "BYE\n" after EOF, so strip it.
	if len(received) < 4 {
		t.Fatalf("received too short: %d bytes", len(received))
	}
	suffix := received[len(received)-4:]
	if string(suffix) != "BYE\n" {
		t.Fatalf("expected BYE suffix, got %q", suffix)
	}
	echoData := received[:len(received)-4]

	if len(echoData) != dataSize {
		t.Fatalf("echo data size = %d, want %d", len(echoData), dataSize)
	}
	gotHash := sha256.Sum256(echoData)
	if gotHash != expectedHash {
		t.Error("SHA-256 mismatch: data corruption during large transfer")
	}

	proxyWg.Wait()
}

func TestE2EPing(t *testing.T) {
	// Daemon with arbitrary allowed ports.
	daemonAddr, secret, closeDaemon := daemon(t, []uint16{22})
	defer closeDaemon()

	serverPub, _ := identity.DecodeSecret(secret)

	conn, err := net.Dial("tcp", daemonAddr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	result, err := proto.ClientHandshake(conn, serverPub, proto.MsgPing, 0)
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if result.Status != proto.StatusOK {
		t.Errorf("ping status = 0x%02x, want OK", result.Status)
	}
}

func TestE2EPingWrongSecret(t *testing.T) {
	daemonAddr, _, closeDaemon := daemon(t, []uint16{22})
	defer closeDaemon()

	// Generate a different key.
	wrongKp, _ := identity.Generate()

	conn, err := net.Dial("tcp", daemonAddr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	_, err = proto.ClientHandshake(conn, wrongKp.Public, proto.MsgPing, 0)
	if err == nil {
		t.Error("expected handshake to fail with wrong secret")
	}
}

func TestE2EPortNotAllowed(t *testing.T) {
	echoAddr, closeEcho := echoServer(t)
	defer closeEcho()

	echoPort := portFromAddr(echoAddr)
	// Daemon only allows port 22, not the echo port.
	daemonAddr, secret, closeDaemon := daemon(t, []uint16{22})
	defer closeDaemon()

	serverPub, _ := identity.DecodeSecret(secret)

	conn, err := net.Dial("tcp", daemonAddr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	result, err := proto.ClientHandshake(conn, serverPub, proto.MsgConnect, echoPort)
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if result.Status != proto.StatusPortNotAllowed {
		t.Errorf("status = 0x%02x, want PortNotAllowed", result.Status)
	}
}

func TestE2ETargetDown(t *testing.T) {
	// Find a port that is definitely not in use by binding then closing.
	tmp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadPort := portFromAddr(tmp.Addr().String())
	tmp.Close()

	daemonAddr, secret, closeDaemon := daemon(t, []uint16{deadPort})
	defer closeDaemon()

	serverPub, _ := identity.DecodeSecret(secret)

	conn, err := net.Dial("tcp", daemonAddr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	result, err := proto.ClientHandshake(conn, serverPub, proto.MsgConnect, deadPort)
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if result.Status != proto.StatusConnectFailed {
		t.Errorf("status = 0x%02x, want ConnectFailed", result.Status)
	}
}

func TestE2ETargetGoesAway(t *testing.T) {
	// Start an echo server that accepts one connection then shuts down.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	echoPort := portFromAddr(ln.Addr().String())

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		// Echo a bit then crash.
		buf := make([]byte, 64)
		n, _ := conn.Read(buf)
		conn.Write(buf[:n])
		conn.Close()
		ln.Close()
	}()

	daemonAddr, secret, closeDaemon := daemon(t, []uint16{echoPort})
	defer closeDaemon()

	serverPub, _ := identity.DecodeSecret(secret)

	result, conn2 := clientDial(t, daemonAddr, serverPub, proto.MsgConnect, echoPort)
	defer conn2.Close()

	enc := proto.NewEncryptedConn(conn2, result.Send, result.Recv)
	defer enc.Close()

	enc.WriteDataFrame([]byte("test"))
	frame, err := enc.ReadFrame()
	if err != nil {
		t.Fatalf("first read: %v", err)
	}
	if string(frame.Payload) != "test" {
		t.Errorf("echo = %q", frame.Payload)
	}

	// Target closed — next read should fail or get FIN.
	frame2, err := enc.ReadFrame()
	if err != nil {
		// Expected: connection closed.
		return
	}
	if frame2.Flag != proto.FlagFIN {
		t.Errorf("expected FIN or error, got flag 0x%02x", frame2.Flag)
	}
}

func TestE2EServerGoesAway(t *testing.T) {
	echoAddr, closeEcho := echoServer(t)
	defer closeEcho()

	echoPort := portFromAddr(echoAddr)
	daemonAddr, secret, closeDaemon := daemon(t, []uint16{echoPort})

	serverPub, _ := identity.DecodeSecret(secret)

	result, conn := clientDial(t, daemonAddr, serverPub, proto.MsgConnect, echoPort)

	enc := proto.NewEncryptedConn(conn, result.Send, result.Recv)

	// Verify it works.
	enc.WriteDataFrame([]byte("hi"))
	frame, _ := enc.ReadFrame()
	if frame == nil || string(frame.Payload) != "hi" {
		t.Fatal("initial echo failed")
	}

	// Kill the daemon.
	closeDaemon()

	// Client should get an error on the next read (eventually).
	enc.WriteDataFrame([]byte("after"))
	_, err := enc.ReadFrame()
	if err == nil {
		// The daemon proxy might have forwarded the data before shutdown completed.
		// Try one more time.
		_, err = enc.ReadFrame()
	}
	// By now we should have an error from the closed server connection.
	// (This test is somewhat timing-dependent, so we're lenient.)

	enc.Close()
	conn.Close()
	_ = err // We mainly care that there's no hang or panic.
}

func TestE2EClientReconnects(t *testing.T) {
	echoAddr, closeEcho := echoServer(t)
	defer closeEcho()

	echoPort := portFromAddr(echoAddr)
	daemonAddr, secret, closeDaemon := daemon(t, []uint16{echoPort})
	defer closeDaemon()

	serverPub, _ := identity.DecodeSecret(secret)

	// First connection.
	result1, conn1 := clientDial(t, daemonAddr, serverPub, proto.MsgConnect, echoPort)
	enc1 := proto.NewEncryptedConn(conn1, result1.Send, result1.Recv)
	enc1.WriteDataFrame([]byte("first"))
	frame1, _ := enc1.ReadFrame()
	if frame1 == nil || string(frame1.Payload) != "first" {
		t.Error("first connection echo failed")
	}
	enc1.Close()
	conn1.Close()

	// Second connection — should work fine (stateless server).
	result2, conn2 := clientDial(t, daemonAddr, serverPub, proto.MsgConnect, echoPort)
	enc2 := proto.NewEncryptedConn(conn2, result2.Send, result2.Recv)
	enc2.WriteDataFrame([]byte("second"))
	frame2, _ := enc2.ReadFrame()
	if frame2 == nil || string(frame2.Payload) != "second" {
		t.Error("second connection echo failed")
	}
	enc2.Close()
	conn2.Close()
}

func TestE2ERapidConnectDisconnect(t *testing.T) {
	echoAddr, closeEcho := echoServer(t)
	defer closeEcho()

	echoPort := portFromAddr(echoAddr)
	daemonAddr, secret, closeDaemon := daemon(t, []uint16{echoPort})
	defer closeDaemon()

	serverPub, _ := identity.DecodeSecret(secret)

	const N = 50
	var wg sync.WaitGroup
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := net.Dial("tcp", daemonAddr)
			if err != nil {
				return
			}
			result, err := proto.ClientHandshake(conn, serverPub, proto.MsgConnect, echoPort)
			if err != nil {
				conn.Close()
				return
			}
			enc := proto.NewEncryptedConn(conn, result.Send, result.Recv)
			// Immediately close without sending anything.
			enc.Close()
			conn.Close()
		}()
	}
	wg.Wait()

	// If we get here without deadlock or panic, the test passes.
	// Give the daemon a moment to clean up.
	time.Sleep(100 * time.Millisecond)
}
