// portavaild is the PortAvail server daemon. It listens on a single TCP port
// and forwards authenticated, encrypted connections to allowlisted local ports.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/flynn/noise"

	"github.com/magik6k/portavaild/identity"
	"github.com/magik6k/portavaild/proto"
)

func main() {
	listen := flag.String("listen", ":7100", "address to listen on")
	keyFile := flag.String("key-file", "portavail.key", "path to private key file")
	portsFlag := flag.String("ports", "", "comma-separated list of allowed target ports (required)")
	flag.Parse()

	if *portsFlag == "" {
		fmt.Fprintln(os.Stderr, "error: --ports is required")
		flag.Usage()
		os.Exit(1)
	}

	// Parse allowed ports.
	allowedPorts, portList, err := parsePorts(*portsFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	// Load or generate identity.
	kp, err := identity.LoadOrGenerate(*keyFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	secret := identity.EncodeSecret(kp.Public)
	fmt.Printf("Identity: %s\n", secret)
	fmt.Printf("Listening on %s, forwarding ports: %v\n", *listen, portList)

	staticKey := noise.DHKey{
		Private: kp.Private[:],
		Public:  kp.Public[:],
	}

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	// Accept loop.
	go func() {
		<-ctx.Done()
		ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				log.Println("shutting down")
				return
			default:
			}
			log.Printf("accept: %v", err)
			continue
		}
		go handleConn(ctx, conn, staticKey, allowedPorts)
	}
}

func handleConn(ctx context.Context, conn net.Conn, staticKey noise.DHKey, allowedPorts map[uint16]bool) {
	defer func() {
		// Ensure connection is closed if we return early (before proxy takes over).
		conn.Close()
	}()

	// Phase 1: Read the client's handshake message.
	pending, err := proto.ServerHandshakeRead(conn, staticKey)
	if err != nil {
		log.Printf("handshake from %s: %v", conn.RemoteAddr(), err)
		return
	}

	// Ping: complete the handshake with OK and return.
	if pending.MsgType == proto.MsgPing {
		if _, err := pending.Complete(proto.StatusOK); err != nil {
			log.Printf("handshake complete (ping) %s: %v", conn.RemoteAddr(), err)
			return
		}
		log.Printf("ping from %s: OK", conn.RemoteAddr())
		return
	}

	// Check port allowlist.
	if !allowedPorts[pending.TargetPort] {
		if _, err := pending.Complete(proto.StatusPortNotAllowed); err != nil {
			log.Printf("handshake complete (reject) %s: %v", conn.RemoteAddr(), err)
		} else {
			log.Printf("rejected %s: port %d not allowed", conn.RemoteAddr(), pending.TargetPort)
		}
		return
	}

	// Attempt to connect to the target before completing the handshake.
	targetAddr := fmt.Sprintf("127.0.0.1:%d", pending.TargetPort)
	targetConn, dialErr := net.Dial("tcp", targetAddr)
	if dialErr != nil {
		log.Printf("connect to %s failed: %v", targetAddr, dialErr)
		if _, err := pending.Complete(proto.StatusConnectFailed); err != nil {
			log.Printf("handshake complete (connect failed) %s: %v", conn.RemoteAddr(), err)
		}
		return
	}

	targetTCP, ok := targetConn.(*net.TCPConn)
	if !ok {
		log.Printf("target connection is not TCP")
		targetConn.Close()
		if _, err := pending.Complete(proto.StatusConnectFailed); err != nil {
			log.Printf("handshake complete (not tcp) %s: %v", conn.RemoteAddr(), err)
		}
		return
	}

	// Phase 2: Target connected — complete the handshake with OK.
	result, err := pending.Complete(proto.StatusOK)
	if err != nil {
		log.Printf("handshake complete %s: %v", conn.RemoteAddr(), err)
		targetTCP.Close()
		return
	}

	// Enable keepalive.
	targetTCP.SetKeepAlive(true)
	if tc, ok := conn.(*net.TCPConn); ok {
		tc.SetKeepAlive(true)
	}

	encrypted := proto.NewEncryptedConn(conn, result.Send, result.Recv)

	log.Printf("proxying %s -> 127.0.0.1:%d", conn.RemoteAddr(), pending.TargetPort)
	proto.Proxy(ctx, targetTCP, encrypted)
	log.Printf("done proxying %s -> 127.0.0.1:%d", conn.RemoteAddr(), pending.TargetPort)
}

func parsePorts(s string) (map[uint16]bool, []uint16, error) {
	parts := strings.Split(s, ",")
	m := make(map[uint16]bool, len(parts))
	list := make([]uint16, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		port, err := strconv.ParseUint(p, 10, 16)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid port %q: %w", p, err)
		}
		if port == 0 {
			return nil, nil, fmt.Errorf("port 0 is not valid")
		}
		u := uint16(port)
		if !m[u] {
			m[u] = true
			list = append(list, u)
		}
	}
	if len(m) == 0 {
		return nil, nil, fmt.Errorf("no ports specified")
	}
	return m, list, nil
}
