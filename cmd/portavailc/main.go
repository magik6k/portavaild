// portavailc is the PortAvail client. It listens on local ports and tunnels
// connections to a portavaild server over encrypted channels.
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
	"sync"
	"syscall"

	"github.com/magik6k/portavaild/identity"
	"github.com/magik6k/portavaild/proto"
)

// portMapping represents a -L local:remote port mapping.
type portMapping struct {
	LocalPort  uint16
	RemotePort uint16
}

// arrayFlags allows multiple -L flags.
type arrayFlags []string

func (a *arrayFlags) String() string { return strings.Join(*a, ", ") }
func (a *arrayFlags) Set(value string) error {
	*a = append(*a, value)
	return nil
}

func main() {
	server := flag.String("server", "", "server address (host:port)")
	secret := flag.String("secret", "", "server connection secret (portavail1:...)")
	ping := flag.Bool("ping", false, "ping the server and exit")
	var lFlags arrayFlags
	flag.Var(&lFlags, "L", "port mapping: local:remote or port (repeatable)")
	flag.Parse()

	if *server == "" {
		fmt.Fprintln(os.Stderr, "error: --server is required")
		flag.Usage()
		os.Exit(1)
	}
	if *secret == "" {
		fmt.Fprintln(os.Stderr, "error: --secret is required")
		flag.Usage()
		os.Exit(1)
	}

	serverPub, err := identity.DecodeSecret(*secret)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	if *ping {
		doPing(*server, serverPub)
		return
	}

	if len(lFlags) == 0 {
		fmt.Fprintln(os.Stderr, "error: at least one -L mapping is required (or use --ping)")
		flag.Usage()
		os.Exit(1)
	}

	mappings, err := parseMappings(lFlags)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	var wg sync.WaitGroup
	for _, m := range mappings {
		wg.Add(1)
		go func(m portMapping) {
			defer wg.Done()
			runListener(ctx, *server, serverPub, m)
		}(m)
	}

	<-ctx.Done()
	log.Println("shutting down")
	wg.Wait()
}

func doPing(server string, serverPub [32]byte) {
	conn, err := net.Dial("tcp", server)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ping: connect to %s failed: %v\n", server, err)
		os.Exit(1)
	}
	defer conn.Close()

	result, err := proto.ClientHandshake(conn, serverPub, proto.MsgPing, 0)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ping: handshake failed: %v\n", err)
		os.Exit(1)
	}

	if result.Status != proto.StatusOK {
		fmt.Fprintf(os.Stderr, "ping: server returned status 0x%02x\n", result.Status)
		os.Exit(1)
	}

	fmt.Println("pong")
}

func runListener(ctx context.Context, server string, serverPub [32]byte, m portMapping) {
	addr := fmt.Sprintf("127.0.0.1:%d", m.LocalPort)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("listen %s: %v", addr, err)
	}
	defer ln.Close()

	log.Printf("listening on %s -> remote port %d", addr, m.RemotePort)

	// Close listener on context cancellation.
	go func() {
		<-ctx.Done()
		ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
			}
			log.Printf("accept on %s: %v", addr, err)
			continue
		}
		go handleClientConn(ctx, conn, server, serverPub, m.RemotePort)
	}
}

func handleClientConn(ctx context.Context, localConn net.Conn, server string, serverPub [32]byte, remotePort uint16) {
	defer localConn.Close()

	localTCP, ok := localConn.(*net.TCPConn)
	if !ok {
		log.Printf("local connection is not TCP")
		return
	}
	localTCP.SetKeepAlive(true)

	// Dial the server.
	serverConn, err := net.Dial("tcp", server)
	if err != nil {
		log.Printf("connect to server %s: %v", server, err)
		return
	}
	defer serverConn.Close()

	if tc, ok := serverConn.(*net.TCPConn); ok {
		tc.SetKeepAlive(true)
	}

	// Perform handshake.
	result, err := proto.ClientHandshake(serverConn, serverPub, proto.MsgConnect, remotePort)
	if err != nil {
		log.Printf("handshake with %s for port %d: %v", server, remotePort, err)
		return
	}

	if result.Status != proto.StatusOK {
		log.Printf("server rejected connection to port %d: status=0x%02x", remotePort, result.Status)
		return
	}

	encrypted := proto.NewEncryptedConn(serverConn, result.Send, result.Recv)

	proto.Proxy(ctx, localTCP, encrypted)
}

func parseMappings(flags []string) ([]portMapping, error) {
	var mappings []portMapping
	for _, f := range flags {
		f = strings.TrimSpace(f)
		m, err := parseOneMapping(f)
		if err != nil {
			return nil, fmt.Errorf("invalid mapping %q: %w", f, err)
		}
		mappings = append(mappings, m)
	}
	return mappings, nil
}

func parseOneMapping(s string) (portMapping, error) {
	parts := strings.SplitN(s, ":", 2)
	if len(parts) == 1 {
		// Single port: same on both sides.
		port, err := parsePort(parts[0])
		if err != nil {
			return portMapping{}, err
		}
		return portMapping{LocalPort: port, RemotePort: port}, nil
	}
	local, err := parsePort(parts[0])
	if err != nil {
		return portMapping{}, fmt.Errorf("local port: %w", err)
	}
	remote, err := parsePort(parts[1])
	if err != nil {
		return portMapping{}, fmt.Errorf("remote port: %w", err)
	}
	return portMapping{LocalPort: local, RemotePort: remote}, nil
}

func parsePort(s string) (uint16, error) {
	port, err := strconv.ParseUint(strings.TrimSpace(s), 10, 16)
	if err != nil {
		return 0, err
	}
	if port == 0 {
		return 0, fmt.Errorf("port 0 is not valid")
	}
	return uint16(port), nil
}
