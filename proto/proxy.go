package proto

import (
	"context"
	"io"
	"log"
	"net"
	"sync"
)

// Proxy bidirectionally copies data between a local TCP connection and an
// encrypted connection, handling half-close semantics correctly.
//
// It blocks until both directions are done or an error occurs.
func Proxy(ctx context.Context, local *net.TCPConn, encrypted *EncryptedConn) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// When the context is cancelled (externally or by us), close the
	// connections to unblock any goroutines stuck on Read.
	go func() {
		<-ctx.Done()
		local.Close()
		encrypted.Close()
	}()

	var wg sync.WaitGroup
	wg.Add(2)

	// local -> encrypted
	go func() {
		defer wg.Done()
		proxyLocalToEncrypted(ctx, cancel, local, encrypted)
	}()

	// encrypted -> local
	go func() {
		defer wg.Done()
		proxyEncryptedToLocal(ctx, cancel, encrypted, local)
	}()

	wg.Wait()

	// Ensure everything is torn down. Close is idempotent for net.TCPConn.
	cancel()
	local.Close()
	encrypted.Close()
}

// proxyLocalToEncrypted reads from the local TCP socket and sends encrypted
// DATA frames. On EOF (local closed write), sends a FIN frame.
func proxyLocalToEncrypted(ctx context.Context, cancel context.CancelFunc, local *net.TCPConn, encrypted *EncryptedConn) {
	buf := make([]byte, MaxPayloadSize)
	for {
		// Check context before blocking on read.
		select {
		case <-ctx.Done():
			return
		default:
		}

		n, err := local.Read(buf)
		if n > 0 {
			if werr := encrypted.WriteDataFrame(buf[:n]); werr != nil {
				log.Printf("proxy: write to encrypted: %v", werr)
				cancel()
				return
			}
		}
		if err != nil {
			if err == io.EOF {
				// Local side closed write — send FIN.
				if werr := encrypted.WriteFINFrame(); werr != nil {
					log.Printf("proxy: write FIN: %v", werr)
				}
			} else {
				// Read error — tear down.
				select {
				case <-ctx.Done():
				default:
					log.Printf("proxy: read from local: %v", err)
				}
				cancel()
			}
			return
		}
	}
}

// proxyEncryptedToLocal reads encrypted frames and writes decrypted payload
// to the local TCP socket. On FIN frame, calls CloseWrite on local.
func proxyEncryptedToLocal(ctx context.Context, cancel context.CancelFunc, encrypted *EncryptedConn, local *net.TCPConn) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		frame, err := encrypted.ReadFrame()
		if err != nil {
			select {
			case <-ctx.Done():
			default:
				log.Printf("proxy: read from encrypted: %v", err)
			}
			cancel()
			return
		}

		switch frame.Flag {
		case FlagData:
			if len(frame.Payload) > 0 {
				if _, werr := local.Write(frame.Payload); werr != nil {
					log.Printf("proxy: write to local: %v", werr)
					cancel()
					return
				}
			}
		case FlagFIN:
			// Remote side closed write — propagate half-close.
			if err := local.CloseWrite(); err != nil {
				log.Printf("proxy: CloseWrite on local: %v", err)
			}
			return
		default:
			log.Printf("proxy: unknown frame flag 0x%02x", frame.Flag)
			cancel()
			return
		}
	}
}
