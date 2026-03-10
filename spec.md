# PortAvail Protocol Specification

Version: `portavail1`

## Overview

PortAvail is a secure TCP port forwarding utility. A server daemon (`portavaild`)
listens on a single public TCP port and forwards authenticated connections to an
allowlisted set of local services. A client (`portavailc`) listens on local ports
and tunnels each incoming connection to the daemon over an encrypted channel.

Every client connection is independent: new TCP connection, fresh cryptographic
handshake, separate session keys. There is no multiplexing, no persistent control
channel, and no state beyond active proxy sessions.

## Components

### portavaild (server)

- Binds to `0.0.0.0:<port>` (configurable listen address)
- Connects to forwarding targets on `127.0.0.1:<target_port>`
- Maintains a static X25519 identity keypair on disk
- Accepts a configured allowlist of target ports
- On startup, prints the connection secret to stdout

### portavailc (client)

- Binds listeners to `127.0.0.1:<local_port>`
- Configured with: server endpoint, server secret, port mappings
- Stateless; all config is via CLI flags
- Supports a `--ping` mode for connectivity verification

## CLI Interface

```
portavaild --listen :7100 --ports 22,80,443 --key-file ./portavail.key

portavailc --server 1.2.3.4:7100 --secret portavail1:K3Jd8f... -L 2222:22 -L 8080:80
portavailc --server 1.2.3.4:7100 --secret portavail1:K3Jd8f... --ping
```

Port mapping syntax: `-L <local_port>:<target_port>` or `-L <port>` (same port
both sides). Multiple `-L` flags allowed.

## Identity

The server generates a static **X25519 keypair** on first run and saves the
private key to the path specified by `--key-file`. If the file already exists,
the key is loaded from it.

The **connection secret** printed to stdout has the format:

```
portavail1:<base64_raw_encoding_of_32_byte_public_key>
```

The `portavail1` prefix is a version tag. Clients must parse and validate this
prefix before extracting the 32-byte public key. Future incompatible protocol
changes would use a different prefix (e.g. `portavail2`).

Base64 encoding uses raw standard encoding (no padding).

## Protocol

### Wire Format

All multi-byte integers are big-endian.

### Handshake

Every TCP connection from client to server begins with a Noise_NK handshake.

**Noise_NK** means:
- The client (**N**) has no static key; it is anonymous.
- The client knows (**K**) the server's static public key in advance.

Noise parameters: `Noise_NK_25519_ChaChaPoly_SHA256`

#### Message 1: Client -> Server

```
+------------------+--------------------------------------------+
| version (1 byte) | Noise handshake message 1                  |
+------------------+--------------------------------------------+
                   | 32 bytes: client ephemeral pubkey (clear)  |
                   | encrypted payload (3 bytes + 16 byte tag)  |
                   +--------------------------------------------+
```

- `version`: `0x01`
- Encrypted payload (3 bytes plaintext):
  - `msg_type` (1 byte): `0x01` = CONNECT, `0x02` = PING
  - `target_port` (2 bytes, big-endian): requested target port
    (ignored for PING, should be `0x0000`)

#### Message 2: Server -> Client

```
+--------------------------------------------+
| Noise handshake message 2                  |
+--------------------------------------------+
| 32 bytes: server ephemeral pubkey (clear)  |
| encrypted payload (1 byte + 16 byte tag)   |
+--------------------------------------------+
```

- Encrypted payload (1 byte plaintext):
  - `status` (1 byte):
    - `0x00` STATUS_OK
    - `0x01` STATUS_PORT_NOT_ALLOWED
    - `0x02` STATUS_CONNECT_FAILED
    - `0x03` STATUS_PROTOCOL_ERROR

For **PING**: server responds with `STATUS_OK` (or an error status), then both
sides close the TCP connection. No further messages are exchanged.

For **CONNECT** with `STATUS_OK`: the handshake is complete and both sides
transition to the encrypted transport phase. For any non-OK status on CONNECT,
both sides close the TCP connection after message 2.

### Encrypted Transport

After a successful CONNECT handshake, the Noise handshake yields two
`CipherState` objects — one for each direction. All subsequent data is sent as
Noise transport messages with length framing.

#### Frame Format

```
+----------------------------+--------------------------------------+
| frame_length (2 bytes, BE) | Noise transport message              |
+----------------------------+--------------------------------------+
                             | flag (1 byte) | payload (0..16351 B) |
                             | 16-byte AEAD tag                     |
                             +--------------------------------------+
```

- `frame_length` = 1 (flag) + len(payload) + 16 (AEAD tag)
- Maximum `frame_length`: **16368** (1 + 16351 + 16)
- Nonces are managed internally by the Noise CipherState (incrementing counter).

#### Frame Flags

| Flag | Name | Description |
|------|------|-------------|
| `0x00` | DATA | Payload contains TCP data |
| `0x01` | FIN  | Half-close signal; payload is empty, frame_length = 17 |

## TCP Proxy Semantics

Each proxied connection has two goroutines, one per direction. Correct handling
of TCP half-close is required.

### Direction: source -> encrypted channel

1. Read from source TCP socket.
2. On `io.EOF`: send a **FIN** frame, then exit this goroutine.
3. On data: wrap in a **DATA** frame, encrypt, write to the TCP connection
   carrying the encrypted channel.
4. On write error: signal full teardown.

### Direction: encrypted channel -> sink

1. Read a framed message from the TCP connection carrying the encrypted channel.
2. Decrypt the Noise transport message.
3. If **FIN**: call `sink.(*net.TCPConn).CloseWrite()` to propagate the
   half-close to the sink, then exit this goroutine.
4. If **DATA**: write decrypted payload to the sink TCP socket.
5. On any error: signal full teardown.

### Teardown

- Both goroutines share a `context.Context` with a `cancel()` function.
- Any fatal error in either direction cancels the context.
- A `sync.WaitGroup` tracks both goroutines.
- After both goroutines exit, both TCP connections (source and encrypted
  channel) are closed.
- **Graceful**: both directions exchange FIN -> both goroutines exit -> clean close.
- **Error**: one side errors -> context cancelled -> other goroutine unblocks on
  next I/O or context check -> cleanup.

### Connection Hygiene

- TCP keepalive enabled on all connections.
- Configurable idle timeout (default: none). If set, a read deadline is reset on
  every successful read.

## Security Properties

- **Confidentiality**: all post-handshake traffic is encrypted with
  ChaCha20-Poly1305 via Noise transport.
- **Integrity**: AEAD tags on every frame prevent tampering.
- **Server authentication**: the client verifies the server's static key during
  the Noise_NK handshake. A MITM without the server's private key cannot
  complete the handshake.
- **Forward secrecy**: ephemeral X25519 keys on both sides. Compromising the
  server's static key later does not reveal past session traffic.
- **Replay protection**: Noise nonces are monotonically incrementing per
  CipherState. Replayed frames are rejected.
- **Client authorization**: possession of the server's public key (the secret)
  is the sole authorization mechanism. The secret should be treated as a
  credential.
- **Port restriction**: the server enforces an allowlist of target ports.
  Requests for disallowed ports are rejected at handshake time.

## Project Layout

```
portavail/
  go.mod
  spec.md
  cmd/
    portavaild/main.go       server: flags, key management, accept loop
    portavailc/main.go       client: flags, local listeners, dial and handshake
  proto/
    handshake.go             Noise_NK handshake (client + server sides)
    transport.go             framed encrypted reader/writer over net.Conn
    proxy.go                 bidirectional proxy with half-close
  identity/
    identity.go              keypair generation, load/save, secret format
```

## Dependencies

- `github.com/flynn/noise` — Noise protocol framework implementation
- Go standard library: `crypto/rand`, `net`, `encoding/base64`, `flag`, `log`,
  `sync`, `context`, `io`, `strings`, `strconv`, `fmt`, `os`
