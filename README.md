# PortAvail

Secure TCP port forwarding over encrypted tunnels. Like `ssh -L`, but as a
standalone daemon with no shell access, no control channel, and no persistent
state.

**portavaild** listens on a single TCP port and forwards authenticated
connections to an allowlisted set of local services. **portavailc** listens on
local ports and tunnels each incoming connection through an encrypted channel to
the daemon.

Every connection gets its own TCP stream, its own Noise_NK handshake, and its
own session keys. Forward secrecy is provided by ephemeral X25519 keys on both
sides.

## Install

```bash
go install github.com/magik6k/portavaild/cmd/portavaild@latest
go install github.com/magik6k/portavaild/cmd/portavailc@latest
```

Or build from source:

```bash
git clone https://github.com/magik6k/portavaild.git
cd portavaild
go build ./cmd/portavaild
go build ./cmd/portavailc
```

## Quick Start

### Server

```bash
# Start the daemon, exposing local ports 22 and 5432
portavaild --listen :7100 --ports 22,5432

# Output:
# Identity: portavail1:K3Jd8f...
# Listening on :7100, forwarding ports: [22 5432]
```

On first run, a keypair is generated and saved to `portavail.key`. The printed
identity secret is what clients need to connect.

### Client

```bash
# Forward local 2222 -> server's 22, local 5432 -> server's 5432
portavailc --server 1.2.3.4:7100 \
  --secret 'portavail1:K3Jd8f...' \
  -L 2222:22 -L 5432

# Verify connectivity
portavailc --server 1.2.3.4:7100 \
  --secret 'portavail1:K3Jd8f...' \
  --ping
```

Port mapping syntax:
- `-L 2222:22` -- listen on local 2222, forward to remote 22
- `-L 5432` -- same port on both sides

## Protocol

Noise_NK_25519_ChaChaPoly_SHA256 with length-prefixed AEAD transport frames.
See [spec.md](spec.md) for the full wire protocol specification.

**Security properties:**
- All traffic encrypted (ChaCha20-Poly1305)
- Server authenticated via static X25519 key
- Forward secrecy via ephemeral keys
- AEAD integrity on every frame
- No client identity -- knowing the server secret is the sole credential

## Systemd Deployment

A sample unit file is included in [`deploy/portavaild.service`](deploy/portavaild.service).

```bash
sudo cp portavaild /usr/local/bin/
sudo cp deploy/portavaild.service /etc/systemd/system/
sudo systemctl enable --now portavaild
sudo journalctl -u portavaild  # get the identity secret
```

## Testing

```bash
go test ./... -race
```

## License

MIT
