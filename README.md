# keyva-grpc

Stateless gRPC proxy for [Keyva](https://github.com/keyva-io/keyva). Connects to a Keyva server over TCP and exposes the full command set as a gRPC API.

## Quick start

```bash
# Start Keyva server
docker run -d keyva

# Start gRPC proxy
docker run -d keyva-grpc --upstream keyva://keyva:6399

# Use with grpcurl
grpcurl -plaintext localhost:50051 keyva.v1.Keyva/Health
```

## Build

```bash
cargo build --release
```

Requires `protoc` (Protocol Buffers compiler) to be installed.

## Usage

```
keyva-grpc [OPTIONS]

Options:
    --upstream <URI>    Upstream Keyva server URI [default: keyva://127.0.0.1:6399]
    --bind <ADDR>       gRPC listen address [default: 0.0.0.0:50051]
```

## Docker

```bash
docker build -t keyva-grpc .
docker run -p 50051:50051 keyva-grpc --upstream keyva://host.docker.internal:6399
```
