FROM rust:1-bookworm AS builder
WORKDIR /build
COPY . .
RUN apt-get update && apt-get install -y protobuf-compiler
RUN cargo build --release

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /build/target/release/keyva-grpc /keyva-grpc
USER nonroot:nonroot
EXPOSE 50051
ENTRYPOINT ["/keyva-grpc"]
