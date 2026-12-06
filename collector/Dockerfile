# Multi-stage build for the kube-hardening Phase 2 Go collector.
# Builder stage compiles a static Linux binary; runtime stage uses a minimal non-root image.

FROM golang:1.26-bookworm AS builder

WORKDIR /src

# Download dependencies first for better Docker layer caching.
COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w" -o /out/collector ./cmd/collector

FROM gcr.io/distroless/static-debian12:nonroot

WORKDIR /app
COPY --from=builder /out/collector /app/collector

# Distroless :nonroot runs as UID/GID 65532.
USER 65532:65532

ENTRYPOINT ["/app/collector"]
