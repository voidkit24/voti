# ==============================================================================
# Multi-stage Dockerfile for VOTI Golang Engine
# Produces an ultra-lightweight, secure container image (~20MB)
# ==============================================================================

FROM golang:1.24-alpine AS builder

WORKDIR /build

# Install git and SSL certificates
RUN apk add --no-cache git ca-certificates tzdata

COPY go.mod go.sum* ./
RUN go mod download || true

COPY . .

# Build statically compiled binary with symbols stripped for minimal size
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-w -s" -o /build/voti-engine ./cmd/server/main.go

# ------------------------------------------------------------------------------
# Final Runtime Container
# ------------------------------------------------------------------------------
FROM alpine:3.20

WORKDIR /app

# Ensure CA certificates are present for TLS connections to public threat feeds
RUN apk add --no-cache ca-certificates tzdata && \
    addgroup -S voti && adduser -S voti -G voti

COPY --from=builder /build/voti-engine /app/voti-engine

USER voti

EXPOSE 8080

ENTRYPOINT ["/app/voti-engine"]
