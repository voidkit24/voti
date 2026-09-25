# syntax=docker/dockerfile:1
# ==============================================================================
# VOTI Go engine: static binary on scratch (~10MB image).
# ==============================================================================

# go.mod requires Go 1.27.1, so the builder must be 1.27+.
FROM golang:1.27-alpine AS build
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /src
RUN apk add --no-cache ca-certificates
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-w -s" -o /out/voti-engine ./cmd/server

FROM scratch
# CA roots are needed to fetch the HTTPS threat feeds.
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/voti-engine /voti-engine
USER 65534:65534
ENV PORT=8080 LOG_FORMAT=json
EXPOSE 8080
# The binary probes its own /api/v1/health, as scratch has no curl/wget.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["/voti-engine", "-healthcheck"]
ENTRYPOINT ["/voti-engine"]
