# Cloudflare Containers image for Numbat.
# Build context must be the repository root (../../), configured via buildContext in cloudflare.config.ts.
# Keep build stages aligned with the root Dockerfile.

# Stage 1: Build React + TypeScript Command Desk SPA
FROM node:22-alpine AS web-builder
WORKDIR /src/web
RUN corepack enable
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY web/ ./
RUN pnpm build

# Stage 2: Build static Go binaries (server, agent, scanner)
FROM golang:1.26-alpine AS go-builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY pkg/ ./pkg/
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/numbat-server ./cmd/numbat-server \
 && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/numbat-scanner ./cmd/numbat-scanner \
 && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/numbat-agent-windows-amd64.exe ./cmd/numbat-agent \
 && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/numbat-agent-linux-amd64 ./cmd/numbat-agent \
 && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o /out/numbat-agent-linux-arm64 ./cmd/numbat-agent \
 && CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o /out/numbat-agent-darwin-arm64 ./cmd/numbat-agent \
 && CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/numbat-agent-darwin-amd64 ./cmd/numbat-agent \
 && (cd /out && sha256sum numbat-agent-* > /out/SHA256SUMS.txt)

# Stage 3: Minimal non-root runtime image (no Node.js runtime in production)
FROM alpine:3.24
RUN apk add --no-cache ca-certificates tzdata \
 && addgroup -g 65532 -S numbat \
 && adduser -u 65532 -S -G numbat numbat \
 && mkdir -p /data /app/web/dist /app/downloads \
 && chown -R 65532:65532 /data /app

WORKDIR /app
COPY --from=go-builder /out/numbat-server /usr/local/bin/numbat-server
COPY --from=go-builder /out/numbat-scanner /usr/local/bin/numbat-scanner
COPY --from=go-builder /out/numbat-agent-windows-amd64.exe /app/downloads/
COPY --from=go-builder /out/numbat-agent-linux-amd64 /app/downloads/
COPY --from=go-builder /out/numbat-agent-linux-arm64 /app/downloads/
COPY --from=go-builder /out/numbat-agent-darwin-arm64 /app/downloads/
COPY --from=go-builder /out/numbat-agent-darwin-amd64 /app/downloads/
COPY --from=go-builder /out/SHA256SUMS.txt /app/downloads/
COPY --from=web-builder /src/web/dist /app/web/dist

USER 65532:65532
EXPOSE 8480
ENV NUMBAT_ADDR=:8480 \
    NUMBAT_DB_PATH=/data/numbat.db \
    NUMBAT_WEB_DIR=/app/web/dist \
    NUMBAT_DOWNLOADS_DIR=/app/downloads \
    NUMBAT_DEMO_MODE=false \
    NUMBAT_COOKIE_SECURE=true \
    NUMBAT_PROXY_COUNT=1

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8480/api/v1/health || exit 1

ENTRYPOINT ["/usr/local/bin/numbat-server"]
