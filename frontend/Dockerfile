# Copyright (c) 2026 Frank Currie (frank@sfle.ca)

# STAGE 1: Build the minimal server
FROM golang:1.26.12-alpine AS builder

WORKDIR /app
COPY main.go .

# Build the static file server
RUN CGO_ENABLED=0 GOOS=linux go build -o /app/server main.go

# STAGE 2: Create the final image
FROM alpine:3.21.10

# hadolint ignore=DL3017
RUN apk upgrade --no-cache && \
    addgroup -S -g 10001 app && \
    adduser -S -D -u 10001 -G app app

WORKDIR /app

# Copy the static assets
COPY --chown=app:app static /app/static

# Copy the pre-built binary from the builder stage
COPY --from=builder --chown=app:app /app/server /app/server

USER app

# Expose the port the app runs on
ENV PORT=8080
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD wget -qO- "http://127.0.0.1:${PORT}/healthz" >/dev/null 2>&1 || exit 1

# Run the binary
CMD ["/app/server"]
