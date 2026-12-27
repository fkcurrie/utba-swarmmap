# Copyright (c) 2026 Frank Currie (frank@sfle.ca)

# STAGE 1: Build the application
FROM golang:1.26.12-alpine AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
ARG BUILD_VERSION=unknown
ARG BUILD_DATE=unknown
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-X 'main.version=${BUILD_VERSION}' -X 'main.buildDate=${BUILD_DATE}'" -o /app/server .

# STAGE 2: Create the final, minimal image
FROM alpine:3.21.10

# hadolint ignore=DL3017,DL3018
RUN apk upgrade --no-cache && \
    apk add --no-cache tzdata && \
    addgroup -S -g 10001 app && \
    adduser -S -D -u 10001 -G app app
WORKDIR /app
COPY --from=builder --chown=app:app /app/server /app/server
COPY --from=builder --chown=app:app /src/templates /app/templates/
# Copy static assets - they should be provided in the build context at backend/static
# We remove the wildcard to ensure the build fails if the static directory is missing,
# as it is required for proper frontend functionality when served by the backend.
COPY --chown=app:app static /app/static/

USER app
ENV PORT=8080
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD wget -qO- "http://127.0.0.1:${PORT}/healthz" >/dev/null 2>&1 || exit 1
CMD ["/app/server"]
