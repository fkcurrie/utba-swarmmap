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
FROM alpine:3.21.3

# hadolint ignore=DL3018
RUN apk add --no-cache tzdata
WORKDIR /app
COPY --from=builder /app/server /app/server
COPY --from=builder /src/templates /app/templates/
# Copy static assets - they should be provided in the build context at backend/static
# We remove the wildcard to ensure the build fails if the static directory is missing,
# as it is required for proper frontend functionality when served by the backend.
COPY static /app/static/

ENV PORT=8080
EXPOSE 8080
CMD ["/app/server"]
