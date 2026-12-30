# Resolved 2026-12-11 from the golang:1.27.5-alpine manifest list digest on
# registry-1.docker.io (matches `docker pull golang:1.27.5-alpine && docker
# inspect --format='{{index .RepoDigests 0}}' golang:1.27.5-alpine`).
FROM golang:1.27.5-alpine@sha256:373193bcdbf03ded14f4fce730caddd5fd877bebf719d7829c50a75589e45c8d AS builder

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /mctl-api ./cmd/api
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /alerts-migrate ./cmd/alerts-migrate

FROM alpine:3.24

RUN apk add --no-cache ca-certificates git openssh-client

RUN addgroup -g 1000 app && adduser -D -u 1000 -G app app

COPY --from=builder /mctl-api /usr/local/bin/mctl-api
COPY --from=builder /alerts-migrate /usr/local/bin/alerts-migrate

USER app:app

# Default: run the API server.
ENTRYPOINT ["mctl-api"]
