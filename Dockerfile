# Builds two images:
#   docker build .                 the broker (default target)
#   docker build --target local .  local mode, for development only

# ----------------------------------------------------------------------- build ---

FROM golang:1.27.5-alpine3.25 AS build

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ ./cmd/...

# ------------------------------------------------------------------------ base ---

FROM alpine:3.25 AS base

# CA certificates for HTTPS requests to the upstream providers.
RUN apk add --no-cache ca-certificates \
    && adduser -D -H -u 10001 app

# The broker reads an optional .env file from its working directory.
WORKDIR /app
USER app

# ----------------------------------------------------------------------- local ---

# The broker with stand-in identity providers and Amazon Cognito. It has its
# own binary: nothing in the broker image can switch into it.
FROM base AS local

USER root
RUN mkdir -p /var/lib/broker-local && chown app /var/lib/broker-local
USER app

COPY --from=build /out/broker-local /usr/local/bin/broker-local

ENV LOCAL_LISTEN_HOST=0.0.0.0 \
    LOCAL_PORT=9443 \
    LOCAL_STATE_DIR=/var/lib/broker-local
VOLUME /var/lib/broker-local
EXPOSE 9443
HEALTHCHECK --interval=5s --timeout=3s --start-period=5s --retries=3 \
    CMD wget -q --spider "http://127.0.0.1:${LOCAL_PORT}/health" || exit 1

ENTRYPOINT ["/usr/local/bin/broker-local"]

# ---------------------------------------------------------------------- broker ---

FROM base AS broker

COPY --from=build /out/broker /usr/local/bin/broker

ENV PORT=3000
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD wget -q --spider "http://127.0.0.1:${PORT}/health" || exit 1

ENTRYPOINT ["/usr/local/bin/broker"]
