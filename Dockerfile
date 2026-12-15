# syntax=docker/dockerfile:1
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .

# Terminal do navegador (xterm.js): versões fixas, embutidas no binário do painel.
ADD https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/lib/xterm.js   internal/web/static/vendor/xterm.js
ADD https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/css/xterm.css  internal/web/static/vendor/xterm.css
ADD https://cdn.jsdelivr.net/npm/@xterm/addon-fit@0.10.0/lib/addon-fit.js internal/web/static/vendor/addon-fit.js
ADD https://cdn.jsdelivr.net/npm/qrcode-generator@1.4.4/qrcode.js internal/web/static/vendor/qrcode.js
RUN sha256sum -c vendor.sha256

RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/sentinela ./cmd/server \
 && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/agents/sentinela-agent-linux-amd64 ./cmd/agent \
 && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o /out/agents/sentinela-agent-linux-arm64 ./cmd/agent

FROM alpine:3
RUN apk add --no-cache ca-certificates tzdata \
 && adduser -D -u 10001 sentinela \
 && mkdir /data && chown sentinela /data
COPY --from=build /out/ /app/
USER sentinela
ENV SENTINELA_ADDR=:8080 SENTINELA_DATA=/data SENTINELA_AGENT_DIR=/app/agents
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["/app/sentinela"]
