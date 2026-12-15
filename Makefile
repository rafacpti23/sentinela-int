# Desenvolvimento fora do Docker (precisa de Go 1.27+ e acesso à internet).
VENDOR = internal/web/static/vendor

deps:
	go mod download

vendor:
	curl -fsSL https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/lib/xterm.js -o $(VENDOR)/xterm.js
	curl -fsSL https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/css/xterm.css -o $(VENDOR)/xterm.css
	curl -fsSL https://cdn.jsdelivr.net/npm/@xterm/addon-fit@0.10.0/lib/addon-fit.js -o $(VENDOR)/addon-fit.js
	curl -fsSL https://cdn.jsdelivr.net/npm/qrcode-generator@1.4.4/qrcode.js -o $(VENDOR)/qrcode.js
	@if command -v sha256sum >/dev/null 2>&1; then sha256sum -c vendor.sha256; else shasum -a 256 -c vendor.sha256; fi

build: deps vendor
	CGO_ENABLED=0 go build -o bin/sentinela ./cmd/server
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o bin/agents/sentinela-agent-linux-amd64 ./cmd/agent
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o bin/agents/sentinela-agent-linux-arm64 ./cmd/agent

run: build
	SENTINELA_AGENT_DIR=bin/agents SENTINELA_PUBLIC_URL=http://localhost:8080 bin/sentinela

test:
	go test ./...

.PHONY: deps vendor build run test
