// sentinela: painel de gestão e monitoramento de servidores SSH.
package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"sentinela/internal/server"
)

func env(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func main() {
	cfg := server.Config{
		Addr:          env("SENTINELA_ADDR", ":8080"),
		DataDir:       env("SENTINELA_DATA", "./data"),
		PublicURL:     strings.TrimRight(env("SENTINELA_PUBLIC_URL", ""), "/"),
		AgentDir:      env("SENTINELA_AGENT_DIR", "./agents"),
		TrustProxy:    env("SENTINELA_TRUST_PROXY", "") == "1",
		TelegramToken: env("TELEGRAM_BOT_TOKEN", ""),
		TelegramChat:  env("TELEGRAM_CHAT_ID", ""),
	}
	key, err := server.MasterKeyFromEnv(cfg.DataDir)
	if err != nil {
		log.Fatal(err)
	}
	cfg.MasterKey = key

	app, err := server.New(cfg)
	if err != nil {
		log.Fatal(err)
	}
	if cfg.PublicURL == "" {
		log.Print("AVISO: SENTINELA_PUBLIC_URL não definida; não será possível instalar agentes.")
	} else if strings.HasPrefix(cfg.PublicURL, "http://") {
		log.Print("AVISO: SENTINELA_PUBLIC_URL usa http://; os agentes enviarão dados sem criptografia. Use HTTPS.")
	}

	srv := &http.Server{Addr: cfg.Addr, Handler: app.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		log.Printf("Sentinela ouvindo em %s", cfg.Addr)
		if err := srv.ListenAndServe(); err != http.ErrServerClosed {
			log.Fatal(err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv.Shutdown(ctx)
	app.Close()
}
