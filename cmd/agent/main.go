// sentinela-agent: roda em cada servidor monitorado e envia o estado ao painel.
// Só abre conexões de saída (HTTPS para o painel); não escuta em nenhuma porta.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"os"
	"time"

	"sentinela/internal/agent"
)

type config struct {
	URL      string `json:"url"`      // endereço do painel, ex.: https://painel.exemplo.com
	Token    string `json:"token"`    // token exclusivo deste servidor
	Interval int    `json:"interval"` // segundos entre envios
}

func main() {
	cfgPath := flag.String("config", "/etc/sentinela/agent.json", "arquivo de configuração")
	once := flag.Bool("once", false, "coleta uma vez, imprime o JSON e sai (não envia)")
	version := flag.Bool("version", false, "mostra a versão")
	flag.Parse()

	if *version {
		fmt.Println(agent.Version)
		return
	}
	col := agent.NewCollector()
	if *once {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(col.Collect())
		return
	}

	raw, err := os.ReadFile(*cfgPath)
	if err != nil {
		log.Fatalf("lendo configuração: %v", err)
	}
	var cfg config
	if err := json.Unmarshal(raw, &cfg); err != nil || cfg.URL == "" || cfg.Token == "" {
		log.Fatalf("configuração inválida em %s (url e token são obrigatórios)", *cfgPath)
	}
	if cfg.Interval < 15 {
		cfg.Interval = 60
	}
	log.Printf("sentinela-agent %s enviando para %s a cada %ds", agent.Version, cfg.URL, cfg.Interval)

	client := &http.Client{Timeout: 25 * time.Second}
	for {
		rep := col.Collect()
		body, _ := json.Marshal(rep)
		req, _ := http.NewRequest("POST", cfg.URL+"/api/agent/report", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		switch {
		case err != nil:
			log.Printf("falha ao enviar: %v", err)
		case resp.StatusCode != http.StatusOK:
			log.Printf("painel respondeu %s", resp.Status)
		default:
			// Só avança o cursor de logins quando o painel confirmou o recebimento.
			for _, l := range rep.Logins {
				if l.Time.After(col.LoginsSince) {
					col.LoginsSince = l.Time
				}
			}
			// O painel devolve os IPs públicos dos outros servidores: conexões com eles entram no mapa.
			var ans struct {
				Peers []string `json:"peers"`
			}
			if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&ans) == nil && ans.Peers != nil {
				col.Peers = map[netip.Addr]bool{}
				for _, p := range ans.Peers {
					if ip, err := netip.ParseAddr(p); err == nil {
						col.Peers[ip] = true
					}
				}
			}
		}
		if resp != nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
		jitter := time.Duration(rand.IntN(5000)) * time.Millisecond
		time.Sleep(time.Duration(cfg.Interval)*time.Second + jitter)
	}
}
