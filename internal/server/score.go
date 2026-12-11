package server

import (
	"errors"
	"fmt"
	"strings"

	"sentinela/internal/report"
)

var errInvalidKey = errors.New("SENTINELA_MASTER_KEY inválida: precisa ser 32 bytes em base64 (gere com: openssl rand -base64 32)")

type ScoreItem struct {
	OK      bool   `json:"ok"`
	Label   string `json:"label"`
	Detail  string `json:"detail"`
	Penalty int    `json:"penalty"` // pontos perdidos quando não está ok
}

type Score struct {
	Value int         `json:"value"`
	Items []ScoreItem `json:"items"`
}

// Portas que quase nunca deveriam escutar em todas as interfaces.
var sensitivePorts = map[int]string{
	2375: "Docker API", 3306: "MySQL", 5432: "PostgreSQL", 5984: "CouchDB", 6379: "Redis",
	9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
}

// computeScore dá uma nota de 0 a 100 e explica cada desconto.
func computeScore(r *report.Report) *Score {
	s := &Score{Value: 100}
	add := func(ok bool, penalty int, label, detail string) {
		s.Items = append(s.Items, ScoreItem{OK: ok, Label: label, Detail: detail, Penalty: penalty})
		if !ok {
			s.Value -= penalty
		}
	}

	fw := r.Firewall
	switch {
	case fw.Active:
		d := fw.Kind
		if fw.Default != "" {
			d += " · padrão: " + fw.Default
		}
		add(true, 25, "Firewall ativo", d)
	case fw.Kind == "nenhum":
		add(false, 25, "Firewall", "nenhum firewall encontrado")
	default:
		add(false, 25, "Firewall", fw.Kind+" instalado, mas desativado")
	}

	f2b := r.Fail2ban
	switch {
	case f2b.Active:
		banned := 0
		for _, j := range f2b.Jails {
			banned += j.Banned
		}
		add(true, 20, "Fail2ban ativo", fmt.Sprintf("%d jail(s), %d IP(s) banido(s) agora", len(f2b.Jails), banned))
	case f2b.Installed:
		add(false, 20, "Fail2ban", "instalado, mas parado")
	default:
		add(false, 20, "Fail2ban", "não instalado")
	}

	if v := r.SSHD.PasswordAuth; v != "" {
		add(v == "no", 15, "SSH sem login por senha", "PasswordAuthentication "+v)
	}
	if v := r.SSHD.PermitRootLogin; v != "" {
		add(v != "yes", 10, "SSH sem root por senha", "PermitRootLogin "+v)
	}

	u := r.Updates
	if u.Manager != "" {
		add(u.Security == 0, 10, "Atualizações de segurança em dia",
			fmt.Sprintf("%d de segurança, %d no total (%s)", u.Security, u.Pending, u.Manager))
	}
	add(!u.RebootRequired, 5, "Sem reinício pendente", map[bool]string{true: "o sistema pede reinício", false: "ok"}[u.RebootRequired])

	var exposed []string
	for _, p := range r.Ports {
		if name, ok := sensitivePorts[p.Port]; ok && p.Public && p.Proto == "tcp" {
			exposed = append(exposed, fmt.Sprintf("%s (%d)", name, p.Port))
		}
	}
	if len(exposed) == 0 {
		add(true, 15, "Bancos e APIs internas não expostos", "nenhuma porta sensível escutando fora do loopback")
	} else {
		penalty, note := 15, ""
		if fw.Active {
			penalty, note = 5, " — confira se o firewall bloqueia (portas publicadas pelo Docker ignoram o ufw)"
		}
		add(false, penalty, "Portas sensíveis escutando em todas as interfaces", strings.Join(exposed, ", ")+note)
	}

	if s.Value < 0 {
		s.Value = 0
	}
	return s
}
