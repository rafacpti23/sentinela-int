package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"sentinela/internal/report"
)

type reportT = report.Report

// Tipos de aviso. A chave vai para o arquivo de dados; o rótulo aparece nas Configurações.
var notifyKinds = []struct {
	Key, Label string
	Default    bool
}{
	{"down", "Servidor fora do ar e quando volta", true},
	{"new_ip", "Login SSH vindo de um IP nunca visto no servidor", true},
	{"panel_block", "IP bloqueado por errar a senha do painel 5 vezes", true},
	{"panel_login", "Login no painel com sucesso", false},
	{"reveal", "Senha ou chave de servidor exibida ou copiada no painel", true},
	{"ssh_change", "Mudança no SSH feita pelo painel (chave, IP liberado, só chave, porta)", true},
	{"security", "Proteção desligada no servidor: firewall ou fail2ban parou, SSH voltou a aceitar senha", true},
	{"disk", "Disco acima de 90%", true},
	{"updates", "Atualizações de segurança iniciadas pelo painel", true},
	{"docker_change", "Ação em containers feita pelo painel (iniciar, parar, escalar, imagens…)", true},
}

// Notify guarda a integração com o papi-go (WhatsApp).
type Notify struct {
	PapiURL      string          `json:"papi_url"`
	PapiInstance string          `json:"papi_instance"`
	PapiKeyEnc   string          `json:"papi_key_enc,omitempty"`
	Recipients   []string        `json:"recipients"`
	Kinds        map[string]bool `json:"kinds"`
}

func (n *Notify) wants(kind string) bool {
	if v, ok := n.Kinds[kind]; ok {
		return v
	}
	for _, k := range notifyKinds {
		if k.Key == kind {
			return k.Default
		}
	}
	return true
}

var (
	reInstance  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	reGroupJID  = regexp.MustCompile(`^[0-9-]{5,40}@g\.us$`)
	reNonDigits = regexp.MustCompile(`\D`)
)

// cleanRecipient aceita telefone com DDI (só dígitos ficam) ou JID de grupo.
func cleanRecipient(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if reGroupJID.MatchString(s) {
		return s, true
	}
	d := reNonDigits.ReplaceAllString(s, "")
	return d, len(d) >= 10 && len(d) <= 15
}

// notify registra o alerta no log e envia pelos canais configurados que querem esse tipo.
func (a *App) notify(kind, msg string) {
	log.Printf("ALERTA [%s]: %s", kind, msg)
	var n Notify
	a.store.View(func(d *Data) {
		if d.Notify != nil {
			n = *d.Notify
		}
	})
	if !n.wants(kind) {
		return
	}
	if a.cfg.TelegramToken != "" && a.cfg.TelegramChat != "" {
		go a.sendTelegram(msg)
	}
	if n.PapiURL != "" && len(n.Recipients) > 0 {
		go func() {
			if err := a.sendWhatsApp(n, "🛡️ *Sentinela*\n"+msg); err != nil {
				log.Printf("WhatsApp: %v", err)
			}
		}()
	}
}

func (a *App) sendTelegram(msg string) {
	c := http.Client{Timeout: 15 * time.Second}
	resp, err := c.Post("https://api.telegram.org/bot"+a.cfg.TelegramToken+"/sendMessage",
		"application/x-www-form-urlencoded",
		strings.NewReader(url.Values{"chat_id": {a.cfg.TelegramChat}, "text": {"Sentinela: " + msg}}.Encode()))
	if err != nil {
		log.Print("Telegram: falha ao enviar o alerta") // sem %v: o erro inclui a URL com o token
		return
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		log.Printf("Telegram respondeu %s", resp.Status)
	}
}

// sendWhatsApp envia o texto a cada destinatário pelo papi-go (POST /api/instances/{nome}/send-text).
func (a *App) sendWhatsApp(n Notify, text string) error {
	key, err := a.vault.Open(n.PapiKeyEnc, "papi_key")
	if err != nil {
		return err
	}
	endpoint := strings.TrimRight(n.PapiURL, "/") + "/api/instances/" + url.PathEscape(n.PapiInstance) + "/send-text"
	c := http.Client{Timeout: 20 * time.Second}
	var errs []string
	for _, to := range n.Recipients {
		body, _ := json.Marshal(map[string]string{"jid": to, "message": text})
		req, _ := http.NewRequest("POST", endpoint, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("apikey", key)
		resp, err := c.Do(req)
		if err != nil {
			errs = append(errs, to+": sem resposta do papi-go ("+strings.ReplaceAll(err.Error(), key, "***")+")")
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		var out struct {
			Success *bool  `json:"success"`
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		json.Unmarshal(raw, &out)
		if resp.StatusCode/100 != 2 || (out.Success != nil && !*out.Success) {
			why := out.Error
			if why == "" {
				why = out.Message
			}
			if why == "" {
				why = resp.Status
			}
			errs = append(errs, to+": "+why)
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// reportAlerts compara o relatório novo com o anterior e devolve [tipo, mensagem] do que piorou.
func reportAlerts(name string, old, cur *reportT) (out [][2]string) {
	if old == nil || cur == nil {
		return nil // primeiro relatório: nada para comparar
	}
	if old.Firewall.Active && !cur.Firewall.Active {
		out = append(out, [2]string{"security", "⚠️ " + name + ": firewall (" + old.Firewall.Kind + ") foi DESATIVADO"})
	}
	if old.Fail2ban.Active && !cur.Fail2ban.Active {
		out = append(out, [2]string{"security", "⚠️ " + name + ": fail2ban PAROU"})
	}
	if old.SSHD.PasswordAuth == "no" && cur.SSHD.PasswordAuth == "yes" {
		out = append(out, [2]string{"security", "⚠️ " + name + ": o SSH voltou a aceitar login por senha"})
	}
	if old.SSHD.PermitRootLogin != "yes" && old.SSHD.PermitRootLogin != "" && cur.SSHD.PermitRootLogin == "yes" {
		out = append(out, [2]string{"security", "⚠️ " + name + ": o SSH voltou a aceitar root com senha"})
	}
	pct := func(r *reportT) float64 {
		if r.DiskTotalGB == 0 {
			return 0
		}
		return 100 * r.DiskUsedGB / r.DiskTotalGB
	}
	if p := pct(cur); p >= 90 && pct(old) < 90 {
		out = append(out, [2]string{"disk", fmt.Sprintf("💾 %s: disco / em %.0f%% (%.0f de %.0f GB)", name, p, cur.DiskUsedGB, cur.DiskTotalGB)})
	}
	return out
}

// ---------- API das Configurações ----------

type notifyView struct {
	PapiURL      string          `json:"papi_url"`
	PapiInstance string          `json:"papi_instance"`
	HasKey       bool            `json:"has_key"`
	Recipients   []string        `json:"recipients"`
	Kinds        map[string]bool `json:"kinds"`
	KindLabels   []any           `json:"kind_labels"`
}

func (a *App) notifyView() notifyView {
	var n Notify
	a.store.View(func(d *Data) {
		if d.Notify != nil {
			n = *d.Notify
		}
	})
	v := notifyView{PapiURL: n.PapiURL, PapiInstance: n.PapiInstance, HasKey: n.PapiKeyEnc != "",
		Recipients: n.Recipients, Kinds: map[string]bool{}}
	if v.Recipients == nil {
		v.Recipients = []string{}
	}
	for _, k := range notifyKinds {
		v.Kinds[k.Key] = n.wants(k.Key)
		v.KindLabels = append(v.KindLabels, map[string]string{"key": k.Key, "label": k.Label})
	}
	return v
}

func (a *App) hNotifyGet(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, a.notifyView()) }

func (a *App) hNotifySave(w http.ResponseWriter, r *http.Request) {
	var in struct {
		PapiURL      string          `json:"papi_url"`
		PapiInstance string          `json:"papi_instance"`
		PapiKey      string          `json:"papi_key"` // vazio = manter a atual
		Recipients   []string        `json:"recipients"`
		Kinds        map[string]bool `json:"kinds"`
	}
	if !readJSON(w, r, &in, 1<<16) {
		return
	}
	in.PapiURL, in.PapiInstance = strings.TrimRight(strings.TrimSpace(in.PapiURL), "/"), strings.TrimSpace(in.PapiInstance)
	n := Notify{PapiURL: in.PapiURL, PapiInstance: in.PapiInstance, Kinds: map[string]bool{}, Recipients: []string{}}
	for _, k := range notifyKinds {
		if v, ok := in.Kinds[k.Key]; ok {
			n.Kinds[k.Key] = v
		}
	}
	seen := map[string]bool{}
	for _, raw := range in.Recipients {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		to, ok := cleanRecipient(raw)
		if !ok {
			writeErr(w, 422, "Número inválido: \""+raw+"\". Use DDI + DDD + número (ex.: 5582999998888) ou o JID de um grupo (…@g.us).")
			return
		}
		if !seen[to] {
			seen[to] = true
			n.Recipients = append(n.Recipients, to)
		}
	}
	if n.PapiURL != "" {
		u, err := url.Parse(n.PapiURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
			writeErr(w, 422, "Endereço do papi-go inválido. Use algo como https://papi.exemplo.com.br")
			return
		}
		if !reInstance.MatchString(n.PapiInstance) {
			writeErr(w, 422, "Informe o nome da instância (letras, números, _ . -).")
			return
		}
	}
	var keyEnc string
	a.store.View(func(d *Data) {
		if d.Notify != nil {
			keyEnc = d.Notify.PapiKeyEnc
		}
	})
	if k := strings.TrimSpace(in.PapiKey); k != "" {
		keyEnc = a.vault.Seal(k, "papi_key")
	}
	if n.PapiURL == "" {
		keyEnc = "" // integração desligada: não guarda a chave à toa
	} else if keyEnc == "" {
		writeErr(w, 422, "Informe a API key da instância.")
		return
	}
	n.PapiKeyEnc = keyEnc
	a.store.UpdateNow(func(d *Data) {
		d.Notify = &n
		d.addEvent(Event{Kind: "admin", IP: a.clientIP(r), Detail: "Configuração de avisos por WhatsApp alterada"})
	})
	writeJSON(w, 200, a.notifyView())
}

func (a *App) hNotifyTest(w http.ResponseWriter, r *http.Request) {
	var n Notify
	a.store.View(func(d *Data) {
		if d.Notify != nil {
			n = *d.Notify
		}
	})
	if n.PapiURL == "" || len(n.Recipients) == 0 {
		writeErr(w, 422, "Salve o endereço, a instância, a API key e pelo menos um número antes de testar.")
		return
	}
	if err := a.sendWhatsApp(n, "🛡️ *Sentinela*\nTeste de aviso: a integração com o WhatsApp está funcionando."); err != nil {
		writeErr(w, 422, "O papi-go recusou o envio: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "sent": len(n.Recipients)})
}
