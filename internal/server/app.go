package server

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"sentinela/internal/report"
	"sentinela/internal/web"
)

type Config struct {
	Addr          string
	DataDir       string
	PublicURL     string // endereço pelo qual os agentes alcançam o painel
	AgentDir      string // onde ficam os binários do agente
	TrustProxy    bool   // confia em X-Forwarded-* (painel atrás de proxy reverso)
	TelegramToken string
	TelegramChat  string
	MasterKey     []byte
}

type App struct {
	cfg         Config
	store       *Store
	vault       *Vault
	sess        sessions
	lim         limiter
	panelSigner ssh.Signer
	panelPub    string
	setupCode   string
	busy        sync.Map // id do servidor -> mudança de SSH em andamento
	totpMu      sync.Mutex
	pendingTOTP string
}

func randRead(b []byte) (int, error) { return rand.Read(b) }

func New(cfg Config) (*App, error) {
	store, err := OpenStore(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	vault, err := NewVault(cfg.MasterKey)
	if err != nil {
		return nil, err
	}
	a := &App{cfg: cfg, store: store, vault: vault}
	a.lim.m = map[string][]time.Time{}
	if err := a.loadPanelKey(); err != nil {
		return nil, err
	}
	var needSetup bool
	store.View(func(d *Data) { needSetup = d.Admin == nil })
	if needSetup {
		a.setupCode = randHex(4)
		log.Printf("==> PRIMEIRO ACESSO: código de configuração: %s (peça no navegador ao criar a senha)", a.setupCode)
	}
	go a.monitorLoop()
	return a, nil
}

func (a *App) Close() { a.store.Flush() }

func (a *App) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/state", a.hState)
	mux.HandleFunc("POST /api/setup", csrf(a.hSetup))
	mux.HandleFunc("POST /api/login", csrf(a.hLogin))
	mux.HandleFunc("POST /api/logout", a.authed(a.hLogout))
	mux.HandleFunc("POST /api/password", a.authed(a.hPassword))
	mux.HandleFunc("GET /api/settings", a.authed(a.hSettings))
	mux.HandleFunc("POST /api/totp/setup", a.authed(a.hTOTPSetup))
	mux.HandleFunc("POST /api/totp/enable", a.authed(a.hTOTPEnable))
	mux.HandleFunc("POST /api/totp/disable", a.authed(a.hTOTPDisable))
	mux.HandleFunc("GET /api/servers", a.authed(a.hList))
	mux.HandleFunc("POST /api/servers", a.authed(a.hCreate))
	mux.HandleFunc("PUT /api/servers/{id}", a.authed(a.hUpdate))
	mux.HandleFunc("DELETE /api/servers/{id}", a.authed(a.hDelete))
	mux.HandleFunc("POST /api/servers/{id}/test", a.authed(a.hTest))
	mux.HandleFunc("POST /api/servers/{id}/agent", a.authed(a.hAgentInstall))
	mux.HandleFunc("POST /api/servers/{id}/reveal", a.authed(a.hReveal))
	mux.HandleFunc("POST /api/servers/{id}/genkey", a.authed(a.hGenKey))
	mux.HandleFunc("POST /api/servers/{id}/containers/{name}/env", a.authed(a.hContainerEnv))
	mux.HandleFunc("PUT /api/servers/{id}/docker-manage", a.authed(a.hDockerManage))
	mux.HandleFunc("PUT /api/servers/{id}/docker-protected", a.authed(a.hDockerProtected))
	mux.HandleFunc("GET /api/servers/{id}/containers/live", a.authed(a.hContainersLive))
	mux.HandleFunc("POST /api/servers/{id}/containers/create", a.authed(a.hContainerCreate))
	mux.HandleFunc("POST /api/servers/{id}/updates/preview", a.authed(a.hUpdatesPreview))
	mux.HandleFunc("POST /api/servers/{id}/updates/simulate", a.authed(a.hUpdatesSimulate))
	mux.HandleFunc("POST /api/servers/{id}/updates/apply", a.authed(a.hUpdatesApply))
	mux.HandleFunc("GET /api/servers/{id}/updates/status", a.authed(a.hUpdatesStatus))
	mux.HandleFunc("POST /api/servers/{id}/kube/{ns}/{name}/action", a.authed(a.hKubeAction))
	mux.HandleFunc("GET /api/servers/{id}/kube/{ns}/{name}/env", a.authed(a.hKubeEnv))
	mux.HandleFunc("POST /api/servers/{id}/kube/{ns}/{name}/env", a.authed(a.hKubeEnv))
	mux.HandleFunc("PUT /api/servers/{id}/kube/{ns}/{name}/env", a.authed(a.hKubeEnvSet))
	mux.HandleFunc("POST /api/servers/{id}/stacks", a.authed(a.hStackCreate))
	mux.HandleFunc("POST /api/servers/{id}/stacks/preview", a.authed(a.hStackCreate))
	mux.HandleFunc("POST /api/servers/{id}/images/pull", a.authed(a.hImagePull))
	mux.HandleFunc("POST /api/servers/{id}/images/prune-preview", a.authed(a.hImagePrunePreview))
	mux.HandleFunc("POST /api/servers/{id}/images/prune", a.authed(a.hImagePrune))
	mux.HandleFunc("POST /api/servers/{id}/services/{name}/action", a.authed(a.hServiceAction))
	mux.HandleFunc("GET /api/servers/{id}/services/{name}/env", a.authed(a.hServiceEnv))
	mux.HandleFunc("POST /api/servers/{id}/services/{name}/env", a.authed(a.hServiceEnv))
	mux.HandleFunc("PUT /api/servers/{id}/services/{name}/env", a.authed(a.hServiceEnvSet))
	mux.HandleFunc("GET /api/servers/{id}/compose/{project}/env", a.authed(a.hComposeEnv))
	mux.HandleFunc("POST /api/servers/{id}/compose/{project}/env", a.authed(a.hComposeEnv))
	mux.HandleFunc("PUT /api/servers/{id}/compose/{project}/env", a.authed(a.hComposeEnvSet))
	mux.HandleFunc("POST /api/servers/{id}/compose/{project}/env/preview", a.authed(a.hComposeEnvSet))
	mux.HandleFunc("POST /api/servers/{id}/containers/{name}/action", a.authed(a.hContainerAction))
	mux.HandleFunc("POST /api/servers/{id}/allow-panel", a.authed(a.hAllowPanel))
	mux.HandleFunc("POST /api/servers/{id}/keys-only", a.authed(a.hKeysOnly))
	mux.HandleFunc("POST /api/servers/{id}/port", a.authed(a.hPort))
	mux.HandleFunc("POST /api/servers/{id}/restore", a.authed(a.hRestore))
	mux.HandleFunc("POST /api/servers/{id}/revoke-panel", a.authed(a.hRevokePanel))
	mux.HandleFunc("POST /api/servers/{id}/restrict", a.authed(a.hRestrict))
	mux.HandleFunc("POST /api/servers/{id}/reopen", a.authed(a.hReopen))
	mux.HandleFunc("POST /api/servers/{id}/people", a.authed(a.hPeopleAdd))
	mux.HandleFunc("POST /api/servers/{id}/people/{pid}/delete", a.authed(a.hPeopleDel))
	mux.HandleFunc("GET /api/events", a.authed(a.hEvents))
	mux.HandleFunc("GET /api/netmap", a.authed(a.hNetMap))
	mux.HandleFunc("PUT /api/canvas/pos", a.authed(a.hCanvasPos))
	mux.HandleFunc("POST /api/canvas/services", a.authed(a.hServiceSave))
	mux.HandleFunc("DELETE /api/canvas/services/{id}", a.authed(a.hServiceDel))
	mux.HandleFunc("POST /api/canvas/links", a.authed(a.hLinkSave))
	mux.HandleFunc("DELETE /api/canvas/links/{id}", a.authed(a.hLinkDel))
	mux.HandleFunc("POST /api/canvas/groups", a.authed(a.hGroupSave))
	mux.HandleFunc("DELETE /api/canvas/groups/{id}", a.authed(a.hGroupDel))
	mux.HandleFunc("PUT /api/canvas/node-net", a.authed(a.hNodeNet))
	mux.HandleFunc("GET /api/notify", a.authed(a.hNotifyGet))
	mux.HandleFunc("PUT /api/notify", a.authed(a.hNotifySave))
	mux.HandleFunc("POST /api/notify/test", a.authed(a.hNotifyTest))
	mux.HandleFunc("POST /api/agent/report", a.hReport)
	mux.HandleFunc("GET /ws/terminal", a.hTerminal)

	static, _ := fs.Sub(web.Files, "static")
	files := http.FileServer(http.FS(static))
	// A Cloudflare troca o no-cache por max-age=86400 em .js/.css. O index (que ela não
	// guarda) aponta para app.js?v=<hash do conteúdo>: cada versão nova tem endereço novo.
	index := versionedIndex(static)
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "+
			"connect-src 'self' ws://"+r.Host+" wss://"+r.Host+"; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		// no-transform: a Cloudflare não reescreve a página (Rocket Loader troca as tags <script>
		// e injeta script inline, que a CSP bloqueia, e a interface não carrega).
		h.Set("Cache-Control", "no-cache, no-transform")
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			h.Set("Content-Type", "text/html; charset=utf-8")
			w.Write(index)
			return
		}
		files.ServeHTTP(w, r)
	})
	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store, no-transform")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func readJSON(w http.ResponseWriter, r *http.Request, v any, max int64) bool {
	r.Body = http.MaxBytesReader(w, r.Body, max)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "dados inválidos")
		return false
	}
	return true
}

// ---------- Acesso ao painel ----------

func (a *App) hState(w http.ResponseWriter, r *http.Request) {
	var setup, totp bool
	a.store.View(func(d *Data) {
		setup = d.Admin == nil
		totp = d.Admin != nil && d.Admin.TOTPEnabled
	})
	writeJSON(w, 200, map[string]any{"setup_needed": setup, "authed": a.sessionOK(r), "totp_enabled": totp})
}

func (a *App) setCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name: "sentinela_sid", Value: a.sess.create(), Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, Secure: a.isHTTPS(r), MaxAge: int(sessionTTL.Seconds()),
	})
}

func (a *App) hSetup(w http.ResponseWriter, r *http.Request) {
	var in struct{ Password, Code string }
	if !readJSON(w, r, &in, 1<<16) {
		return
	}
	if a.setupCode == "" || subtle.ConstantTimeCompare([]byte(strings.TrimSpace(in.Code)), []byte(a.setupCode)) != 1 {
		writeErr(w, 403, "Código de configuração incorreto. Ele aparece no log do painel (docker compose logs sentinela).")
		return
	}
	if len(in.Password) < 10 {
		writeErr(w, 422, "Use uma senha com pelo menos 10 caracteres.")
		return
	}
	done := false
	a.store.UpdateNow(func(d *Data) {
		if d.Admin == nil {
			d.Admin = newAdmin(in.Password)
			done = true
		}
	})
	if !done {
		writeErr(w, 409, "O painel já foi configurado.")
		return
	}
	a.setupCode = ""
	a.setCookie(w, r)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *App) hLogin(w http.ResponseWriter, r *http.Request) {
	var in struct{ Password, Code string }
	if !readJSON(w, r, &in, 1<<16) {
		return
	}
	ip := a.clientIP(r)
	if a.lim.blocked(ip) {
		writeErr(w, 429, "Muitas tentativas. Aguarde 10 minutos.")
		return
	}
	var adm Admin
	a.store.View(func(d *Data) {
		if d.Admin != nil {
			adm = *d.Admin
		}
	})
	ok := adm.Hash != "" && adm.check(in.Password)
	if ok && adm.TOTPEnabled {
		secret, err := a.vault.Open(adm.TOTPEnc, "totp")
		ok = err == nil && totpVerify(secret, strings.TrimSpace(in.Code))
	}
	if !ok {
		a.lim.fail(ip)
		a.store.Update(func(d *Data) {
			d.addEvent(Event{Kind: "admin", IP: ip, Detail: "Tentativa de login no painel recusada"})
		})
		if a.lim.blocked(ip) {
			a.notify("panel_block", "⛔ IP "+ip+" bloqueado por 10 min: errou a senha do painel 5 vezes")
		}
		writeErr(w, 401, "Senha ou código incorretos.")
		return
	}
	a.store.Update(func(d *Data) { d.addEvent(Event{Kind: "admin", IP: ip, Detail: "Login no painel"}) })
	a.notify("panel_login", "🔑 Login no painel a partir de "+ip)
	a.setCookie(w, r)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *App) hLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("sentinela_sid"); err == nil {
		a.sess.drop(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: "sentinela_sid", Path: "/", MaxAge: -1})
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *App) checkAdminPassword(pw string) bool {
	var adm Admin
	a.store.View(func(d *Data) { adm = *d.Admin })
	return adm.check(pw)
}

func (a *App) hPassword(w http.ResponseWriter, r *http.Request) {
	var in struct{ Current, New string }
	if !readJSON(w, r, &in, 1<<16) {
		return
	}
	if !a.checkAdminPassword(in.Current) {
		writeErr(w, 403, "Senha atual incorreta.")
		return
	}
	if len(in.New) < 10 {
		writeErr(w, 422, "Use uma senha com pelo menos 10 caracteres.")
		return
	}
	a.store.UpdateNow(func(d *Data) {
		n := newAdmin(in.New)
		n.TOTPEnc, n.TOTPEnabled = d.Admin.TOTPEnc, d.Admin.TOTPEnabled
		d.Admin = n
	})
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *App) hSettings(w http.ResponseWriter, r *http.Request) {
	var totp bool
	a.store.View(func(d *Data) { totp = d.Admin.TOTPEnabled })
	var bins []string
	if m, _ := filepath.Glob(filepath.Join(a.cfg.AgentDir, "sentinela-agent-linux-*")); m != nil {
		for _, f := range m {
			bins = append(bins, strings.TrimPrefix(filepath.Base(f), "sentinela-agent-linux-"))
		}
	}
	writeJSON(w, 200, map[string]any{
		"panel_public_key": a.panelPub, "totp_enabled": totp, "public_url": a.cfg.PublicURL,
		"telegram": a.cfg.TelegramToken != "" && a.cfg.TelegramChat != "", "agent_archs": bins,
	})
}

func (a *App) hTOTPSetup(w http.ResponseWriter, r *http.Request) {
	a.totpMu.Lock()
	a.pendingTOTP = newTOTPSecret()
	secret := a.pendingTOTP
	a.totpMu.Unlock()
	writeJSON(w, 200, map[string]string{
		"secret": secret,
		"uri":    "otpauth://totp/Sentinela:admin?secret=" + secret + "&issuer=Sentinela",
	})
}

func (a *App) hTOTPEnable(w http.ResponseWriter, r *http.Request) {
	var in struct{ Code string }
	if !readJSON(w, r, &in, 1<<12) {
		return
	}
	a.totpMu.Lock()
	secret := a.pendingTOTP
	a.totpMu.Unlock()
	if secret == "" || !totpVerify(secret, strings.TrimSpace(in.Code)) {
		writeErr(w, 422, "Código incorreto. Confira o relógio do celular e tente de novo.")
		return
	}
	enc := a.vault.Seal(secret, "totp")
	a.store.UpdateNow(func(d *Data) { d.Admin.TOTPEnc, d.Admin.TOTPEnabled = enc, true })
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *App) hTOTPDisable(w http.ResponseWriter, r *http.Request) {
	var in struct{ Password string }
	if !readJSON(w, r, &in, 1<<12) {
		return
	}
	if !a.checkAdminPassword(in.Password) {
		writeErr(w, 403, "Senha incorreta.")
		return
	}
	a.store.UpdateNow(func(d *Data) { d.Admin.TOTPEnc, d.Admin.TOTPEnabled = "", false })
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---------- Servidores ----------

type serverInput struct {
	Name            string   `json:"name"`
	Host            string   `json:"host"`
	Port            int      `json:"port"`
	User            string   `json:"user"`
	AuthType        string   `json:"auth_type"`
	Password        string   `json:"password"`
	PrivateKey      string   `json:"private_key"`
	Passphrase      string   `json:"passphrase"`
	Tags            []string `json:"tags"`
	Notes           string   `json:"notes"`
	InstallAgent    bool     `json:"install_agent"`
	UsePanelKey     bool     `json:"use_panel_key"`
	TrustNewHostKey bool     `json:"trust_new_host_key"`
}

func (in *serverInput) clean() string {
	in.Name, in.Host, in.User = strings.TrimSpace(in.Name), strings.TrimSpace(in.Host), strings.TrimSpace(in.User)
	if in.Port == 0 {
		in.Port = 22
	}
	if in.PrivateKey != "" && !strings.HasSuffix(in.PrivateKey, "\n") {
		in.PrivateKey += "\n"
	}
	tags := []string{}
	for _, t := range in.Tags {
		if t = strings.TrimSpace(t); t != "" {
			tags = append(tags, t)
		}
	}
	in.Tags = tags
	switch {
	case in.Host == "" || strings.ContainsAny(in.Host, " /\\@"):
		return "Informe o IP ou nome do servidor."
	case in.User == "":
		return "Informe o usuário."
	case in.Port < 1 || in.Port > 65535:
		return "Porta inválida."
	case in.AuthType != "password" && in.AuthType != "key" && in.AuthType != "panel_key":
		return "Escolha o tipo de autenticação."
	}
	if in.Name == "" {
		in.Name = in.Host
	}
	return ""
}

type serverView struct {
	ID              string         `json:"id"`
	Name            string         `json:"name"`
	Host            string         `json:"host"`
	Port            int            `json:"port"`
	User            string         `json:"user"`
	AuthType        string         `json:"auth_type"`
	Tags            []string       `json:"tags"`
	Notes           string         `json:"notes"`
	Privilege       string         `json:"privilege"`
	HasPassword     bool           `json:"has_password"`
	HasKey          bool           `json:"has_key"`
	HostKeyFP       string         `json:"host_key_fp"`
	Agent           bool           `json:"agent"`
	Status          string         `json:"status"` // online | offline | pending | no_agent
	Reachable       *bool          `json:"reachable,omitempty"`
	LastSeen        *time.Time     `json:"last_seen,omitempty"`
	Report          *report.Report `json:"report,omitempty"`
	Score           *Score         `json:"score,omitempty"`
	LastCheck       *Check         `json:"last_check,omitempty"`
	LastPanelAccess *time.Time     `json:"last_panel_access,omitempty"`
	LastLogin       *Event         `json:"last_login,omitempty"`
	CreatedAt       time.Time      `json:"created_at"`
	KeyFP           string         `json:"key_fp,omitempty"`
	KeyPub          string         `json:"key_pub,omitempty"`
	KeyCreatedAt    *time.Time     `json:"key_created_at,omitempty"`
	PanelIP         string         `json:"panel_ip,omitempty"`
	PanelIPAt       *time.Time     `json:"panel_ip_at,omitempty"`
	PanelIPInfo     string         `json:"panel_ip_info,omitempty"`
	KeysOnlyAt      *time.Time     `json:"keys_only_at,omitempty"`
	KeysOnlyAll     bool           `json:"keys_only_all,omitempty"`
	RestrictedAt    *time.Time     `json:"restricted_at,omitempty"`
	RestrictedIPs   []string       `json:"restricted_ips,omitempty"`
	People          []Person       `json:"people"`
	DockerManage    bool           `json:"docker_manage"`
	DockerProtected []string       `json:"docker_protected"`
}

const offlineAfter = 3 * time.Minute

func agentStatus(s *Server) string {
	switch {
	case s.AgentTokenHash == "":
		return "no_agent"
	case s.LastSeen == nil:
		return "pending"
	case time.Since(*s.LastSeen) < offlineAfter:
		return "online"
	}
	return "offline"
}

func view(s *Server, lastLogin *Event) serverView {
	v := serverView{
		ID: s.ID, Name: s.Name, Host: s.Host, Port: s.Port, User: s.User, AuthType: s.AuthType,
		Tags: s.Tags, Notes: s.Notes, Privilege: s.Privilege, HasPassword: s.PasswordEnc != "",
		HasKey: s.KeyEnc != "", HostKeyFP: s.HostKeyFP, Agent: s.AgentTokenHash != "",
		Status: agentStatus(s), LastSeen: s.LastSeen, Report: s.Report, LastCheck: s.LastCheck,
		LastPanelAccess: s.LastPanelAccess, LastLogin: lastLogin, CreatedAt: s.CreatedAt,
		KeyFP: s.KeyFP, KeyPub: s.KeyPub, KeyCreatedAt: s.KeyCreatedAt,
		PanelIP: s.PanelIP, PanelIPAt: s.PanelIPAt, PanelIPInfo: s.PanelIPInfo,
		KeysOnlyAt: s.KeysOnlyAt, KeysOnlyAll: s.KeysOnlyAll,
		RestrictedAt: s.RestrictedAt, RestrictedIPs: s.RestrictedIPs, People: s.People,
		DockerManage: s.DockerManage, DockerProtected: s.DockerProtected,
	}
	if v.DockerProtected == nil {
		v.DockerProtected = []string{}
	}
	if v.Tags == nil {
		v.Tags = []string{}
	}
	if v.People == nil {
		v.People = []Person{}
	}
	if s.Report != nil {
		v.Score = computeScore(s.Report)
	}
	if v.Status == "no_agent" && s.State != "" {
		up := s.State == "online"
		v.Reachable = &up
	}
	return v
}

// lastLogins devolve o login SSH mais recente de cada servidor.
func lastLogins(d *Data) map[string]*Event {
	last := map[string]*Event{}
	for _, e := range d.Events {
		if e.Kind == "ssh_login" && (last[e.ServerID] == nil || e.Time.After(last[e.ServerID].Time)) {
			last[e.ServerID] = &e
		}
	}
	return last
}

func (a *App) viewOf(id string) (v serverView, ok bool) {
	a.store.View(func(d *Data) {
		s := d.server(id)
		if s == nil {
			return
		}
		v, ok = view(s, lastLogins(d)[id]), true
	})
	return
}

func (a *App) hList(w http.ResponseWriter, r *http.Request) {
	out := []serverView{}
	a.store.View(func(d *Data) {
		last := lastLogins(d)
		for _, s := range d.Servers {
			out = append(out, view(s, last[s.ID]))
		}
	})
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	writeJSON(w, 200, out)
}

func (a *App) getServer(id string) (s Server, ok bool) {
	a.store.View(func(d *Data) {
		if p := d.server(id); p != nil {
			s, ok = *p, true
		}
	})
	return
}

// params monta os dados de conexão de um servidor salvo, decifrando os segredos.
func (a *App) params(s *Server) (connParams, error) {
	p := connParams{Host: s.Host, Port: s.Port, User: s.User, AuthType: s.AuthType}
	var err error
	if p.Password, err = a.vault.Open(s.PasswordEnc, s.ID+":password"); err != nil {
		return p, err
	}
	if p.Key, err = a.vault.Open(s.KeyEnc, s.ID+":key"); err != nil {
		return p, err
	}
	if p.Passphrase, err = a.vault.Open(s.PassphraseEnc, s.ID+":passphrase"); err != nil {
		return p, err
	}
	if s.HostKey != "" {
		p.HostKey, _ = base64.StdEncoding.DecodeString(s.HostKey)
	}
	return p, nil
}

func (a *App) seal(s *Server, password, key, passphrase string) {
	s.PasswordEnc = a.vault.Seal(password, s.ID+":password")
	s.KeyEnc = a.vault.Seal(key, s.ID+":key")
	s.PassphraseEnc = a.vault.Seal(passphrase, s.ID+":passphrase")
}

// connectAndSetup valida a conexão e aplica as opções (agente, chave do painel) em `s`.
// Nada é salvo aqui; quem chama decide.
func (a *App) connectAndSetup(s *Server, p connParams, in serverInput) (warnings []string, err error) {
	client, hostKey, err := a.dial(p)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	pr, err := runProbe(client)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	s.HostKey = base64.StdEncoding.EncodeToString(hostKey.Marshal())
	s.HostKeyFP = ssh.FingerprintSHA256(hostKey)
	s.Privilege = pr.Privilege
	s.LastCheck = &Check{Time: now, OK: true, Info: pr.System}
	a.seal(s, p.Password, p.Key, p.Passphrase)

	if in.InstallAgent {
		if token, err := a.installAgent(client, pr, p.Password); err != nil {
			warnings = append(warnings, "Agente não instalado: "+err.Error())
		} else {
			s.AgentTokenHash, s.LastSeen, s.State = sha256Hex(token), nil, ""
		}
	}
	if in.UsePanelKey && p.AuthType != "panel_key" {
		if err := a.installPanelKey(client); err != nil {
			warnings = append(warnings, "Chave do painel não instalada: "+err.Error())
		} else {
			kp := connParams{Host: p.Host, Port: p.Port, User: p.User, AuthType: "panel_key", HostKey: hostKey.Marshal()}
			if c2, _, err := a.dial(kp); err != nil {
				warnings = append(warnings, "A chave do painel foi gravada, mas o login com ela falhou; a credencial original foi mantida. "+err.Error())
			} else {
				c2.Close()
				s.AuthType = "panel_key"
				keep := ""
				if pr.Privilege == "sudo-pass" {
					keep = p.Password // ainda necessária para o sudo
					if keep != "" {
						warnings = append(warnings, "A senha continua guardada (cifrada) porque o sudo deste usuário a exige.")
					}
				}
				a.seal(s, keep, "", "")
			}
		}
	}
	return warnings, nil
}

func (a *App) hCreate(w http.ResponseWriter, r *http.Request) {
	var in serverInput
	if !readJSON(w, r, &in, 1<<20) {
		return
	}
	if msg := in.clean(); msg != "" {
		writeErr(w, 422, msg)
		return
	}
	s := &Server{ID: randHex(8), Name: in.Name, Host: in.Host, Port: in.Port, User: in.User,
		AuthType: in.AuthType, Tags: in.Tags, Notes: in.Notes, CreatedAt: time.Now().UTC(), KnownIPs: []string{}}
	p := connParams{Host: in.Host, Port: in.Port, User: in.User, AuthType: in.AuthType,
		Password: in.Password, Key: in.PrivateKey, Passphrase: in.Passphrase}
	warnings, err := a.connectAndSetup(s, p, in)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	a.store.UpdateNow(func(d *Data) {
		d.Servers = append(d.Servers, s)
		d.addEvent(Event{ServerID: s.ID, Kind: "admin", IP: a.clientIP(r), Detail: "Servidor cadastrado e validado"})
	})
	v, _ := a.viewOf(s.ID)
	writeJSON(w, 200, map[string]any{"server": v, "warnings": warnings})
}

func (a *App) hUpdate(w http.ResponseWriter, r *http.Request) {
	var in serverInput
	if !readJSON(w, r, &in, 1<<20) {
		return
	}
	if msg := in.clean(); msg != "" {
		writeErr(w, 422, msg)
		return
	}
	old, ok := a.getServer(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "Servidor não encontrado.")
		return
	}
	p, err := a.params(&old)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	connChanged := in.Host != old.Host || in.Port != old.Port || in.User != old.User || in.AuthType != old.AuthType ||
		in.Password != "" || in.PrivateKey != "" || in.InstallAgent || in.UsePanelKey || in.TrustNewHostKey
	if in.Host != old.Host || in.Port != old.Port || in.TrustNewHostKey {
		p.HostKey = nil // endereço novo: fixa a chave de novo
	}
	p.Host, p.Port, p.User, p.AuthType = in.Host, in.Port, in.User, in.AuthType
	if in.Password != "" {
		p.Password = in.Password
	}
	if in.PrivateKey != "" {
		p.Key, p.Passphrase = in.PrivateKey, in.Passphrase
	}
	if in.PrivateKey != "" || in.AuthType != "key" {
		old.KeyPub, old.KeyFP, old.KeyCreatedAt = "", "", nil // chave gerada pelo painel deixou de ser a usada
	}
	upd := old
	upd.Name, upd.Host, upd.Port, upd.User, upd.AuthType = in.Name, in.Host, in.Port, in.User, in.AuthType
	upd.Tags, upd.Notes = in.Tags, in.Notes
	var warnings []string
	if connChanged {
		if warnings, err = a.connectAndSetup(&upd, p, in); err != nil {
			writeErr(w, 422, err.Error())
			return
		}
	}
	a.store.UpdateNow(func(d *Data) {
		if s := d.server(old.ID); s != nil {
			// preserva o que o agente pode ter atualizado enquanto validávamos
			upd.Report, upd.KnownIPs, upd.IPsLearned = s.Report, s.KnownIPs, s.IPsLearned
			if upd.AgentTokenHash == s.AgentTokenHash {
				upd.LastSeen, upd.State = s.LastSeen, s.State
			}
			*s = upd
		}
	})
	v, _ := a.viewOf(old.ID)
	writeJSON(w, 200, map[string]any{"server": v, "warnings": warnings})
}

func (a *App) hDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s, ok := a.getServer(id)
	if !ok {
		writeErr(w, 404, "Servidor não encontrado.")
		return
	}
	var warning string
	if r.URL.Query().Get("uninstall_agent") == "1" && s.AgentTokenHash != "" {
		err := func() error {
			p, err := a.params(&s)
			if err != nil {
				return err
			}
			c, _, err := a.dial(p)
			if err != nil {
				return err
			}
			defer c.Close()
			pr, err := runProbe(c)
			if err != nil {
				return err
			}
			_, err = runAsRoot(c, pr, p.Password, uninstallScript, nil)
			return err
		}()
		if err != nil {
			warning = "Servidor removido do painel, mas o agente não pôde ser desinstalado: " + err.Error()
		}
	}
	a.store.UpdateNow(func(d *Data) {
		for i, x := range d.Servers {
			if x.ID == id {
				d.Servers = append(d.Servers[:i], d.Servers[i+1:]...)
				break
			}
		}
		kept := d.Events[:0]
		for _, e := range d.Events {
			if e.ServerID != id {
				kept = append(kept, e)
			}
		}
		d.Events = kept
		d.canvas().dropNode(id)
		d.addEvent(Event{Kind: "admin", IP: a.clientIP(r), Detail: "Servidor removido: " + s.Name})
	})
	writeJSON(w, 200, map[string]string{"warning": warning})
}

func (a *App) hTest(w http.ResponseWriter, r *http.Request) {
	s, ok := a.getServer(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "Servidor não encontrado.")
		return
	}
	chk := Check{Time: time.Now().UTC()}
	hostKeyChanged := false
	p, err := a.params(&s)
	if err == nil {
		var c *ssh.Client
		if c, _, err = a.dial(p); err == nil {
			var pr probe
			if pr, err = runProbe(c); err == nil {
				chk.OK, chk.Info = true, pr.System
				a.store.Update(func(d *Data) {
					if x := d.server(s.ID); x != nil {
						x.Privilege = pr.Privilege
					}
				})
			}
			c.Close()
		}
	}
	if err != nil {
		chk.Error = err.Error()
		_, hostKeyChanged = err.(*HostKeyError)
	}
	a.store.UpdateNow(func(d *Data) {
		if x := d.server(s.ID); x != nil {
			x.LastCheck = &chk
		}
	})
	writeJSON(w, 200, map[string]any{"check": chk, "host_key_changed": hostKeyChanged})
}

func (a *App) hAgentInstall(w http.ResponseWriter, r *http.Request) {
	s, ok := a.getServer(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "Servidor não encontrado.")
		return
	}
	p, err := a.params(&s)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	c, _, err := a.dial(p)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	defer c.Close()
	pr, err := runProbe(c)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	token, err := a.installAgent(c, pr, p.Password)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	a.store.UpdateNow(func(d *Data) {
		if x := d.server(s.ID); x != nil {
			x.AgentTokenHash, x.LastSeen, x.State, x.Privilege = sha256Hex(token), nil, "", pr.Privilege
			d.addEvent(Event{ServerID: s.ID, Kind: "admin", IP: a.clientIP(r), Detail: "Agente instalado"})
		}
	})
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *App) hReveal(w http.ResponseWriter, r *http.Request) {
	var in struct{ Password, What string }
	if !readJSON(w, r, &in, 1<<12) {
		return
	}
	sid := ""
	if c, err := r.Cookie("sentinela_sid"); err == nil {
		sid = c.Value
	}
	switch {
	case in.Password != "":
		if !a.confirmAdmin(w, r, in.Password) { // com limite de tentativas por IP
			return
		}
		a.sess.elevate(sid)
	case !a.sess.elevated(sid):
		writeJSON(w, 403, map[string]any{"error": "Confirme a senha do painel.", "need_password": true})
		return
	}
	s, ok := a.getServer(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "Servidor não encontrado.")
		return
	}
	p, err := a.params(&s)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	a.store.Update(func(d *Data) {
		d.addEvent(Event{ServerID: s.ID, Kind: "reveal", IP: a.clientIP(r), Detail: map[bool]string{true: "Credencial copiada pelo card", false: "Credenciais exibidas no painel"}[in.What == "copy"]})
	})
	a.notify("reveal", "👁️ Credencial de "+s.Name+" "+map[bool]string{true: "copiada", false: "exibida"}[in.What == "copy"]+" no painel (IP "+a.clientIP(r)+")")
	writeJSON(w, 200, map[string]string{"password": p.Password, "private_key": p.Key, "passphrase": p.Passphrase})
}

func (a *App) hEvents(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("server")
	out := []Event{}
	a.store.View(func(d *Data) {
		for _, e := range d.Events {
			if id == "" || e.ServerID == id {
				out = append(out, e)
			}
		}
	})
	// Logins chegam do agente com a hora em que aconteceram, não a de chegada.
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	if len(out) > 300 {
		out = out[:300]
	}
	writeJSON(w, 200, out)
}

// ---------- Relatórios dos agentes ----------

func (a *App) hReport(w http.ResponseWriter, r *http.Request) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(token) < 32 {
		writeErr(w, 401, "token ausente")
		return
	}
	hash := sha256Hex(token)
	var rep report.Report
	if !readJSON(w, r, &rep, 4<<20) {
		return
	}
	logins := rep.Logins
	rep.Logins = nil
	now := time.Now().UTC()
	found := false
	var alerts []string
	var typed [][2]string
	a.store.Update(func(d *Data) {
		var s *Server
		for _, x := range d.Servers {
			if subtle.ConstantTimeCompare([]byte(x.AgentTokenHash), []byte(hash)) == 1 {
				s = x
			}
		}
		if s == nil {
			return
		}
		found = true
		for _, x := range reportAlerts(s.Name, s.Report, &rep) {
			typed = append(typed, x)
			d.addEvent(Event{ServerID: s.ID, Kind: "alert", Detail: x[1]})
		}
		s.LastSeen, s.Report = &now, &rep

		seen := map[string]bool{}
		for _, e := range d.Events {
			if e.ServerID == s.ID && e.Kind == "ssh_login" {
				seen[e.Time.Format(time.RFC3339)+e.User+e.IP] = true
			}
		}
		known := map[string]bool{}
		for _, ip := range s.KnownIPs {
			known[ip] = true
		}
		for _, l := range logins {
			if l.Time.After(now.Add(time.Hour)) || seen[l.Time.Format(time.RFC3339)+l.User+l.IP] {
				continue
			}
			e := Event{Time: l.Time, ServerID: s.ID, Kind: "ssh_login", User: l.User, IP: l.IP, Method: l.Method}
			if !known[l.IP] {
				known[l.IP] = true
				s.KnownIPs = append(s.KnownIPs, l.IP)
				if s.IPsLearned { // o primeiro relatório só aprende os IPs habituais
					e.NewIP = true
					alerts = append(alerts, "Login SSH de IP novo em "+s.Name+": "+l.User+" de "+l.IP)
				}
			}
			d.addEvent(e)
		}
		s.IPsLearned = true
		for _, m := range alerts {
			d.addEvent(Event{ServerID: s.ID, Kind: "alert", Detail: m})
		}
	})
	if !found {
		writeErr(w, 401, "token desconhecido")
		return
	}
	for _, m := range alerts {
		a.notify("new_ip", "🚨 "+m)
	}
	for _, x := range typed {
		a.notify(x[0], x[1])
	}
	writeJSON(w, 200, map[string]any{"ok": true, "peers": a.publicPeers()})
}

// publicPeers: IPs públicos de todos os servidores cadastrados. O agente só informa
// conexões externas com estes IPs (nunca com visitantes da internet).
func (a *App) publicPeers() []string {
	var out []string
	a.store.View(func(d *Data) {
		for _, s := range d.Servers {
			if ip, err := netip.ParseAddr(s.Host); err == nil && !ip.IsPrivate() && !ip.IsLoopback() {
				out = append(out, ip.Unmap().String())
			}
			if s.Report != nil {
				for _, ad := range s.Report.Net.Addrs {
					if pf, err := netip.ParsePrefix(ad.CIDR); err == nil && !pf.Addr().IsPrivate() {
						out = append(out, pf.Addr().String())
					}
				}
			}
		}
	})
	return uniq(out)
}

// MasterKeyFromEnv lê a chave mestra da variável de ambiente ou, na falta dela,
// de um arquivo na pasta de dados (criado no primeiro uso).
func MasterKeyFromEnv(dataDir string) ([]byte, error) {
	if v := strings.TrimSpace(os.Getenv("SENTINELA_MASTER_KEY")); v != "" {
		key, err := base64.StdEncoding.DecodeString(v)
		if err != nil || len(key) != 32 {
			return nil, errInvalidKey
		}
		return key, nil
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dataDir, "master.key")
	if raw, err := os.ReadFile(path); err == nil {
		key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil || len(key) != 32 {
			return nil, errInvalidKey
		}
		return key, nil
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	log.Printf("AVISO: SENTINELA_MASTER_KEY não definida; chave criada em %s. "+
		"Para produção, defina a variável e guarde a chave fora da pasta de dados.", path)
	return key, os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(key)+"\n"), 0o600)
}

// versionedIndex acrescenta ?v=<hash> aos .js e .css locais do index.html.
func versionedIndex(static fs.FS) []byte {
	page, err := fs.ReadFile(static, "index.html")
	if err != nil {
		return []byte("index.html ausente")
	}
	out := string(page)
	for _, name := range []string{"app.js", "canvas.js", "style.css", "vendor/xterm.js", "vendor/xterm.css", "vendor/addon-fit.js", "vendor/qrcode.js"} {
		raw, err := fs.ReadFile(static, name)
		if err != nil {
			continue
		}
		sum := sha256.Sum256(raw)
		out = strings.ReplaceAll(out, `"/`+name+`"`, `"/`+name+`?v=`+hex.EncodeToString(sum[:])[:10]+`"`)
	}
	return []byte(out)
}
