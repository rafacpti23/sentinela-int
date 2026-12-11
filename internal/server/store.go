package server

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"sentinela/internal/report"
)

type Admin struct {
	Salt        string `json:"salt"`
	Hash        string `json:"hash"`
	Iter        int    `json:"iter"`
	TOTPEnc     string `json:"totp_enc,omitempty"`
	TOTPEnabled bool   `json:"totp_enabled"`
}

type Check struct {
	Time  time.Time `json:"time"`
	OK    bool      `json:"ok"`
	Error string    `json:"error,omitempty"`
	Info  string    `json:"info,omitempty"`
}

type Server struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Host      string   `json:"host"`
	Port      int      `json:"port"`
	User      string   `json:"user"`
	AuthType  string   `json:"auth_type"` // password | key | panel_key
	Tags      []string `json:"tags"`
	Notes     string   `json:"notes"`
	Privilege string   `json:"privilege"` // root | sudo-nopass | sudo-pass

	// Segredos: sempre cifrados com a chave mestra (AES-256-GCM).
	PasswordEnc   string `json:"password_enc,omitempty"`
	KeyEnc        string `json:"key_enc,omitempty"`
	PassphraseEnc string `json:"passphrase_enc,omitempty"`

	HostKey   string `json:"host_key"` // chave pública do servidor, fixada no cadastro
	HostKeyFP string `json:"host_key_fp"`

	AgentTokenHash string         `json:"agent_token_hash,omitempty"`
	LastSeen       *time.Time     `json:"last_seen,omitempty"`
	Report         *report.Report `json:"report,omitempty"`

	CreatedAt       time.Time  `json:"created_at"`
	LastCheck       *Check     `json:"last_check,omitempty"`
	LastPanelAccess *time.Time `json:"last_panel_access,omitempty"`
	State           string     `json:"state"` // último estado notificado: online | offline | ""
	KnownIPs        []string   `json:"known_ips"`
	IPsLearned      bool       `json:"ips_learned"`

	// Chave gerada pelo painel e endurecimento do SSH.
	KeyPub        string     `json:"key_pub,omitempty"` // linha do authorized_keys
	KeyFP         string     `json:"key_fp,omitempty"`
	KeyCreatedAt  *time.Time `json:"key_created_at,omitempty"`
	PanelIP       string     `json:"panel_ip,omitempty"` // IP do painel liberado no firewall/fail2ban
	PanelIPAt     *time.Time `json:"panel_ip_at,omitempty"`
	PanelIPInfo   string     `json:"panel_ip_info,omitempty"`
	KeysOnlyAt    *time.Time `json:"keys_only_at,omitempty"`
	KeysOnlyAll   bool       `json:"keys_only_all,omitempty"`
	RestrictedAt  *time.Time `json:"restricted_at,omitempty"` // SSH fechado para todos menos estes IPs
	RestrictedIPs []string   `json:"restricted_ips,omitempty"`
	People        []Person   `json:"people,omitempty"` // acessos SSH de pessoas

	// Containers: ações só com DockerManage ligado; protegidos não podem ser parados/removidos.
	DockerManage    bool     `json:"docker_manage,omitempty"`
	DockerProtected []string `json:"docker_protected,omitempty"` // nomes ou prefixos terminados em "*"
}

type Event struct {
	ID       int64     `json:"id"`
	Time     time.Time `json:"time"`
	ServerID string    `json:"server_id"`
	Kind     string    `json:"kind"` // ssh_login | panel_session | alert | reveal | admin
	User     string    `json:"user,omitempty"`
	IP       string    `json:"ip,omitempty"`
	Method   string    `json:"method,omitempty"`
	Detail   string    `json:"detail,omitempty"`
	Seconds  int       `json:"seconds,omitempty"`
	NewIP    bool      `json:"new_ip,omitempty"`
}

type Data struct {
	Admin       *Admin    `json:"admin"`
	PanelKeyEnc string    `json:"panel_key_enc"`
	Servers     []*Server `json:"servers"`
	Events      []Event   `json:"events"`
	NextEventID int64     `json:"next_event_id"`
	Notify      *Notify   `json:"notify,omitempty"`
	Canvas      *Canvas   `json:"canvas,omitempty"` // desenho do mapa (posições, serviços, conexões, redes)
}

const maxEvents = 5000

// Store guarda tudo em um arquivo JSON (0600) com escrita atômica.
// É suficiente para um painel de um usuário; trocar por SQLite/Postgres
// quando houver equipe ou histórico longo.
type Store struct {
	mu    sync.Mutex
	path  string
	d     Data
	dirty bool
}

func OpenStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{path: filepath.Join(dir, "sentinela.json")}
	raw, err := os.ReadFile(s.path)
	if err == nil {
		if err := json.Unmarshal(raw, &s.d); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	go func() {
		for range time.Tick(5 * time.Second) {
			s.Flush()
		}
	}()
	return s, nil
}

// View lê os dados sob o lock. Não guarde ponteiros de *Server fora da função.
func (s *Store) View(fn func(d *Data)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(&s.d)
}

// Update altera os dados; a gravação em disco acontece em até 5 s.
func (s *Store) Update(fn func(d *Data)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(&s.d)
	s.dirty = true
}

// UpdateNow altera e grava imediatamente (cadastros, senha, chaves).
func (s *Store) UpdateNow(fn func(d *Data)) {
	s.Update(fn)
	s.Flush()
}

func (s *Store) Flush() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dirty {
		return
	}
	raw, err := json.Marshal(&s.d)
	if err == nil {
		tmp := s.path + ".tmp"
		if err = os.WriteFile(tmp, raw, 0o600); err == nil {
			err = os.Rename(tmp, s.path)
		}
	}
	if err != nil {
		log.Printf("ERRO ao gravar dados: %v", err)
		return
	}
	s.dirty = false
}

func (d *Data) server(id string) *Server {
	for _, s := range d.Servers {
		if s.ID == id {
			return s
		}
	}
	return nil
}

func (d *Data) addEvent(e Event) {
	d.NextEventID++
	e.ID = d.NextEventID
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	d.Events = append(d.Events, e)
	if n := len(d.Events); n > maxEvents {
		d.Events = append([]Event(nil), d.Events[n-maxEvents:]...)
	}
}
