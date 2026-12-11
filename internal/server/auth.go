package server

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// ---- Cofre: AES-256-GCM com a chave mestra ----

type Vault struct{ aead cipher.AEAD }

func NewVault(key []byte) (*Vault, error) {
	if len(key) != 32 {
		return nil, errors.New("a chave mestra precisa ter 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	return &Vault{aead}, err
}

// Seal cifra `plain`. `aad` amarra o valor ao seu dono (ex.: id do servidor + campo),
// para que um valor cifrado não possa ser copiado para outro registro.
func (v *Vault) Seal(plain, aad string) string {
	if plain == "" {
		return ""
	}
	nonce := make([]byte, v.aead.NonceSize())
	rand.Read(nonce)
	return base64.StdEncoding.EncodeToString(v.aead.Seal(nonce, nonce, []byte(plain), []byte(aad)))
}

func (v *Vault) Open(enc, aad string) (string, error) {
	if enc == "" {
		return "", nil
	}
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil || len(raw) < v.aead.NonceSize() {
		return "", errors.New("valor cifrado inválido")
	}
	n := v.aead.NonceSize()
	out, err := v.aead.Open(nil, raw[:n], raw[n:], []byte(aad))
	if err != nil {
		return "", errors.New("não foi possível decifrar (chave mestra diferente?)")
	}
	return string(out), nil
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// ---- Senha do administrador: PBKDF2-SHA256 ----

const pbkdfIter = 600_000

func newAdmin(password string) *Admin {
	salt := make([]byte, 16)
	rand.Read(salt)
	key, _ := pbkdf2.Key(sha256.New, password, salt, pbkdfIter, 32)
	return &Admin{Salt: hex.EncodeToString(salt), Hash: hex.EncodeToString(key), Iter: pbkdfIter}
}

func (a *Admin) check(password string) bool {
	salt, _ := hex.DecodeString(a.Salt)
	want, _ := hex.DecodeString(a.Hash)
	got, err := pbkdf2.Key(sha256.New, password, salt, a.Iter, 32)
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

// ---- 2FA: TOTP (RFC 6238, 6 dígitos, 30 s) ----

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func newTOTPSecret() string {
	b := make([]byte, 20)
	rand.Read(b)
	return b32.EncodeToString(b)
}

func totpAt(secret []byte, step int64) string {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(step))
	m := hmac.New(sha1.New, secret)
	m.Write(b[:])
	s := m.Sum(nil)
	o := s[len(s)-1] & 0x0f
	v := binary.BigEndian.Uint32(s[o:o+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1_000_000)
}

func totpVerify(secretB32, code string) bool {
	secret, err := b32.DecodeString(strings.ToUpper(strings.TrimSpace(secretB32)))
	if err != nil || len(code) != 6 {
		return false
	}
	step := time.Now().Unix() / 30
	ok := 0
	for d := int64(-1); d <= 1; d++ { // tolera 30 s de diferença de relógio
		ok |= subtle.ConstantTimeCompare([]byte(totpAt(secret, step+d)), []byte(code))
	}
	return ok == 1
}

// ---- Sessões do painel (em memória; reiniciar o painel desloga) ----

const sessionTTL = 12 * time.Hour

// Depois de confirmar a senha para ver uma credencial, a sessão fica "elevada"
// por alguns minutos e não pede a senha de novo a cada cópia.
const elevationTTL = 5 * time.Minute

type sessions struct {
	mu   sync.Mutex
	m    map[string]time.Time
	elev map[string]time.Time
}

func (s *sessions) elevate(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.elev == nil {
		s.elev = map[string]time.Time{}
	}
	s.elev[id] = time.Now().Add(elevationTTL)
}

func (s *sessions) elevated(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.elev[id]
	return ok && time.Now().Before(exp)
}

func (s *sessions) create() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]time.Time{}
	}
	for k, exp := range s.m {
		if time.Now().After(exp) {
			delete(s.m, k)
		}
	}
	id := randHex(32)
	s.m[id] = time.Now().Add(sessionTTL)
	return id
}

func (s *sessions) valid(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.m[id]
	return ok && time.Now().Before(exp)
}

func (s *sessions) drop(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, id)
	delete(s.elev, id)
}

// ---- Limite de tentativas de login por IP ----

type limiter struct {
	mu sync.Mutex
	m  map[string][]time.Time
}

func (l *limiter) blocked(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	var recent []time.Time
	for _, t := range l.m[ip] {
		if time.Since(t) < 10*time.Minute {
			recent = append(recent, t)
		}
	}
	if l.m == nil {
		l.m = map[string][]time.Time{}
	}
	l.m[ip] = recent
	return len(recent) >= 5
}

func (l *limiter) fail(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.m[ip] = append(l.m[ip], time.Now())
}

// Faixas da Cloudflare (https://www.cloudflare.com/ips/).
// ponytail: lista fixa; se a Cloudflare publicar faixa nova, quem vier por ela aparece com o IP da borda.
var cloudflareNets = func() (out []netip.Prefix) {
	for _, s := range strings.Fields(`173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22
		141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17
		162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22
		2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32`) {
		out = append(out, netip.MustParsePrefix(s))
	}
	return
}()

func fromCloudflare(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, p := range cloudflareNets {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func (a *App) clientIP(r *http.Request) string {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	if a.cfg.TrustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			ip = strings.TrimSpace(parts[len(parts)-1])
		}
	}
	// CF-Connecting-IP só vale se a conexão veio mesmo da Cloudflare; senão qualquer um
	// que acesse o IP do servidor direto poderia forjar o cabeçalho e fugir do limite de login.
	if cf := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cf != "" && fromCloudflare(ip) {
		if _, err := netip.ParseAddr(cf); err == nil {
			return cf
		}
	}
	return ip
}

func (a *App) isHTTPS(r *http.Request) bool {
	return r.TLS != nil || (a.cfg.TrustProxy && r.Header.Get("X-Forwarded-Proto") == "https")
}

func (a *App) sessionOK(r *http.Request) bool {
	c, err := r.Cookie("sentinela_sid")
	return err == nil && a.sess.valid(c.Value)
}

// csrfOK exige um cabeçalho que páginas de outros sites não conseguem enviar.
func csrfOK(r *http.Request) bool {
	return r.Method == http.MethodGet || r.Header.Get("X-Sentinela") == "1"
}

func csrf(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !csrfOK(r) {
			writeErr(w, http.StatusForbidden, "requisição recusada")
			return
		}
		h(w, r)
	}
}

func (a *App) authed(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !csrfOK(r) {
			writeErr(w, http.StatusForbidden, "requisição recusada")
			return
		}
		if !a.sessionOK(r) {
			writeErr(w, http.StatusUnauthorized, "sessão expirada, entre novamente")
			return
		}
		h(w, r)
	}
}

// TOTPSecret decifra o segredo do 2FA (base32), para recadastrar num app autenticador.
func TOTPSecret(masterKey []byte, totpEnc string) (string, error) {
	v, err := NewVault(masterKey)
	if err != nil {
		return "", err
	}
	secret, err := v.Open(totpEnc, "totp")
	if err == nil && secret == "" {
		err = errors.New("o 2FA não está ativado no painel")
	}
	return strings.ToUpper(strings.TrimSpace(secret)), err
}

// TOTPCodes decifra o segredo do 2FA (campo admin.totp_enc dos dados) com a chave
// mestra e devolve os códigos dos próximos `n` intervalos de 30 s a partir de `now`.
// Usado pela ferramenta de recuperação cmd/sentinela-2fa.
func TOTPCodes(masterKey []byte, totpEnc string, now time.Time, n int) ([]string, error) {
	v, err := NewVault(masterKey)
	if err != nil {
		return nil, err
	}
	secret, err := v.Open(totpEnc, "totp")
	if err != nil {
		return nil, err
	}
	if secret == "" {
		return nil, errors.New("o 2FA não está ativado no painel")
	}
	key, err := b32.DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil {
		return nil, err
	}
	step := now.Unix() / 30
	out := make([]string, n)
	for i := range out {
		out[i] = totpAt(key, step+int64(i))
	}
	return out, nil
}
