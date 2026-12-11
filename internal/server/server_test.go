package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"sentinela/internal/report"
)

func TestVault(t *testing.T) {
	v, err := NewVault(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	enc := v.Seal("s3nh4", "srv1:password")
	if enc == "" || enc == "s3nh4" {
		t.Fatal("não cifrou")
	}
	if got, err := v.Open(enc, "srv1:password"); err != nil || got != "s3nh4" {
		t.Fatalf("Open = %q, %v", got, err)
	}
	if _, err := v.Open(enc, "srv2:password"); err == nil {
		t.Fatal("valor cifrado não pode abrir em outro servidor")
	}
	other, _ := NewVault(append(make([]byte, 31), 1))
	if _, err := other.Open(enc, "srv1:password"); err == nil {
		t.Fatal("abriu com chave mestra diferente")
	}
}

func TestTOTP(t *testing.T) { // vetor da RFC 6238 (SHA-1, t=59s)
	if got := totpAt([]byte("12345678901234567890"), 59/30); got != "287082" {
		t.Fatalf("totp = %s, esperado 287082", got)
	}
}

func TestAdminPassword(t *testing.T) {
	a := newAdmin("senha-bem-forte")
	if !a.check("senha-bem-forte") || a.check("outra") {
		t.Fatal("verificação de senha incorreta")
	}
}

func TestScore(t *testing.T) {
	r := &report.Report{}
	r.Firewall.Kind = "nenhum"
	r.SSHD.PasswordAuth, r.SSHD.PermitRootLogin = "yes", "yes"
	r.Ports = []report.Port{{Proto: "tcp", Port: 6379, Public: true}}
	if s := computeScore(r); s.Value != 100-25-20-15-10-15 {
		t.Fatalf("nota = %d", s.Value)
	}
	r.Firewall.Active, r.Fail2ban.Active = true, true
	r.SSHD.PasswordAuth, r.SSHD.PermitRootLogin = "no", "prohibit-password"
	r.Ports = nil
	if s := computeScore(r); s.Value != 100 {
		t.Fatalf("nota = %d, esperado 100", s.Value)
	}
}

func TestClientIP(t *testing.T) {
	a := &App{cfg: Config{TrustProxy: true}}
	req := func(xff, cf string) *http.Request {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = "10.0.0.2:5000" // Traefik
		r.Header.Set("X-Forwarded-For", xff)
		if cf != "" {
			r.Header.Set("CF-Connecting-IP", cf)
		}
		return r
	}
	for _, c := range []struct{ xff, cf, want string }{
		{"172.68.1.1", "200.1.2.3", "200.1.2.3"},       // via Cloudflare
		{"203.0.113.9", "200.1.2.3", "203.0.113.9"},    // direto na origem, cabeçalho forjado
		{"172.68.1.1", "lixo", "172.68.1.1"},           // valor inválido
		{"203.0.113.9", "", "203.0.113.9"},             // sem Cloudflare
		{"2606:4700::1", "2001:db8::5", "2001:db8::5"}, // IPv6
	} {
		if got := a.clientIP(req(c.xff, c.cf)); got != c.want {
			t.Errorf("xff=%s cf=%s: %s, esperado %s", c.xff, c.cf, got, c.want)
		}
	}
}

func TestTOTPCodes(t *testing.T) {
	mk := make([]byte, 32)
	v, _ := NewVault(mk)
	secret := b32.EncodeToString([]byte("12345678901234567890"))
	enc := v.Seal(secret, "totp")
	codes, err := TOTPCodes(mk, enc, time.Unix(59, 0), 1) // vetor da RFC 6238
	if err != nil || codes[0] != "287082" {
		t.Fatalf("códigos %v, erro %v", codes, err)
	}
	if _, err := TOTPCodes(append(make([]byte, 31), 1), enc, time.Unix(59, 0), 1); err == nil {
		t.Fatal("chave mestra errada deveria falhar")
	}
}
