package server

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTerminalDockerExec(t *testing.T) {
	for _, c := range []struct{ mode, arg, cmd string }{
		{"docker-exec", "app_web.1", `docker exec -it app_web.1 sh -c 'command -v bash >/dev/null 2>&1 && exec bash || exec sh'`},
		{"docker-exec", "a;rm", ""},
		{"docker-exec", "a b", ""},
		{"docker-exec", "$x", ""},
		{"docker-exec", `a'b`, ""},
		{"docker-exec", `a"b`, ""},
		{"docker-exec", "", ""},
		{"rm-rf", "app", ""},
	} {
		cmd, label, err := terminalCommand(c.mode, c.arg)
		if c.cmd == "" {
			if err == nil {
				t.Errorf("%s %q: deveria recusar, deu %q", c.mode, c.arg, cmd)
			}
			continue
		}
		if err != nil || cmd != c.cmd || label != "terminal em "+c.arg {
			t.Errorf("%s %q: %q %q %v", c.mode, c.arg, cmd, label, err)
		}
	}
}

func TestContainerEnvValidation(t *testing.T) {
	st, _ := OpenStore(t.TempDir())
	a := &App{store: st}
	st.Update(func(d *Data) { d.Servers = []*Server{{ID: "s1", Name: "srv", Host: "10.0.0.1"}} })
	for _, c := range []struct {
		id, name, body string
		code           int
	}{
		{"nao-existe", "web", `{}`, 404},
		{"s1", "web;rm", `{}`, 422},
		{"s1", "-web", `{}`, 422},
		{"s1", "web", `{"reveal":"A=B"}`, 422},
		{"s1", "web", `{"reveal":"A\u0001"}`, 422},
	} {
		r := httptest.NewRequest("POST", "/", strings.NewReader(c.body))
		r.SetPathValue("id", c.id)
		r.SetPathValue("name", c.name)
		w := httptest.NewRecorder()
		a.hContainerEnv(w, r)
		if w.Code != c.code {
			t.Errorf("%s/%s %s: %d, esperado %d (%s)", c.id, c.name, c.body, w.Code, c.code, w.Body)
		}
	}
}

func TestParseEnv(t *testing.T) {
	m, ok := parseEnv("[sudo] lixo\n[\"PATH=/bin\",\"MULTI=a\\nb=c\",\"VAZIA=\"]\nSENTINELA_OK\n")
	if !ok || len(m) != 3 || m["MULTI"] != "a\nb=c" || m["PATH"] != "/bin" {
		t.Fatalf("parseEnv = %v %v", m, ok)
	}
	if m, ok := parseEnv("null\nSENTINELA_OK"); !ok || len(m) != 0 {
		t.Fatalf("null = %v %v", m, ok)
	}
}

// /reveal também tem limite de tentativas: senão a elevação (que vale para revelar
// variáveis e credenciais) poderia ser obtida por força bruta por esse caminho.
func TestRevealRateLimited(t *testing.T) {
	st, _ := OpenStore(t.TempDir())
	a := &App{store: st}
	a.lim.m = map[string][]time.Time{}
	st.Update(func(d *Data) { d.Admin = newAdmin("senha-certa-123"); d.Servers = []*Server{{ID: "s1", Name: "x"}} })
	try := func(pw string) int {
		req := httptest.NewRequest("POST", "/", strings.NewReader(`{"password":"`+pw+`"}`))
		req.SetPathValue("id", "s1")
		req.RemoteAddr = "203.0.113.7:5000"
		rec := httptest.NewRecorder()
		a.hReveal(rec, req)
		return rec.Code
	}
	for i := 0; i < 5; i++ {
		if c := try("errada"); c != 403 {
			t.Fatalf("tentativa %d: %d, esperado 403", i, c)
		}
	}
	if c := try("senha-certa-123"); c != 429 {
		t.Fatalf("depois de 5 erros a senha certa deveria ser bloqueada (429), veio %d", c)
	}
}
