package server

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestProtectedReason(t *testing.T) {
	s := &Server{DockerProtected: []string{"cliente_*", "banco"}}
	for _, c := range []struct {
		name, image string
		prot        bool
	}{
		{"sentinela_app.1.abc", "ghcr.io/x/painel:2", true},
		{"traefik_traefik.1.xyz", "nginx", true},
		{"traefik", "nginx", true},
		{"proxy", "traefik:v3", true},
		{"proxy", "ghcr.io/org/sentinela:2.1", true},
		{"web", "nginx:1.27", false},
		{"sentinelaweb", "nginx", false},
		{"cliente_api.1", "node", true},
		{"cliente", "node", false},
		{"banco", "postgres", true},
		{"banco2", "postgres", false},
	} {
		if got := protectedReason(s, c.name, c.image) != ""; got != c.prot {
			t.Errorf("%s (%s): protegido=%v, esperado %v", c.name, c.image, got, c.prot)
		}
	}
}

func TestDockerGuardAndBodies(t *testing.T) {
	st, _ := OpenStore(t.TempDir())
	a := &App{store: st}
	a.lim.m = map[string][]time.Time{}
	st.Update(func(d *Data) {
		d.Admin = newAdmin("senha-certa-123")
		d.Servers = []*Server{{ID: "off", Name: "a"}, {ID: "on", Name: "b", DockerManage: true}}
	})
	guard := func(id, pw string, need bool) int {
		r := httptest.NewRequest("POST", "/", nil)
		r.SetPathValue("id", id)
		w := httptest.NewRecorder()
		if _, ok := a.dockerGuard(w, r, pw, need); ok {
			return 200
		}
		return w.Code
	}
	if c := guard("off", "", false); c != 403 {
		t.Errorf("desligado: %d", c)
	}
	if c := guard("x", "", false); c != 404 {
		t.Errorf("inexistente: %d", c)
	}
	if c := guard("on", "", false); c != 200 {
		t.Errorf("ligado: %d", c)
	}
	if c := guard("on", "errada", true); c != 403 {
		t.Errorf("senha errada: %d", c)
	}
	if c := guard("on", "senha-certa-123", true); c != 200 {
		t.Errorf("senha certa: %d", c)
	}

	call := func(h func(w2 *httptest.ResponseRecorder, id, body string), id, body string) int {
		w := httptest.NewRecorder()
		h(w, id, body)
		return w.Code
	}
	manage := func(w *httptest.ResponseRecorder, id, body string) {
		r := httptest.NewRequest("PUT", "/", strings.NewReader(body))
		r.SetPathValue("id", id)
		a.hDockerManage(w, r)
	}
	prot := func(w *httptest.ResponseRecorder, id, body string) {
		r := httptest.NewRequest("PUT", "/", strings.NewReader(body))
		r.SetPathValue("id", id)
		a.hDockerProtected(w, r)
	}
	for _, c := range []struct {
		h        func(*httptest.ResponseRecorder, string, string)
		id, body string
		code     int
	}{
		{manage, "x", `{"password":"senha-certa-123","enabled":true}`, 404},
		{manage, "off", `{"enabled":true}`, 403},
		{manage, "off", `{"enabled":"sim"}`, 400},
		{manage, "off", `{"password":"senha-certa-123","enabled":true}`, 200},
		{prot, "on", `{"password":"senha-certa-123","list":["a;rm"]}`, 422},
		{prot, "on", `{"password":"senha-certa-123","list":["*"]}`, 422},
		{prot, "on", `{"password":"senha-certa-123","list":["a b*"]}`, 422},
		{prot, "on", `{"password":"errada","list":["web"]}`, 403},
		{prot, "on", `{"password":"senha-certa-123","list":["web"," cliente_* ",""]}`, 200},
	} {
		if got := call(c.h, c.id, c.body); got != c.code {
			t.Errorf("%s %s: %d, esperado %d", c.id, c.body, got, c.code)
		}
	}
	s, _ := a.getServer("off")
	p, _ := a.getServer("on")
	if !s.DockerManage || strings.Join(p.DockerProtected, ",") != "web,cliente_*" {
		t.Errorf("não gravou: %v %v", s.DockerManage, p.DockerProtected)
	}
}

func TestParseLivePS(t *testing.T) {
	out := "[sudo] lixo\n0123456789abcdef\tweb\tnginx:1.27\trunning\tUp 2 hours\t80/tcp\t2026\t\t\t\t\tbridge\n" +
		"abc\tapp_api.1.x\tapp:1\trunning\tUp\t\t2026\t\tapp\tapp_api\t\tapp_net,ingress\n" +
		"S\tapp_api\treplicated\t2/2\tapp:1\t\nSENTINELA_OK\n"
	cs := parseLivePS(out)
	if len(cs) != 2 || cs[0].ID != "0123456789ab" || cs[0].Name != "web" || cs[0].State != "running" || cs[0].Status != "Up 2 hours" ||
		cs[1].Stack != "app" || cs[1].Service != "app_api" || len(cs[1].Networks) != 2 {
		t.Fatalf("parseLivePS = %+v", cs)
	}
	if v := parseLiveServices(out); len(v) != 1 || v[0].Name != "app_api" || v[0].Replicas != "2/2" || v[0].Mode != "replicated" {
		t.Fatalf("parseLiveServices = %+v", v)
	}
}
