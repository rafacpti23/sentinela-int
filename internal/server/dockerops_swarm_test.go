package server

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"sentinela/internal/report"
)

func TestSwarmScript(t *testing.T) {
	for _, c := range []struct {
		action string
		n      int
		cmd    string
	}{
		{"scale", 3, "docker service scale web=3 --detach"},
		{"scale", 0, "docker service scale web=0 --detach"},
		{"restart", -1, "docker service update --force --detach web"},
		{"rollback", -1, "docker service rollback --detach web"},
		{"scale", 51, ""},
		{"scale", -1, ""},
		{"rm", 0, ""},
	} {
		s, _ := swarmScript(c.action, "web", c.n, false)
		if (c.cmd == "") != (s == "") || !strings.Contains(s, c.cmd) {
			t.Errorf("%s %d: %q", c.action, c.n, s)
		}
		if s != "" && (!strings.HasSuffix(s, "echo SENTINELA_OK\n") || !strings.Contains(s, "ControlAvailable")) {
			t.Errorf("%s: sem pré-checagem/fim: %q", c.action, s)
		}
	}
	s, _ := swarmScript("scale", "web", 2, false)
	for _, want := range []string{"{{.Spec.Mode.Replicated.Replicas}}", `if ! false && [ -n "$cur" ] && [ 2 -lt "$cur" ]; then fail "reduzir réplicas pede a senha do painel"`} {
		if !strings.Contains(s, want) {
			t.Errorf("scale sem %q:\n%s", want, s)
		}
	}
	if s, _ := swarmScript("scale", "web", 2, true); !strings.Contains(s, "if ! true &&") || strings.Contains(s, "%!") {
		t.Errorf("scale com senha:\n%s", s)
	}
	if s, _ := swarmScript("restart", "web", -1, true); strings.Contains(s, "Replicated") {
		t.Errorf("restart com checagem de réplicas:\n%s", s)
	}
}

func TestServiceAction(t *testing.T) {
	st, _ := OpenStore(t.TempDir())
	a := &App{store: st}
	a.lim.m = map[string][]time.Time{}
	st.Update(func(d *Data) {
		d.Admin = newAdmin("senha-certa-123")
		d.Servers = []*Server{{ID: "off", Name: "a"}, {ID: "on", Name: "b", DockerManage: true, DockerProtected: []string{"banco"},
			Report: &report.Report{Docker: report.Docker{Swarm: report.SwarmInfo{Role: "manager", Services: []report.SwarmService{{Name: "proxy", Image: "traefik:v3"}}}}}}}
	})
	for _, c := range []struct {
		id, name, body string
		code           int
	}{
		{"on", "a;rm", `{"action":"restart","password":"senha-certa-123"}`, 422},
		{"on", "-x", `{"action":"restart","password":"senha-certa-123"}`, 422},
		{"on", "web", `{"action":"rm","password":"senha-certa-123"}`, 422},
		{"on", "web", `{"action":"scale","replicas":51}`, 422},
		{"on", "web", `{"action":"scale","replicas":-1}`, 422},
		{"on", "web", `{"action":"scale"}`, 422},
		{"on", "web", `{"action":"scale","replicas":1.5}`, 400},
		{"on", "web", `{"action":"scale","replicas":"2"}`, 400},
		{"x", "web", `{"action":"scale","replicas":2}`, 404},
		{"off", "web", `{"action":"scale","replicas":2}`, 403},
		{"on", "sentinela_app", `{"action":"restart","password":"senha-certa-123"}`, 403},
		{"on", "proxy", `{"action":"scale","replicas":2}`, 403},
		{"on", "banco", `{"action":"rollback","password":"senha-certa-123"}`, 403},
		{"on", "web", `{"action":"restart","password":"errada"}`, 403},
		{"on", "web", `{"action":"rollback"}`, 403},
		{"on", "web", `{"action":"scale","replicas":0,"password":"errada"}`, 403},
		{"on", "web", `{"action":"scale","replicas":1,"password":"errada"}`, 403},
	} {
		r := httptest.NewRequest("POST", "/", strings.NewReader(c.body))
		r.SetPathValue("id", c.id)
		r.SetPathValue("name", c.name)
		w := httptest.NewRecorder()
		a.hServiceAction(w, r)
		if w.Code != c.code {
			t.Errorf("%s/%s %s: %d, esperado %d (%s)", c.id, c.name, c.body, w.Code, c.code, w.Body)
		}
	}
}
