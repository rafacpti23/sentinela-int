package server

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Só caminhos recusados antes do SSH.
func TestContainerActionValidation(t *testing.T) {
	st, _ := OpenStore(t.TempDir())
	a := &App{store: st}
	a.lim.m = map[string][]time.Time{}
	st.Update(func(d *Data) {
		d.Admin = newAdmin("senha-certa-123")
		d.Servers = []*Server{{ID: "off", Name: "a"}, {ID: "on", Name: "b", DockerManage: true, DockerProtected: []string{"banco"}}}
	})
	swarm := "web_api.1." + strings.Repeat("a", 25)
	global := "web_agent." + strings.Repeat("n", 25) + "." + strings.Repeat("a", 25)
	for _, c := range []struct {
		id, name, body string
		code           int
	}{
		{"on", "web", `{"action":"kill"}`, 422},
		{"on", "web;rm", `{"action":"start"}`, 422},
		{"on", "-web", `{"action":"start"}`, 422},
		{"on", "web", `{"action":"remove","password":"senha-certa-123"}`, 422},
		{"on", "web", `{"action":"remove","confirm":"Web","password":"senha-certa-123"}`, 422},
		{"on", swarm, `{"action":"stop","password":"senha-certa-123"}`, 422},
		{"on", swarm, `{"action":"remove","confirm":"` + swarm + `"}`, 422},
		{"on", global, `{"action":"stop","password":"senha-certa-123"}`, 422},
		{"on", "sentinela_app", `{"action":"pause"}`, 403},
		{"on", "banco", `{"action":"stop","password":"senha-certa-123"}`, 403},
		{"on", "web", `{"action":"stop","password":"errada"}`, 403},
		{"on", "web", `{"action":"pause","password":"errada"}`, 403},
		{"on", swarm, `{"action":"pause","password":"senha-certa-123"}`, 422},
		{"off", "web", `{"action":"start"}`, 403},
		{"x", "web", `{"action":"start"}`, 404},
		{"on", "web", `{"action":1}`, 400},
	} {
		r := httptest.NewRequest("POST", "/", strings.NewReader(c.body))
		r.SetPathValue("id", c.id)
		r.SetPathValue("name", c.name)
		w := httptest.NewRecorder()
		a.hContainerAction(w, r)
		if w.Code != c.code {
			t.Errorf("%s %s %s: %d, esperado %d (%s)", c.id, c.name, c.body, w.Code, c.code, w.Body)
		}
	}
}

func TestCtrPre(t *testing.T) {
	srv := &Server{DockerProtected: []string{"banco", "api*"}}
	s := fmt.Sprintf(ctrPre, "web", true, protectedCase(srv), true)
	for _, want := range []string{`[ "$n" = /web ]`, "n=${x%%|*}", "if true &&", "com.docker.swarm.task.id", "*/traefik*",
		"{{.State.Running}}", "com.docker.swarm.service.name", `case "$svc" in sentinela|sentinela[_.-]*|traefik|traefik[_.-]*|banco|api*)`,
		`if true && [ "$run" = true ]; then fail "o container está rodando; pare antes de remover"`} {
		if !strings.Contains(s, want) {
			t.Errorf("ctrPre sem %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "%!") {
		t.Errorf("ctrPre com verbo quebrado:\n%s", s)
	}
	if containerCmds["remove"] != "docker rm" || containerCmds["restart"] != "docker restart -t 20" || !containerRisky["pause"] {
		t.Errorf("comandos: %v risky: %v", containerCmds, containerRisky)
	}
}
