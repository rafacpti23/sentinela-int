package server

import (
	"encoding/base64"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSwarmEnvData(t *testing.T) {
	big := map[string]string{}
	for i := 0; i < 51; i++ {
		big[fmt.Sprintf("V%d", i)] = "x"
	}
	for _, c := range []struct {
		name  string
		set   map[string]string
		unset []string
	}{
		{"vazio", nil, nil},
		{"nome inválido", map[string]string{"1A": "x"}, nil},
		{"nome com ponto", map[string]string{"a.b": "x"}, nil},
		{"quebra de linha", map[string]string{"A": "x\ny"}, nil},
		{"retorno", map[string]string{"A": "x\r"}, nil},
		{"nulo", map[string]string{"A": "x\x00"}, nil},
		{"grande", map[string]string{"A": strings.Repeat("x", maxEnvValue+1)}, nil},
		{"mais de 50", big, nil},
		{"unset inválido", nil, []string{"A;rm"}},
		{"set e unset", map[string]string{"A": "1"}, []string{"A"}},
	} {
		if _, _, _, msg := swarmEnvData(c.set, c.unset); msg == "" {
			t.Errorf("%s: aceito", c.name)
		} else if strings.Contains(msg, "x\n") {
			t.Errorf("%s: mensagem com valor: %q", c.name, msg)
		}
	}
	data, ch, rm, msg := swarmEnvData(map[string]string{"B": "s3cr3t $(id) `x` 'q'", "A": "a=b", "E": ""}, []string{"C", "C"})
	if msg != "" || strings.Join(ch, ",") != "A,B,E" || strings.Join(rm, ",") != "C" {
		t.Fatalf("%v %v %q", ch, rm, msg)
	}
	want := "ADD\tA\t" + base64.StdEncoding.EncodeToString([]byte("a=b")) + "\nADD\tB\t" +
		base64.StdEncoding.EncodeToString([]byte("s3cr3t $(id) `x` 'q'")) + "\nADD\tE\t\nRM\tC\n"
	if string(data) != want || strings.Contains(string(data), "s3cr3t") {
		t.Errorf("dados = %q", data)
	}
}

func TestSwarmEnvScript(t *testing.T) {
	s := swarmEnvScript("web")
	for _, want := range []string{"ControlAvailable", `docker service update --detach "$@" web`, `done < "$d/agent"`, "printf '%s'", "echo SENTINELA_OK\n"} {
		if !strings.Contains(s, want) {
			t.Errorf("sem %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "eval") || strings.Contains(s, "%!") {
		t.Errorf("script:\n%s", s)
	}
	// O script não depende das alterações: nenhum valor pode estar nele.
	if s != swarmEnvScript("web") || strings.Contains(s, "s3cr3t") {
		t.Error("script varia")
	}
}

func TestParseSwarmEnv(t *testing.T) {
	m, ok := parseEnv("[sudo] x\n[\"URL=a=b=c\",\"SEM_IGUAL\",\"VAZIA=\"]\nSENTINELA_OK\n")
	if !ok || m["URL"] != "a=b=c" || m["SEM_IGUAL"] != "" || len(m) != 3 {
		t.Fatalf("parseEnv = %v %v", m, ok)
	}
}

func TestServiceEnvSetGuard(t *testing.T) {
	st, _ := OpenStore(t.TempDir())
	a := &App{store: st}
	st.Update(func(d *Data) {
		d.Servers = []*Server{{ID: "off", Name: "a"}, {ID: "on", Name: "b", DockerManage: true}}
	})
	for _, c := range []struct {
		id, name, body string
		code           int
	}{
		{"on", "web;rm", `{"set":{"A":"1"}}`, 422},
		{"on", "web", `{"set":{"A":"x\ny"}}`, 422},
		{"on", "web", `{"unset":["-x"]}`, 422},
		{"nao", "web", `{"set":{"A":"1"}}`, 404},
		{"off", "web", `{"set":{"A":"1"}}`, 403},
		{"on", "traefik", `{"set":{"A":"1"}}`, 403},
	} {
		r := httptest.NewRequest("PUT", "/", strings.NewReader(c.body))
		r.SetPathValue("id", c.id)
		r.SetPathValue("name", c.name)
		w := httptest.NewRecorder()
		a.hServiceEnvSet(w, r)
		if w.Code != c.code {
			t.Errorf("%s/%s %s: %d, esperado %d (%s)", c.id, c.name, c.body, w.Code, c.code, w.Body)
		}
	}
}
