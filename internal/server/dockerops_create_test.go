package server

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCreateCtrData(t *testing.T) {
	s := &Server{}
	data, msg := createCtrData(s, createCtrReq{Name: "web", Image: "nginx:1.27", Restart: "unless-stopped",
		Ports: []portSpec{{Host: 8080, Container: 80}, {Host: 53, Container: 53, Proto: "udp", Public: true}},
		Env:   map[string]string{"B": "x y $(id)", "A": "1"}})
	want := "P\t127.0.0.1:8080:80/tcp\nP\t53:53/udp\nE\tA\tMQ==\nE\tB\teCB5ICQoaWQp\nR\tunless-stopped\n"
	if msg != "" || string(data) != want {
		t.Fatalf("%q %q", data, msg)
	}
	for _, in := range []createCtrReq{
		{Name: "-x", Image: "nginx"}, {Name: "a", Image: "Nginx"}, {Name: "sentinela", Image: "nginx"}, {Name: "a", Image: "traefik:3"},
		{Name: "a", Image: "nginx", Restart: "sempre"}, {Name: "a", Image: "nginx", Network: "host"}, {Name: "a", Image: "nginx", Network: "a b"},
		{Name: "a", Image: "nginx", Ports: []portSpec{{Host: 0, Container: 80}}},
		{Name: "a", Image: "nginx", Ports: []portSpec{{Host: 80, Container: 80}, {Host: 80, Container: 81}}},
		{Name: "a", Image: "nginx", Env: map[string]string{"1X": "a"}},
	} {
		if _, msg := createCtrData(s, in); msg == "" {
			t.Errorf("aceito: %+v", in)
		}
	}
}

// docker falso: registra os argumentos do run; inspect de container falha (não existe).
const fakeDockerCreate = `#!/bin/sh
case "$1" in
inspect) exit 1;;
network) [ "$3" = rede ] ;;
run) printf '[%s]\n' "$@" >> "$LOG";;
esac
`

func TestCreateCtrScriptRun(t *testing.T) {
	bin, d := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(bin, "docker"), []byte(fakeDockerCreate), 0o755)
	data, _ := createCtrData(&Server{}, createCtrReq{Name: "web", Image: "nginx", Env: map[string]string{"A": "it's \"q\" `x` $(touch " + d + "/pwned)\n\n"}, Network: "rede", Ports: []portSpec{{Host: 8080, Container: 80}}})
	os.WriteFile(filepath.Join(d, "run.sh"), []byte(fmt.Sprintf(createCtrScript, "web", "nginx")), 0o600)
	os.WriteFile(filepath.Join(d, "agent"), data, 0o600)
	log := filepath.Join(d, "log")
	cmd := exec.Command("sh", filepath.Join(d, "run.sh"), d)
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "LOG="+log)
	out, _ := cmd.CombinedOutput()
	l, _ := os.ReadFile(log)
	want := "[run]\n[-d]\n[--name]\n[web]\n[-p]\n[127.0.0.1:8080:80/tcp]\n[-e]\n[A=it's \"q\" `x` $(touch " + d + "/pwned)\n\n]\n[--network]\n[rede]\n[nginx]\n"
	if !strings.Contains(string(out), "SENTINELA_OK") || string(l) != want {
		t.Errorf("%s\n%q", out, l)
	}
	if _, err := os.Stat(filepath.Join(d, "pwned")); err == nil {
		t.Error("valor executado")
	}
}

func TestParseStackPreview(t *testing.T) {
	js := `{"secrets":{"s1":{"file":"/etc/shadow"},"s2":{"file":"/opt/sentinela-stacks/app/s"}},"services":{"web":{"image":"nginx","ports":[{"target":80,"published":"8088","protocol":"tcp"},{"host_ip":"127.0.0.1","target":81,"published":"8089"}],` +
		`"volumes":[{"type":"bind","source":"/opt/sentinela-stacks/app/data","target":"/d"},{"type":"bind","source":"/var/run/docker.sock","target":"/s"},{"type":"volume","source":"v","target":"/v"}],"privileged":true},"db":{"image":"postgres:16"}}}`
	svcs, warns, refuse := parseStackPreview(&Server{}, "J\t"+js+"\nSENTINELA_OK", "/opt/sentinela-stacks/app", "compose")
	if refuse != "" || len(svcs) != 2 || svcs[0].Name != "db" || len(svcs[1].Ports) != 2 {
		t.Fatalf("%+v %q", svcs, refuse)
	}
	all := strings.Join(warns, "|")
	for _, w := range []string{"porta 8088 aberta", "docker.sock", "privileged", "secret s1: lê o arquivo /etc/shadow"} {
		if !strings.Contains(all, w) {
			t.Errorf("sem aviso %q: %s", w, all)
		}
	}
	if strings.Contains(all, "8089") || strings.Contains(all, "/d") || strings.Contains(all, "s2") {
		t.Errorf("aviso a mais: %s", all)
	}
	for _, js := range []string{`{"services":{}}`, `{"services":{"a":{"build":"."}}}`, `{"services":{"a":{}}}`, `{"services":{"traefik":{"image":"x"}}}`, `{"services":{"a":{"image":"ghcr.io/x/sentinela:2"}}}`, `lixo`} {
		if _, _, r := parseStackPreview(&Server{}, "J\t"+js, "/opt/sentinela-stacks/a", ""); r == "" {
			t.Errorf("aceito: %s", js)
		}
	}
	// Swarm ignora host_ip: toda porta publicada é aberta
	if _, w, _ := parseStackPreview(&Server{}, `J	{"services":{"a":{"image":"x","ports":[{"host_ip":"127.0.0.1","target":80,"published":"8080"}]}}}`, "/d", "swarm"); len(w) != 1 {
		t.Errorf("swarm sem aviso: %v", w)
	}
	for _, js := range []string{`{"services":{"a":{"image":"x","container_name":"sentinela"}}}`, `{"services":{"a":{"image":"x","labels":{"traefik.http.routers.sentinela.rule":"Host(x)"}}}}`,
		`{"services":{"a":{"image":"x","deploy":{"labels":{"traefik.http.routers.api.rule":"x"}}}}}`} {
		if _, _, r := parseStackPreview(&Server{}, "J\t"+js, "/d", "compose"); r == "" {
			t.Errorf("aceito: %s", js)
		}
	}
}

func TestValidStack(t *testing.T) {
	s := &Server{}
	if m := validStack(s, stackReq{Name: "loja", Mode: "swarm", YAML: "services: {}"}); m != "" {
		t.Error(m)
	}
	for _, in := range []stackReq{{Name: "Loja", Mode: "compose", YAML: "x"}, {Name: "sentinela", Mode: "compose", YAML: "x"}, {Name: "a", Mode: "k8s", YAML: "x"},
		{Name: "a", Mode: "compose", YAML: " "}, {Name: "a", Mode: "compose", YAML: "services:\n  a:\n    env_file: /root/.ssh/id_rsa\n"},
		{Name: "a", Mode: "compose", YAML: "include:\n  - /etc/x.yml\n"}, {Name: "a", Mode: "compose", YAML: "services:\n  a:\n    extends: {file: /etc/x}\n"}, {Name: "../a", Mode: "compose", YAML: "x"}, {Name: "a", Mode: "compose", YAML: strings.Repeat("x", maxComposeYAML+1)}} {
		if validStack(s, in) == "" {
			t.Errorf("aceito: %+v", in.Name)
		}
	}
	if !strings.Contains(fmt.Sprintf(stackDeployScript, "a", "swarm"), `dir=/opt/sentinela-stacks/$n`) || strings.Contains(fmt.Sprintf(stackDeployScript, "a", "swarm"), "%!") {
		t.Error("script de deploy")
	}
}
