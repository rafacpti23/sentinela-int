package server

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestKubeValidation(t *testing.T) {
	for _, ok := range []string{"loja", "a", "web-1"} {
		if !reKubeNS.MatchString(ok) || !reKubeName.MatchString(ok) {
			t.Errorf("%q recusado", ok)
		}
	}
	for _, bad := range []string{"Loja", "-a", "a-", "a b", "a;b", "$(id)", "a'b", ""} {
		if reKubeNS.MatchString(bad) || reKubeName.MatchString(bad) {
			t.Errorf("%q aceito", bad)
		}
	}
	if kubeProtected(&Server{}, "kube-system", "coredns", "") == "" || kubeProtected(&Server{DockerProtected: []string{"loja/web"}}, "loja", "web", "") == "" ||
		kubeProtected(&Server{}, "loja", "app", "ghcr.io/x/sentinela:2") == "" || kubeProtected(&Server{}, "loja", "web", "nginx") != "" {
		t.Error("proteção")
	}
	if s, _ := kubeScript("scale", "a", "b", 51, true); s != "" {
		t.Error("51 réplicas")
	}
	if s, _ := kubeScript("apagar", "a", "b", 1, true); s != "" {
		t.Error("ação desconhecida")
	}
	if _, _, ok := kubeTerminalArg("loja/web-1"); !ok {
		t.Error("arg")
	}
	for _, bad := range []string{"loja", "loja/a b", "x/$(id)", "../a"} {
		if _, _, ok := kubeTerminalArg(bad); ok {
			t.Errorf("%q aceito", bad)
		}
	}
	if c, _, err := terminalCommand("kube-exec", "loja/web-1"); err != nil || !strings.Contains(c, "-n loja exec -it web-1 --") {
		t.Errorf("%q %v", c, err)
	}
}

// kubectl falso: registra os argumentos; get devolve a imagem/réplicas/nome do container.
const fakeKubectl = `#!/bin/sh
case "$*" in
*"jsonpath={.spec.template.spec.containers[0].image}"*) echo nginx:alpine;;
*"jsonpath={.spec.replicas}"*) echo 3;;
*"jsonpath={.spec.template.spec.containers[0].name}"*) echo nginx;;
*) printf '[%s]\n' "$@" >> "$LOG";;
esac
`

func runKube(t *testing.T, script string, data []byte) (string, string) {
	t.Helper()
	bin, d := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(bin, "kubectl"), []byte(fakeKubectl), 0o755)
	os.WriteFile(filepath.Join(d, "run.sh"), []byte(script), 0o600)
	os.WriteFile(filepath.Join(d, "agent"), data, 0o600)
	log := filepath.Join(d, "log")
	cmd := exec.Command("sh", filepath.Join(d, "run.sh"), d)
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "LOG="+log, "KUBECONFIG=/x")
	out, _ := cmd.CombinedOutput()
	l, _ := os.ReadFile(log)
	return string(out), string(l)
}

func TestKubeScriptsRun(t *testing.T) {
	s, _ := kubeScript("scale", "loja", "web", 1, false)
	if out, _ := runKube(t, s, nil); !strings.Contains(out, "reduzir réplicas pede a senha") {
		t.Errorf("reduzir sem senha: %q", out)
	}
	s, _ = kubeScript("scale", "loja", "web", 5, false)
	if out, log := runKube(t, s, nil); !strings.Contains(out, "SENTINELA_OK") || !strings.Contains(log, "[scale]\n[deployment]\n[web]\n[--replicas=5]") {
		t.Errorf("escalar: %q %q", out, log)
	}
	data, _, _, _ := swarmEnvData(map[string]string{"A": "x=y $(id) `z`"}, []string{"B"})
	out, log := runKube(t, fmt.Sprintf(kubePre, "loja", "web")+fmt.Sprintf(kubeGuard, "loja", "web")+fmt.Sprintf(kubeEnvApply, "loja", "web"), data)
	if !strings.Contains(out, "SENTINELA_OK") || !strings.Contains(log, "[set]\n[env]\n[deployment/web]\n[-c]\n[nginx]\n[--request-timeout=30s]\n[--]\n[A=x=y $(id) `z`]\n[B-]\n") {
		t.Errorf("set env: %q\n%s", out, log)
	}
}

func TestParseKubeEnv(t *testing.T) {
	out := "x\nSENTINELA_JSON\n" + `{"spec":{"template":{"spec":{"containers":[{"name":"nginx","env":[{"name":"A","value":"1"},{"name":"E"},{"name":"S","valueFrom":{"secretKeyRef":{"name":"s","key":"k"}}}]}]}}}}` + "\nSENTINELA_OK\n"
	env, refs, ctr, ok := parseKubeEnv(out)
	if !ok || env["A"] != "1" || env["E"] != "" || len(env) != 2 || len(refs) != 1 || refs[0] != "S" || ctr != "nginx" {
		t.Errorf("%v %v %q %v", env, refs, ctr, ok)
	}
	if _, _, _, ok := parseKubeEnv("lixo"); ok {
		t.Error("lixo")
	}
}

func TestKubeReviewFixes(t *testing.T) {
	if l, ok := validProtected([]string{"loja/web", "loja/*", "web", "cli_*"}); !ok || len(l) != 4 {
		t.Errorf("protegidos válidos recusados: %v", l)
	}
	for _, bad := range []string{"Loja/web", "loja/", "loja/a b", "a/b/c", "/web"} {
		if _, ok := validProtected([]string{bad}); ok {
			t.Errorf("%q aceito", bad)
		}
	}
	if kubeProtected(&Server{DockerProtected: []string{"loja/*"}}, "loja", "api", "") == "" {
		t.Error("loja/* não protegeu")
	}
	// réplicas ilegíveis: bloqueia
	s, _ := kubeScript("scale", "loja", "web", 1, false)
	bin, d := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(bin, "kubectl"), []byte("#!/bin/sh\ncase \"$*\" in *image*) echo nginx;; *replicas*) exit 1;; esac\n"), 0o755)
	os.WriteFile(filepath.Join(d, "run.sh"), []byte(s), 0o600)
	cmd := exec.Command("sh", filepath.Join(d, "run.sh"), d)
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "KUBECONFIG=/x")
	if out, _ := cmd.CombinedOutput(); !strings.Contains(string(out), "não deu para ler as réplicas") {
		t.Errorf("réplicas ilegíveis: %s", out)
	}
	// imagem protegida no 2º container
	os.WriteFile(filepath.Join(bin, "kubectl"), []byte("#!/bin/sh\necho nginx ghcr.io/x/traefik:3\n"), 0o755)
	s, _ = kubeScript("restart", "loja", "web", 0, true)
	os.WriteFile(filepath.Join(d, "run.sh"), []byte(s), 0o600)
	cmd = exec.Command("sh", filepath.Join(d, "run.sh"), d)
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "KUBECONFIG=/x")
	if out, _ := cmd.CombinedOutput(); !strings.Contains(string(out), "protegida automaticamente") {
		t.Errorf("2º container: %s", out)
	}
}

func TestKubeScriptsNoFmtErrors(t *testing.T) {
	for _, a := range []string{"scale", "restart", "rollback"} {
		if s, _ := kubeScript(a, "loja", "web", 2, true); strings.Contains(s, "%!") {
			t.Errorf("%s: %s", a, s)
		}
	}
	if s := fmt.Sprintf(kubePre, "a", "b") + fmt.Sprintf(kubeGuard, "a", "b") + fmt.Sprintf(kubeEnvApply, "a", "b") + fmt.Sprintf(kubeEnvReadScript, "a", "b"); strings.Contains(s, "%!") {
		t.Error(s)
	}
}
