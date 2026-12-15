package server

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Roda os scripts de verdade no sh, com docker e setpriv falsos no PATH (sem docker real).
// O docker falso registra os argumentos em $LOG; "compose ... up" falha se o .env tiver RUIM.
const fakeDocker = `#!/bin/sh
case "$1" in
info) echo true;;
service) [ "$2" = inspect ] && { echo 'web|nginx'; exit 0; }; printf '[%s]\n' "$@" >> "$LOG";;
compose) for a; do case "$a" in ps) echo web; echo db; echo web; exit 0;; up) printf '[%s]\n' "$@" >> "$LOG"; ! grep -q RUIM .env; exit;; esac; done;;
esac
`

// setpriv falso: o teste não é root; só descarta as opções e roda o resto.
const fakeSetpriv = `#!/bin/sh
while [ "$1" != sh ]; do shift; done
exec "$@"
`

func runSh(t *testing.T, script string, data []byte) (string, string) {
	t.Helper()
	bin, d := t.TempDir(), t.TempDir()
	// Como root, a pasta temporária pode nascer gravável pelo grupo (setgid
	// do pai) e o script recusa pasta de root assim; fixa 0700 no teste.
	os.Chmod(bin, 0o700)
	os.Chmod(d, 0o700)
	os.WriteFile(filepath.Join(bin, "docker"), []byte(fakeDocker), 0o755)
	os.WriteFile(filepath.Join(bin, "setpriv"), []byte(fakeSetpriv), 0o755)
	os.WriteFile(filepath.Join(d, "run.sh"), []byte(script), 0o600)
	os.WriteFile(filepath.Join(d, "agent"), data, 0o600)
	log := filepath.Join(d, "log")
	cmd := exec.Command("sh", filepath.Join(d, "run.sh"), d)
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "LOG="+log)
	out, _ := cmd.CombinedOutput()
	l, _ := os.ReadFile(log)
	return string(out), string(l)
}

func TestEnvScriptsRun(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sem sh")
	}
	data, _, _, _ := swarmEnvData(map[string]string{"A": "a=b c", "B": "it's \"q\" $(id) `x` \\", "E": ""}, []string{"C"})
	out, log := runSh(t, swarmEnvScript("web"), data)
	want := "[service]\n[update]\n[--detach]\n[--env-add]\n[A=a=b c]\n[--env-add]\n[B=it's \"q\" $(id) `x` \\]\n[--env-add]\n[E=]\n[--env-rm]\n[C]\n[web]\n"
	if !strings.Contains(out, "SENTINELA_OK") || log != want {
		t.Errorf("swarm: %q\n%q", out, log)
	}

	wd := t.TempDir()
	os.Chmod(wd, 0o700)
	f := filepath.Join(wd, ".env")
	files := []string{wd + "/compose.yml"}
	// link plantado num nome antigo de temporário: não pode ser seguido
	alvo := filepath.Join(t.TempDir(), "alvo")
	os.Symlink(alvo, f+".sentinela-tmp")
	if out, _ := runSh(t, composeWrite(wd, ".env", ""), []byte("A=1\n")); !strings.Contains(out, "SENTINELA_OK") || marker(out, "K\t") != "" {
		t.Fatalf("criar: %q", out)
	}
	if b, _ := os.ReadFile(f); string(b) != "A=1\n" {
		t.Errorf("criado: %q", b)
	}
	if st, _ := os.Stat(f); st.Mode().Perm() != 0o600 {
		t.Errorf("modo %v", st.Mode())
	}
	if _, err := os.Lstat(alvo); err == nil {
		t.Error("seguiu o link")
	}
	if out, _ := runSh(t, composeWrite(wd, ".env", sha256Hex("errado")), []byte("A=2\n")); !strings.Contains(out, "alterado desde a leitura") {
		t.Errorf("sha errado: %q", out)
	}
	out, _ = runSh(t, composeWrite(wd, ".env", sha256Hex("A=1\n")), []byte("A=RUIM\n"))
	bk := marker(out, "K\t")
	if !strings.Contains(out, "SENTINELA_OK") || !reBackup.MatchString(bk) {
		t.Fatalf("gravar: %q", out)
	}
	// up falha: volta o backup e sobe de novo; só os serviços que rodavam, com a escala atual;
	// saída do compose não volta
	out, log = runSh(t, composeApply("app", wd, files, "", sha256Hex("A=RUIM\n"), bk), nil)
	if !strings.Contains(out, "o .env foi restaurado e os containers voltaram") || strings.Contains(out, "SENTINELA_OK") || strings.Count(log, "[--scale]\n[web=2]\n[--scale]\n[db=1]\n[web]\n[db]\n") != 2 {
		t.Errorf("aplicar: %q\n%s", out, log)
	}
	if b, _ := os.ReadFile(f); string(b) != "A=1\n" {
		t.Errorf("restaurado: %q", b)
	}
	if out, _ := runSh(t, composeApply("app", wd, files, "", sha256Hex("A=1\n"), bk), nil); !strings.Contains(out, "SENTINELA_OK") {
		t.Errorf("aplicar ok: %q", out)
	}
	os.Remove(f)
	os.Symlink(alvo, f)
	if out, _ := runSh(t, composeWrite(wd, ".env", sha256Hex("A=1\n")), []byte("A=2\n")); !strings.Contains(out, "mudou de tipo") {
		t.Errorf(".env link: %q", out)
	}
}
