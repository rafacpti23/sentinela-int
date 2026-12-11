package server

import (
	"encoding/base64"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParseDotEnv(t *testing.T) {
	src := "# topo\n\nA=1\nexport B = dois # nota\nC='x y'\nD=\"l1\\nl2\"\nsem igual\nE='multi\nlinha'\nF=a#b\n1X=y\nG="
	got := map[string]string{}
	n := 0
	var raw strings.Builder
	for _, l := range parseDotEnv(src) {
		raw.WriteString(l.raw)
		if l.name == "" {
			n++
			continue
		}
		got[l.name] = l.value
	}
	if raw.String() != src {
		t.Fatalf("raw não reconstitui o arquivo:\n%q", raw.String())
	}
	want := map[string]string{"A": "1", "B": "dois", "C": "x y", "D": "l1\nl2", "E": "multi\nlinha", "F": "a#b", "G": ""}
	// como o compose: só " #" abre comentário
	for src, v := range map[string]string{"A=#x\n": "#x", "A=a\t#b\n": "a\t#b", "A=a #b\n": "a", "\ufeffA=1\n": "1"} {
		if l := parseDotEnv(src); len(l) != 1 || l[0].name != "A" || l[0].value != v || l[0].raw != src {
			t.Errorf("%q: %+v", src, l)
		}
	}
	if len(got) != len(want) || n != 4 {
		t.Fatalf("got %v, %d comentários/outras", got, n)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, esperado %q", k, got[k], v)
		}
	}
}

func TestRewriteDotEnv(t *testing.T) {
	src := "# c\nA=1\n\nexport B=2\nC=3"
	out, diff := rewriteDotEnv(parseDotEnv(src), map[string]string{"A": "1", "B": "com espaço", "N": "it's"}, []string{"C", "Z"}, false)
	if want := "# c\nA=1\n\nexport B='com espaço'\nN=\"it's\"\n"; out != want {
		t.Errorf("out = %q, esperado %q", out, want)
	}
	if strings.Join(diff, ",") != "~ B,+ N,- C" {
		t.Errorf("diff = %v", diff)
	}
	if out, _ := rewriteDotEnv(parseDotEnv("A=1 # porta\nB='x' # nota\r\nC=\"y\"z\n"), map[string]string{"A": "2", "B": "y", "C": "w"}, nil, false); out != "A=2 # porta\nB=y # nota\r\nC=w\n" {
		t.Errorf("comentário no fim da linha: %q", out)
	}
	// prévia não compara valores: set igual ao atual também sai "~" (não vira oráculo)
	if _, diff := rewriteDotEnv(parseDotEnv("A=1\n"), map[string]string{"A": "1"}, nil, true); strings.Join(diff, ",") != "~ A" {
		t.Errorf("prévia: %v", diff)
	}
	if _, diff := rewriteDotEnv(parseDotEnv("A=1\n"), map[string]string{"A": "1"}, nil, false); len(diff) != 0 {
		t.Errorf("gravar igual: %v", diff)
	}
	// BOM: sai do nome, fica no arquivo
	if out, diff := rewriteDotEnv(parseDotEnv("\ufeffA=1\nB=2\n"), map[string]string{"A": "3"}, []string{"B"}, false); out != "\ufeffA=3\n" || strings.Join(diff, ",") != "~ A,- B" {
		t.Errorf("BOM: %q %v", out, diff)
	}
	if out, _ := rewriteDotEnv(parseDotEnv("\ufeffA=1\n"), nil, []string{"A"}, false); out != "\ufeff" {
		t.Errorf("BOM remover: %q", out)
	}
	if out, diff := rewriteDotEnv(nil, map[string]string{"X": "v"}, nil, false); out != "X=v\n" || len(diff) != 1 || diff[0] != "+ X" {
		t.Errorf("vazio: %q %v", out, diff)
	}
}

func TestDotEnvValidation(t *testing.T) {
	for _, c := range []struct {
		set   map[string]string
		unset []string
		ok    bool
	}{
		{map[string]string{"A": "x"}, nil, true},
		{map[string]string{"A": "a'b\"c"}, nil, false},
		{map[string]string{"A": `a b\\`}, nil, false},
		{map[string]string{"A": "a\nb"}, nil, false},
		{map[string]string{"A": "a\x00"}, nil, false},
		{map[string]string{"1A": "x"}, nil, false},
		{map[string]string{"A-B": "x"}, nil, false},
		{map[string]string{"A": strings.Repeat("x", maxEnvValue+1)}, nil, false},
		{map[string]string{"A": "x"}, []string{"A"}, false},
		{nil, []string{"a;rm"}, false},
		{nil, nil, false},
	} {
		if msg := validDotEnvChanges(c.set, c.unset); (msg == "") != c.ok {
			t.Errorf("%v %v: %q", c.set, c.unset, msg)
		}
	}
	for _, v := range []string{"", "abc", "a b", "$X", `a\b`, "it's", `p@ss"w`} {
		q, ok := dotEnvQuote(v)
		if !ok {
			t.Errorf("%q recusado", v)
			continue
		}
		if l := parseDotEnv("K=" + q + "\n"); len(l) != 1 || l[0].value != v {
			t.Errorf("%q escrito como %s volta %+v", v, q, l)
		}
	}
}

func TestComposeScripts(t *testing.T) {
	s := composeWrite("/srv/app", ".env", "abc") + composeApply("app", "/srv/app", []string{"/srv/app/compose.yml", "/srv/app/compose.prod.yml"}, "", "def", ".env.sentinela-x")
	for _, want := range []string{"wd='/srv/app'", `"abc" < "$d/agent"`, "setpriv", "mktemp", "tail -n +6",
		"docker compose -p app --project-directory '/srv/app' -f '/srv/app/compose.yml' -f '/srv/app/compose.prod.yml' up -d --no-deps \"$@\"",
		"+%Y%m%d-%H%M%S", "echo SENTINELA_OK\n", "--init-groups", `chgrp --reference="$b" "$t"`, `chgrp --reference="$1/$3" "$t"`,
		`--scale "$x=`, "os containers NÃO voltaram"} {
		if !strings.Contains(s, want) {
			t.Errorf("sem %q:\n%s", want, s)
		}
	}
	if r := fmt.Sprintf(composeReadScript, "c", "p", maxDotEnv); !strings.Contains(r, "--init-groups") || !strings.Contains(r, "head -c $((1048576+1))") {
		t.Errorf("leitura sem setpriv/limite:\n%s", r)
	}
	if strings.Contains(s, "--clear-groups") {
		t.Error("--clear-groups")
	}
	if strings.Contains(s, "%!") || strings.Contains(s, "--build") || strings.Contains(s, "pull") || strings.Contains(s, "eval") || strings.Contains(s, "sentinela-tmp\"") {
		t.Errorf("script:\n%s", s)
	}
	if r := strings.Replace(composeReadScript, "%%", "", -1); strings.Count(r, "%[") != strings.Count(r, "%[1]s")+strings.Count(r, "%[2]s")+strings.Count(r, "%[3]d") {
		t.Error("verbo inesperado no composeReadScript")
	}
	for _, p := range []string{"/srv/a", "/srv/my app"} {
		if !validPath(p) {
			t.Errorf("%q recusado", p)
		}
	}
	for _, p := range []string{"srv", "/a/../b", "/a'b", "/a$(x)", "/a\nb", "/a/.."} {
		if validPath(p) {
			t.Errorf("%q aceito", p)
		}
	}
}

func TestParseComposeRead(t *testing.T) {
	b := base64.StdEncoding.EncodeToString([]byte("A=1\n"))
	out := "[sudo] x\nW\t/srv/app\nF\t/srv/app/compose.yml,/srv/app/o.yml\nJ\t[\"A=1\",\"PATH=/bin\"]\nC\tapp-web-1\tnginx\tweb\nB\t" + b + "\nSENTINELA_OK\n"
	ce, msg := parseComposeRead(out)
	if msg != "" || ce.wd != "/srv/app" || len(ce.files) != 2 || ce.env["PATH"] != "/bin" || len(ce.ctrs) != 1 || ce.ctrs[0][1] != "nginx" || ce.ctrs[0][2] != "web" || !ce.exists || ce.content != "A=1\n" {
		t.Fatalf("%+v %q", ce, msg)
	}
	if _, msg := parseComposeRead("W\t/srv/a'b\nSENTINELA_OK"); msg == "" {
		t.Error("pasta com aspa aceita")
	}
	if _, msg := parseComposeRead("W\t/srv/a\nB\t" + base64.StdEncoding.EncodeToString(make([]byte, maxDotEnv+1))); msg == "" {
		t.Error(".env acima de 1 MiB aceito")
	}
	// projeto do painel com outro nome (pasta /opt/painel)
	s := &Server{}
	for _, c := range []struct {
		c    [3]string
		prot bool
	}{
		{[3]string{"painel-sentinela-1", "painel-sentinela", "sentinela"}, true},
		{[3]string{"painel-caddy-1", "caddy:2", "caddy"}, false},
		{[3]string{"x-1", "registry/meu-sentinela-build:1", "app"}, true},
		{[3]string{"x-1", "docker.io/library/traefik:v3", "proxy"}, true},
		{[3]string{"p-traefik-1", "nginx", "traefik"}, true},
		{[3]string{"app-web-1", "nginx", "web"}, false},
	} {
		if got := composeProtected(s, c.c) != ""; got != c.prot {
			t.Errorf("%v: protegido=%v", c.c, got)
		}
	}
	if ce, _ := parseComposeRead("W\t/srv/a\nSENTINELA_OK"); ce.exists {
		t.Error("sem B deveria ser exists=false")
	}
}

// Só caminhos recusados antes do SSH.
func TestComposeEnvValidation(t *testing.T) {
	st, _ := OpenStore(t.TempDir())
	a := &App{store: st}
	a.lim.m = map[string][]time.Time{}
	st.Update(func(d *Data) {
		d.Admin = newAdmin("senha-certa-123")
		d.Servers = []*Server{{ID: "off", Name: "a"}, {ID: "on", Name: "b", DockerManage: true, DockerProtected: []string{"banco"}}}
	})
	ok := `"container":"app-web-1","set":{"A":"1"}`
	for _, c := range []struct {
		method, id, project, body string
		code                      int
	}{
		{"PUT", "on", "App", `{` + ok + `}`, 422},
		{"PUT", "on", "a;b", `{` + ok + `}`, 422},
		{"PUT", "on", "app", `{"container":"-x","set":{"A":"1"}}`, 422},
		{"PUT", "on", "app", `{"container":"app-web-1"}`, 422},
		{"PUT", "on", "app", `{"container":"app-web-1","set":{"A":"a\nb"}}`, 422},
		{"PUT", "off", "app", `{` + ok + `}`, 403},
		{"PUT", "x", "app", `{` + ok + `}`, 404},
		{"PUT", "on", "sentinela", `{` + ok + `,"password":"senha-certa-123"}`, 403},
		{"PUT", "on", "banco", `{` + ok + `,"password":"senha-certa-123"}`, 403},
		{"PUT", "on", "app", `{` + ok + `,"password":"errada"}`, 403},
		{"PUT", "on", "app", `{` + ok + `}`, 403},
		{"POST", "on", "traefik", `{` + ok + `}`, 403},
	} {
		r := httptest.NewRequest(c.method, "/", strings.NewReader(c.body))
		r.SetPathValue("id", c.id)
		r.SetPathValue("project", c.project)
		w := httptest.NewRecorder()
		a.hComposeEnvSet(w, r)
		if w.Code != c.code {
			t.Errorf("%s %s/%s %s: %d, esperado %d (%s)", c.method, c.id, c.project, c.body, w.Code, c.code, w.Body)
		}
	}
	for _, q := range []string{"", "?container=a;b"} {
		r := httptest.NewRequest("GET", "/"+q, nil)
		r.SetPathValue("id", "on")
		r.SetPathValue("project", "app")
		w := httptest.NewRecorder()
		a.hComposeEnv(w, r)
		if w.Code != 422 {
			t.Errorf("GET %q: %d", q, w.Code)
		}
	}
}

// Projeto subido com --env-file: grava esse arquivo e o up usa o mesmo --env-file.
func TestComposeEnvFile(t *testing.T) {
	s := composeApply("plane", "/opt/plane", []string{"/opt/plane/docker-compose.yml"}, "/opt/plane/plane.env", "def", "plane.env.sentinela-x")
	for _, want := range []string{"wd='/opt/plane'", "cd '/opt/plane'", "--env-file '/opt/plane/plane.env'", "f=$1/'plane.env'"} {
		if !strings.Contains(s, want) {
			t.Errorf("sem %q", want)
		}
	}
	if d, n := splitEnvPath("/plane.env"); d != "/" || n != "plane.env" {
		t.Errorf("%q %q", d, n)
	}
	ce, msg := parseComposeRead("W\t/opt/plane\nE\t/opt/plane/plane.env\nSENTINELA_OK")
	if msg != "" || ce.explicitEnv() != "/opt/plane/plane.env" {
		t.Errorf("%+v %q", ce, msg)
	}
	if ce, _ := parseComposeRead("W\t/srv/a\nSENTINELA_OK"); ce.envFile != "/srv/a/.env" || ce.explicitEnv() != "" {
		t.Errorf("padrão: %+v", ce)
	}
}
