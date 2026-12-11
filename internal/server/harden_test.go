package server

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"sentinela/internal/report"
	"sentinela/internal/web"
)

// Gera o script da troca de porta para o teste de reversão na VM (SENTINELA_DUMP=arquivo).
func TestSSHDScript(t *testing.T) {
	ch := sshdChange{keys: "port", lines: []string{"Port 2225"}, expect: []string{"port 2225"}}
	s := sshdScript(ch, "qa", "10.0.2.2")
	for _, want := range []string{"Port 2225", "systemd-run", "--on-active=120", "sshd -t", "U='qa'; IP='10.0.2.2'", "user=$U,host=sentinela,addr=$IP"} {
		if !strings.Contains(s, want) {
			t.Errorf("script sem %q", want)
		}
	}
	if strings.Contains(s, "{{") {
		t.Error("marcador não substituído no script")
	}
	if p := os.Getenv("SENTINELA_DUMP"); p != "" {
		os.WriteFile(p, []byte(s), 0o600)
	}
}

func TestHardenBlocked(t *testing.T) {
	ok := &Check{OK: true}
	for _, c := range []struct {
		s       Server
		blocked bool
	}{
		{Server{AuthType: "password", LastCheck: ok}, true},
		{Server{AuthType: "key"}, true},
		{Server{AuthType: "key", LastCheck: &Check{OK: false}}, true},
		{Server{AuthType: "key", LastCheck: ok}, false},
		{Server{AuthType: "panel_key", LastCheck: ok}, false},
	} {
		if got := hardenBlocked(&c.s) != ""; got != c.blocked {
			t.Errorf("%+v: bloqueado=%v, esperado %v", c.s.AuthType, got, c.blocked)
		}
	}
}

func TestReportAlerts(t *testing.T) {
	old := &report.Report{DiskTotalGB: 100, DiskUsedGB: 50}
	old.Firewall.Active, old.Firewall.Kind, old.Fail2ban.Active = true, "ufw", true
	old.SSHD.PasswordAuth, old.SSHD.PermitRootLogin = "no", "prohibit-password"
	cur := *old
	if got := reportAlerts("x", old, &cur); len(got) != 0 {
		t.Fatalf("sem mudança não deveria avisar: %v", got)
	}
	cur.Firewall.Active, cur.Fail2ban.Active = false, false
	cur.SSHD.PasswordAuth, cur.SSHD.PermitRootLogin = "yes", "yes"
	cur.DiskUsedGB = 95
	got := reportAlerts("x", old, &cur)
	if len(got) != 5 {
		t.Fatalf("esperava 5 avisos, veio %d: %v", len(got), got)
	}
	if reportAlerts("x", nil, &cur) != nil {
		t.Fatal("primeiro relatório não deveria avisar")
	}
	if again := reportAlerts("x", &cur, &cur); len(again) != 0 {
		t.Fatalf("estado ruim que continua ruim não repete aviso: %v", again)
	}
}

func TestCleanRecipient(t *testing.T) {
	for in, want := range map[string]string{"+55 (82) 99999-8888": "5582999998888", "120363000000000000@g.us": "120363000000000000@g.us"} {
		if got, ok := cleanRecipient(in); !ok || got != want {
			t.Errorf("%q -> %q %v", in, got, ok)
		}
	}
	for _, bad := range []string{"123", "abc@g.us", ""} {
		if _, ok := cleanRecipient(bad); ok {
			t.Errorf("%q deveria ser recusado", bad)
		}
	}
}

// Gera o script de restrição para o teste da reabertura automática na VM (SENTINELA_DUMP_RESTRICT=arquivo).
func TestRestrictScript(t *testing.T) {
	s := strings.NewReplacer("{{PORT}}", "22", "{{IPS}}", "10.0.2.2", "{{SECS}}", "120").Replace(restrictScript)
	if strings.Contains(s, "{{") || !strings.Contains(s, "--on-active=120") || !strings.Contains(s, "sentinela-restrito") {
		t.Fatal("script de restrição incompleto")
	}
	if p := os.Getenv("SENTINELA_DUMP_RESTRICT"); p != "" {
		os.WriteFile(p, []byte(s), 0o600)
	}
}

func TestVersionedIndex(t *testing.T) {
	static, _ := fs.Sub(web.Files, "static")
	page := string(versionedIndex(static))
	if !strings.Contains(page, `"/app.js?v=`) || !strings.Contains(page, `"/style.css?v=`) {
		t.Fatalf("index sem versão nos arquivos: %s", page)
	}
}

func TestNetMap(t *testing.T) {
	st, _ := OpenStore(t.TempDir())
	a := &App{store: st}
	rep := func(cidr string, neigh []string, conns []report.NetConn) *report.Report {
		r := &report.Report{}
		r.Net.Addrs = []report.NetAddr{{Iface: "ens3", CIDR: cidr}}
		r.Net.Neighbors, r.Net.Conns = neigh, conns
		return r
	}
	st.Update(func(d *Data) {
		d.Servers = []*Server{
			{ID: "api", Name: "api", Host: "198.51.100.22", Report: rep("10.20.30.9/24", []string{"10.20.30.24", "10.20.30.4", "10.20.30.1"},
				[]report.NetConn{{Peer: "10.20.30.24", PeerPort: 5101, Out: true, Process: "app", Count: 2}})},
			{ID: "wrk", Name: "worker", Host: "198.51.100.23", Report: rep("10.20.30.24/24", []string{"10.20.30.17"},
				[]report.NetConn{{Peer: "10.20.30.9", Local: 5101, Count: 2}, {Peer: "10.20.30.17", PeerPort: 5432, Out: true, Count: 3}})},
			{ID: "db", Name: "db", Host: "198.51.100.24"}, // sem agente
		}
	})
	rec := httptest.NewRecorder()
	a.hNetMap(rec, httptest.NewRequest("GET", "/api/netmap", nil))
	var m struct {
		Nodes    []mapNode `json:"nodes"`
		Edges    []mapEdge `json:"edges"`
		Networks []string  `json:"networks"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, n := range m.Nodes {
		ids[n.ID] = true
	}
	if !ids["ip:10.20.30.4"] || ids["ip:10.20.30.1"] || ids["ip:10.20.30.24"] {
		t.Errorf("nós: %v (esperava fantasma .4, sem gateway .1, .24 = servidor worker)", ids)
	}
	if len(m.Networks) != 1 || m.Networks[0] != "10.20.30.0/24" {
		t.Errorf("redes: %v", m.Networks)
	}
	var papi, pg bool
	for _, e := range m.Edges {
		papi = papi || (e.From == "api" && e.To == "wrk" && e.Port == 5101)
		pg = pg || (e.From == "wrk" && e.To == "ip:10.20.30.17" && e.Service == "PostgreSQL" && e.Kind == "db")
	}
	if !papi || !pg || len(m.Edges) != 2 {
		t.Errorf("ligações: %+v", m.Edges)
	}
}

func TestNetMapExternal(t *testing.T) {
	st, _ := OpenStore(t.TempDir())
	a := &App{store: st}
	r := &report.Report{}
	r.Net.Addrs = []report.NetAddr{{Iface: "eth0", CIDR: "203.0.113.10/24"}}
	r.Net.Conns = []report.NetConn{
		{Peer: "203.0.113.20", PeerPort: 5432, Out: true, Count: 1}, // outro servidor cadastrado
		{Peer: "8.8.8.8", PeerPort: 443, Out: true, Count: 9},        // internet: não vira nó
	}
	st.Update(func(d *Data) {
		d.Servers = []*Server{{ID: "int", Name: "painel", Host: "203.0.113.10", Report: r}, {ID: "uv", Name: "banco", Host: "203.0.113.20"}}
	})
	rec := httptest.NewRecorder()
	a.hNetMap(rec, httptest.NewRequest("GET", "/api/netmap", nil))
	var m struct {
		Nodes []mapNode `json:"nodes"`
		Edges []mapEdge `json:"edges"`
	}
	json.Unmarshal(rec.Body.Bytes(), &m)
	if len(m.Nodes) != 2 || len(m.Edges) != 1 || !m.Edges[0].External || m.Edges[0].To != "uv" || m.Edges[0].Service != "PostgreSQL" {
		t.Fatalf("nós %d, ligações %+v", len(m.Nodes), m.Edges)
	}
	if p := a.publicPeers(); len(p) != 2 {
		t.Fatalf("peers: %v", p)
	}
}

// 10.0.0.1 é vizinho na rede privada e NÃO é roteador (o roteador é outro): tem que aparecer.
func TestNetMapNeighborDotOne(t *testing.T) {
	st, _ := OpenStore(t.TempDir())
	a := &App{store: st}
	r := &report.Report{}
	r.Net.Addrs = []report.NetAddr{{Iface: "eth0", CIDR: "192.0.2.50/20"}, {Iface: "eth1", CIDR: "10.0.0.2/22"}}
	r.Net.Neighbors = []string{"10.0.0.1", "192.0.2.1"}
	r.Net.Gateways = []string{"192.0.2.1"}
	st.Update(func(d *Data) {
		d.Servers = []*Server{{ID: "fg", Name: "apps", Host: "192.0.2.50", Report: r}}
	})
	rec := httptest.NewRecorder()
	a.hNetMap(rec, httptest.NewRequest("GET", "/api/netmap", nil))
	var m struct {
		Nodes []mapNode `json:"nodes"`
	}
	json.Unmarshal(rec.Body.Bytes(), &m)
	ids := map[string]bool{}
	for _, n := range m.Nodes {
		ids[n.ID] = true
	}
	if !ids["ip:10.0.0.1"] || ids["ip:192.0.2.1"] || len(m.Nodes) != 2 {
		t.Fatalf("nós: %v", ids)
	}
}

func TestCanvas(t *testing.T) {
	st, _ := OpenStore(t.TempDir())
	a := &App{store: st}
	st.Update(func(d *Data) { d.Servers = []*Server{{ID: "srv1", Name: "api", Host: "10.0.0.5"}} })
	call := func(h http.HandlerFunc, method, path, body string, pv map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		for k, v := range pv {
			req.SetPathValue(k, v)
		}
		rec := httptest.NewRecorder()
		h(rec, req)
		return rec
	}
	// serviço
	if rec := call(a.hServiceSave, "POST", "/", `{"name":"","kind":"db"}`, nil); rec.Code != 422 {
		t.Fatal("serviço sem nome deveria falhar")
	}
	if rec := call(a.hServiceSave, "POST", "/", `{"name":"PG","kind":"banana"}`, nil); rec.Code != 422 {
		t.Fatal("tipo inválido deveria falhar")
	}
	rec := call(a.hServiceSave, "POST", "/", `{"name":"PostgreSQL gerenciado","kind":"db","port":5432}`, nil)
	var svc Service
	json.Unmarshal(rec.Body.Bytes(), &svc)
	if rec.Code != 200 || !strings.HasPrefix(svc.ID, "svc:") {
		t.Fatalf("serviço: %d %s", rec.Code, rec.Body)
	}
	// conexão
	if rec := call(a.hLinkSave, "POST", "/", `{"from":"srv1","to":"srv1","port":5432,"protocol":"tcp"}`, nil); rec.Code != 422 {
		t.Fatal("conexão para si mesmo deveria falhar")
	}
	if rec := call(a.hLinkSave, "POST", "/", `{"from":"srv1","to":"svc:nao-existe","port":5432,"protocol":"tcp"}`, nil); rec.Code != 422 {
		t.Fatal("conexão com nó inexistente deveria falhar")
	}
	if rec := call(a.hLinkSave, "POST", "/", `{"from":"srv1","to":"`+svc.ID+`","port":0,"protocol":"tcp"}`, nil); rec.Code != 422 {
		t.Fatal("porta 0 deveria falhar")
	}
	if rec := call(a.hLinkSave, "POST", "/", `{"from":"srv1","to":"`+svc.ID+`","port":5432,"protocol":"t c p"}`, nil); rec.Code != 422 {
		t.Fatal("protocolo inválido deveria falhar")
	}
	if rec := call(a.hLinkSave, "POST", "/", `{"from":"srv1","to":"`+svc.ID+`","port":5432,"protocol":"TCP","label":"app → banco"}`, nil); rec.Code != 200 {
		t.Fatalf("conexão válida: %s", rec.Body)
	}
	// rede e posição
	rec = call(a.hGroupSave, "POST", "/", `{"name":"Private VPC","kind":"vpc","cidr":"10.0.0.0/16","color":"#3fb950"}`, nil)
	var g Group
	json.Unmarshal(rec.Body.Bytes(), &g)
	if rec := call(a.hNodeNet, "PUT", "/", `{"node":"srv1","group":"`+g.ID+`"}`, nil); rec.Code != 200 {
		t.Fatalf("nó na rede: %s", rec.Body)
	}
	call(a.hCanvasPos, "PUT", "/", `{"srv1":{"x":120.7,"y":-40},"svc:x":{"x":9e9,"y":0}}`, nil)
	var c Canvas
	st.View(func(d *Data) { c = *d.canvas() })
	if c.Pos["srv1"].X != 120 || len(c.Pos) != 1 || c.NodeNet["srv1"] != g.ID || len(c.Links) != 1 || c.Links[0].Protocol != "tcp" {
		t.Fatalf("canvas: %+v", c)
	}
	call(a.hCanvasPos, "PUT", "/", `{"srv1":{"x":0,"y":0,"reset":true}}`, nil)
	st.View(func(d *Data) { c = *d.canvas() })
	if _, ok := c.Pos["srv1"]; ok {
		t.Fatal("reset deveria apagar a posição")
	}
	// apagar o serviço leva junto a conexão
	call(a.hServiceDel, "DELETE", "/", "", map[string]string{"id": strings.TrimPrefix(svc.ID, "svc:")})
	st.View(func(d *Data) { c = *d.canvas() })
	if len(c.Services) != 0 || len(c.Links) != 0 {
		t.Fatalf("depois de apagar: %+v", c)
	}
}
