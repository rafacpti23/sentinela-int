package agent

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"sentinela/internal/report"
)

func TestParseFailed(t *testing.T) {
	log := `2026-11-18T10:00:01+0000 vmi sshd-session[1]: Invalid user admin from 203.0.113.5 port 5000
2026-11-18T10:00:02+0000 vmi sshd-session[1]: Failed password for invalid user admin from 203.0.113.5 port 5000 ssh2
2026-11-18T10:00:03+0000 vmi sshd-session[2]: Failed password for root from 203.0.113.5 port 5001 ssh2
2026-11-18T10:00:03+0000 vmi sshd-session[2]: Connection closed by authenticating user root 203.0.113.5 port 5001 [preauth]
2026-11-18T10:00:04+0000 vmi sshd-session[3]: Connection closed by authenticating user root 198.51.100.7 port 6000 [preauth]
2026-11-18T10:00:05+0000 vmi sshd-session[4]: Connection closed by authenticating user ubuntu from 198.51.100.7 port 6001 [preauth]
2026-11-18T10:00:06+0000 vmi sshd-session[5]: Accepted publickey for root from 192.0.2.1 port 7000 ssh2
2026-11-16T10:00:00+0000 vmi sshd-session[6]: Failed password for root from 192.0.2.99 port 1 ssh2`
	since := time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)
	got := parseFailed(log, since)
	if len(got) != 2 {
		t.Fatalf("esperava 2 IPs, veio %d: %+v", len(got), got)
	}
	by := map[string]int{}
	for i, f := range got {
		by[f.IP] = i
	}
	a := got[by["203.0.113.5"]]
	if a.Count != 2 || len(a.Users) != 2 || a.Users[0] != "admin" || a.Users[1] != "root" {
		t.Errorf("203.0.113.5: %+v", a)
	}
	if b := got[by["198.51.100.7"]]; b.Count != 2 || len(b.Users) != 2 || b.Users[0] != "root" {
		t.Errorf("198.51.100.7: %+v", b)
	}
	if got[0].IP != "198.51.100.7" { // empate em tentativas: a mais recente primeiro
		t.Errorf("ordem: %s primeiro", got[0].IP)
	}
}

func TestParseConns(t *testing.T) {
	raw := `0 0 10.20.30.9:44122 10.20.30.17:5432 users:(("node",pid=1,fd=3))
0 0 10.20.30.9:44130 10.20.30.17:5432 users:(("node",pid=1,fd=4))
0 0 10.20.30.9:22 10.20.30.24:51000 users:(("sshd",pid=2,fd=3))
0 0 10.20.30.9:443 8.8.8.8:51000 users:(("nginx",pid=3,fd=3))
0 0 127.0.0.1:6379 127.0.0.1:40000 users:(("redis",pid=4,fd=3))`
	got := parseConns(raw, map[int]bool{22: true, 443: true, 6379: true}, func(ip netip.Addr) bool { return ip.IsPrivate() })
	if len(got) != 2 {
		t.Fatalf("esperava 2 grupos (saída 5432 e entrada 22), veio %+v", got)
	}
	var out, in report.NetConn
	for _, c := range got {
		if c.Out {
			out = c
		} else {
			in = c
		}
	}
	if out.Peer != "10.20.30.17" || out.PeerPort != 5432 || out.Count != 2 || out.Process != "node" {
		t.Errorf("saída: %+v", out)
	}
	if in.Peer != "10.20.30.24" || in.Local != 22 || in.Count != 1 {
		t.Errorf("entrada: %+v", in)
	}
}

func TestParseGateways(t *testing.T) {
	got := parseGateways(`default via 10.20.30.1 dev ens3 proto dhcp src 10.20.30.9 metric 100
8.8.8.8 via 10.20.30.1 dev ens3 proto dhcp
169.254.169.254 via 10.20.30.2 dev ens3 proto dhcp
10.0.0.0/22 dev eth1 proto kernel scope link src 10.0.0.2`)
	if len(got) != 2 || got[0] != "10.20.30.1" || got[1] != "10.20.30.2" {
		t.Fatalf("gateways: %v", got)
	}
}

func TestParseDocker(t *testing.T) {
	ps := "3f4e5d6c7b8a\tapp_web.1.xyz\tnginx:1.25@sha256:abc\trunning\tUp 2 hours (healthy)\t0.0.0.0:80->80/tcp, :::80->80/tcp, 0.0.0.0:443->443/tcp\t2026-11-20 10:00:00 +0000 UTC\t\tapp\tapp_web\t\tapp_default,ingress\n" +
		"aa11bb22cc33\tloja-db-1\tpostgres:16\trunning\tUp 3 days\t5432/tcp\t2026-11-19 08:00:00 +0000 UTC\tloja\t\t\tdb\tloja_default\n" +
		"0123456789ab\tavulso\tbusybox\texited\tExited (0) 5 days ago\t\t2026-11-01 08:00:00 +0000 UTC\t\t\t\t\t\n"
	cs := parseDockerPS(ps)
	if len(cs) != 3 {
		t.Fatalf("esperava 3 containers, veio %d", len(cs))
	}
	w := cs[0]
	if w.Stack != "app" || w.Service != "app_web" || len(w.Networks) != 2 || w.Ports != "0.0.0.0:80->80/tcp, :::80->80/tcp, 0.0.0.0:443->443/tcp" {
		t.Errorf("web errado: %+v", w)
	}
	if cs[1].Project != "loja" || cs[1].Service != "db" {
		t.Errorf("db errado: %+v", cs[1])
	}
	if a := cs[2]; a.Project != "" || a.Stack != "" || a.Service != "" || a.Networks != nil || a.State != "exited" {
		t.Errorf("avulso errado: %+v", a)
	}

	ids := map[string]bool{}
	// Formato real do Docker 29: {{json .State}} traz Health só quando há healthcheck.
	parseInspect("3f4e5d6c7b8a99999999\tsha256:abcdef0123456789\t{\"Status\":\"running\",\"Health\":{\"Status\":\"healthy\",\"FailingStreak\":0}}\talways\t[{\"Type\":\"volume\",\"Destination\":\"/data\"},{\"Destination\":\"/etc/nginx\"}]\n"+
		"0123456789abffff\tsha256:1\t{\"Status\":\"exited\"}\tno\t[]\n", cs, ids)
	if !ids["abcdef012345"] || !ids["1"] || len(ids) != 2 {
		t.Errorf("ids das imagens: %v", ids)
	}
	if w := cs[0]; w.Health != "healthy" || w.Restart != "always" || len(w.Mounts) != 2 || w.Mounts[0] != "/data" {
		t.Errorf("inspect errado: %+v", w)
	}

	parseDockerStats("3f4e5d6c7b8a\t0.00%\t12.5MiB / 1.5GiB\naa11bb22cc33\t12.34%\t1.2GiB / 3.8GiB\nlixo\n", cs)
	if cs[0].CPUPct != 0 || cs[0].MemMB != 12.5 || cs[0].MemLimitMB != 1536 {
		t.Errorf("stats web: %+v", cs[0])
	}
	if cs[1].CPUPct != 12.34 || int(cs[1].MemMB) != 1228 || int(cs[1].MemLimitMB) != 3891 {
		t.Errorf("stats db: %+v", cs[1])
	}

	used := map[string]bool{"nginx:1.25": true, "postgres:16": true, "busybox": true, "deadbeef0000": true}
	ims := parseImages("sha256:1111222233334444\tnginx\t1.25\t187MB\t2026-10-01 00:00:00 +0000 UTC\n"+
		"5555666677778888\tbusybox\tlatest\t4.26MB\t2026-09-01 00:00:00 +0000 UTC\n"+
		"deadbeef0000\t<none>\t<none>\t1.1GB\t2026-08-01 00:00:00 +0000 UTC\n"+
		"999988887777\t<none>\t<none>\t50MB\t2026-08-01 00:00:00 +0000 UTC\n"+
		"aaaabbbbcccc\tredis\t7\t117MB\t2026-08-01 00:00:00 +0000 UTC\n", used)
	if len(ims) != 5 || ims[0].ID != "111122223333" {
		t.Fatalf("imagens: %+v", ims)
	}
	for i, want := range []bool{true, true, true, false, false} {
		if ims[i].InUse != want {
			t.Errorf("imagem %d (%s:%s) em uso=%v, esperava %v", i, ims[i].Repo, ims[i].Tag, ims[i].InUse, want)
		}
	}
}

func TestParseServices(t *testing.T) {
	ss := parseServices("app_web\treplicated\t1/1\tnginx:1\t*:80->80/tcp\r\napp_db\treplicated\t1/1\tpostgres:16\t\n\n")
	if len(ss) != 2 || ss[0].Ports != "*:80->80/tcp" || ss[1].Name != "app_db" || ss[1].Ports != "" {
		t.Errorf("serviços: %+v", ss)
	}
}

func TestParseMem(t *testing.T) {
	for in, want := range map[string]float64{"12.3MiB": 12.3, "1GiB": 1024, "512KiB": 0.5, "0B": 0, "": 0, "abc": 0, " 2MiB ": 2} {
		if got := parseMem(in); got < want-1e-9 || got > want+1e-9 {
			t.Errorf("parseMem(%q)=%v, esperava %v", in, got, want)
		}
	}
}

// Docker sem nada (recém-instalado) não pode mandar "null": a interface quebra.
func TestDockerEmptyNotNull(t *testing.T) {
	if parseImages("", map[string]bool{}) == nil {
		t.Fatal("parseImages vazio devolveu nil")
	}
	b, _ := json.Marshal(report.Docker{Containers: []report.Container{}, Images: parseImages("", nil)})
	if strings.Contains(string(b), "null") {
		t.Fatalf("JSON com null: %s", b)
	}
}
