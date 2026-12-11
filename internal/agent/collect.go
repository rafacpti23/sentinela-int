// Package agent coleta o estado de segurança e uso da máquina local.
// Só executa comandos fixos de leitura; não recebe comandos do painel.
package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"sentinela/internal/report"
)

const Version = "0.5.0"

type Collector struct {
	LoginsSince time.Time           // envia logins SSH posteriores a este instante
	Peers       map[netip.Addr]bool // IPs públicos dos outros servidores do painel (vem na resposta do painel)
	updates     report.Updates
	updatesAt   time.Time
}

func NewCollector() *Collector {
	return &Collector{LoginsSince: time.Now().Add(-7 * 24 * time.Hour)}
}

func run(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	out, err := cmd.Output()
	return string(out), err
}

func has(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func readFile(p string) string {
	b, _ := os.ReadFile(p)
	return strings.TrimSpace(string(b))
}

func (c *Collector) Collect() *report.Report {
	r := &report.Report{AgentVersion: Version, CollectedAt: time.Now().UTC()}
	r.Host = host()
	r.Load = load()
	r.CPUPct = cpuPct()
	r.MemTotalMB, r.MemUsedMB = mem()
	r.DiskTotalGB, r.DiskUsedGB = disk("/")
	r.Fail2ban = fail2ban()
	r.Firewall = firewall()
	r.Ports = ports()
	r.Services = services()
	r.Docker = docker()
	r.Kube = kube()
	r.SSHD = sshd()
	r.Updates = c.pendingUpdates()
	r.Logins = logins(c.LoginsSince)
	r.Failed = failedLogins(time.Now().Add(-24 * time.Hour))
	r.Net = network(r.Ports, c.Peers)
	r.Sessions = sessions()
	return r
}

func host() report.Host {
	h := report.Host{Arch: runtime.GOARCH, CPUs: runtime.NumCPU()}
	h.Hostname, _ = os.Hostname()
	h.Kernel = readFile("/proc/sys/kernel/osrelease")
	for _, l := range lines(readFile("/etc/os-release")) {
		if v, ok := strings.CutPrefix(l, "PRETTY_NAME="); ok {
			h.OS = strings.Trim(v, `"`)
		}
	}
	if f := strings.Fields(readFile("/proc/uptime")); len(f) > 0 {
		v, _ := strconv.ParseFloat(f[0], 64)
		h.UptimeSec = int64(v)
	}
	return h
}

func load() (l [3]float64) {
	f := strings.Fields(readFile("/proc/loadavg"))
	for i := 0; i < 3 && i < len(f); i++ {
		l[i], _ = strconv.ParseFloat(f[i], 64)
	}
	return
}

func cpuSample() (idle, total uint64) {
	for _, l := range lines(readFile("/proc/stat")) {
		f := strings.Fields(l)
		if len(f) > 5 && f[0] == "cpu" {
			for i, v := range f[1:] {
				n, _ := strconv.ParseUint(v, 10, 64)
				total += n
				if i == 3 || i == 4 { // idle + iowait
					idle += n
				}
			}
			return
		}
	}
	return
}

func cpuPct() float64 {
	i1, t1 := cpuSample()
	time.Sleep(400 * time.Millisecond)
	i2, t2 := cpuSample()
	if t2 <= t1 {
		return 0
	}
	p := 100 * (1 - float64(i2-i1)/float64(t2-t1))
	return float64(int(p*10)) / 10
}

func mem() (total, used int64) {
	var avail int64
	for _, l := range lines(readFile("/proc/meminfo")) {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		n, _ := strconv.ParseInt(f[1], 10, 64)
		switch f[0] {
		case "MemTotal:":
			total = n / 1024
		case "MemAvailable:":
			avail = n / 1024
		}
	}
	return total, total - avail
}

func disk(path string) (total, used float64) {
	var st syscall.Statfs_t
	if syscall.Statfs(path, &st) != nil {
		return
	}
	gb := float64(1 << 30)
	total = float64(st.Blocks) * float64(st.Bsize) / gb
	used = total - float64(st.Bavail)*float64(st.Bsize)/gb
	return float64(int(total*10)) / 10, float64(int(used*10)) / 10
}

func unitActive(unit string) bool {
	out, _ := run(5*time.Second, "systemctl", "is-active", unit)
	return strings.TrimSpace(out) == "active"
}

var reBanned = regexp.MustCompile(`Currently banned:\s+(\d+)`)
var reBannedList = regexp.MustCompile(`Banned IP list:\s*(.*)`)

func fail2ban() report.Fail2ban {
	f := report.Fail2ban{Jails: []report.Jail{}}
	if !has("fail2ban-client") {
		return f
	}
	f.Installed = true
	out, err := run(8*time.Second, "fail2ban-client", "status")
	f.Active = err == nil || unitActive("fail2ban")
	for _, l := range lines(out) {
		if i := strings.Index(l, "Jail list:"); i >= 0 {
			for _, j := range strings.Split(l[i+len("Jail list:"):], ",") {
				if j = strings.TrimSpace(j); j == "" {
					continue
				}
				jail := report.Jail{Name: j}
				st, _ := run(8*time.Second, "fail2ban-client", "status", j)
				if m := reBanned.FindStringSubmatch(st); m != nil {
					jail.Banned, _ = strconv.Atoi(m[1])
				}
				if m := reBannedList.FindStringSubmatch(st); m != nil {
					jail.IPs = strings.Fields(m[1])
					if len(jail.IPs) > 200 {
						jail.IPs = jail.IPs[:200]
					}
				}
				f.Jails = append(f.Jails, jail)
			}
		}
	}
	return f
}

func firewall() report.Firewall {
	fw := report.Firewall{Kind: "nenhum", Rules: []string{}}
	if has("ufw") {
		fw.Kind = "ufw"
		out, _ := run(8*time.Second, "ufw", "status", "verbose")
		inRules := false
		for _, l := range lines(out) {
			switch {
			case strings.HasPrefix(l, "Status:"):
				fw.Active = strings.Contains(l, "Status: active")
			case strings.HasPrefix(l, "Default:"):
				fw.Default = strings.TrimSpace(strings.TrimPrefix(l, "Default:"))
			case strings.HasPrefix(l, "--"):
				inRules = true
			case inRules:
				fw.Rules = append(fw.Rules, strings.Join(strings.Fields(l), " "))
			}
		}
		if fw.Active {
			return fw
		}
	}
	if has("firewall-cmd") {
		out, _ := run(8*time.Second, "firewall-cmd", "--state")
		if strings.TrimSpace(out) == "running" {
			fw = report.Firewall{Kind: "firewalld", Active: true, Rules: []string{}}
			all, _ := run(8*time.Second, "firewall-cmd", "--list-all")
			for _, l := range lines(all) {
				for _, k := range []string{"target:", "services:", "ports:", "rich rules:"} {
					if v, ok := strings.CutPrefix(l, k); ok && strings.TrimSpace(v) != "" {
						if k == "target:" {
							fw.Default = strings.TrimSpace(v)
						} else {
							fw.Rules = append(fw.Rules, l)
						}
					}
				}
			}
			return fw
		}
		if fw.Kind == "nenhum" {
			fw.Kind = "firewalld"
		}
	}
	// Sem ufw/firewalld ativos: procura regras de entrada escritas direto no kernel.
	if has("nft") {
		out, _ := run(8*time.Second, "nft", "list", "ruleset")
		in, policy, rules := false, "", []string{}
		for _, l := range lines(out) {
			switch {
			case strings.Contains(l, "hook input"):
				in = true
				if i := strings.Index(l, "policy "); i >= 0 {
					policy = strings.Trim(l[i+7:], "; ")
				}
			case l == "}":
				in = false
			case in:
				rules = append(rules, l)
			}
		}
		if policy == "drop" || len(rules) > 0 {
			return report.Firewall{Kind: "nftables", Active: true, Default: policy, Rules: rules}
		}
	}
	if has("iptables") {
		out, _ := run(8*time.Second, "iptables", "-S", "INPUT")
		policy, rules := "", []string{}
		for _, l := range lines(out) {
			if v, ok := strings.CutPrefix(l, "-P INPUT "); ok {
				policy = strings.ToLower(v)
			} else {
				rules = append(rules, l)
			}
		}
		if policy == "drop" || len(rules) > 0 {
			return report.Firewall{Kind: "iptables", Active: true, Default: policy, Rules: rules}
		}
	}
	return fw
}

var reProc = regexp.MustCompile(`\(\("([^"]+)"`)

func ports() []report.Port {
	res := []report.Port{}
	out, err := run(8*time.Second, "ss", "-H", "-tulnp")
	if err != nil {
		return res
	}
	seen := map[string]bool{}
	for _, l := range lines(out) {
		f := strings.Fields(l)
		if len(f) < 5 {
			continue
		}
		local := f[4]
		i := strings.LastIndex(local, ":")
		if i < 0 {
			continue
		}
		p := report.Port{Proto: f[0], Addr: strings.Trim(local[:i], "[]")}
		p.Port, _ = strconv.Atoi(local[i+1:])
		if j := strings.Index(p.Addr, "%"); j >= 0 {
			p.Addr = p.Addr[:j]
		}
		if m := reProc.FindStringSubmatch(l); m != nil {
			p.Process = m[1]
		}
		p.Public = !strings.HasPrefix(p.Addr, "127.") && p.Addr != "::1"
		key := p.Proto + p.Addr + strconv.Itoa(p.Port)
		if p.Port == 0 || seen[key] {
			continue
		}
		seen[key] = true
		res = append(res, p)
	}
	sort.Slice(res, func(a, b int) bool { return res[a].Port < res[b].Port })
	return res
}

func services() []string {
	res := []string{}
	out, err := run(10*time.Second, "systemctl", "list-units", "--type=service",
		"--state=running", "--no-legend", "--plain", "--no-pager")
	if err != nil {
		return res
	}
	for _, l := range lines(out) {
		if f := strings.Fields(l); len(f) > 0 {
			res = append(res, strings.TrimSuffix(f[0], ".service"))
		}
	}
	return res
}

const maxDocker = 300 // limite de containers e de imagens por relatório

// Formato do docker ps; os rótulos de interesse já saem em colunas próprias.
const psFormat = "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Status}}\t{{.Ports}}\t{{.CreatedAt}}\t" +
	`{{.Label "com.docker.compose.project"}}\t{{.Label "com.docker.stack.namespace"}}\t` +
	`{{.Label "com.docker.swarm.service.name"}}\t{{.Label "com.docker.compose.service"}}\t{{.Networks}}`

func docker() report.Docker {
	d := report.Docker{Containers: []report.Container{}}
	if !has("docker") {
		return d
	}
	d.Installed = true
	out, err := run(10*time.Second, "docker", "ps", "-a", "--format", psFormat)
	if err != nil {
		return d
	}
	d.Running = true
	all := parseDockerPS(out)
	used := map[string]bool{}
	for _, c := range all {
		img, _, _ := strings.Cut(c.Image, "@") // Swarm usa imagem@sha256:...
		used[img] = true
	}
	// Rodando primeiro; o que passar do limite é cortado e avisado.
	sort.SliceStable(all, func(i, j int) bool { return all[i].State == "running" && all[j].State != "running" })
	if len(all) > maxDocker {
		d.Truncated = len(all) - maxDocker
		all = all[:maxDocker]
	}
	if len(all) > 0 {
		ids := make([]string, len(all))
		for i, c := range all {
			ids[i] = c.ID
		}
		// Saúde, reinício e montagens: um inspect só. Erro (ex.: container sumiu no meio) não
		// descarta o que saiu; estourou o tempo, segue sem.
		out, _ := run(5*time.Second, "docker", append([]string{"inspect", "--format",
			// {{json .State}} e não {{.State.Health}}: em versões novas do Docker, acessar Health de
			// um container sem healthcheck derruba o template inteiro ("map has no entry").
			"{{.Id}}\t{{.Image}}\t{{json .State}}\t{{.HostConfig.RestartPolicy.Name}}\t{{json .Mounts}}"},
			ids...)...)
		parseInspect(out, all, used)
		out, _ = run(8*time.Second, "docker", "stats", "--no-stream", "--format", "{{.ID}}\t{{.CPUPerc}}\t{{.MemUsage}}")
		parseDockerStats(out, all)
	}
	d.Containers = all
	if d.Containers == nil {
		d.Containers = []report.Container{} // "null" no JSON quebra a interface
	}
	if out, err := run(10*time.Second, "docker", "image", "ls", "--format",
		"{{.ID}}\t{{.Repository}}\t{{.Tag}}\t{{.Size}}\t{{.CreatedAt}}"); err == nil {
		d.Images = parseImages(out, used)
		if len(d.Images) > maxDocker {
			d.ImagesTruncated = len(d.Images) - maxDocker
			d.Images = d.Images[:maxDocker]
		}
	}
	d.Swarm = swarm()
	return d
}

func short(id string) string {
	id = strings.TrimPrefix(id, "sha256:")
	if len(id) > 12 {
		id = id[:12]
	}
	return id
}

func split(s, sep string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, sep)
}

func parseDockerPS(out string) []report.Container {
	var res []report.Container
	for _, l := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimRight(l, "\r"), "\t")
		if len(f) < 12 || f[1] == "" {
			continue
		}
		svc := f[9]
		if svc == "" {
			svc = f[10]
		}
		res = append(res, report.Container{ID: short(f[0]), Name: f[1], Image: f[2], State: f[3], Status: f[4],
			Ports: f[5], Created: f[6], Project: f[7], Stack: f[8], Service: svc, Networks: split(f[11], ",")})
	}
	return res
}

// parseInspect completa saúde, política de reinício e destino das montagens (casando pelo id curto)
// e marca em used o id da imagem de cada container: o Swarm baixa pelo digest e aí o nome não casa.
func parseInspect(out string, cs []report.Container, used map[string]bool) {
	by := map[string]*report.Container{}
	for i := range cs {
		by[cs[i].ID] = &cs[i]
	}
	for _, l := range strings.Split(out, "\n") {
		f := strings.SplitN(l, "\t", 5)
		if len(f) < 5 {
			continue
		}
		c := by[short(f[0])]
		if c == nil {
			continue
		}
		used[short(f[1])] = true
		var st struct{ Health *struct{ Status string } }
		if json.Unmarshal([]byte(f[2]), &st) == nil && st.Health != nil {
			c.Health = st.Health.Status
		}
		c.Restart = f[3]
		var ms []struct{ Destination string }
		if json.Unmarshal([]byte(f[4]), &ms) == nil {
			for _, m := range ms {
				c.Mounts = append(c.Mounts, m.Destination)
			}
		}
	}
}

func parseDockerStats(out string, cs []report.Container) {
	by := map[string]*report.Container{}
	for i := range cs {
		by[cs[i].ID] = &cs[i]
	}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimSpace(l), "\t")
		if len(f) < 3 {
			continue
		}
		c := by[short(f[0])]
		if c == nil {
			continue
		}
		c.CPUPct, _ = strconv.ParseFloat(strings.TrimSuffix(f[1], "%"), 64)
		if u, lim, ok := strings.Cut(f[2], "/"); ok {
			c.MemMB, c.MemLimitMB = parseMem(u), parseMem(lim)
		}
	}
}

var memUnits = map[string]float64{"B": 1, "kB": 1e3, "KB": 1e3, "MB": 1e6, "GB": 1e9, "TB": 1e12,
	"KiB": 1 << 10, "MiB": 1 << 20, "GiB": 1 << 30, "TiB": 1 << 40}

// parseMem converte "12.3MiB", "1.5GiB" ou "142MB" em MiB (o painel mostra como MB).
func parseMem(s string) float64 {
	s = strings.TrimSpace(s)
	i := strings.IndexFunc(s, func(r rune) bool { return (r < '0' || r > '9') && r != '.' })
	if i <= 0 {
		return 0
	}
	n, err := strconv.ParseFloat(s[:i], 64)
	if err != nil {
		return 0
	}
	return n * memUnits[strings.TrimSpace(s[i:])] / (1 << 20)
}

// parseImages: em uso quando algum container usa repo:tag, repo (tag latest) ou o id curto.
func parseImages(out string, used map[string]bool) []report.Image {
	res := []report.Image{}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimRight(l, "\r"), "\t")
		if len(f) < 5 || f[0] == "" {
			continue
		}
		im := report.Image{ID: short(f[0]), Repo: f[1], Tag: f[2], SizeMB: parseMem(f[3]), Created: f[4]}
		im.InUse = used[im.ID] || (im.Repo != "<none>" && (used[im.Repo+":"+im.Tag] || im.Tag == "latest" && used[im.Repo]))
		res = append(res, im)
	}
	return res
}

func swarm() report.SwarmInfo {
	var s report.SwarmInfo
	out, err := run(5*time.Second, "docker", "info", "--format", "{{.Swarm.LocalNodeState}} {{.Swarm.ControlAvailable}}")
	if err != nil {
		return s
	}
	switch strings.TrimSpace(out) {
	case "active true":
		s.Role = "manager"
	case "active false":
		s.Role = "worker"
	}
	if s.Role != "manager" {
		return s
	}
	if out, err := run(10*time.Second, "docker", "service", "ls", "--format",
		"{{.Name}}\t{{.Mode}}\t{{.Replicas}}\t{{.Image}}\t{{.Ports}}"); err == nil {
		s.Services = parseServices(out)
	}
	if out, err := run(5*time.Second, "docker", "stack", "ls", "--format", "{{.Name}}"); err == nil {
		s.Stacks = lines(out)
	}
	return s
}

// parseServices lê o docker service ls. Sem lines(): o TrimSpace cortaria o TAB final de
// quem não publica porta (banco, worker) e o serviço sumiria.
func parseServices(out string) []report.SwarmService {
	var res []report.SwarmService
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Split(strings.TrimRight(l, "\r"), "\t"); len(f) >= 5 && f[0] != "" {
			res = append(res, report.SwarmService{Name: f[0], Mode: f[1], Replicas: f[2], Image: f[3], Ports: f[4]})
		}
	}
	return res
}

func sshd() report.SSHD {
	var s report.SSHD
	out, err := run(8*time.Second, "sshd", "-T")
	if err != nil {
		return s
	}
	for _, l := range lines(out) {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "port":
			s.Port = f[1]
		case "permitrootlogin":
			s.PermitRootLogin = f[1]
		case "passwordauthentication":
			s.PasswordAuth = f[1]
		}
	}
	return s
}

// pendingUpdates consulta o gerenciador de pacotes no máximo uma vez por hora.
func (c *Collector) pendingUpdates() report.Updates {
	if time.Since(c.updatesAt) < time.Hour {
		c.updates.RebootRequired = rebootRequired()
		return c.updates
	}
	var u report.Updates
	switch {
	case has("apt-get"):
		u.Manager = "apt"
		out, _ := run(90*time.Second, "apt-get", "-s", "-o", "Debug::NoLocking=true", "upgrade")
		for _, l := range lines(out) {
			if strings.HasPrefix(l, "Inst ") {
				u.Pending++
				if strings.Contains(strings.ToLower(l), "security") {
					u.Security++
				}
			}
		}
	case has("dnf") || has("yum"):
		u.Manager = "dnf"
		if !has("dnf") {
			u.Manager = "yum"
		}
		count := func(args ...string) (n int) {
			out, _ := run(120*time.Second, u.Manager, args...)
			for _, l := range lines(out) {
				if len(strings.Fields(l)) == 3 {
					n++
				}
			}
			return
		}
		u.Pending = count("-q", "check-update")
		u.Security = count("-q", "check-update", "--security")
	}
	u.RebootRequired = rebootRequired()
	c.updates, c.updatesAt = u, time.Now()
	return u
}

func rebootRequired() bool {
	_, err := os.Stat("/var/run/reboot-required")
	return err == nil
}

var reAccepted = regexp.MustCompile(`Accepted (\S+) for (\S+) from (\S+) port \d+`)

// Recusas do sshd. Uma tentativa pode gerar "Failed password", "Invalid user" e
// "Connection closed"; conta uma por conexão (IP + porta de origem).
var reFailed = regexp.MustCompile(`(?:Failed \S+ for (?:invalid user )?(\S+)|Invalid user (\S*)|(?:Connection closed|Disconnected) by (?:authenticating|invalid) user (\S+)) (?:from )?(\S+) port (\d+)`)

// failedLogins agrupa por IP as tentativas recusadas desde `since` (máx. 100 IPs, os mais ativos).
func failedLogins(since time.Time) []report.Failed {
	var raw string
	if has("journalctl") {
		raw, _ = run(20*time.Second, "journalctl", "--no-pager", "-q", "-o", "short-iso",
			"-t", "sshd", "-t", "sshd-session", "--since", "@"+strconv.FormatInt(since.Unix(), 10))
	}
	if !strings.Contains(raw, " from ") {
		raw = tail("/var/log/auth.log", 4<<20) + tail("/var/log/secure", 4<<20)
	}
	return parseFailed(raw, since)
}

func parseFailed(raw string, since time.Time) []report.Failed {
	byIP := map[string]*report.Failed{}
	type key struct{ ip, x string }
	seenUser, seenConn := map[key]bool{}, map[key]bool{}
	for _, l := range lines(raw) {
		m := reFailed.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		t, ok := parseLogTime(l)
		if !ok || t.Before(since) {
			continue
		}
		user, ip, port := m[1]+m[2]+m[3], m[4], m[5]
		f := byIP[ip]
		if f == nil {
			f = &report.Failed{IP: ip, Users: []string{}}
			byIP[ip] = f
		}
		if !seenConn[key{ip, port}] {
			seenConn[key{ip, port}] = true
			f.Count++
		}
		if t.After(f.Last) {
			f.Last = t.UTC()
		}
		if user != "" && !seenUser[key{ip, user}] && len(f.Users) < 5 {
			seenUser[key{ip, user}] = true
			f.Users = append(f.Users, user)
		}
	}
	out := make([]report.Failed, 0, len(byIP))
	for _, f := range byIP {
		out = append(out, *f)
	}
	sort.Slice(out, func(i, j int) bool { // mais tentativas primeiro; empate: a mais recente
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Last.After(out[j].Last)
	})
	if len(out) > 100 {
		out = out[:100]
	}
	return out
}

func parseLogTime(line string) (time.Time, bool) {
	f := strings.Fields(line)
	if len(f) == 0 {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05-0700"} {
		if t, err := time.Parse(layout, f[0]); err == nil {
			return t, true
		}
	}
	if len(line) >= 15 { // formato syslog antigo: "Nov 17 10:38:01", sem ano
		now := time.Now()
		if t, err := time.ParseInLocation("Jan _2 15:04:05", line[:15], time.Local); err == nil {
			t = t.AddDate(now.Year(), 0, 0)
			if t.After(now.Add(24 * time.Hour)) {
				t = t.AddDate(-1, 0, 0)
			}
			return t, true
		}
	}
	return time.Time{}, false
}

func tail(path string, max int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > max {
		f.Seek(-max, io.SeekEnd)
	}
	var sb strings.Builder
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		if strings.Contains(sc.Text(), "Accepted ") {
			sb.WriteString(sc.Text() + "\n")
		}
	}
	return sb.String()
}

// logins lê os logins SSH aceitos desde `since`, do journal ou dos arquivos de log.
func logins(since time.Time) []report.Login {
	var raw string
	if has("journalctl") {
		raw, _ = run(20*time.Second, "journalctl", "--no-pager", "-q", "-o", "short-iso",
			"-t", "sshd", "-t", "sshd-session", "--since", "@"+strconv.FormatInt(since.Unix(), 10))
	}
	if !strings.Contains(raw, "Accepted ") {
		raw = tail("/var/log/auth.log", 4<<20) + tail("/var/log/secure", 4<<20)
	}
	res := []report.Login{}
	for _, l := range lines(raw) {
		m := reAccepted.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		t, ok := parseLogTime(l)
		if !ok || !t.After(since) {
			continue
		}
		res = append(res, report.Login{Time: t.UTC(), Method: m[1], User: m[2], IP: m[3]})
	}
	if len(res) > 500 {
		res = res[len(res)-500:]
	}
	return res
}

func sessions() []report.Session {
	res := []report.Session{}
	out, err := run(5*time.Second, "who")
	if err != nil {
		return res
	}
	for _, l := range lines(out) {
		f := strings.Fields(l)
		if len(f) < 4 {
			continue
		}
		s := report.Session{User: f[0], TTY: f[1], Since: f[2] + " " + f[3]}
		if len(f) > 4 {
			s.From = strings.Trim(f[len(f)-1], "()")
		}
		res = append(res, s)
	}
	return res
}

// ---------- rede (mapa) ----------

// Interfaces que não são rede física: Docker, pontes, VPNs de container, loopback.
var reVirtIface = regexp.MustCompile(`^(lo|docker\d*|br-|veth|virbr|cni|flannel|cali|vxlan|tunl|kube|gzap|tailscale|zt|wg)`)

func privateIP(ip netip.Addr) bool {
	return ip.IsPrivate() && !inDockerRange(ip)
}

// 172.17-172.31 são quase sempre redes do Docker; só contam se houver interface física nelas.
func inDockerRange(ip netip.Addr) bool {
	return ip.Is4() && netip.MustParsePrefix("172.16.0.0/12").Contains(ip)
}

func network(ports []report.Port, peers map[netip.Addr]bool) report.Net {
	n := report.Net{Addrs: []report.NetAddr{}, Neighbors: []string{}, Conns: []report.NetConn{}, Gateways: []string{}}
	rt, _ := run(5*time.Second, "ip", "-4", "route", "show", "table", "all")
	n.Gateways = parseGateways(rt)
	out, _ := run(5*time.Second, "ip", "-4", "-o", "addr", "show")
	var nets []netip.Prefix
	for _, l := range lines(out) {
		f := strings.Fields(l) // 2: eth1    inet 10.0.0.2/22 brd ...
		if len(f) < 4 || f[2] != "inet" || reVirtIface.MatchString(f[1]) {
			continue
		}
		pf, err := netip.ParsePrefix(f[3])
		if err != nil {
			continue
		}
		n.Addrs = append(n.Addrs, report.NetAddr{Iface: f[1], CIDR: pf.String()})
		if pf.Addr().IsPrivate() {
			nets = append(nets, pf.Masked())
		}
	}
	inMyNets := func(ip netip.Addr) bool {
		for _, p := range nets {
			if p.Contains(ip) {
				return true
			}
		}
		return false
	}
	out, _ = run(5*time.Second, "ip", "-4", "neigh", "show")
	seen := map[string]bool{}
	for _, l := range lines(out) {
		f := strings.Fields(l)
		if len(f) == 0 || strings.Contains(l, "FAILED") || strings.Contains(l, "INCOMPLETE") {
			continue
		}
		if ip, err := netip.ParseAddr(f[0]); err == nil && inMyNets(ip) && !seen[f[0]] {
			seen[f[0]] = true
			n.Neighbors = append(n.Neighbors, f[0])
		}
	}
	listen := map[int]bool{}
	for _, p := range ports {
		if p.Proto == "tcp" {
			listen[p.Port] = true
		}
	}
	n.Conns = parseConns(ssEstab(), listen, func(ip netip.Addr) bool { return privateIP(ip) || inMyNets(ip) || peers[ip] })
	if len(n.Neighbors) > 100 {
		n.Neighbors = n.Neighbors[:100]
	}
	return n
}

func ssEstab() string {
	out, _ := run(8*time.Second, "ss", "-H", "-tnp", "state", "established")
	return out
}

// parseConns agrupa conexões estabelecidas por (outro IP, porta do serviço, sentido).
// Uma conexão é de saída quando a porta local não é uma porta em escuta.
func parseConns(raw string, listen map[int]bool, keep func(netip.Addr) bool) []report.NetConn {
	type key struct {
		peer      string
		port, loc int
		out       bool
	}
	agg := map[key]*report.NetConn{}
	for _, l := range lines(raw) {
		f := strings.Fields(l) // Recv-Q Send-Q Local:Port Peer:Port [users:(("proc",...))]
		if len(f) < 4 {
			continue
		}
		lap, err1 := netip.ParseAddrPort(strings.Replace(f[2], "%", "", -1))
		pap, err2 := netip.ParseAddrPort(f[3])
		if err1 != nil || err2 != nil {
			continue
		}
		peer := pap.Addr().Unmap()
		if !keep(peer) || peer == lap.Addr().Unmap() {
			continue
		}
		k := key{peer: peer.String()}
		if listen[int(lap.Port())] {
			k.loc = int(lap.Port()) // alguém chegou num serviço meu
		} else {
			k.port, k.out = int(pap.Port()), true // eu abri a conexão
		}
		c := agg[k]
		if c == nil {
			c = &report.NetConn{Peer: k.peer, PeerPort: k.port, Local: k.loc, Out: k.out}
			if m := reProc.FindStringSubmatch(l); m != nil {
				c.Process = m[1]
			}
			agg[k] = c
		}
		c.Count++
	}
	res := make([]report.NetConn, 0, len(agg))
	for _, c := range agg {
		res = append(res, *c)
	}
	sort.Slice(res, func(i, j int) bool {
		if res[i].Peer != res[j].Peer {
			return res[i].Peer < res[j].Peer
		}
		return res[i].PeerPort+res[i].Local < res[j].PeerPort+res[j].Local
	})
	if len(res) > 300 {
		res = res[:300]
	}
	return res
}

// parseGateways devolve os endereços "via" da tabela de rotas: são roteadores e serviços
// da nuvem (DHCP/metadados), não servidores, e ficam fora do mapa.
func parseGateways(raw string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, l := range lines(raw) {
		f := strings.Fields(l)
		for i := 0; i+1 < len(f); i++ {
			if f[i] == "via" && !seen[f[i+1]] {
				if _, err := netip.ParseAddr(f[i+1]); err == nil {
					seen[f[i+1]] = true
					out = append(out, f[i+1])
				}
			}
		}
	}
	return out
}
