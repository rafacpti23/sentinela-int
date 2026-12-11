package server

// Base das ações em containers (etapa 2): permissão por servidor, containers protegidos,
// guarda comum, executor das ações e releitura do estado por SSH.
// Regra: comando fixo; só nomes validados (reContainer) entram no script.

import (
	"net/http"
	"regexp"
	"strings"

	"sentinela/internal/report"
)

const maxProtected = 100

// Sempre protegidos, em qualquer servidor: o próprio painel e o Traefik.
var reAutoProtected = regexp.MustCompile(`^(sentinela|traefik)([_.-]|$)`)

// protectedReason diz por que um container/serviço não pode ser parado/removido ("" se livre).
func protectedReason(s *Server, name, image string) string {
	if reAutoProtected.MatchString(name) {
		return name + " é protegido automaticamente (painel ou Traefik)."
	}
	base := image[strings.LastIndex(image, "/")+1:] // ghcr.io/x/sentinela:2 → sentinela:2
	for _, p := range []string{"traefik", "sentinela"} {
		if strings.HasPrefix(image, p) || strings.HasPrefix(base, p) {
			return name + " usa a imagem " + image + ", protegida automaticamente."
		}
	}
	for _, p := range s.DockerProtected {
		if pre, ok := strings.CutSuffix(p, "*"); (ok && strings.HasPrefix(name, pre)) || (!ok && name == p) {
			return name + " está na lista de protegidos deste servidor (" + p + ")."
		}
	}
	return ""
}

// validProtected aceita nome de container ou prefixo terminado em "*".
func validProtected(list []string) ([]string, bool) {
	if len(list) > maxProtected {
		return nil, false
	}
	out := []string{}
	for _, p := range list {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		base := strings.TrimSuffix(p, "*")
		if ns, n, ok := strings.Cut(base, "/"); ok { // Kubernetes: namespace/deployment
			if !reKubeNS.MatchString(ns) || (n != "" && !reKubeName.MatchString(n)) || (n == "" && !strings.HasSuffix(p, "*")) {
				return nil, false
			}
		} else if !reContainer.MatchString(base) {
			return nil, false
		}
		out = append(out, p)
	}
	return out, true
}

// dockerGuard: servidor existe, gerenciar containers ligado e (se pedido) senha do painel.
func (a *App) dockerGuard(w http.ResponseWriter, r *http.Request, password string, needPassword bool) (Server, bool) {
	s, ok := a.getServer(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "Servidor não encontrado.")
		return s, false
	}
	if !s.DockerManage {
		writeErr(w, 403, "Gerenciar containers está desligado neste servidor (ligue na seção Containers do painel do servidor).")
		return s, false
	}
	if needPassword && !a.confirmAdmin(w, r, password) {
		return s, false
	}
	return s, true
}

// dockerAction roda o script como root (com a trava do servidor), registra e avisa.
// O script deve terminar com "echo SENTINELA_OK". Em erro já respondeu (409/422) e devolve ok=false.
// data (pode ser nil) chega ao script como o arquivo "$1/agent": vai pela entrada padrão do SSH,
// numa pasta 0700 apagada no fim; nunca na linha de comando nem no texto do script.
func (a *App) dockerAction(w http.ResponseWriter, r *http.Request, s Server, script, okDetail string, data []byte) (string, bool) {
	unlock, ok := a.lockServer(s.ID)
	if !ok {
		writeErr(w, 409, "Já existe uma alteração em andamento neste servidor.")
		return "", false
	}
	defer unlock()
	c, p, pr, err := a.open(&s)
	if err != nil {
		writeErr(w, 422, err.Error())
		return "", false
	}
	defer c.Close()
	out, err := runAsRoot(c, pr, p.Password, script, data)
	if err != nil {
		writeErr(w, 422, err.Error())
		return out, false
	}
	a.store.Update(func(d *Data) {
		d.addEvent(Event{ServerID: s.ID, Kind: "admin", IP: a.clientIP(r), Detail: okDetail})
	})
	a.notify("docker_change", "🐳 "+s.Name+": "+okDetail)
	return out, true
}

// hDockerManage liga/desliga "permitir gerenciar containers" (senha do painel).
func (a *App) hDockerManage(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Password string `json:"password"`
		Enabled  bool   `json:"enabled"`
	}
	if !readJSON(w, r, &in, 1<<12) {
		return
	}
	s, ok := a.getServer(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "Servidor não encontrado.")
		return
	}
	if !a.confirmAdmin(w, r, in.Password) {
		return
	}
	detail := "Gerenciar containers desligado"
	if in.Enabled {
		detail = "Gerenciar containers ligado"
	}
	a.store.UpdateNow(func(d *Data) {
		if x := d.server(s.ID); x != nil {
			x.DockerManage = in.Enabled
			d.addEvent(Event{ServerID: x.ID, Kind: "admin", IP: a.clientIP(r), Detail: detail})
		}
	})
	a.notify("docker_change", "🐳 "+s.Name+": "+detail)
	writeJSON(w, 200, map[string]bool{"docker_manage": in.Enabled})
}

// hDockerProtected troca a lista de protegidos marcados pelo usuário (senha do painel).
func (a *App) hDockerProtected(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Password string   `json:"password"`
		List     []string `json:"list"`
	}
	if !readJSON(w, r, &in, 1<<14) {
		return
	}
	s, ok := a.getServer(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "Servidor não encontrado.")
		return
	}
	list, ok := validProtected(in.List)
	if !ok {
		writeErr(w, 422, "Lista inválida: use nomes de container ou prefixos terminados em * (máximo 100).")
		return
	}
	if !a.confirmAdmin(w, r, in.Password) {
		return
	}
	a.store.UpdateNow(func(d *Data) {
		if x := d.server(s.ID); x != nil {
			x.DockerProtected = list
			d.addEvent(Event{ServerID: x.ID, Kind: "admin", IP: a.clientIP(r), Detail: "Containers protegidos: " + strings.Join(list, ", ")})
		}
	})
	a.notify("docker_change", "🐳 "+s.Name+": Containers protegidos: "+strings.Join(list, ", "))
	writeJSON(w, 200, map[string][]string{"docker_protected": list})
}

// Mesmo formato do docker ps do agente (internal/agent/collect.go, psFormat).
const livePSFormat = "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Status}}\t{{.Ports}}\t{{.CreatedAt}}\t" +
	`{{.Label "com.docker.compose.project"}}\t{{.Label "com.docker.stack.namespace"}}\t` +
	`{{.Label "com.docker.swarm.service.name"}}\t{{.Label "com.docker.compose.service"}}\t{{.Networks}}`

// Num manager, também os serviços (linhas "S\t…", mesmo formato do agente).
const livePSScript = "docker ps -a --no-trunc --format '" + livePSFormat + "' || exit 1\n" +
	"if [ \"$(docker info --format '{{.Swarm.ControlAvailable}}' 2>/dev/null)\" = true ]; then\n" +
	"  docker service ls --format 'S\t{{.Name}}\t{{.Mode}}\t{{.Replicas}}\t{{.Image}}\t{{.Ports}}' || exit 1\nfi\n" +
	"echo SENTINELA_OK\n"

// parseLiveServices lê as linhas "S\t…" do livePSScript (nil se não for manager).
func parseLiveServices(out string) []report.SwarmService {
	var res []report.SwarmService
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Split(strings.TrimRight(l, "\r"), "\t"); len(f) >= 6 && f[0] == "S" && f[1] != "" {
			res = append(res, report.SwarmService{Name: f[1], Mode: f[2], Replicas: f[3], Image: f[4], Ports: f[5]})
		}
	}
	return res
}

// parseLivePS lê o necessário para atualizar a tela (portas, stats e montagens ficam do agente).
func parseLivePS(out string) []report.Container {
	res := []report.Container{}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimRight(l, "\r"), "\t")
		if len(f) < 12 || f[1] == "" {
			continue
		}
		id := f[0]
		if len(id) > 12 {
			id = id[:12]
		}
		c := report.Container{ID: id, Name: f[1], Image: f[2], State: f[3], Status: f[4], Project: f[7], Stack: f[8], Service: f[9]}
		if c.Service == "" {
			c.Service = f[10]
		}
		if f[11] != "" {
			c.Networks = strings.Split(f[11], ",")
		}
		res = append(res, c)
	}
	return res
}

// hContainersLive relê os containers por SSH, sem esperar o agente (só leitura).
func (a *App) hContainersLive(w http.ResponseWriter, r *http.Request) {
	s, ok := a.getServer(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "Servidor não encontrado.")
		return
	}
	c, p, pr, err := a.open(&s)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	defer c.Close()
	out, err := runAsRoot(c, pr, p.Password, livePSScript, nil)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"containers": parseLivePS(out), "services": parseLiveServices(out)})
}
