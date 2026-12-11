package server

// Ações em UM container (etapa 2): iniciar, parar, reiniciar, pausar, retomar, remover.
// Comando fixo por ação; o nome passa por reContainer antes de entrar no script.

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// Comando de cada ação; o nome do container vai no fim.
var containerCmds = map[string]string{
	"start":   "docker start",
	"stop":    "docker stop -t 20",
	"restart": "docker restart -t 20",
	"pause":   "docker pause",
	"unpause": "docker unpause",
	"remove":  "docker rm", // sem -f: se voltou a rodar, o ctrPre recusa
}

// Ações que derrubam o container: pedem senha e são recusadas em protegidos e no Swarm.
var containerRisky = map[string]bool{"stop": true, "restart": true, "pause": true, "remove": true}

// Container de tarefa Swarm: serviço.N.id (replicado) ou serviço.<nó>.id (global); ids de 25 caracteres.
var reSwarmTask = regexp.MustCompile(`^[^.]+\.([0-9]+|[a-z0-9]{25})\.[a-z0-9]{25}$`)

// ctrPre confere de novo no servidor (o relatório pode estar atrasado ou cortado): nome exato
// (não id, senão a lista de protegidos não vale), imagem protegida, serviço Swarm protegido
// (%[3]s: padrões do case), se %[2]s, tarefa do Swarm e, se %[4]s (remove), container rodando.
const ctrPre = `fail() { echo "SENTINELA_ERR:$*"; exit 1; }
x=$(docker inspect --type container --format '{{.Name}}|{{.Config.Image}}|{{.State.Running}}|{{index .Config.Labels "com.docker.swarm.service.name"}}|{{index .Config.Labels "com.docker.swarm.task.id"}}' %[1]s 2>/dev/null) || fail "container %[1]s não encontrado"
n=${x%%%%|*}; r=${x#*|}; img=${r%%%%|*}; r=${r#*|}; run=${r%%%%|*}; r=${r#*|}; svc=${r%%%%|*}; task=${r#*|}
[ "$n" = /%[1]s ] || fail "use o nome do container, não o id"
case "$img" in traefik*|sentinela*|*/traefik*|*/sentinela*) fail "%[1]s usa a imagem $img, protegida automaticamente";; esac
[ -n "$svc" ] && case "$svc" in %[3]s) fail "o serviço Swarm $svc é protegido";; esac
if %[2]t && [ -n "$task" ]; then fail "este container é de um serviço Swarm; use as ações do serviço (o Swarm recria o container)"; fi
if %[4]t && [ "$run" = true ]; then fail "o container está rodando; pare antes de remover"; fi
`

// protectedCase monta os padrões do case do ctrPre com os protegidos automáticos e os do servidor
// (nomes já validados por reContainer; o "*" do fim vira glob).
func protectedCase(s *Server) string {
	return strings.Join(append([]string{"sentinela", "sentinela[_.-]*", "traefik", "traefik[_.-]*"}, s.DockerProtected...), "|")
}

var actionLabel = map[string]string{
	"start": "iniciado", "stop": "parado", "restart": "reiniciado",
	"pause": "pausado", "unpause": "retomado", "remove": "removido",
}

// imageOf procura a imagem do container no último relatório do agente ("" se não achar).
func imageOf(s *Server, name string) string {
	if s.Report == nil {
		return ""
	}
	for _, c := range s.Report.Docker.Containers {
		if c.Name == name {
			return c.Image
		}
	}
	return ""
}

// hContainerAction roda uma ação fixa num container.
func (a *App) hContainerAction(w http.ResponseWriter, r *http.Request) {
	var in struct{ Action, Password, Confirm string }
	if !readJSON(w, r, &in, 1<<12) {
		return
	}
	cmd, ok := containerCmds[in.Action]
	if !ok {
		writeErr(w, 422, "Ação inválida.")
		return
	}
	name := r.PathValue("name")
	if !reContainer.MatchString(name) {
		writeErr(w, 422, "Nome de container inválido.")
		return
	}
	risky := containerRisky[in.Action]
	if risky && reSwarmTask.MatchString(name) {
		writeErr(w, 422, "Este container é de um serviço Swarm; use as ações do serviço (o Swarm recria o container).")
		return
	}
	if in.Action == "remove" && in.Confirm != name {
		writeErr(w, 422, "Para remover, digite o nome exato do container.")
		return
	}
	s, ok := a.dockerGuard(w, r, "", false)
	if !ok {
		return
	}
	if in.Action != "start" && in.Action != "unpause" {
		if why := protectedReason(&s, name, imageOf(&s, name)); why != "" {
			writeErr(w, 403, why)
			return
		}
		if reSwarmTask.MatchString(name) { // tarefa Swarm: o serviço (antes do 1º ponto) também conta
			if why := protectedReason(&s, name[:strings.Index(name, ".")], ""); why != "" {
				writeErr(w, 403, why)
				return
			}
		}
	}
	if risky && !a.confirmAdmin(w, r, in.Password) {
		return
	}
	script := cmd + " " + name + " || exit 1\necho SENTINELA_OK\n"
	if in.Action != "start" && in.Action != "unpause" {
		script = fmt.Sprintf(ctrPre, name, risky, protectedCase(&s), in.Action == "remove") + script
	}
	out, ok := a.dockerAction(w, r, s, script, "Container "+name+" "+actionLabel[in.Action], nil)
	if !ok {
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "output": out})
}
