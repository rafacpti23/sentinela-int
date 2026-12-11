package server

// Ações em serviços do Swarm (etapa 2): escalar, reiniciar (update --force) e desfazer (rollback).
// Só o nome validado (reContainer) e o número de réplicas (inteiro 0..50) entram no script.

import (
	"fmt"
	"net/http"
	"strconv"
)

const maxReplicas = 50

// swarmPre: o nó precisa ser manager; nome exato (não id, senão a lista de protegidos não vale)
// e imagem do serviço conferidos de novo no servidor (o relatório do agente pode estar atrasado).
const swarmPre = `fail() { echo "SENTINELA_ERR:$*"; exit 1; }
[ "$(docker info --format '{{.Swarm.ControlAvailable}}' 2>/dev/null)" = true ] || fail "este servidor não é manager do Swarm; as ações em serviços só funcionam num manager"
x=$(docker service inspect --format '{{.Spec.Name}}|{{.Spec.TaskTemplate.ContainerSpec.Image}}' %[1]s 2>/dev/null) || fail "serviço %[1]s não encontrado"
[ "${x%%%%|*}" = %[1]s ] || fail "use o nome do serviço, não o id"
img=${x#*|}
case "$img" in traefik*|sentinela*|*/traefik*|*/sentinela*) fail "%[1]s usa a imagem $img, protegida automaticamente";; esac
`

// swarmScale: reduzir réplicas pede a senha; %[1]s nome, %[2]d novas réplicas, %[3]t senha conferida.
const swarmScale = `cur=$(docker service inspect --format '{{if .Spec.Mode.Replicated}}{{.Spec.Mode.Replicated.Replicas}}{{end}}' %[1]s 2>/dev/null)
if ! %[3]t && [ -n "$cur" ] && [ %[2]d -lt "$cur" ]; then fail "reduzir réplicas pede a senha do painel"; fi
`

// swarmScript monta o comando fixo da ação; "" se a ação/réplicas forem inválidas.
// pwOK diz se a senha do painel foi conferida (valor fixo, não texto do usuário).
func swarmScript(action, name string, replicas int, pwOK bool) (script, detail string) {
	var cmd, pre string
	switch action {
	case "scale":
		if replicas < 0 || replicas > maxReplicas {
			return "", ""
		}
		n := strconv.Itoa(replicas)
		pre = fmt.Sprintf(swarmScale, name, replicas, pwOK)
		cmd, detail = "docker service scale "+name+"="+n+" --detach", "Escala do serviço "+name+" pedida para "+n+" (acompanhe as réplicas)"
	case "restart":
		cmd, detail = "docker service update --force --detach "+name, "Reinício do serviço "+name+" pedido"
	case "rollback":
		cmd, detail = "docker service rollback --detach "+name, "Rollback do serviço "+name+" pedido"
	default:
		return "", ""
	}
	return fmt.Sprintf(swarmPre, name) + pre + "out=$(" + cmd + " 2>&1) || fail \"o docker recusou: $out\"\necho SENTINELA_OK\n", detail
}

// serviceImage busca a imagem no último relatório do agente ("" se não souber).
func serviceImage(s *Server, name string) string {
	if s.Report == nil {
		return ""
	}
	for _, v := range s.Report.Docker.Swarm.Services {
		if v.Name == name {
			return v.Image
		}
	}
	return ""
}

// hServiceAction: POST /api/servers/{id}/services/{name}/action {action, password, replicas}.
func (a *App) hServiceAction(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Action   string `json:"action"`
		Password string `json:"password"`
		Replicas *int   `json:"replicas"`
	}
	if !readJSON(w, r, &in, 1<<12) {
		return
	}
	name := r.PathValue("name")
	if !reContainer.MatchString(name) {
		writeErr(w, 422, "Nome de serviço inválido.")
		return
	}
	n := -1 // scale sem "replicas" é inválido (não vira 0 = parar)
	if in.Replicas != nil {
		n = *in.Replicas
	}
	if script, _ := swarmScript(in.Action, name, n, false); script == "" {
		writeErr(w, 422, "Ação inválida: use scale (réplicas de 0 a 50), restart ou rollback.")
		return
	}
	s, ok := a.dockerGuard(w, r, "", false)
	if !ok {
		return
	}
	if why := protectedReason(&s, name, serviceImage(&s, name)); why != "" {
		writeErr(w, 403, why)
		return
	}
	// Escalar para cima não para nada; zerar (parar), reiniciar e desfazer pedem a senha.
	// Reduzir réplicas: o front manda a senha e o script recusa a redução sem ela.
	pwOK := false
	if in.Action != "scale" || n == 0 || in.Password != "" {
		if !a.confirmAdmin(w, r, in.Password) {
			return
		}
		pwOK = true
	}
	script, detail := swarmScript(in.Action, name, n, pwOK)
	if _, ok := a.dockerAction(w, r, s, script, detail, nil); ok {
		writeJSON(w, 200, map[string]string{"ok": detail})
	}
}
