package server

// Variáveis de serviço Swarm (etapa 3): ler (nomes mascarados; revelar com senha) e editar
// (docker service update --env-add/--env-rm). Só o nome do serviço (reContainer) entra no script;
// as alterações vão como dados (runAsRoot: arquivo "$1/agent", enviado pela entrada padrão do SSH),
// uma por linha "ADD\tNOME\tbase64(valor)" ou "RM\tNOME". Desfazer: ação rollback (etapa 2).

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
)

const maxEnvChanges = 50

// maxSwarmEnvTotal: soma de nomes e valores; tudo vai como argumentos (ARG_MAX costuma ser 2 MiB).
const maxSwarmEnvTotal = 1 << 20

var reEnvName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

const swarmEnvReadScript = `docker service inspect --format '{{json .Spec.TaskTemplate.ContainerSpec.Env}}' %s || exit 1
echo SENTINELA_OK
`

// swarmEnvApply: depois do swarmPre. Monta os argumentos com "set --" a partir dos dados:
// sem eval; o valor só existe em variável entre aspas, nunca é expandido como código.
// %[1]s: nome do serviço (validado).
const swarmEnvApply = `d=$1
[ -r "$d/agent" ] || fail "alterações não recebidas"
set --
while IFS='	' read -r op k v; do
  case "$k" in ''|[!A-Za-z_]*|*[!A-Za-z0-9_]*) fail "nome de variável inválido";; esac
  case "$op" in
    ADD) val=$(printf '%%s' "$v" | base64 -d) || fail "valor de $k ilegível"; set -- "$@" --env-add "$k=$val";;
    RM) set -- "$@" --env-rm "$k";;
    *) fail "linha de alteração inválida";;
  esac
done < "$d/agent"
[ $# -gt 0 ] || fail "nenhuma alteração"
out=$(docker service update --detach "$@" %[1]s 2>&1) || fail "o docker recusou: $out"
echo SENTINELA_OK
`

// swarmEnvScript devolve o script (sem nenhum valor dentro) para o serviço name.
func swarmEnvScript(name string) string {
	return fmt.Sprintf(swarmPre, name) + fmt.Sprintf(swarmEnvApply, name)
}

// swarmEnvData valida as alterações e monta os dados do script; devolve nomes ordenados
// alterados/removidos ou a mensagem de erro (sem valores).
func swarmEnvData(set map[string]string, unset []string) (data []byte, changed, removed []string, msg string) {
	if len(set)+len(unset) == 0 {
		return nil, nil, nil, "Nenhuma alteração enviada."
	}
	if len(set)+len(unset) > maxEnvChanges {
		return nil, nil, nil, fmt.Sprintf("No máximo %d alterações por vez.", maxEnvChanges)
	}
	total := 0
	for k, v := range set {
		if total += len(k) + len(v); total > maxSwarmEnvTotal {
			return nil, nil, nil, "As alterações somam mais de 1 MiB; envie em partes (o docker service update tem limite de tamanho)."
		}
		switch {
		case !reEnvName.MatchString(k):
			return nil, nil, nil, "Nome de variável inválido: use letras, números e _, sem começar por número (até 128)."
		case len(v) > maxEnvValue:
			return nil, nil, nil, "Valor de " + k + " grande demais (máximo 64 KiB)."
		case strings.ContainsAny(v, "\x00\n\r"):
			return nil, nil, nil, "Valor de " + k + " com quebra de linha ou caractere nulo: o Swarm não aceita; use uma linha só."
		}
		changed = append(changed, k)
	}
	seen := map[string]bool{}
	for _, k := range unset {
		if !reEnvName.MatchString(k) {
			return nil, nil, nil, "Nome de variável a remover inválido."
		}
		if _, dup := set[k]; dup {
			return nil, nil, nil, "Variável " + k + " está para alterar e remover ao mesmo tempo."
		}
		if !seen[k] {
			seen[k] = true
			removed = append(removed, k)
		}
	}
	sort.Strings(changed)
	sort.Strings(removed)
	var b strings.Builder
	for _, k := range changed {
		b.WriteString("ADD\t" + k + "\t" + base64.StdEncoding.EncodeToString([]byte(set[k])) + "\n")
	}
	for _, k := range removed {
		b.WriteString("RM\t" + k + "\n")
	}
	return []byte(b.String()), changed, removed, ""
}

// hServiceEnv: GET lista os nomes (mascarados); POST {reveal, password} mostra um valor.
func (a *App) hServiceEnv(w http.ResponseWriter, r *http.Request) {
	var in envReq
	if r.Method == http.MethodPost && !readJSON(w, r, &in, 1<<12) {
		return
	}
	s, ok := a.getServer(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "Servidor não encontrado.")
		return
	}
	name := r.PathValue("name")
	if !reContainer.MatchString(name) {
		writeErr(w, 422, "Nome de serviço inválido.")
		return
	}
	a.serveEnv(w, r, s, in, fmt.Sprintf(swarmEnvReadScript, name), "serviço "+name)
}

// hServiceEnvSet: PUT {password, set: {NOME: valor}, unset: [NOME]}.
func (a *App) hServiceEnvSet(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Password string            `json:"password"`
		Set      map[string]string `json:"set"`
		Unset    []string          `json:"unset"`
	}
	if !readJSON(w, r, &in, 8<<20) {
		return
	}
	name := r.PathValue("name")
	if !reContainer.MatchString(name) {
		writeErr(w, 422, "Nome de serviço inválido.")
		return
	}
	data, changed, removed, msg := swarmEnvData(in.Set, in.Unset)
	if msg != "" {
		writeErr(w, 422, msg)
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
	if !a.confirmAdmin(w, r, in.Password) {
		return
	}
	detail := "Variáveis do serviço " + name + " alteradas"
	if len(changed) > 0 {
		detail += ": " + strings.Join(changed, ", ")
	}
	if len(removed) > 0 {
		detail += " (removidas: " + strings.Join(removed, ", ") + ")"
	}
	if _, ok := a.dockerAction(w, r, s, swarmEnvScript(name), detail, data); ok {
		writeJSON(w, 200, map[string]any{"ok": true, "changed": append([]string{}, changed...), "removed": append([]string{}, removed...),
			"note": "Atualização gradual pedida; rollback disponível (ação rollback do serviço volta as variáveis anteriores)."})
	}
}
