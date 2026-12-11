package server

// Kubernetes (etapa 5): ações em deployments pelo kubectl do servidor (por SSH, como root).
// Escalar, reiniciar (rollout restart), desfazer (rollout undo), variáveis (kubectl set env,
// valores pela entrada padrão) e, no terminal, logs e shell do pod. Usa a mesma permissão
// "gerenciar containers" do servidor. Namespaces do sistema (kube-*) e os protegidos ficam só leitura.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Nomes do Kubernetes (RFC 1123): minúsculas, números e "-" (até 63 / 253).
var (
	reKubeNS   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	reKubeName = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
)

// kubePre: acha o kubectl (k3s ou kubeconfig do root) e confere que o deployment existe.
// %[1]s namespace, %[2]s deployment (validados). Define K (comando) e img (imagem do 1º container).
const kubePre = `fail() { echo "SENTINELA_ERR:$*"; exit 1; }
if command -v kubectl >/dev/null 2>&1; then K=kubectl; [ -z "$KUBECONFIG" ] && [ -f /etc/rancher/k3s/k3s.yaml ] && K="kubectl --kubeconfig /etc/rancher/k3s/k3s.yaml"
elif command -v k3s >/dev/null 2>&1; then K="k3s kubectl"
else fail "kubectl não encontrado neste servidor"; fi
imgs=$($K -n %[1]s get deployment %[2]s -o 'jsonpath={.spec.template.spec.containers[*].image} {.spec.template.spec.initContainers[*].image}' --request-timeout=15s 2>/dev/null) || fail "deployment %[1]s/%[2]s não encontrado"
`

// kubeGuard: depois do kubePre, nas ações (ler continua permitido em protegido).
const kubeGuard = `for img in $imgs; do
  case "$img" in traefik*|sentinela*|*/traefik*|*/sentinela*) fail "%[2]s usa a imagem $img, protegida automaticamente";; esac
done
`

// kubeProtected: namespaces do sistema e a lista de protegidos do servidor ("ns/nome" ou "nome").
func kubeProtected(s *Server, ns, name, image string) string {
	if strings.HasPrefix(ns, "kube-") {
		return "O namespace " + ns + " é do próprio Kubernetes; o painel só mostra."
	}
	if why := protectedReason(s, name, image); why != "" {
		return why
	}
	return protectedReason(s, ns+"/"+name, "")
}

// kubeImage busca a imagem do deployment no último relatório ("" se não souber).
func kubeImage(s *Server, ns, name string) string {
	if s.Report == nil {
		return ""
	}
	for _, d := range s.Report.Kube.Deployments {
		if d.Namespace == ns && d.Name == name {
			return d.Image
		}
	}
	return ""
}

// kubeTarget valida {ns}/{name} da rota e a proteção; responde em erro.
func (a *App) kubeTarget(w http.ResponseWriter, r *http.Request, needManage bool) (s Server, ns, name string, ok bool) {
	ns, name = r.PathValue("ns"), r.PathValue("name")
	if !reKubeNS.MatchString(ns) || !reKubeName.MatchString(name) {
		writeErr(w, 422, "Namespace ou nome de deployment inválido.")
		return s, "", "", false
	}
	if needManage {
		if s, ok = a.dockerGuard(w, r, "", false); !ok {
			return s, "", "", false
		}
	} else if s, ok = a.getServer(r.PathValue("id")); !ok {
		writeErr(w, 404, "Servidor não encontrado.")
		return s, "", "", false
	}
	return s, ns, name, true
}

// kubeScript monta a ação; "" se inválida. pwOK: senha conferida (reduzir réplicas).
func kubeScript(action, ns, name string, replicas int, pwOK bool) (script, detail string) {
	pre := fmt.Sprintf(kubePre, ns, name) + fmt.Sprintf(kubeGuard, ns, name)
	what := ns + "/" + name
	var cmd string
	switch action {
	case "scale":
		if replicas < 0 || replicas > maxReplicas {
			return "", ""
		}
		n := strconv.Itoa(replicas)
		pre += fmt.Sprintf(`cur=$($K -n %[1]s get deployment %[2]s -o 'jsonpath={.spec.replicas}' --request-timeout=15s 2>/dev/null) || fail "não deu para ler as réplicas atuais"
case "$cur" in ''|*[!0-9]*) fail "não deu para ler as réplicas atuais";; esac
if ! %[4]t && [ %[3]d -lt "$cur" ]; then fail "reduzir réplicas pede a senha do painel"; fi
`, ns, name, replicas, pwOK)
		cmd, detail = "$K -n "+ns+" scale deployment "+name+" --replicas="+n, "Kubernetes: escala de "+what+" pedida para "+n
	case "restart":
		cmd, detail = "$K -n "+ns+" rollout restart deployment "+name, "Kubernetes: reinício (rollout restart) de "+what+" pedido"
	case "rollback":
		cmd, detail = "$K -n "+ns+" rollout undo deployment "+name, "Kubernetes: rollback (rollout undo) de "+what+" pedido"
	default:
		return "", ""
	}
	return pre + "out=$(" + cmd + " --request-timeout=30s 2>&1) || fail \"o kubectl recusou: $(printf '%s' \"$out\" | tail -n 2 | tr '\\n' ' ')\"\necho SENTINELA_OK\n", detail
}

// hKubeAction: POST /api/servers/{id}/kube/{ns}/{name}/action {action, password, replicas}.
func (a *App) hKubeAction(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Action   string `json:"action"`
		Password string `json:"password"`
		Replicas *int   `json:"replicas"`
	}
	if !readJSON(w, r, &in, 1<<12) {
		return
	}
	n := -1
	if in.Replicas != nil {
		n = *in.Replicas
	}
	if script, _ := kubeScript(in.Action, "a", "b", n, false); script == "" {
		writeErr(w, 422, "Ação inválida: use scale (réplicas de 0 a 50), restart ou rollback.")
		return
	}
	s, ns, name, ok := a.kubeTarget(w, r, true)
	if !ok {
		return
	}
	if why := kubeProtected(&s, ns, name, kubeImage(&s, ns, name)); why != "" {
		writeErr(w, 403, why)
		return
	}
	pwOK := false
	if in.Action != "scale" || n == 0 || in.Password != "" {
		if !a.confirmAdmin(w, r, in.Password) {
			return
		}
		pwOK = true
	}
	script, detail := kubeScript(in.Action, ns, name, n, pwOK)
	if _, ok := a.dockerAction(w, r, s, script, detail, nil); ok {
		writeJSON(w, 200, map[string]string{"ok": detail})
	}
}

// kubeEnvReadScript: env literal (value) do 1º container, como JSON ["K=V",…] (o formato do docker).
// valueFrom (Secret/ConfigMap) não entra: o painel não edita isso aqui.
const kubeEnvReadScript = `j=$($K -n %[1]s get deployment %[2]s -o json --request-timeout=15s) || fail "kubectl get falhou"
printf '%%s' "$j" > "$1/d.json"
echo SENTINELA_JSON
cat "$1/d.json" | tr -d '\n'
echo
echo SENTINELA_OK
`

type kubeDeployJSON struct {
	Spec struct {
		Template struct {
			Spec struct {
				Containers []struct {
					Name string `json:"name"`
					Env  []struct {
						Name      string          `json:"name"`
						Value     *string         `json:"value"`
						ValueFrom json.RawMessage `json:"valueFrom"`
					} `json:"env"`
				} `json:"containers"`
			} `json:"spec"`
		} `json:"template"`
	} `json:"spec"`
}

// parseKubeEnv: variáveis literais e as que vêm de Secret/ConfigMap (só o nome) do 1º container.
func parseKubeEnv(out string) (env map[string]string, refs []string, ctr string, ok bool) {
	_, js, found := strings.Cut(out, "SENTINELA_JSON\n")
	if !found {
		return nil, nil, "", false
	}
	js, _, _ = strings.Cut(js, "\n")
	var d kubeDeployJSON
	if json.Unmarshal([]byte(js), &d) != nil || len(d.Spec.Template.Spec.Containers) == 0 {
		return nil, nil, "", false
	}
	c := d.Spec.Template.Spec.Containers[0]
	env = map[string]string{}
	refs = []string{}
	for _, e := range c.Env {
		if e.Value != nil || len(e.ValueFrom) == 0 {
			v := ""
			if e.Value != nil {
				v = *e.Value
			}
			env[e.Name] = v
		} else {
			refs = append(refs, e.Name)
		}
	}
	sort.Strings(refs)
	return env, refs, c.Name, true
}

// hKubeEnv: GET lista (mascarada); POST {reveal, password} mostra um valor (senha/elevação, histórico).
func (a *App) hKubeEnv(w http.ResponseWriter, r *http.Request) {
	var in envReq
	if r.Method == http.MethodPost && !readJSON(w, r, &in, 1<<12) {
		return
	}
	s, ns, name, ok := a.kubeTarget(w, r, false)
	if !ok {
		return
	}
	if in.Reveal != "" && !a.revealAllowed(w, r, in) {
		return
	}
	c, p, pr, err := a.open(&s)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	out, err := runAsRoot(c, pr, p.Password, fmt.Sprintf(kubePre, ns, name)+fmt.Sprintf(kubeEnvReadScript, ns, name), nil)
	c.Close()
	if err != nil {
		if strings.Contains(out, "SENTINELA_JSON") {
			err = fmt.Errorf("o script de leitura falhou no servidor")
		}
		writeErr(w, 422, err.Error())
		return
	}
	env, refs, ctr, ok := parseKubeEnv(out)
	if !ok {
		writeErr(w, 422, "Resposta inesperada do kubectl.")
		return
	}
	what := "deployment " + ns + "/" + name
	if in.Reveal == "" {
		list := []envVar{}
		for k, v := range env {
			mask := "••••••"
			if v == "" {
				mask = "(vazia)"
			}
			list = append(list, envVar{k, mask})
		}
		sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
		writeJSON(w, 200, map[string]any{"entries": list, "refs": refs, "container": ctr})
		return
	}
	v, ok := env[in.Reveal]
	if !ok {
		writeErr(w, 404, "Variável "+in.Reveal+" não existe em "+what+" (ou vem de Secret/ConfigMap).")
		return
	}
	if len(v) > maxEnvValue {
		writeErr(w, 422, "Valor grande demais para exibir (mais de 64 KiB).")
		return
	}
	a.revealed(r, s, in.Reveal, what)
	writeJSON(w, 200, map[string]string{"name": in.Reveal, "value": v})
}

// kubeEnvApply: "kubectl set env" com os valores lidos dos dados (sem eval); 1º container.
const kubeEnvApply = `d=$1
[ -r "$d/agent" ] || fail "alterações não recebidas"
set --
while IFS='	' read -r op k v; do
  case "$k" in ''|[!A-Za-z_]*|*[!A-Za-z0-9_]*) fail "nome de variável inválido";; esac
  case "$op" in
    ADD) val=$(printf '%%s' "$v" | base64 -d) || fail "valor de $k ilegível"; set -- "$@" "$k=$val";;
    RM) set -- "$@" "$k-";;
    *) fail "linha de alteração inválida";;
  esac
done < "$d/agent"
[ $# -gt 0 ] || fail "nenhuma alteração"
# variável que vem de Secret/ConfigMap: o set env trocaria a referência por um valor literal
refs=" $($K -n %[1]s get deployment %[2]s -o 'jsonpath={.spec.template.spec.containers[0].env[?(@.valueFrom)].name}') "
for a; do n=${a%%%%=*}; n=${n%%-}; case "$refs" in *" $n "*) fail "$n vem de Secret/ConfigMap; edite no próprio Secret/ConfigMap";; esac; done
c=$($K -n %[1]s get deployment %[2]s -o 'jsonpath={.spec.template.spec.containers[0].name}') || fail "kubectl get falhou"
out=$($K -n %[1]s set env deployment/%[2]s -c "$c" --request-timeout=30s -- "$@" 2>&1) || fail "o kubectl recusou: $(printf '%%s' "$out" | tail -n 2 | tr '\n' ' ')"
echo SENTINELA_OK
`

// hKubeEnvSet: PUT {password, set, unset}. Mesmas regras do Swarm (swarmEnvData).
func (a *App) hKubeEnvSet(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Password string            `json:"password"`
		Set      map[string]string `json:"set"`
		Unset    []string          `json:"unset"`
	}
	if !readJSON(w, r, &in, 8<<20) {
		return
	}
	data, changed, removed, msg := swarmEnvData(in.Set, in.Unset)
	if msg != "" {
		writeErr(w, 422, strings.ReplaceAll(msg, "o Swarm", "o Kubernetes"))
		return
	}
	s, ns, name, ok := a.kubeTarget(w, r, true)
	if !ok {
		return
	}
	if why := kubeProtected(&s, ns, name, kubeImage(&s, ns, name)); why != "" {
		writeErr(w, 403, why)
		return
	}
	if !a.confirmAdmin(w, r, in.Password) {
		return
	}
	detail := "Kubernetes: variáveis de " + ns + "/" + name + " alteradas"
	if len(changed) > 0 {
		detail += ": " + strings.Join(changed, ", ")
	}
	if len(removed) > 0 {
		detail += " (removidas: " + strings.Join(removed, ", ") + ")"
	}
	if _, ok := a.dockerAction(w, r, s, fmt.Sprintf(kubePre, ns, name)+fmt.Sprintf(kubeGuard, ns, name)+fmt.Sprintf(kubeEnvApply, ns, name), detail, data); ok {
		writeJSON(w, 200, map[string]any{"ok": true, "changed": append([]string{}, changed...), "removed": append([]string{}, removed...),
			"note": "O Kubernetes troca os pods aos poucos; Desfazer (rollout undo) volta as variáveis anteriores."})
	}
}

// kubeTerminalArg valida "ns/pod" para os modos kube-logs e kube-exec do terminal.
func kubeTerminalArg(arg string) (ns, pod string, ok bool) {
	ns, pod, found := strings.Cut(arg, "/")
	return ns, pod, found && reKubeNS.MatchString(ns) && reKubeName.MatchString(pod)
}

// kubeShellCmd: kubectl do servidor (mesma procura do kubePre), para o terminal.
const kubeShellCmd = `if command -v kubectl >/dev/null 2>&1; then K=kubectl; [ -z "$KUBECONFIG" ] && [ -f /etc/rancher/k3s/k3s.yaml ] && K="kubectl --kubeconfig /etc/rancher/k3s/k3s.yaml"; else K="k3s kubectl"; fi; `
