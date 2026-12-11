package server

// Criar (etapa 4): container a partir de imagem (formulário) e stack/projeto a partir de um
// docker-compose.yml colado. Nomes e imagem validados entram no script; variáveis e o YAML vão
// como dados (arquivo "$1/agent", pela entrada padrão do SSH). Stack nova vai para
// /opt/sentinela-stacks/<nome>/compose.yml (0700, root); nome já usado é recusado (nunca
// sobrescreve stack de cliente). O .env dela depois é editável pela etapa 3.

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	maxComposeYAML = 256 << 10
	maxPorts       = 20
	stacksDir      = "/opt/sentinela-stacks"
	createTimeout  = 10 * time.Minute // pull de imagem grande
)

// Campos que fazem o "docker compose config" (root, na prévia) ler arquivos do servidor ou da rede.
// ponytail: busca no texto (sem parser YAML no projeto); um valor com "env_file:" também é recusado.
var reComposeReads = regexp.MustCompile(`(env_file|label_file|extends|include)\s*:`)

var restartPolicies = map[string]bool{"no": true, "always": true, "unless-stopped": true, "on-failure": true}

type portSpec struct {
	Host      int    `json:"host"`
	Container int    `json:"container"`
	Proto     string `json:"proto"`  // tcp (padrão) ou udp
	Public    bool   `json:"public"` // false: só 127.0.0.1
}

type createCtrReq struct {
	Password string            `json:"password"`
	Name     string            `json:"name"`
	Image    string            `json:"image"`
	Ports    []portSpec        `json:"ports"`
	Env      map[string]string `json:"env"`
	Restart  string            `json:"restart"`
	Network  string            `json:"network"`
}

// createCtrData valida o pedido e monta as linhas de dados: E nome base64(valor), P porta, R, N.
func createCtrData(s *Server, in createCtrReq) ([]byte, string) {
	switch {
	case !reContainer.MatchString(in.Name):
		return nil, "Nome inválido: letras, números, _ . -, começando por letra ou número."
	case !reImageRef.MatchString(in.Image):
		return nil, "Imagem inválida: use nome[:tag] ou nome@sha256:…, em minúsculas."
	case len(in.Ports) > maxPorts:
		return nil, fmt.Sprintf("No máximo %d portas.", maxPorts)
	case len(in.Env) > maxEnvChanges:
		return nil, fmt.Sprintf("No máximo %d variáveis.", maxEnvChanges)
	case in.Restart != "" && !restartPolicies[in.Restart]:
		return nil, "Política de reinício inválida."
	case in.Network != "" && !reContainer.MatchString(in.Network):
		return nil, "Nome de rede inválido."
	case in.Network == "host" || in.Network == "none":
		return nil, "Rede host/none não é criada por este formulário (host expõe todas as portas do container no servidor). Use Nova stack, que mostra o aviso antes."
	}
	if why := protectedReason(s, in.Name, in.Image); why != "" {
		return nil, "Não crio container protegido: " + why
	}
	var b strings.Builder
	seen := map[string]bool{}
	for _, p := range in.Ports {
		if p.Proto == "" {
			p.Proto = "tcp"
		}
		if p.Host < 1 || p.Host > 65535 || p.Container < 1 || p.Container > 65535 || (p.Proto != "tcp" && p.Proto != "udp") {
			return nil, "Porta inválida (1 a 65535, tcp ou udp)."
		}
		k := strconv.Itoa(p.Host) + "/" + p.Proto
		if seen[k] {
			return nil, "Porta " + k + " repetida."
		}
		seen[k] = true
		spec := fmt.Sprintf("%d:%d/%s", p.Host, p.Container, p.Proto)
		if !p.Public {
			spec = "127.0.0.1:" + spec
		}
		b.WriteString("P\t" + spec + "\n")
	}
	keys := make([]string, 0, len(in.Env))
	for k, v := range in.Env {
		switch {
		case !reEnvName.MatchString(k):
			return nil, "Nome de variável inválido: " + k
		case len(v) > maxEnvValue:
			return nil, "Valor de " + k + " grande demais (máximo 64 KiB)."
		case strings.ContainsRune(v, 0):
			return nil, "Valor de " + k + " com caractere nulo."
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b.WriteString("E\t" + k + "\t" + base64.StdEncoding.EncodeToString([]byte(in.Env[k])) + "\n")
	}
	if in.Restart != "" {
		b.WriteString("R\t" + in.Restart + "\n")
	}
	if in.Network != "" {
		b.WriteString("N\t" + in.Network + "\n")
	}
	return []byte(b.String()), ""
}

// createCtrScript: %[1]s nome, %[2]s imagem (validados). Sem eval: "set --" monta os argumentos.
// ponytail: -e passa o valor como argumento (aparece no ps do servidor durante o docker run);
// --env-file não guarda todo valor. Volumes/limites ficam para depois (compose cobre).
const createCtrScript = `fail() { echo "SENTINELA_ERR:$*"; exit 1; }
d=$1
docker inspect --type container %[1]s >/dev/null 2>&1 && fail "já existe um container %[1]s"
set -- run -d --name %[1]s
while IFS='	' read -r op a b; do
  case "$op" in
    E) case "$a" in ''|[!A-Za-z_]*|*[!A-Za-z0-9_]*) fail "nome de variável inválido";; esac
       v=$(printf '%%s' "$b" | base64 -d && echo x) || fail "valor de $a ilegível"; v=${v%%x}; set -- "$@" -e "$a=$v";;
    P) case "$a" in *[!0-9.:/a-z]*) fail "porta inválida";; esac; set -- "$@" -p "$a";;
    R) set -- "$@" --restart "$a";;
    N) docker network inspect "$a" >/dev/null 2>&1 || fail "a rede $a não existe neste servidor"; set -- "$@" --network "$a";;
    *) fail "linha inválida";;
  esac
done < "$d/agent"
out=$(timeout 540 docker "$@" '%[2]s' 2>&1); rc=$?
[ $rc = 124 ] && fail "tempo esgotado (9 min) baixando a imagem ou criando; confira com docker ps -a e tente de novo"
[ $rc = 0 ] || fail "o docker recusou: $(printf '%%s' "$out" | tail -n 3 | tr '\n\t' '  ')"
echo SENTINELA_OK
`

func (a *App) hContainerCreate(w http.ResponseWriter, r *http.Request) {
	var in createCtrReq
	if !readJSON(w, r, &in, 4<<20) {
		return
	}
	s, ok := a.dockerGuard(w, r, "", false)
	if !ok {
		return
	}
	data, msg := createCtrData(&s, in)
	if msg != "" {
		writeErr(w, 422, msg)
		return
	}
	if !a.confirmAdmin(w, r, in.Password) {
		return
	}
	names := make([]string, 0, len(in.Env))
	for k := range in.Env {
		names = append(names, k)
	}
	sort.Strings(names)
	detail := "Container " + in.Name + " criado (imagem " + in.Image + ")"
	if len(names) > 0 {
		detail += ", variáveis: " + strings.Join(names, " ")
	}
	if _, ok := a.dockerRun(w, r, s, fmt.Sprintf(createCtrScript, in.Name, in.Image), detail, data, createTimeout); !ok {
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "name": in.Name})
}

// dockerRun é o dockerAction com limite de tempo próprio (pull de imagem, compose up).
func (a *App) dockerRun(w http.ResponseWriter, r *http.Request, s Server, script, okDetail string, data []byte, timeout time.Duration) (string, bool) {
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
	out, err := runAsRootT(c, pr, p.Password, script, data, timeout)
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

// ---------- stack / projeto a partir de docker-compose.yml ----------

type stackReq struct {
	Password string `json:"password"`
	Name     string `json:"name"`
	Mode     string `json:"mode"` // compose ou swarm
	YAML     string `json:"yaml"`
}

// stackCheck: %[1]s nome, %[2]s modo (validados). Recusa nome já usado (pasta, stack ou projeto).
const stackCheck = `fail() { echo "SENTINELA_ERR:$*"; exit 1; }
d=$1; n=%[1]s; dir=` + stacksDir + `/$n
[ ! -e "$dir" ] && [ ! -L "$dir" ] || fail "a pasta $dir já existe; escolha outro nome"
docker compose version >/dev/null 2>&1 || fail "precisa do docker compose v2 (plugin docker compose) para validar o arquivo"
mgr=$(docker info --format '{{.Swarm.ControlAvailable}}' 2>/dev/null)
[ %[2]s != swarm ] || [ "$mgr" = true ] || fail "este servidor não é manager do Swarm"
if [ "$mgr" = true ]; then docker stack ls --format '{{.Name}}' | grep -Fxq "$n" && fail "já existe uma stack $n"; fi
for l in com.docker.compose.project com.docker.stack.namespace; do
  [ -z "$(docker ps -aq --filter label=$l=$n)" ] || fail "já existem containers do projeto/stack $n"
  [ -z "$(docker volume ls -q --filter label=$l=$n)" ] || fail "sobraram volumes de um projeto/stack $n antigo; escolha outro nome (ou apague os volumes)"
  [ -z "$(docker network ls -q --filter label=$l=$n)" ] || fail "sobrou a rede de um projeto/stack $n antigo; escolha outro nome"
done
`

// stackPreviewScript: valida com "docker compose config" (sem subir nada), com a pasta final como
// pasta do projeto (caminhos relativos saem iguais aos do deploy; ela ainda não existe, então
// nenhum .env é lido). O stderr do compose não volta (pode citar conteúdo de arquivo): só a linha.
// Saída J: configuração resolvida (JSON numa linha).
const stackPreviewScript = stackCheck + `cp "$d/agent" "$d/compose.yml" || fail "não foi possível preparar o arquivo"
j=$(docker compose -p "$n" --project-directory "$dir" -f "$d/compose.yml" config --format json 2>"$d/err") || fail "o compose recusou o arquivo (YAML inválido ou campo não suportado)$(grep -o 'line [0-9]*' "$d/err" | head -n 1 | sed 's/line / na linha /')"
printf 'J\t%%s\n' "$(printf '%%s' "$j" | tr -d '\n')"
echo SENTINELA_OK
`

// stackDeployScript: cria a pasta (0700) e sobe. Em falha sem nada criado, apaga a pasta.
const stackDeployScript = stackCheck + `umask 077
mkdir -p ` + stacksDir + ` && mkdir "$dir" || fail "não foi possível criar $dir"
cp "$d/agent" "$dir/compose.yml" || fail "não foi possível gravar $dir/compose.yml"
cd "$dir" || fail "não foi possível entrar em $dir"
if [ %[2]s = swarm ]; then
  det=; docker stack deploy --help 2>&1 | grep -q -- '--detach' && det=--detach=true
  timeout 540 docker stack deploy $det --with-registry-auth -c compose.yml "$n" >"$d/out" 2>&1; rc=$?
else
  timeout 540 docker compose -p "$n" -f compose.yml up -d >"$d/out" 2>&1; rc=$?
fi
if [ $rc != 0 ]; then
  why=$(tail -n 4 "$d/out" | tr '\n\t' '  '); [ $rc = 124 ] && why="tempo esgotado (9 min)"
  # nada foi criado: apaga a pasta para poder tentar de novo com o mesmo nome
  if [ -z "$(docker ps -aq --filter label=com.docker.compose.project=$n; docker ps -aq --filter label=com.docker.stack.namespace=$n; docker service ls -q --filter label=com.docker.stack.namespace=$n 2>/dev/null)" ]; then
    cd / && rm -rf -- "$dir"; fail "não subiu: $why (nada foi criado; pode corrigir e tentar de novo)"
  fi
  fail "subiu só em parte: $why (arquivo em $dir; confira docker ps / docker stack ps $n)"
fi
echo SENTINELA_OK
`

type composeCfg struct {
	Secrets map[string]struct {
		File string `json:"file"`
	} `json:"secrets"`
	Configs map[string]struct {
		File string `json:"file"`
	} `json:"configs"`
	Services map[string]struct {
		Image         string            `json:"image"`
		ContainerName string            `json:"container_name"`
		Labels        map[string]string `json:"labels"`
		VolumesFrom   []string          `json:"volumes_from"`
		Ipc           string            `json:"ipc"`
		Deploy        struct {
			Labels map[string]string `json:"labels"`
		} `json:"deploy"`
		Build       any      `json:"build"`
		Privileged  bool     `json:"privileged"`
		NetworkMode string   `json:"network_mode"`
		Pid         string   `json:"pid"`
		CapAdd      []string `json:"cap_add"`
		Devices     []any    `json:"devices"`
		Ports       []struct {
			Published any    `json:"published"`
			Target    int    `json:"target"`
			HostIP    string `json:"host_ip"`
			Protocol  string `json:"protocol"`
		} `json:"ports"`
		Volumes []struct {
			Type   string `json:"type"`
			Source string `json:"source"`
			Target string `json:"target"`
		} `json:"volumes"`
	} `json:"services"`
}

type stackSvc struct {
	Name  string   `json:"name"`
	Image string   `json:"image"`
	Ports []string `json:"ports"`
}

// parseStackPreview lê a saída do preview: serviços, avisos (o que dá acesso ao servidor ou abre
// porta para fora) e o motivo de recusa ("" se pode subir). dir: pasta final, troca a temporária.
func parseStackPreview(s *Server, out, dir, mode string) (svcs []stackSvc, warns []string, refuse string) {
	js := ""
	for _, l := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimRight(l, "\r"), "J\t"); ok {
			js = v
		}
	}
	var cfg composeCfg
	if json.Unmarshal([]byte(js), &cfg) != nil {
		return nil, nil, "Não consegui ler a configuração resolvida pelo compose."
	}
	if len(cfg.Services) == 0 {
		return nil, nil, "O arquivo não tem nenhum serviço."
	}
	names := make([]string, 0, len(cfg.Services))
	for n := range cfg.Services {
		names = append(names, n)
	}
	sort.Strings(names)
	svcs = []stackSvc{}
	warns = []string{}
	for _, n := range names {
		c := cfg.Services[n]
		if c.Build != nil {
			return nil, nil, "O serviço " + n + " usa build: o painel só sobe imagens prontas (faça o build e publique a imagem antes)."
		}
		if c.Image == "" {
			return nil, nil, "O serviço " + n + " não tem imagem."
		}
		if why := protectedReason(s, n, c.Image); why != "" || n == "sentinela" || n == "traefik" || reAutoProtected.MatchString(c.ContainerName) {
			return nil, nil, "O serviço " + n + " seria protegido (painel ou Traefik); o painel não cria isso."
		}
		// rótulo de roteador/serviço do Traefik com nome do painel ou do Traefik: tomaria a rota deles
		for _, m := range []map[string]string{c.Labels, c.Deploy.Labels} {
			for k := range m {
				if strings.HasPrefix(k, "traefik.") && (strings.Contains(k, ".sentinela.") || strings.Contains(k, ".traefik.") || strings.Contains(k, ".api.") || strings.Contains(k, ".dashboard.")) {
					return nil, nil, "O serviço " + n + " tem o rótulo " + k + ", que mexe na rota do painel ou do Traefik; o painel não cria isso."
				}
			}
		}
		if strings.HasPrefix(c.NetworkMode, "container:") || strings.HasPrefix(c.NetworkMode, "service:") {
			warns = append(warns, n+": network_mode "+c.NetworkMode+" (usa a rede de outro container)")
		}
		if len(c.VolumesFrom) > 0 {
			warns = append(warns, n+": volumes_from "+strings.Join(c.VolumesFrom, ",")+" (lê os dados de outro container)")
		}
		if c.Ipc == "host" || strings.HasPrefix(c.Ipc, "container:") {
			warns = append(warns, n+": ipc "+c.Ipc)
		}
		sv := stackSvc{Name: n, Image: c.Image, Ports: []string{}}
		for _, p := range c.Ports {
			pub := strings.TrimSpace(fmt.Sprint(p.Published))
			if p.Published == nil || pub == "" {
				continue
			}
			proto := p.Protocol
			if proto == "" {
				proto = "tcp"
			}
			sv.Ports = append(sv.Ports, fmt.Sprintf("%s:%s->%d/%s", p.HostIP, pub, p.Target, proto))
			if mode == "swarm" {
				warns = append(warns, n+": porta "+pub+" publicada pelo Swarm em todas as interfaces de todos os nós (o Swarm ignora 127.0.0.1)")
			} else if p.HostIP == "" || p.HostIP == "0.0.0.0" || p.HostIP == "::" {
				warns = append(warns, n+": porta "+pub+" aberta em todas as interfaces (acessível de fora se o firewall deixar)")
			}
		}
		if c.Privileged {
			warns = append(warns, n+": privileged (acesso total ao servidor)")
		}
		if c.NetworkMode == "host" {
			warns = append(warns, n+": network_mode host (usa a rede do servidor direto)")
		}
		if c.Pid == "host" {
			warns = append(warns, n+": pid host (vê os processos do servidor)")
		}
		if len(c.CapAdd) > 0 {
			warns = append(warns, n+": cap_add "+strings.Join(c.CapAdd, ","))
		}
		if len(c.Devices) > 0 {
			warns = append(warns, n+": acessa dispositivos do servidor (devices)")
		}
		for _, v := range c.Volumes {
			if v.Type != "bind" {
				continue
			}
			src := v.Source
			if strings.HasPrefix(src, dir+"/") || src == dir {
				continue // pasta da própria stack
			}
			what := "monta a pasta " + src + " do servidor em " + v.Target
			if strings.Contains(src, "docker.sock") {
				what = "monta o docker.sock (controle total do Docker, equivale a root)"
			}
			warns = append(warns, n+": "+what)
		}
		svcs = append(svcs, sv)
	}
	// arquivos do servidor lidos como root e entregues ao container
	files := map[string]string{}
	for k, v := range cfg.Secrets {
		files["secret "+k] = v.File
	}
	for k, v := range cfg.Configs {
		files["config "+k] = v.File
	}
	for k, f := range files {
		if f != "" && !strings.HasPrefix(f, dir+"/") {
			warns = append(warns, k+": lê o arquivo "+f+" do servidor")
		}
	}
	sort.Strings(warns)
	return svcs, warns, ""
}

func validStack(s *Server, in stackReq) string {
	switch {
	case !reProject.MatchString(in.Name):
		return "Nome inválido: minúsculas, números, _ e -, começando por letra ou número."
	case reAutoProtected.MatchString(in.Name):
		return "Esse nome é reservado (painel ou Traefik)."
	case in.Mode != "compose" && in.Mode != "swarm":
		return "Escolha compose ou Swarm."
	case strings.TrimSpace(in.YAML) == "":
		return "Cole o conteúdo do docker-compose.yml."
	case len(in.YAML) > maxComposeYAML:
		return "Arquivo grande demais (máximo 256 KiB)."
	case strings.ContainsRune(in.YAML, 0):
		return "Arquivo com caractere nulo."
	}
	if m := reComposeReads.FindStringSubmatch(in.YAML); m != nil {
		return "O arquivo usa " + m[1] + ", que faz o compose ler outros arquivos do servidor como root. Coloque as variáveis no próprio arquivo (environment:) e, depois de criar, use \"Arquivo .env do projeto\"."
	}
	if why := protectedReason(s, in.Name, ""); why != "" {
		return why
	}
	return ""
}

// hStackCreate: POST …/stacks/preview valida e mostra o que vai subir (sem senha, sem gravar);
// POST …/stacks cria (senha). Os dois rodam a mesma validação no servidor.
func (a *App) hStackCreate(w http.ResponseWriter, r *http.Request) {
	var in stackReq
	if !readJSON(w, r, &in, maxComposeYAML+(64<<10)) {
		return
	}
	preview := strings.HasSuffix(r.URL.Path, "/preview")
	s, ok := a.dockerGuard(w, r, "", false)
	if !ok {
		return
	}
	if msg := validStack(&s, in); msg != "" {
		writeErr(w, 422, msg)
		return
	}
	if !preview && !a.confirmAdmin(w, r, in.Password) {
		return
	}
	c, p, pr, err := a.open(&s)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	out, err := runAsRoot(c, pr, p.Password, fmt.Sprintf(stackPreviewScript, in.Name, in.Mode), []byte(in.YAML))
	c.Close()
	if err != nil {
		if strings.Contains(out, "\nJ\t") { // a saída crua tem valores resolvidos
			err = fmt.Errorf("o script de validação falhou no servidor")
		}
		writeErr(w, 422, err.Error())
		return
	}
	dir := stacksDir + "/" + in.Name
	svcs, warns, refuse := parseStackPreview(&s, out, dir, in.Mode)
	if refuse != "" {
		writeErr(w, 422, refuse)
		return
	}
	if preview {
		writeJSON(w, 200, map[string]any{"dir": dir, "services": svcs, "warnings": warns})
		return
	}
	names := make([]string, len(svcs))
	for i, v := range svcs {
		names[i] = v.Name
	}
	kind := map[string]string{"compose": "Projeto compose", "swarm": "Stack Swarm"}[in.Mode]
	detail := kind + " " + in.Name + " criado em " + dir + " (serviços: " + strings.Join(names, " ") + ")"
	if len(warns) > 0 {
		detail += fmt.Sprintf("; %d aviso(s) confirmado(s)", len(warns))
	}
	if _, ok := a.dockerRun(w, r, s, fmt.Sprintf(stackDeployScript, in.Name, in.Mode), detail, []byte(in.YAML), createTimeout); !ok {
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "dir": dir, "services": svcs})
}
