package server

// Arquivo .env de projeto compose (etapa 3): ler (nomes mascarados; revelar com senha),
// pré-visualizar e editar com backup, diferença só de nomes e "docker compose up -d" opcional.
// Pasta e arquivos do projeto vêm dos rótulos do container, lidos por SSH na hora (o agente não
// coleta working_dir). Só nomes validados (reContainer, reProject, rePath) entram nos scripts;
// o .env novo vai como dados (runAsRoot: arquivo "$1/agent", pela entrada padrão do SSH).
// A reescrita é feita aqui em Go (parse/rewrite testáveis); o script só grava o que recebeu.

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
)

const maxDotEnv = 1 << 20

const bom = "\ufeff"

var (
	reProject = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,127}$`)
	// Caminho absoluto sem aspas nem caracteres de shell (entra entre aspas simples).
	rePath = regexp.MustCompile(`^/[A-Za-z0-9_.@+ /-]{0,999}$`)
	// Valor que vai cru no .env; o resto vai entre aspas.
	reEnvPlain = regexp.MustCompile(`^[A-Za-z0-9_./:@%+,=-]*$`)
)

// composeReadScript: %[1]s container, %[2]s projeto (validados). Saída: W pasta, F arquivos,
// C containers do projeto, B .env em base64 (ausente se não existe) e, por último, J env do
// container (JSON). J traz valores: vem depois de todas as checagens, para um valor com o texto
// SENTINELA_OK não esconder uma falha.
const composeReadScript = `fail() { echo "SENTINELA_ERR:$*"; exit 1; }
x=$(docker inspect --type container --format '{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.docker.compose.project.working_dir"}}|{{index .Config.Labels "com.docker.compose.project.config_files"}}|{{index .Config.Labels "com.docker.compose.project.environment_file"}}' %[1]s 2>/dev/null) || fail "container %[1]s não encontrado"
p=${x%%%%|*}; r=${x#*|}; wd=${r%%%%|*}; r=${r#*|}; cf=${r%%%%|*}; ef=${r#*|}
[ "$p" = %[2]s ] || fail "o container %[1]s não é do projeto %[2]s"
case "$wd" in /*) ;; *) fail "a pasta do projeto ($wd) não é um caminho absoluto";; esac
case "$wd/" in */../*) fail "a pasta do projeto tem ..";; esac
[ -d "$wd" ] || fail "a pasta do projeto $wd não existe neste servidor"
# subido com --env-file: edita esse arquivo (um só; o up usa o mesmo --env-file)
case "$ef" in *,*) fail "o projeto foi subido com mais de um --env-file ($ef); o painel edita um só";; esac
f=${ef:-$wd/.env}
case "$f" in /*) ;; *) fail "o arquivo de variáveis ($f) não é um caminho absoluto";; esac
case "$f/" in */../*) fail "o caminho do arquivo de variáveis tem ..";; esac
fd=${f%%/*}; [ -n "$fd" ] || fd=/
[ -d "$fd" ] || fail "a pasta de $f não existe neste servidor"
if [ -L "$f" ]; then fail "$f é um link; o painel não edita"
elif [ -f "$f" ]; then [ "$(stat -c %%s "$f")" -le %[3]d ] || fail "$f passa de 1 MiB"
elif [ -e "$f" ]; then fail "$f não é um arquivo comum"
fi
c=$(docker ps -a --filter label=com.docker.compose.project=%[2]s --format 'C\t{{.Names}}\t{{.Image}}\t{{.Label "com.docker.compose.service"}}' 2>/dev/null) || fail "docker ps falhou"
printf 'W\t%%s\nE\t%%s\nF\t%%s\n%%s\n' "$wd" "$f" "$cf" "$c"
# lê como o dono da pasta (um link plantado só alcança o que ele lê) e com limite (o arquivo pode
# ter mudado depois da checagem): o Go recusa acima de 1 MiB.
if [ -f "$f" ]; then
  command -v setpriv >/dev/null 2>&1 || fail "setpriv (util-linux) não encontrado no servidor"
  u=$(stat -c %%u "$fd") && g=$(stat -c %%g "$fd") || fail "não foi possível ler o dono da pasta de $f"
  b=$(setpriv --reuid="$u" --regid="$g" --init-groups sh -c '[ -r "$1" ] || exit 3; head -c $((%[3]d+1)) < "$1" | base64 | tr -d "\n"' sh "$f") || fail "o dono da pasta do projeto não consegue ler $f"
  printf 'B\t%%s\n' "$b"
fi
printf 'J\t'; docker inspect --type container --format '{{json .Config.Env}}' %[1]s 2>/dev/null || fail "docker inspect falhou"
# Variáveis que já vêm da imagem (PATH, NGINX_VERSION…): saem da lista "do compose.yml".
img=$(docker inspect --type container --format '{{.Image}}' %[1]s 2>/dev/null)
printf 'I\t'; docker image inspect --format '{{json .Config.Env}}' "$img" 2>/dev/null || echo '[]'
echo SENTINELA_OK
`

// composeOwnerPre: as operações de arquivo rodam como o dono da pasta (setpriv), não como root:
// um link plantado na pasta só alcança o que o dono já pode gravar. Pasta de root em que outros
// podem gravar é recusada. %[1]s pasta (entre aspas).
const composeOwnerPre = `fail() { echo "SENTINELA_ERR:$*"; exit 1; }
d=$1; wd=%[1]s
[ ! -L "$wd" ] && [ -d "$wd" ] || fail "a pasta do projeto mudou de tipo desde a leitura"
command -v setpriv >/dev/null 2>&1 || fail "setpriv (util-linux) não encontrado no servidor"
u=$(stat -c %%u "$wd") && g=$(stat -c %%g "$wd") || fail "não foi possível ler o dono da pasta do projeto"
if [ "$u" = 0 ]; then
  case "$(stat -c %%A "$wd")" in ?????w????|????????w?) fail "a pasta $wd é de root e outros usuários podem gravar nela; o painel não grava lá";; esac
fi
own() { setpriv --reuid="$u" --regid="$g" --init-groups sh -c "$@"; }
`

// composeWriteScript (como o dono da pasta): %[2]s sha256 do .env lido ("" se não existia).
// Backup e temporário com mktemp (nome aleatório, O_EXCL, não segue link); o novo herda a
// permissão do anterior (arquivo novo: 0600, do dono da pasta). O conteúdo vem pela entrada
// padrão (a pasta "$d" é 0700 de root); o grupo do anterior também (chgrp; G se não deu).
// Saída: K nome do backup ("" se não havia .env).
const composeWriteScript = composeOwnerPre + `W=$(cat <<'EOF'
fail() { echo "SENTINELA_ERR:$*"; exit 1; }
f=$1/%[3]s; b=; gw=
if [ -n "$2" ]; then
  [ ! -L "$f" ] && [ -f "$f" ] || fail "$f mudou de tipo desde a leitura"
  [ -r "$f" ] || fail "o dono da pasta do projeto não consegue ler $f; o painel grava como ele"
  b=$(mktemp "$f.sentinela-$(date +%%Y%%m%%d-%%H%%M%%S)-XXXXXX") && cat "$f" > "$b" || { [ -z "$b" ] || rm -f "$b"; fail "não foi possível fazer o backup"; }
  # confere a cópia (não o original): se o .env virou link depois da checagem, o sha não bate
  [ ! -L "$f" ] && [ "$(sha256sum < "$b" | cut -c1-64)" = "$2" ] || { rm -f "$b"; fail "o .env foi alterado desde a leitura; abra de novo"; }
  chmod --reference="$f" "$b"; chgrp --reference="$f" "$b" 2>/dev/null || gw=1
else
  [ ! -e "$f" ] && [ ! -L "$f" ] || fail "um .env apareceu desde a leitura; abra de novo"
fi
t=$(mktemp "$f.sentinela-tmp-XXXXXX") || fail "não foi possível criar arquivo temporário em $1"
{ cat > "$t" && { [ -z "$b" ] || { chmod --reference="$b" "$t" && { chgrp --reference="$b" "$t" 2>/dev/null || gw=1; }; }; } && mv -f "$t" "$f"; } || { rm -f "$t"; fail "não foi possível gravar $f"; }
ls -1t "$f".sentinela-2* 2>/dev/null | tail -n +6 | while IFS= read -r o; do rm -f -- "$o"; done
printf 'K\t%%s\n' "${b##*/}"
[ -z "$gw" ] || echo G
echo SENTINELA_OK
EOF
)
own "$W" sh "$wd" "%[2]s" < "$d/agent"
`

// composeApplyScript: segunda chamada (o up pode demorar). Recria só os serviços que estavam
// rodando (os parados de propósito continuam parados), cada um com a escala atual (--scale S=N,
// N = containers rodando dele; sem isso o compose volta ao número do compose.yml). Se o up
// falhar ou passar do tempo, volta o backup %[4]s ("" = não havia .env), desde que o .env ainda
// seja o gravado pelo painel (sha256 %[3]s), e sobe de novo (a mensagem diz se voltou). A saída do compose não volta: pode trazer valores
// interpolados. %[2]s comando compose (fixo, caminhos validados). Saída N: nada rodando.
const composeApplyScript = composeOwnerPre + `set -f
cd %[5]s || fail "não foi possível entrar na pasta do projeto"
s=$(%[2]s ps --status running --format '{{.Service}}' 2>/dev/null) || fail "docker compose ps falhou; o .env novo foi gravado mas não aplicado"
v=$(printf '%%s\n' $s | awk 'NF && !a[$0]++')
set --
for x in $v; do
  case "$x" in -*|*[!A-Za-z0-9_.-]*) fail "nome de serviço inesperado; o .env novo foi gravado mas não aplicado";; esac
  set -- "$@" --scale "$x=$(printf '%%s\n' $s | grep -Fxc -- "$x")"
done
for x in $v; do set -- "$@" "$x"; done
[ $# -gt 0 ] || { echo N; echo SENTINELA_OK; exit 0; }
timeout 420 %[2]s up -d --no-deps "$@" >/dev/null 2>&1 && { echo SENTINELA_OK; exit 0; }
R=$(cat <<'EOF'
f=$1/%[6]s
[ ! -L "$f" ] && [ -f "$f" ] && [ "$(sha256sum < "$f" | cut -c1-64)" = "$2" ] || exit 1
if [ -n "$3" ]; then
  t=$(mktemp "$f.sentinela-tmp-XXXXXX") || exit 1
  { cat "$1/$3" > "$t" && chmod --reference="$1/$3" "$t" && { chgrp --reference="$1/$3" "$t" 2>/dev/null || true; } && mv -f "$t" "$f"; } || { rm -f "$t"; exit 1; }
else rm -f "$f" || exit 1
fi
echo R
EOF
)
[ "$(own "$R" sh "$wd" "%[3]s" "%[4]s")" = R ] || fail "docker compose up falhou e o .env não foi restaurado (mudou de novo ou o backup sumiu); confira no servidor"
timeout 120 %[2]s up -d --no-deps "$@" >/dev/null 2>&1 && fail "docker compose up falhou; o .env foi restaurado e os containers voltaram (veja docker compose logs/config no servidor)"
fail "docker compose up falhou; o .env foi restaurado, mas os containers NÃO voltaram: docker compose up -d também falhou com o .env anterior; confira docker compose ps no servidor"
`

// composeApplyTimeout cobre os dois "timeout" do composeApplyScript (420 + 120 s) e a folga.
const composeApplyTimeout = 10 * time.Minute

// reBackup: nome do backup devolvido pelo composeWriteScript (K).
var reBackup = regexp.MustCompile(`^[A-Za-z0-9_.@+-]*\.sentinela-[0-9]{8}-[0-9]{6}-[A-Za-z0-9]{6}$`)

func shq(s string) string { return "'" + s + "'" }

func validPath(p string) bool {
	return rePath.MatchString(p) && !strings.Contains(p+"/", "/../")
}

// composeCmd: comando fixo; projeto e caminhos já validados (sem aspas simples).
func composeCmd(project, wd string, files []string, envFile string) string {
	cmd := "docker compose -p " + project + " --project-directory " + shq(wd)
	if envFile != "" {
		cmd += " --env-file " + shq(envFile)
	}
	for _, f := range files {
		cmd += " -f " + shq(f)
	}
	return cmd
}

// composeWrite monta o script de gravação (nenhum valor dentro: o .env vai como dados).
// envDir/envName: pasta e nome do arquivo de variáveis (.env ou o do --env-file).
func composeWrite(envDir, envName, sum string) string {
	return fmt.Sprintf(composeWriteScript, shq(envDir), sum, shq(envName))
}

// composeApply monta o script do up; newSum: sha256 do .env gravado; backup: nome devolvido (K).
// envFile: caminho do --env-file com que o projeto foi subido ("" = .env da pasta do projeto).
func composeApply(project, wd string, files []string, envFile, newSum, backup string) string {
	f := envFile
	if f == "" {
		f = wd + "/.env"
	}
	dir, name := splitEnvPath(f)
	return fmt.Sprintf(composeApplyScript, shq(dir), composeCmd(project, wd, files, envFile), newSum, backup, shq(wd), shq(name))
}

// splitEnvPath: pasta e nome do arquivo de variáveis (caminho já validado).
func splitEnvPath(f string) (dir, name string) {
	i := strings.LastIndex(f, "/")
	if dir = f[:i]; dir == "" {
		dir = "/"
	}
	return dir, f[i+1:]
}

type dotEnvLine struct {
	raw, name, value string // name "" = comentário, linha vazia ou linha que não é NOME=valor
	tail             string // depois do valor: " # comentário" (se houver) e a quebra de linha
	export           bool
}

// closingQuote acha a aspa q que fecha (não precedida de \), como o compose.
func closingQuote(s string, from int, q byte) int {
	for j := from; j < len(s); j++ {
		if s[j] == q && s[j-1] != '\\' {
			return j
		}
	}
	return -1
}

// parseDotEnv lê o .env como o compose (comentários, export, aspas simples/duplas, valores com
// várias linhas entre aspas) guardando o texto original de cada entrada para reescrever.
// Aspas duplas: só os escapes \n \r \t \" \\ (sem interpolação; serve para comparar e revelar).
func parseDotEnv(s string) []dotEnvLine {
	var res []dotEnvLine
	for s != "" {
		end := strings.IndexByte(s, '\n') + 1
		if end == 0 {
			end = len(s)
		}
		l := dotEnvLine{}
		trim := strings.TrimRight(s[:end], "\r\n")
		first := trim
		if len(res) == 0 {
			first = strings.TrimPrefix(trim, bom) // BOM só sai do nome; raw o mantém
		}
		body, exp := strings.CutPrefix(strings.TrimLeft(first, " \t"), "export ")
		if k, v, ok := strings.Cut(body, "="); ok && reEnvName.MatchString(strings.TrimSpace(k)) {
			l.name, l.export, l.tail = strings.TrimSpace(k), exp, s[len(trim):end]
			v = strings.TrimLeft(v, " \t")
			if v != "" && (v[0] == '\'' || v[0] == '"') {
				off := len(trim) - len(v)
				if j := closingQuote(s, off+1, v[0]); j >= 0 {
					l.value = s[off+1 : j]
					if v[0] == '"' {
						l.value = strings.NewReplacer(`\n`, "\n", `\r`, "\r", `\t`, "\t", `\"`, `"`, `\\`, `\`).Replace(l.value)
					}
					if end = strings.IndexByte(s[j:], '\n') + 1; end == 0 {
						end = len(s)
					} else {
						end += j
					}
					l.tail = commentTail(s[j+1 : end])
				} else {
					l.value = v // aspa sem fechar: fica como está
				}
			} else {
				// como o compose: comentário só com " #"; "#x" e "a\t#b" são valores
				if i := strings.Index(v, " #"); i >= 0 {
					l.tail = commentTail(v[i:] + l.tail)
					v = v[:i]
				}
				l.value = strings.TrimRight(v, " \t")
			}
		}
		l.raw = s[:end]
		res = append(res, l)
		s = s[end:]
	}
	return res
}

// commentTail guarda do resto da linha só o comentário ("#…") e a quebra de linha.
func commentTail(t string) string {
	body := strings.TrimRight(t, "\r\n")
	if c := strings.TrimSpace(body); strings.HasPrefix(c, "#") {
		return " " + c + t[len(body):]
	}
	return t[len(body):]
}

// dotEnvQuote escreve o valor: cru se só tiver caracteres seguros; senão entre aspas simples
// (literais no compose). Aspas simples dentro: o compose não tem escape ('\” do shell quebra
// o arquivo), então vai entre aspas duplas se não houver " \ $; senão é recusado (ok=false).
func dotEnvQuote(v string) (string, bool) {
	switch {
	case reEnvPlain.MatchString(v):
		return v, true
	case !strings.Contains(v, "'") && !strings.HasSuffix(v, `\`):
		return "'" + v + "'", true
	case !strings.ContainsAny(v, "\"\\$"):
		return `"` + v + `"`, true
	}
	return "", false
}

// validDotEnvChanges confere nomes e valores (mensagem sem valores; "" se ok).
func validDotEnvChanges(set map[string]string, unset []string) string {
	if len(set)+len(unset) == 0 {
		return "Nenhuma alteração enviada."
	}
	if len(set)+len(unset) > maxEnvChanges {
		return fmt.Sprintf("No máximo %d alterações por vez.", maxEnvChanges)
	}
	for k, v := range set {
		switch {
		case !reEnvName.MatchString(k):
			return "Nome de variável inválido: use letras, números e _, sem começar por número (até 128)."
		case len(v) > maxEnvValue:
			return "Valor de " + k + " grande demais (máximo 64 KiB)."
		case strings.ContainsAny(v, "\x00\n\r"):
			return "Valor de " + k + " com quebra de linha ou caractere nulo: o painel não grava isso no .env; use uma linha só."
		}
		if _, ok := dotEnvQuote(v); !ok {
			return "Valor de " + k + ` tem aspas simples junto com " \ ou $ (ou termina em \): o .env do compose não guarda isso com segurança.`
		}
	}
	for _, k := range unset {
		if !reEnvName.MatchString(k) {
			return "Nome de variável a remover inválido."
		}
		if _, dup := set[k]; dup {
			return "Variável " + k + " está para alterar e remover ao mesmo tempo."
		}
	}
	return ""
}

// rewriteDotEnv aplica set/unset preservando ordem, comentários e linhas não tocadas
// (valores validados antes). Devolve o novo conteúdo e a diferença só com nomes.
// preview: não compara valores (todo set de nome existente sai "~"), para a prévia sem senha
// não servir de oráculo para adivinhar valores.
func rewriteDotEnv(lines []dotEnvLine, set map[string]string, unset []string, preview bool) (string, []string) {
	old := map[string]string{}
	for _, l := range lines {
		if l.name != "" {
			old[l.name] = l.value
		}
	}
	rm := map[string]bool{}
	for _, k := range unset {
		rm[k] = true
	}
	var b strings.Builder
	if len(lines) > 0 && strings.HasPrefix(lines[0].raw, bom) {
		b.WriteString(bom)
		lines = append([]dotEnvLine{lines[0]}, lines[1:]...)
		lines[0].raw = lines[0].raw[len(bom):]
	}
	done := map[string]bool{}
	for _, l := range lines {
		v, isSet := set[l.name]
		switch {
		case l.name != "" && rm[l.name]:
			continue
		case l.name != "" && isSet && (preview || v != old[l.name]):
			q, _ := dotEnvQuote(v)
			pre := ""
			if l.export {
				pre = "export "
			}
			b.WriteString(pre + l.name + "=" + q + l.tail)
		default:
			b.WriteString(l.raw)
		}
		done[l.name] = true
	}
	names := make([]string, 0, len(set))
	for k := range set {
		names = append(names, k)
	}
	sort.Strings(names)
	var diff []string
	for _, k := range names {
		if o, ok := old[k]; !ok {
			diff = append(diff, "+ "+k)
		} else if preview || o != set[k] {
			diff = append(diff, "~ "+k)
		}
		if !done[k] {
			if s := b.String(); s != "" && s != bom && !strings.HasSuffix(s, "\n") {
				b.WriteString("\n")
			}
			q, _ := dotEnvQuote(set[k])
			b.WriteString(k + "=" + q + "\n")
		}
	}
	sort.Strings(unset)
	for i, k := range unset {
		if _, ok := old[k]; ok && (i == 0 || unset[i-1] != k) {
			diff = append(diff, "- "+k)
		}
	}
	return b.String(), diff
}

type composeEnv struct {
	wd, content string
	envFile     string // caminho do arquivo de variáveis lido (.env ou o do --env-file)
	files       []string
	ctrs        [][3]string // nome, imagem, serviço compose
	env         map[string]string
	imgEnv      map[string]string // variáveis da imagem (para não listar como do compose.yml)
	exists      bool
}

// explicitEnv: caminho do --env-file ("" quando é o .env da pasta do projeto, o padrão do compose).
func (ce composeEnv) explicitEnv() string {
	if ce.envFile == ce.wd+"/.env" {
		return ""
	}
	return ce.envFile
}

// parseComposeRead lê a saída do composeReadScript; msg != "" se algo não fecha.
func parseComposeRead(out string) (ce composeEnv, msg string) {
	for _, l := range strings.Split(out, "\n") {
		tag, v, _ := strings.Cut(strings.TrimRight(l, "\r"), "\t")
		switch tag {
		case "W":
			ce.wd = v
		case "E":
			ce.envFile = v
		case "F":
			for _, f := range strings.Split(v, ",") {
				if f = strings.TrimSpace(f); f != "" {
					ce.files = append(ce.files, f)
				}
			}
		case "J":
			ce.env, _ = parseEnv(v)
		case "I":
			ce.imgEnv, _ = parseEnv(v)
		case "C":
			if n, r, _ := strings.Cut(v, "\t"); n != "" {
				img, svc, _ := strings.Cut(r, "\t")
				ce.ctrs = append(ce.ctrs, [3]string{n, img, svc})
			}
		case "B":
			b, err := base64.StdEncoding.DecodeString(v)
			if err != nil {
				return ce, "Conteúdo do .env ilegível."
			}
			if len(b) > maxDotEnv {
				return ce, "O .env passa de 1 MiB."
			}
			ce.content, ce.exists = string(b), true
		}
	}
	if !validPath(ce.wd) {
		return ce, "Pasta do projeto com caracteres que o painel não aceita."
	}
	if ce.envFile == "" {
		ce.envFile = ce.wd + "/.env"
	}
	if !validPath(ce.envFile) || strings.HasSuffix(ce.envFile, "/") {
		return ce, "Caminho do arquivo de variáveis com caracteres que o painel não aceita."
	}
	for _, f := range ce.files {
		if !validPath(f) {
			return ce, "Arquivo do compose com caracteres que o painel não aceita."
		}
	}
	return ce, ""
}

// composeTarget valida projeto ({project}) e container; responde 422 se inválidos.
func composeTarget(w http.ResponseWriter, r *http.Request, ctr string) (project string, ok bool) {
	project = r.PathValue("project")
	if !reProject.MatchString(project) {
		writeErr(w, 422, "Nome de projeto inválido.")
		return "", false
	}
	if !reContainer.MatchString(ctr) {
		writeErr(w, 422, "Informe um container do projeto (container=<nome>).")
		return "", false
	}
	return project, true
}

// readComposeEnv abre a conexão e lê pasta, containers e .env (responde em erro).
func (a *App) readComposeEnv(w http.ResponseWriter, s Server, project, ctr string) (composeEnv, bool) {
	c, p, pr, err := a.open(&s)
	if err != nil {
		writeErr(w, 422, err.Error())
		return composeEnv{}, false
	}
	defer c.Close()
	out, err := runAsRoot(c, pr, p.Password, fmt.Sprintf(composeReadScript, ctr, project, maxDotEnv), nil)
	if err != nil {
		if marker(out, "SENTINELA_ERR:") == "" && strings.Contains(out, "\nJ\t") { // a saída crua tem valores
			err = fmt.Errorf("o script de leitura falhou no servidor")
		}
		writeErr(w, 422, err.Error())
		return composeEnv{}, false
	}
	if m := marker(out, "SENTINELA_ERR:"); m != "" { // SENTINELA_OK pode vir dentro de um valor
		writeErr(w, 422, "o script falhou no servidor: "+m)
		return composeEnv{}, false
	}
	ce, msg := parseComposeRead(out)
	if msg != "" {
		writeErr(w, 422, msg)
		return ce, false
	}
	return ce, true
}

// hComposeEnv: GET lista os nomes do .env (mascarados); POST {reveal, password} mostra um valor.
func (a *App) hComposeEnv(w http.ResponseWriter, r *http.Request) {
	var in envReq
	if r.Method == http.MethodPost && !readJSON(w, r, &in, 1<<12) {
		return
	}
	s, ok := a.getServer(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "Servidor não encontrado.")
		return
	}
	ctr := r.URL.Query().Get("container")
	project, ok := composeTarget(w, r, ctr)
	if !ok {
		return
	}
	if in.Reveal != "" {
		if !reEnvName.MatchString(in.Reveal) {
			writeErr(w, 422, "Nome de variável inválido.")
			return
		}
		// ponytail: cópia da checagem do serveEnv (containers.go); juntar num helper quando mexer lá.
		sid := ""
		if c, err := r.Cookie("sentinela_sid"); err == nil {
			sid = c.Value
		}
		switch {
		case in.Password != "":
			if !a.confirmAdmin(w, r, in.Password) {
				return
			}
			a.sess.elevate(sid)
		case !a.sess.elevated(sid):
			writeJSON(w, 403, map[string]any{"error": "Confirme a senha do painel.", "need_password": true})
			return
		}
	}
	ce, ok := a.readComposeEnv(w, s, project, ctr)
	if !ok {
		return
	}
	lines := parseDotEnv(ce.content)
	vals := map[string]string{}
	entries, comments := []envVar{}, 0
	for _, l := range lines {
		if l.name == "" {
			comments++
			continue
		}
		if _, dup := vals[l.name]; !dup {
			mask := "••••••"
			if l.value == "" {
				mask = "(vazia)"
			}
			entries = append(entries, envVar{l.name, mask})
		}
		vals[l.name] = l.value
	}
	if in.Reveal != "" {
		v, ok := vals[in.Reveal]
		if !ok {
			writeErr(w, 404, "Variável "+in.Reveal+" não existe no .env do projeto "+project+".")
			return
		}
		a.store.Update(func(d *Data) {
			d.addEvent(Event{ServerID: s.ID, Kind: "reveal", IP: a.clientIP(r), Detail: "Variável " + in.Reveal + " do .env do projeto " + project + " exibida"})
		})
		a.notify("reveal", "👁️ Variável "+in.Reveal+" do .env do projeto "+project+" em "+s.Name+" exibida no painel (IP "+a.clientIP(r)+")")
		writeJSON(w, 200, map[string]string{"name": in.Reveal, "value": v})
		return
	}
	others := []map[string]string{}
	for k, v := range ce.env {
		if iv, fromImg := ce.imgEnv[k]; fromImg && iv == v {
			continue // veio da imagem sem mudança: não é configuração do projeto
		}
		if _, ok := vals[k]; !ok {
			others = append(others, map[string]string{"name": k, "origem": "compose.yml (não editável aqui)"})
		}
	}
	sort.Slice(others, func(i, j int) bool { return others[i]["name"] < others[j]["name"] })
	writeJSON(w, 200, map[string]any{"working_dir": ce.wd, "env_file": ce.envFile, "exists": ce.exists, "entries": entries, "comments": comments, "others": others})
}

// composeProtected: além do protectedReason, o projeto do próprio painel com outro nome (pasta
// clonada como /opt/painel): serviço sentinela/traefik ou imagem com sentinela/traefik no nome.
func composeProtected(s *Server, c [3]string) string {
	if why := protectedReason(s, c[0], c[1]); why != "" {
		return why
	}
	if c[2] == "sentinela" || c[2] == "traefik" || strings.Contains(c[1], "sentinela") || strings.Contains(c[1], "traefik") {
		return c[0] + " é do painel ou do Traefik (serviço " + c[2] + ", imagem " + c[1] + "), protegido automaticamente."
	}
	return ""
}

type composeEnvReq struct {
	Password  string            `json:"password"`
	Container string            `json:"container"`
	Set       map[string]string `json:"set"`
	Unset     []string          `json:"unset"`
	Apply     bool              `json:"apply"`
	ExpectSha *string           `json:"expect_sha"` // sha devolvido pela prévia ("" = não havia .env)
}

// hComposeEnvSet: PUT grava (senha, trava, backup, up -d opcional); POST …/preview só a diferença.
func (a *App) hComposeEnvSet(w http.ResponseWriter, r *http.Request) {
	var in composeEnvReq
	if !readJSON(w, r, &in, 8<<20) {
		return
	}
	preview := r.Method == http.MethodPost
	ctr := in.Container
	project, ok := composeTarget(w, r, ctr)
	if !ok {
		return
	}
	if msg := validDotEnvChanges(in.Set, in.Unset); msg != "" {
		writeErr(w, 422, msg)
		return
	}
	s, ok := a.dockerGuard(w, r, "", false)
	if !ok {
		return
	}
	if why := protectedReason(&s, project, ""); why != "" {
		writeErr(w, 403, why)
		return
	}
	if !preview && !a.confirmAdmin(w, r, in.Password) {
		return
	}
	if !preview {
		unlock, ok := a.lockServer(s.ID)
		if !ok {
			writeErr(w, 409, "Já existe uma alteração em andamento neste servidor.")
			return
		}
		defer unlock()
	}
	ce, ok := a.readComposeEnv(w, s, project, ctr)
	if !ok {
		return
	}
	for _, c := range ce.ctrs {
		if why := composeProtected(&s, c); why != "" {
			writeErr(w, 403, "O projeto "+project+" tem container protegido: "+why)
			return
		}
	}
	sum := ""
	if ce.exists {
		sum = sha256Hex(ce.content)
	}
	if !preview && in.ExpectSha != nil && *in.ExpectSha != sum {
		writeErr(w, 409, "O .env mudou desde a revisão; revise de novo.")
		return
	}
	content, diff := rewriteDotEnv(parseDotEnv(ce.content), in.Set, in.Unset, preview)
	if len(diff) == 0 {
		writeErr(w, 422, "Nenhuma alteração: o .env já está assim.")
		return
	}
	if len(content) > maxDotEnv {
		writeErr(w, 422, "O .env ficaria com mais de 1 MiB.")
		return
	}
	if in.Apply && len(ce.files) == 0 {
		writeErr(w, 422, "O container não informa os arquivos do compose; grave sem aplicar e rode docker compose up -d no servidor.")
		return
	}
	if preview {
		writeJSON(w, 200, map[string]any{"working_dir": ce.wd, "env_file": ce.envFile, "diff": diff, "sha": sum})
		return
	}
	c, p, pr, err := a.open(&s)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	defer c.Close()
	// 1) grava o .env (com backup) e registra logo; 2) o up vai numa segunda chamada, mais longa.
	envDir, envName := splitEnvPath(ce.envFile)
	out, err := runAsRoot(c, pr, p.Password, composeWrite(envDir, envName, sum), []byte(content))
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	backup := marker(out, "K\t")
	if backup != "" && (!reBackup.MatchString(backup) || !strings.HasPrefix(backup, envName+".sentinela-")) {
		backup = "?"
	}
	detail := "Arquivo .env do projeto " + project + " alterado: " + strings.Join(diff, " ")
	aviso := ""
	if strings.Contains("\n"+out, "\nG\n") {
		aviso = "não foi possível manter o grupo do .env anterior (chgrp); confira quem lê o arquivo pelo grupo"
		detail += " (" + aviso + ")"
	}
	event := func(detail string) {
		a.store.Update(func(d *Data) {
			d.addEvent(Event{ServerID: s.ID, Kind: "admin", IP: a.clientIP(r), Detail: detail})
		})
		a.notify("docker_change", "🐳 "+s.Name+": "+detail)
	}
	event(detail)
	if !in.Apply {
		writeJSON(w, 200, map[string]any{"ok": true, "diff": diff, "applied": false, "aviso": aviso})
		return
	}
	if backup == "?" {
		writeErr(w, 422, ".env gravado, mas o nome do backup não foi reconhecido; não apliquei. Rode docker compose up -d no servidor.")
		return
	}
	out, err = runAsRootT(c, pr, p.Password, composeApply(project, ce.wd, ce.files, ce.explicitEnv(), sha256Hex(content), backup), nil, composeApplyTimeout)
	switch {
	case err != nil && marker(out, "SENTINELA_ERR:") == "":
		event("Projeto " + project + ": docker compose up -d sem resposta; estado incerto, confira o .env e os containers")
		writeErr(w, 422, "O .env foi gravado, mas o docker compose up -d não respondeu a tempo: o estado é incerto, confira o .env e os containers no servidor.")
		return
	case err != nil:
		event("Projeto " + project + ": " + marker(out, "SENTINELA_ERR:"))
		writeErr(w, 422, err.Error())
		return
	}
	note := "aplicado com docker compose up -d nos serviços que estavam rodando"
	if strings.Contains("\n"+out, "\nN\n") {
		note = "nenhum serviço do projeto estava rodando; nada foi recriado"
	}
	event("Projeto " + project + ": .env " + note)
	writeJSON(w, 200, map[string]any{"ok": true, "diff": diff, "applied": true, "note": note, "aviso": aviso})
}
