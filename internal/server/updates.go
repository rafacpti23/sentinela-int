package server

// Atualizações de segurança: prévia (lista os pacotes) e aplicação em segundo plano.
// Segurança da operação: só pacotes de segurança escolhidos na prévia (nomes validados), sem
// remover pacote (--no-remove), mantendo as configurações (--force-confold), sem reiniciar
// serviços por conta própria (needrestart só lista) e com ensaio (-s) antes. Roda numa unidade
// transitória do systemd (systemd-run): se o SSH cair, a instalação continua. Nunca reinicia o servidor.

import (
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	maxUpgradePkgs = 500
	upgradeUnit    = "sentinela-upgrade"
	upgradeDir     = "/var/lib/sentinela-upgrade"
)

var rePkg = regexp.MustCompile(`^[a-z0-9][a-z0-9+._-]{0,127}$`)

// Pacotes cuja atualização para/reinicia algo importante: desmarcados por padrão na tela.
var sensitivePkg = []struct{ prefix, why string }{
	{"docker", "reinicia o Docker: os containers param por alguns segundos"},
	{"containerd", "reinicia o containerd/Docker: os containers param por alguns segundos"},
	{"runc", "usado por todos os containers"},
	{"linux-image", "kernel novo: só vale depois de reiniciar o servidor"},
	{"linux-modules", "kernel novo: só vale depois de reiniciar o servidor"},
	{"kernel", "kernel novo: só vale depois de reiniciar o servidor"},
	{"openssh-server", "reinicia o SSH (sessões abertas continuam)"},
	{"systemd", "componente central do sistema"},
	{"libc6", "biblioteca base: serviços antigos só usam a nova depois de reiniciar"},
	{"glibc", "biblioteca base: serviços antigos só usam a nova depois de reiniciar"},
	{"mysql", "reinicia o banco de dados"},
	{"mariadb", "reinicia o banco de dados"},
	{"postgresql", "reinicia o banco de dados"},
	{"redis", "reinicia o Redis"},
	{"nginx", "recarrega o servidor web"},
	{"apache2", "recarrega o servidor web"},
}

func pkgSensitive(name string) string {
	for _, s := range sensitivePkg {
		if strings.HasPrefix(name, s.prefix) {
			return s.why
		}
	}
	return ""
}

// updatesPreviewScript: atualiza as listas (se tiverem mais de 15 min) e mostra os pacotes de segurança.
// Saída: M gerenciador, P nome atual nova, D livre em /var e /boot (MB), J job ativo, Q resultado
// da última execução, W aviso. Só apt: os servidores são Ubuntu/Debian.
// ponytail: dnf/yum não suportado (sem servidor para testar); somar quando houver um.
const updatesPreviewScript = `fail() { echo "SENTINELA_ERR:$*"; exit 1; }
d=` + upgradeDir + `
if [ "$(systemctl is-active ` + upgradeUnit + ` 2>/dev/null)" = active ]; then echo "J	running"; echo SENTINELA_OK; exit 0; fi
[ -f "$d/rc" ] && printf 'Q\t%s\t%s\n' "$(cat "$d/rc")" "$(date -r "$d/rc" +%Y-%m-%dT%H:%M 2>/dev/null)"
command -v apt-get >/dev/null 2>&1 || fail "só servidores com apt (Ubuntu/Debian) são suportados"
printf 'D\t%s\t%s\n' "$(df -Pm /var | awk 'NR==2{print $4}')" "$(df -Pm /boot | awk 'NR==2{print $4}')"
echo "M	apt"
if [ -z "$(find /var/lib/apt/lists -maxdepth 1 -name '*Packages' -mmin -15 2>/dev/null | head -n 1)" ]; then
  timeout 120 apt-get -qq -o DPkg::Lock::Timeout=60 update >/dev/null 2>&1 || echo "W	não deu para atualizar a lista de pacotes (apt-get update); a prévia usa a lista anterior"
fi
LC_ALL=C apt-get -s -o Debug::NoLocking=true upgrade 2>/dev/null | awk '/^Inst / && /-security/ { cur=$3; gsub(/[\[\]]/,"",cur); new=$4; gsub(/[()]/,"",new); if (cur ~ /^\(/) cur=""; n=$2; sub(/:.*/,"",n); print "P\t" n "\t" cur "\t" new }'
echo SENTINELA_OK
`

// upgradeSimScript: ensaio com os pacotes escolhidos ("$1/agent"), sem --no-remove (só simula) para
// mostrar o que seria removido; lista o que entra por dependência. Saída I nome, X nome.
const upgradeSimScript = `fail() { echo "SENTINELA_ERR:$*"; exit 1; }
pk=$(tr '\n' ' ' < "$1/agent")
command -v apt-get >/dev/null 2>&1 || fail "só servidores com apt (Ubuntu/Debian) são suportados"
out=$(LC_ALL=C apt-get -s -o Debug::NoLocking=true install --only-upgrade -y $pk 2>&1) || fail "o ensaio do apt falhou: $(printf '%s' "$out" | grep -E '^(E|W):' | head -n 3 | tr '\n' ' ')"
printf '%s\n' "$out" | awk '/^Inst /{n=$2; sub(/:.*/,"",n); print "I\t" n} /^Remv /{n=$2; sub(/:.*/,"",n); print "X\t" n}'
echo SENTINELA_OK
`

// upgradeJob roda dentro do systemd-run (como root). Pacotes em upgradeDir/pkgs (um por linha);
// grava o código em upgradeDir/rc (sempre, por trap: 99 = interrompido), o log em upgradeDir/log e,
// no fim, a lista de serviços que ainda usam bibliotecas antigas (needrestart, só lista) em svc.
// Reinicia o agente no fim (a contagem de pendentes atualiza logo).
const upgradeJob = `#!/bin/sh
d=` + upgradeDir + `
exec >"$d/log" 2>&1
pk=$(tr '\n' ' ' < "$d/pkgs")
echo "== $(date -Is) início: $pk"
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l NEEDRESTART_SUSPEND=1 UCF_FORCE_CONFFOLD=1 LC_ALL=C
rc=99
trap '[ -f "$d/rc" ] || echo "$rc" > "$d/rc"' EXIT
trap 'echo "!! interrompido"; exit 99' INT TERM HUP
fim() {
  if command -v needrestart >/dev/null 2>&1; then
    NEEDRESTART_SUSPEND= needrestart -b -r l 2>/dev/null | sed -n 's/^NEEDRESTART-SVC: //p' > "$d/svc"
  fi
  echo "$1" > "$d/rc"; echo "== $(date -Is) fim (código $1)"; systemctl restart sentinela-agent 2>/dev/null; exit 0
}
O="-o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold"
v=$(df -Pm /var | awk 'NR==2{print $4}'); b=$(df -Pm /boot | awk 'NR==2{print $4}')
[ "${v:-0}" -ge 300 ] || { echo "!! pouco espaço em /var (${v} MB; mínimo 300): nada foi instalado"; fim 11; }
case " $pk " in *" linux-image"*|*" linux-modules"*) [ "${b:-0}" -ge 150 ] || { echo "!! pouco espaço em /boot (${b} MB) para o kernel: nada foi instalado"; fim 11; };; esac
echo "== ensaio (apt-get -s)"
apt-get -s $O install --only-upgrade --no-remove -y $pk || { echo "!! o ensaio falhou: nada foi instalado"; fim 10; }
echo "== instalando"
apt-get $O install --only-upgrade --no-remove -y $pk; rc=$?
if [ $rc != 0 ]; then
  echo "== tentando terminar a configuração (dpkg --configure -a)"
  dpkg --force-confdef --force-confold --configure -a || echo "!! o dpkg não terminou: precisa de intervenção no servidor (dpkg --configure -a)"
fi
fim $rc
`

// upgradeStartScript: grava o job e os pacotes (dados em "$1/agent") e inicia a unidade.
// O log anterior fica em log.1.
const upgradeStartScript = `fail() { echo "SENTINELA_ERR:$*"; exit 1; }
command -v systemd-run >/dev/null 2>&1 || fail "systemd-run não encontrado"
command -v apt-get >/dev/null 2>&1 || fail "só servidores com apt (Ubuntu/Debian) são suportados"
[ "$(systemctl is-active ` + upgradeUnit + ` 2>/dev/null)" = active ] && fail "já há uma atualização em andamento neste servidor"
d=` + upgradeDir + `
umask 077
[ -L "$d" ] && fail "$d é um link"
mkdir -p "$d" && chown root:root "$d" && chmod 700 "$d" || fail "não foi possível preparar $d"
[ -f "$d/log" ] && mv -f "$d/log" "$d/log.1"
cp "$1/agent" "$d/pkgs" && rm -f "$d/rc" "$d/svc" || fail "não foi possível gravar a lista de pacotes"
grep -qv '^[a-z0-9][a-z0-9+._-]*$' "$d/pkgs" && fail "lista de pacotes inválida"
cat > "$d/job.sh" <<'SENTINELA_EOF'
` + upgradeJob + `SENTINELA_EOF
systemctl reset-failed ` + upgradeUnit + ` >/dev/null 2>&1
systemd-run --unit=` + upgradeUnit + ` --description="Sentinela: atualizações de segurança" --collect sh "$d/job.sh" >/dev/null 2>&1 || fail "systemd-run falhou (outra atualização começou agora?)"
echo SENTINELA_OK
`

// upgradeStatusScript: estado, código, serviços a reiniciar e as últimas linhas do log.
const upgradeStatusScript = `d=` + upgradeDir + `
printf 'A\t%s\n' "$(systemctl is-active ` + upgradeUnit + ` 2>/dev/null)"
[ -f "$d/rc" ] && printf 'R\t%s\n' "$(cat "$d/rc")"
[ -f /var/run/reboot-required ] && echo "B	1"
[ -s "$d/svc" ] && printf 'S\t%s\n' "$(head -n 30 "$d/svc" | tr '\n' ' ')"
echo "L"
[ -f "$d/log" ] && tail -n 60 "$d/log" | tr -d '\r' | cut -c1-300
echo SENTINELA_OK
`

type updPkg struct {
	Name      string `json:"name"`
	Current   string `json:"current"`
	New       string `json:"new"`
	Sensitive string `json:"sensitive,omitempty"`
}

type updPreview struct {
	Manager  string   `json:"manager"`
	Packages []updPkg `json:"packages"`
	FreeMB   *int     `json:"free_mb"`      // /var
	BootMB   *int     `json:"boot_free_mb"` // /boot
	Running  bool     `json:"running"`
	Warning  string   `json:"warning"`
	LastRC   *int     `json:"last_rc"` // resultado da última execução (se houver)
	LastAt   string   `json:"last_at,omitempty"`
}

func parseUpdatesPreview(out string) updPreview {
	u := updPreview{Packages: []updPkg{}}
	seen := map[string]bool{}
	num := func(s string) *int {
		if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
			return &n
		}
		return nil
	}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimRight(l, "\r"), "\t")
		switch f[0] {
		case "M":
			if len(f) > 1 {
				u.Manager = f[1]
			}
		case "D":
			if len(f) > 2 {
				u.FreeMB, u.BootMB = num(f[1]), num(f[2])
			}
		case "J":
			u.Running = true
		case "Q":
			if len(f) > 2 {
				u.LastRC, u.LastAt = num(f[1]), f[2]
			}
		case "W":
			if len(f) > 1 {
				u.Warning = f[1]
			}
		case "P":
			if len(f) < 4 || !rePkg.MatchString(f[1]) || seen[f[1]] {
				continue
			}
			seen[f[1]] = true
			u.Packages = append(u.Packages, updPkg{Name: f[1], Current: f[2], New: f[3], Sensitive: pkgSensitive(f[1])})
		}
	}
	return u
}

// validPkgs confere e tira repetidos (mensagem "" se ok).
func validPkgs(in []string) ([]string, string) {
	if len(in) == 0 || len(in) > maxUpgradePkgs {
		return nil, "Escolha de 1 a 500 pacotes."
	}
	seen := map[string]bool{}
	var list []string
	for _, p := range in {
		if !rePkg.MatchString(p) {
			return nil, "Nome de pacote inválido."
		}
		if !seen[p] {
			seen[p] = true
			list = append(list, p)
		}
	}
	return list, ""
}

// hUpdatesSimulate: POST …/updates/simulate {packages} → o que entra de fato (dependências) e o que
// seria removido (o job recusa remoção). Sem senha: só simula.
func (a *App) hUpdatesSimulate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Packages []string `json:"packages"`
	}
	if !readJSON(w, r, &in, 1<<16) {
		return
	}
	list, msg := validPkgs(in.Packages)
	if msg != "" {
		writeErr(w, 422, msg)
		return
	}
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
	out, err := runAsRootT(c, pr, p.Password, upgradeSimScript, []byte(strings.Join(list, "\n")+"\n"), 3*time.Minute)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	chosen := map[string]bool{}
	for _, p := range list {
		chosen[p] = true
	}
	extra, removed := []updPkg{}, []string{}
	for _, l := range strings.Split(out, "\n") {
		k, v, _ := strings.Cut(strings.TrimRight(l, "\r"), "\t")
		if !rePkg.MatchString(v) {
			continue
		}
		switch {
		case k == "I" && !chosen[v]:
			extra = append(extra, updPkg{Name: v, Sensitive: pkgSensitive(v)})
		case k == "X":
			removed = append(removed, v)
		}
	}
	writeJSON(w, 200, map[string]any{"extra": extra, "removed": removed})
}

// hUpdatesPreview: POST /api/servers/{id}/updates/preview (sem senha; só lê). Uma por servidor
// de cada vez (roda apt-get update como root).
func (a *App) hUpdatesPreview(w http.ResponseWriter, r *http.Request) {
	s, ok := a.getServer(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "Servidor não encontrado.")
		return
	}
	unlock, ok := a.lockServer(s.ID)
	if !ok {
		writeErr(w, 409, "Já existe uma consulta ou alteração em andamento neste servidor; tente de novo em instantes.")
		return
	}
	defer unlock()
	c, p, pr, err := a.open(&s)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	defer c.Close()
	out, err := runAsRootT(c, pr, p.Password, updatesPreviewScript, nil, 5*time.Minute)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	writeJSON(w, 200, parseUpdatesPreview(out))
}

// hUpdatesApply: POST /api/servers/{id}/updates/apply {password, packages}.
func (a *App) hUpdatesApply(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Password string   `json:"password"`
		Packages []string `json:"packages"`
	}
	if !readJSON(w, r, &in, 1<<16) {
		return
	}
	list, msg := validPkgs(in.Packages)
	if msg != "" {
		writeErr(w, 422, msg)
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
	detail := "Atualizações de segurança iniciadas (" + strconv.Itoa(len(list)) + " pacotes): " + strings.Join(list, " ")
	if len(detail) > 600 {
		detail = detail[:600] + "…"
	}
	unlock, ok := a.lockServer(s.ID)
	if !ok {
		writeErr(w, 409, "Já existe uma alteração em andamento neste servidor.")
		return
	}
	defer unlock()
	c, p, pr, err := a.open(&s)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	defer c.Close()
	if _, err := runAsRoot(c, pr, p.Password, upgradeStartScript, []byte(strings.Join(list, "\n")+"\n")); err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	a.store.Update(func(d *Data) {
		d.addEvent(Event{ServerID: s.ID, Kind: "admin", IP: a.clientIP(r), Detail: detail})
	})
	a.notify("updates", "🔄 "+s.Name+": "+detail)
	writeJSON(w, 200, map[string]any{"ok": true, "count": len(list)})
}

// hUpdatesStatus: GET /api/servers/{id}/updates/status → estado, código, reinício e log.
func (a *App) hUpdatesStatus(w http.ResponseWriter, r *http.Request) {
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
	out, err := runAsRoot(c, pr, p.Password, upgradeStatusScript, nil)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	st := map[string]any{"active": "", "rc": nil, "reboot": false, "log": "", "services": []string{}}
	head, log, _ := strings.Cut(out, "\nL\n")
	if strings.HasPrefix(out, "L\n") {
		head, log = "", strings.TrimPrefix(out, "L\n")
	}
	for _, l := range strings.Split(head, "\n") {
		k, v, _ := strings.Cut(strings.TrimRight(l, "\r"), "\t")
		switch k {
		case "A":
			st["active"] = v
		case "R":
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				st["rc"] = n
			}
		case "B":
			st["reboot"] = true
		case "S":
			svc := []string{}
			for _, x := range strings.Fields(v) {
				if rePkg.MatchString(strings.TrimSuffix(x, ".service")) || strings.HasSuffix(x, ".service") {
					svc = append(svc, x)
				}
			}
			st["services"] = svc
		}
	}
	log = strings.TrimSpace(strings.Replace(log, "SENTINELA_OK", "", 1))
	st["log"] = log
	writeJSON(w, 200, st)
}
