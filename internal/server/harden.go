package server

// Ações que mexem no acesso SSH do servidor: gerar chave, liberar o IP do painel,
// login só por chave e troca de porta.
//
// Regra para não trancar ninguém do lado de fora: toda mudança no sshd é escrita em
// /etc/ssh/sshd_config.d/00-sentinela.conf, validada com `sshd -t`/`sshd -T` e aplicada
// com uma reversão agendada no próprio servidor (timer do systemd, 2 min). Só depois que
// o painel abre uma conexão NOVA com a configuração nova a reversão é cancelada. Se o
// painel não conseguir entrar, ele reverte na hora pela conexão antiga, que continua viva;
// se até isso falhar, o timer reverte sozinho.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

var reUnixUser = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)

const revertAfter = 120 // segundos até a reversão automática

// confirmAdmin confere a senha do painel com limite de tentativas por IP.
func (a *App) confirmAdmin(w http.ResponseWriter, r *http.Request, pw string) bool {
	ip := a.clientIP(r)
	if a.lim.blocked(ip) {
		writeErr(w, 429, "Muitas tentativas. Aguarde 10 minutos.")
		return false
	}
	if pw == "" || !a.checkAdminPassword(pw) {
		a.lim.fail(ip)
		writeErr(w, 403, "Senha do painel incorreta.")
		return false
	}
	return true
}

// lockServer impede duas mudanças de SSH ao mesmo tempo no mesmo servidor.
func (a *App) lockServer(id string) (unlock func(), ok bool) {
	if _, busy := a.busy.LoadOrStore(id, true); busy {
		return nil, false
	}
	return func() { a.busy.Delete(id) }, true
}

// open conecta num servidor salvo e roda o probe.
func (a *App) open(s *Server) (*ssh.Client, connParams, probe, error) {
	p, err := a.params(s)
	if err != nil {
		return nil, p, probe{}, err
	}
	c, _, err := a.dial(p)
	if err != nil {
		return nil, p, probe{}, err
	}
	pr, err := runProbe(c)
	if err != nil {
		c.Close()
		return nil, p, probe{}, err
	}
	return c, p, pr, nil
}

// panelIPSeenBy devolve o IP do painel como o servidor o vê (atravessa NAT).
func panelIPSeenBy(c *ssh.Client) (netip.Addr, error) {
	ip, _, err := sshConn(c)
	return ip, err
}

// sshConn lê $SSH_CONNECTION: IP do painel visto pelo servidor e a porta em que o
// sshd do servidor recebeu a conexão (pode diferir da cadastrada se houver NAT/redirecionamento).
func sshConn(c *ssh.Client) (netip.Addr, int, error) {
	out, err := sshRun(c, `echo "SSHC:$SSH_CONNECTION"`, nil, 10*time.Second)
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(strings.TrimPrefix(l, "SSHC:")); strings.HasPrefix(l, "SSHC:") && len(f) == 4 {
			ip, perr := netip.ParseAddr(f[0])
			port, nerr := strconv.Atoi(f[3])
			if perr == nil && nerr == nil {
				return ip.Unmap(), port, nil
			}
		}
	}
	if err == nil {
		err = errors.New("resposta vazia")
	}
	return netip.Addr{}, 0, errors.New("não foi possível descobrir o IP do painel visto pelo servidor: " + err.Error())
}

func marker(out, tag string) string {
	for _, l := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), tag); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// ---------- 1. Gerar chave e validar ----------

func (a *App) hGenKey(w http.ResponseWriter, r *http.Request) {
	s, ok := a.getServer(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "Servidor não encontrado.")
		return
	}
	unlock, ok := a.lockServer(s.ID)
	if !ok {
		writeErr(w, 409, "Já existe uma alteração em andamento neste servidor.")
		return
	}
	defer unlock()
	c, p, _, err := a.open(&s)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	defer c.Close()

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	blk, err := ssh.MarshalPrivateKey(priv, "sentinela "+s.ID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	keyPEM := string(pem.EncodeToMemory(blk))
	sshPub, _ := ssh.NewPublicKey(pub)
	tag := "sentinela-" + s.ID // id é hex: seguro dentro de aspas simples
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " " + tag
	if err := authorizeKey(c, line); err != nil {
		writeErr(w, 422, err.Error())
		return
	}

	kp := p
	kp.AuthType, kp.Key, kp.Passphrase = "key", keyPEM, ""
	c2, _, err := a.dial(kp)
	if err == nil {
		_, err = runProbe(c2)
		if err != nil {
			c2.Close()
		}
	}
	if err != nil {
		writeErr(w, 422, "A chave foi gravada no servidor, mas o login com ela falhou; o painel continua usando o acesso anterior. "+err.Error())
		return
	}
	defer c2.Close()
	// Tira do authorized_keys as chaves antigas geradas pelo painel para este servidor.
	sshRun(c2, `f=~/.ssh/authorized_keys; t=$(mktemp) && { grep -v -e ' `+tag+`$' "$f"; echo '`+line+`'; } > "$t" && cat "$t" > "$f"; rm -f "$t"`, nil, 15*time.Second)

	now := time.Now().UTC()
	fp := ssh.FingerprintSHA256(sshPub)
	a.store.UpdateNow(func(d *Data) {
		if x := d.server(s.ID); x != nil {
			x.AuthType = "key"
			x.KeyEnc = a.vault.Seal(keyPEM, x.ID+":key")
			x.PassphraseEnc = ""
			x.KeyPub, x.KeyFP, x.KeyCreatedAt = line, fp, &now
			x.LastCheck = &Check{Time: now, OK: true, Info: "login com a chave gerada"}
			d.addEvent(Event{ServerID: x.ID, Kind: "admin", IP: a.clientIP(r), Detail: "Chave SSH gerada e validada (" + fp + ")"})
		}
	})
	a.notify("ssh_change", "🔐 "+s.Name+": chave SSH nova gerada e validada")
	writeJSON(w, 200, map[string]string{"key_fp": fp})
}

// authorizeKey acrescenta uma linha ao ~/.ssh/authorized_keys do usuário (idempotente).
// A linha só pode ter base64, espaço e o comentário fixo (nada de aspas).
func authorizeKey(c *ssh.Client, line string) error {
	out, err := sshRun(c, `umask 077; mkdir -p ~/.ssh && touch ~/.ssh/authorized_keys && `+
		`(grep -qxF '`+line+`' ~/.ssh/authorized_keys || echo '`+line+`' >> ~/.ssh/authorized_keys) && echo SENTINELA_OK`, nil, 20*time.Second)
	if err != nil || !strings.Contains(out, "SENTINELA_OK") {
		return errors.New("não foi possível gravar a chave em ~/.ssh/authorized_keys: " + strings.TrimSpace(out))
	}
	return nil
}

// ---------- 2. Liberar o IP do painel ----------

// Só acrescenta permissões (firewall e fail2ban); não remove nada.
const allowPanelScript = `IP='{{IP}}'; PORT={{PORT}}; FAM={{FAM}}; did=""
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  ufw allow from "$IP" to any port "$PORT" proto tcp comment sentinela-painel >/dev/null 2>&1 && did="$did ufw"
fi
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --permanent --add-rich-rule="rule family=$FAM source address=$IP port port=$PORT protocol=tcp accept" >/dev/null 2>&1 \
    && firewall-cmd --reload >/dev/null 2>&1 && did="$did firewalld"
fi
if command -v fail2ban-client >/dev/null 2>&1 && fail2ban-client ping >/dev/null 2>&1; then
  J=/etc/fail2ban/jail.d/zz-sentinela.local
  printf '[DEFAULT]\nignoreip = %%(known/ignoreip)s %s\n' "$IP" > $J
  if ! fail2ban-client -t >/dev/null 2>&1; then
    # ponytail: sem lista anterior (ou fail2ban antigo sem "known/"), grava a lista padrão + painel.
    printf '[DEFAULT]\nignoreip = 127.0.0.1/8 ::1 %s\n' "$IP" > $J
    fail2ban-client -t >/dev/null 2>&1 || rm -f $J
  fi
  for j in $(fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*//p' | tr ',' ' '); do
    fail2ban-client set "$j" unbanip "$IP" >/dev/null 2>&1
    fail2ban-client set "$j" addignoreip "$IP" >/dev/null 2>&1
  done
  if [ -f $J ]; then did="$did fail2ban"; else did="$did fail2ban(até reiniciar)"; fi
fi
echo "SENTINELA_DID:$did"
echo SENTINELA_OK
`

func (a *App) hAllowPanel(w http.ResponseWriter, r *http.Request) {
	s, ok := a.getServer(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "Servidor não encontrado.")
		return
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
	ip, sshPort, err := sshConn(c)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	fam := "ipv4"
	if ip.Is6() {
		fam = "ipv6"
	}
	script := strings.NewReplacer("{{IP}}", ip.String(), "{{PORT}}", strconv.Itoa(sshPort), "{{FAM}}", fam).Replace(allowPanelScript)
	out, err := runAsRoot(c, pr, p.Password, script, nil)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	info := marker(out, "SENTINELA_DID:")
	if info == "" {
		info = "nenhum firewall ou fail2ban ativo encontrado; nada precisou ser liberado"
	}
	now := time.Now().UTC()
	a.store.UpdateNow(func(d *Data) {
		if x := d.server(s.ID); x != nil {
			x.PanelIP, x.PanelIPAt, x.PanelIPInfo = ip.String(), &now, info
			d.addEvent(Event{ServerID: x.ID, Kind: "admin", IP: a.clientIP(r), Detail: "IP do painel liberado (" + ip.String() + "): " + info})
		}
	})
	a.notify("ssh_change", "🔐 "+s.Name+": IP do painel liberado ("+info+")")
	writeJSON(w, 200, map[string]string{"ip": ip.String(), "info": info})
}

// ---------- 3 e 4. Mudanças no sshd com reversão automática ----------

type sshdChange struct {
	keys   string   // palavras-chave que este ajuste substitui no arquivo do Sentinela (regex)
	lines  []string // linhas novas
	expect []string // regex que o `sshd -T` precisa mostrar depois
	pre    string   // comandos antes de mexer no sshd (ex.: liberar a porta no firewall)
	undo   string   // comandos que desfazem o `pre` (rodam junto com a reversão)
}

const sshdReload = `sshd_apply() {
  if systemctl is-active --quiet ssh.socket 2>/dev/null; then
    systemctl daemon-reload && systemctl restart ssh.socket
  else
    systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null
  fi
}`

const sshdApplyScript = `set -u
D=/etc/ssh/sshd_config.d; F=$D/00-sentinela.conf; B=/etc/ssh/sentinela-anterior.conf; R=/etc/ssh/sentinela-reverter.sh
U='{{USER}}'; IP='{{IP}}'
fail() { echo "SENTINELA_ERR:$*"; exit 1; }
restore() { if [ -f $B ]; then mv -f $B $F; else rm -f $F; fi; undo_pre; }
undo_pre() {
{{UNDO}}
:
}
` + sshdReload + `
command -v systemd-run >/dev/null 2>&1 || fail "systemd-run não encontrado; sem ele não há reversão automática"
command -v sshd >/dev/null 2>&1 || PATH=$PATH:/usr/sbin:/sbin
grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' /etc/ssh/sshd_config \
  || fail "o /etc/ssh/sshd_config não tem 'Include /etc/ssh/sshd_config.d/*.conf'"
{{PRE}}
mkdir -p $D
systemctl stop sentinela-reverter.timer >/dev/null 2>&1
systemctl reset-failed sentinela-reverter.timer sentinela-reverter.service >/dev/null 2>&1
if [ -f $F ]; then cp -p $F $B; else rm -f $B; fi
cat > $R <<'SENTINELA_EOF'
F=/etc/ssh/sshd_config.d/00-sentinela.conf; B=/etc/ssh/sentinela-anterior.conf
if [ -f $B ]; then mv -f $B $F; else rm -f $F; fi
{{UNDO}}
` + sshdReload + `
sshd_apply
logger -t sentinela "configuração do SSH revertida" 2>/dev/null
rm -f /etc/ssh/sentinela-reverter.sh
SENTINELA_EOF
{
  echo "# Gerenciado pelo Sentinela. Para desfazer: apague este arquivo e recarregue o ssh."
  [ -f $B ] && grep -viE '^[[:space:]]*(#|({{KEYS}})[[:space:]])' $B
  cat <<'SENTINELA_EOF'
{{LINES}}
SENTINELA_EOF
} > $F.new
chmod 600 $F.new && mv -f $F.new $F
OUT=$(sshd -t 2>&1) || { restore; fail "o sshd recusou a configuração: $OUT"; }
T=$(sshd -T -C "user=$U,host=sentinela,addr=$IP" 2>&1) || { restore; fail "sshd -T falhou: $T"; }
while IFS= read -r want; do
  [ -n "$want" ] || continue
  echo "$T" | grep -qixE "$want" || { restore; fail "a configuração não teve efeito ($want); confira a ordem do Include e blocos Match no sshd_config"; }
done <<'SENTINELA_EOF'
{{EXPECT}}
SENTINELA_EOF
systemd-run --quiet --unit=sentinela-reverter --on-active={{SECS}} /bin/sh $R || { restore; fail "não foi possível agendar a reversão automática"; }
sshd_apply || { sh $R >/dev/null 2>&1; fail "não foi possível recarregar o ssh; nada foi alterado"; }
echo "SENTINELA_PORTS:$(echo "$T" | awk '$1=="port"{printf "%s ", $2}')"
echo SENTINELA_OK
`

const sshdConfirmScript = `systemctl stop sentinela-reverter.timer >/dev/null 2>&1
systemctl reset-failed sentinela-reverter.timer sentinela-reverter.service >/dev/null 2>&1
rm -f /etc/ssh/sentinela-reverter.sh /etc/ssh/sentinela-anterior.conf /etc/ssh/sentinela-fw-*
systemctl is-active --quiet sentinela-reverter.timer || echo SENTINELA_OK
`

const sshdRevertNowScript = `systemctl stop sentinela-reverter.timer >/dev/null 2>&1
[ -f /etc/ssh/sentinela-reverter.sh ] && sh /etc/ssh/sentinela-reverter.sh && echo SENTINELA_OK
`

func sshdScript(ch sshdChange, user, ip string) string {
	return strings.NewReplacer(
		"{{USER}}", user, "{{IP}}", ip, "{{PRE}}", ch.pre, "{{KEYS}}", ch.keys,
		"{{LINES}}", strings.Join(ch.lines, "\n"), "{{EXPECT}}", strings.Join(ch.expect, "\n"),
		"{{SECS}}", strconv.Itoa(revertAfter), "{{UNDO}}", ch.undo,
	).Replace(sshdApplyScript)
}

// applySSHD aplica a mudança, entra de novo com `after` e só então cancela a reversão.
func (a *App) applySSHD(s *Server, ch sshdChange, port int) (ports string, err error) {
	if !reUnixUser.MatchString(s.User) {
		return "", errors.New("nome de usuário fora do padrão; ajuste manualmente")
	}
	c, p, pr, err := a.open(s)
	if err != nil {
		return "", errors.New("Teste de conexão falhou; nada foi alterado. " + err.Error())
	}
	defer c.Close()
	ip, err := panelIPSeenBy(c)
	if err != nil {
		return "", err
	}
	out, err := runAsRoot(c, pr, p.Password, sshdScript(ch, s.User, ip.String()), nil)
	if err != nil {
		return "", err
	}
	after := p
	after.Port = port
	var c2 *ssh.Client
	for i := 0; i < 4; i++ { // o ssh.socket leva um instante para voltar a escutar
		time.Sleep(2 * time.Second)
		if c2, _, err = a.dial(after); err == nil {
			if _, err = runProbe(c2); err == nil {
				break
			}
			c2.Close()
			c2 = nil
		}
	}
	if c2 == nil {
		msg := "O painel não conseguiu entrar com a configuração nova (" + err.Error() + "). "
		if _, rerr := runAsRoot(c, pr, p.Password, sshdRevertNowScript, nil); rerr == nil {
			return "", errors.New(msg + "Ela foi revertida; o servidor está como antes.")
		}
		return "", errors.New(msg + "A reversão automática devolve a configuração anterior em até 2 minutos.")
	}
	defer c2.Close()
	if _, err := runAsRoot(c2, pr, p.Password, sshdConfirmScript, nil); err != nil {
		return "", errors.New("A configuração nova funcionou, mas não consegui cancelar a reversão automática; em até 2 minutos o servidor volta ao estado anterior. " + err.Error())
	}
	return marker(out, "SENTINELA_PORTS:"), nil
}

// hardenBlocked: mudanças no sshd só com o painel entrando por chave e o último teste ok.
func hardenBlocked(s *Server) string {
	switch {
	case s.AuthType != "key" && s.AuthType != "panel_key":
		return "O painel ainda entra neste servidor por senha. Gere a chave (passo 1) antes de mexer no SSH."
	case s.LastCheck == nil || !s.LastCheck.OK:
		return "O último teste de conexão não passou. Rode \"Testar conexão agora\" antes de mexer no SSH."
	}
	return ""
}

func (a *App) hKeysOnly(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Password string `json:"password"`
		AllUsers bool   `json:"all_users"`
	}
	if !readJSON(w, r, &in, 1<<12) || !a.confirmAdmin(w, r, in.Password) {
		return
	}
	s, ok := a.getServer(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "Servidor não encontrado.")
		return
	}
	if msg := hardenBlocked(&s); msg != "" {
		writeErr(w, 422, msg)
		return
	}
	unlock, ok := a.lockServer(s.ID)
	if !ok {
		writeErr(w, 409, "Já existe uma alteração em andamento neste servidor.")
		return
	}
	defer unlock()
	ch := sshdChange{
		keys:   "permitrootlogin|pubkeyauthentication",
		lines:  []string{"PermitRootLogin prohibit-password", "PubkeyAuthentication yes"},
		expect: []string{"permitrootlogin (prohibit-password|without-password)", "pubkeyauthentication yes"},
	}
	detail := "Root só entra por chave"
	if in.AllUsers {
		ch.keys += "|passwordauthentication|kbdinteractiveauthentication"
		ch.lines = append(ch.lines, "PasswordAuthentication no", "KbdInteractiveAuthentication no")
		ch.expect = append(ch.expect, "passwordauthentication no", "kbdinteractiveauthentication no")
		detail = "Login por senha desligado no SSH (só chave)"
	}
	if _, err := a.applySSHD(&s, ch, s.Port); err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	now := time.Now().UTC()
	a.store.UpdateNow(func(d *Data) {
		if x := d.server(s.ID); x != nil {
			x.KeysOnlyAt, x.KeysOnlyAll = &now, in.AllUsers
			d.addEvent(Event{ServerID: x.ID, Kind: "admin", IP: a.clientIP(r), Detail: detail})
		}
	})
	a.notify("ssh_change", "🔐 "+s.Name+": "+detail)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *App) hPort(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Password string `json:"password"`
		Port     int    `json:"port"`
	}
	if !readJSON(w, r, &in, 1<<12) || !a.confirmAdmin(w, r, in.Password) {
		return
	}
	s, ok := a.getServer(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "Servidor não encontrado.")
		return
	}
	if msg := hardenBlocked(&s); msg != "" {
		writeErr(w, 422, msg)
		return
	}
	switch {
	case in.Port < 1 || in.Port > 65535 || (in.Port < 1024 && in.Port != 22):
		writeErr(w, 422, "Use a porta 22 ou uma entre 1024 e 65535.")
		return
	case in.Port == s.Port:
		writeErr(w, 422, "O SSH já está nessa porta.")
		return
	}
	unlock, ok := a.lockServer(s.ID)
	if !ok {
		writeErr(w, 409, "Já existe uma alteração em andamento neste servidor.")
		return
	}
	defer unlock()
	P := strconv.Itoa(in.Port)
	ch := sshdChange{
		keys:   "port",
		lines:  []string{"Port " + P},
		expect: []string{"port " + P},
		pre: `P=` + P + `
if command -v ss >/dev/null 2>&1 && ss -ltnH "( sport = :$P )" 2>/dev/null | grep -q .; then fail "a porta $P já está em uso por outro programa"; fi
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  ufw status | grep -qE "^$P/tcp .*ALLOW" || { ufw allow $P/tcp comment sentinela-ssh >/dev/null || fail "o ufw não liberou a porta $P"; echo ufw > /etc/ssh/sentinela-fw-$P; }
fi
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --query-port=$P/tcp >/dev/null 2>&1 || { { firewall-cmd --permanent --add-port=$P/tcp && firewall-cmd --reload; } >/dev/null || fail "o firewalld não liberou a porta $P"; echo firewalld >> /etc/ssh/sentinela-fw-$P; }
fi
if command -v getenforce >/dev/null 2>&1 && [ "$(getenforce)" = Enforcing ]; then
  command -v semanage >/dev/null 2>&1 || fail "SELinux ativo e sem o comando semanage (pacote policycoreutils-python-utils)"
  semanage port -a -t ssh_port_t -p tcp $P 2>/dev/null || semanage port -m -t ssh_port_t -p tcp $P || fail "o SELinux não liberou a porta $P"
fi`,
	}
	// Só remove regra que o próprio Sentinela criou agora (marcada em sentinela-fw-PORTA).
	ch.undo = `M=/etc/ssh/sentinela-fw-` + P + `
if [ -f $M ]; then
  grep -q ufw $M && ufw delete allow ` + P + `/tcp >/dev/null 2>&1
  grep -q firewalld $M && firewall-cmd --permanent --remove-port=` + P + `/tcp >/dev/null 2>&1 && firewall-cmd --reload >/dev/null 2>&1
  rm -f $M
fi`
	ports, err := a.applySSHD(&s, ch, in.Port)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	a.store.UpdateNow(func(d *Data) {
		if x := d.server(s.ID); x != nil {
			x.Port = in.Port
			d.addEvent(Event{ServerID: x.ID, Kind: "admin", IP: a.clientIP(r),
				Detail: "Porta do SSH trocada de " + strconv.Itoa(s.Port) + " para " + P + " (escutando: " + ports + ")"})
		}
	})
	a.notify("ssh_change", "🔐 "+s.Name+": porta do SSH trocada de "+strconv.Itoa(s.Port)+" para "+P)
	writeJSON(w, 200, map[string]string{"ports": ports})
}

// hRestore desfaz o "só chave": tira do arquivo do Sentinela as linhas de login
// (PermitRootLogin, PasswordAuthentication…), voltando ao que o sshd_config do
// servidor define. Mesma proteção: só fica se o painel entrar de novo.
func (a *App) hRestore(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Password string `json:"password"`
	}
	if !readJSON(w, r, &in, 1<<12) || !a.confirmAdmin(w, r, in.Password) {
		return
	}
	s, ok := a.getServer(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "Servidor não encontrado.")
		return
	}
	unlock, ok := a.lockServer(s.ID)
	if !ok {
		writeErr(w, 409, "Já existe uma alteração em andamento neste servidor.")
		return
	}
	defer unlock()
	ch := sshdChange{keys: "permitrootlogin|pubkeyauthentication|passwordauthentication|kbdinteractiveauthentication"}
	if _, err := a.applySSHD(&s, ch, s.Port); err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	a.store.UpdateNow(func(d *Data) {
		if x := d.server(s.ID); x != nil {
			x.KeysOnlyAt, x.KeysOnlyAll = nil, false
			d.addEvent(Event{ServerID: x.ID, Kind: "admin", IP: a.clientIP(r), Detail: "Login por senha reativado (configuração original do SSH)"})
		}
	})
	a.notify("ssh_change", "🔓 "+s.Name+": login por senha reativado no SSH")
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// Desfaz o passo 2: tira só as regras que o Sentinela criou (comentário sentinela-painel,
// rich rule do IP do painel, arquivo zz-sentinela.local do fail2ban).
const revokePanelScript = `IP='{{IP}}'; PORT={{PORT}}; FAM={{FAM}}; did=""
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  ufw delete allow from "$IP" to any port "$PORT" proto tcp >/dev/null 2>&1 && did="$did ufw"
fi
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --permanent --remove-rich-rule="rule family=$FAM source address=$IP port port=$PORT protocol=tcp accept" >/dev/null 2>&1 \
    && firewall-cmd --reload >/dev/null 2>&1 && did="$did firewalld"
fi
if [ -f /etc/fail2ban/jail.d/zz-sentinela.local ]; then
  rm -f /etc/fail2ban/jail.d/zz-sentinela.local
  for j in $(fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*//p' | tr ',' ' '); do
    fail2ban-client set "$j" delignoreip "$IP" >/dev/null 2>&1
  done
  did="$did fail2ban"
fi
echo "SENTINELA_DID:$did"
echo SENTINELA_OK
`

func (a *App) hRevokePanel(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Password string `json:"password"`
	}
	if !readJSON(w, r, &in, 1<<12) || !a.confirmAdmin(w, r, in.Password) {
		return
	}
	s, ok := a.getServer(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "Servidor não encontrado.")
		return
	}
	if s.PanelIP == "" {
		writeErr(w, 422, "O painel não liberou nenhum IP neste servidor.")
		return
	}
	if s.RestrictedAt != nil {
		writeErr(w, 422, "O SSH está restrito ao painel. Use \"Reabrir SSH para todos\" antes de remover a liberação.")
		return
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
	ip, err := netip.ParseAddr(s.PanelIP)
	if err != nil {
		writeErr(w, 422, "IP salvo inválido: "+s.PanelIP)
		return
	}
	_, sshPort, err := sshConn(c)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	fam := "ipv4"
	if ip.Is6() {
		fam = "ipv6"
	}
	rp := strings.NewReplacer("{{IP}}", ip.String(), "{{PORT}}", strconv.Itoa(sshPort), "{{FAM}}", fam)
	out, err := runAsRoot(c, pr, p.Password, rp.Replace(revokePanelScript), nil)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	// Se sem a liberação o painel não entra mais (porta fechada para os outros IPs), põe de volta.
	// A conexão `c` continua viva (o firewall aceita conexões já estabelecidas) e serve para recolocar.
	var derr error
	for i := 0; i < 2; i++ {
		var c2 *ssh.Client
		if c2, _, derr = a.dial(p); derr == nil {
			c2.Close()
			break
		}
	}
	if derr != nil {
		if _, rerr := runAsRoot(c, pr, p.Password, rp.Replace(allowPanelScript), nil); rerr != nil {
			writeErr(w, 422, "Sem a liberação o painel deixou de entrar e NÃO consegui recolocar a regra ("+rerr.Error()+"). Recoloque à mão: ufw allow from "+ip.String()+" to any port "+strconv.Itoa(sshPort)+" proto tcp")
			return
		}
		writeErr(w, 422, "Sem a liberação o painel deixou de entrar neste servidor ("+derr.Error()+"). A regra foi recolocada; nada mudou.")
		return
	}
	info := marker(out, "SENTINELA_DID:")
	if info == "" {
		info = "nenhuma regra do Sentinela encontrada"
	}
	a.store.UpdateNow(func(d *Data) {
		if x := d.server(s.ID); x != nil {
			x.PanelIP, x.PanelIPAt, x.PanelIPInfo = "", nil, ""
			d.addEvent(Event{ServerID: x.ID, Kind: "admin", IP: a.clientIP(r), Detail: "Liberação do IP do painel removida (" + ip.String() + "): " + info})
		}
	})
	a.notify("ssh_change", "🔓 "+s.Name+": liberação do IP do painel removida do firewall")
	writeJSON(w, 200, map[string]string{"info": info})
}

// ---------- Restringir o SSH ao painel (e IPs extras) ----------
//
// Só ufw: é onde dá para listar e remover regras com segurança e mostrar o que mudou.
// As regras abertas da porta (ALLOW sem origem) são guardadas em /etc/ssh/sentinela-ufw-aberto
// e recolocadas no "Reabrir". Antes de fechar, agenda a reabertura automática (2 min);
// só cancela se o painel entrar de novo por uma conexão NOVA.

const restrictScript = `set -u
P={{PORT}}; IPS='{{IPS}}'; SAVE=/etc/ssh/sentinela-ufw-aberto; R=/etc/ssh/sentinela-reabrir.sh
fail() { echo "SENTINELA_ERR:$*"; exit 1; }
command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active" \
  || fail "o ufw não está ativo neste servidor; a restrição por IP só é feita com ufw"
command -v systemd-run >/dev/null 2>&1 || fail "systemd-run não encontrado; sem ele não há reabertura automática"
# Regras abertas para a porta do SSH: "22/tcp ALLOW IN Anywhere", "22 ALLOW IN Anywhere", "OpenSSH ALLOW IN Anywhere".
# Guarda "regra<TAB>comentário" para recolocar igual.
OPEN=$(ufw status | grep -E "^($P(/tcp)?|OpenSSH)[[:space:]]+(\(v6\)[[:space:]]+)?ALLOW( IN)?[[:space:]]+Anywhere" \
  | sed -E 's/[[:space:]]+\(v6\)//; s/^([^[:space:]]+)[[:space:]].*ALLOW( IN)?[[:space:]]+Anywhere([^#]*#[[:space:]]*(.*))?$/\1\t\4/' | sort -u)
[ -f $SAVE ] || printf '%s\n' "$OPEN" > $SAVE
for ip in $IPS; do
  ufw allow from "$ip" to any port "$P" proto tcp comment sentinela-restrito >/dev/null || fail "o ufw não aceitou o IP $ip"
done
cat > $R <<'SENTINELA_EOF'
T=$(printf '\t'); while IFS="$T" read -r rule c; do [ -n "$rule" ] || continue; if [ -n "$c" ]; then ufw allow "$rule" comment "$c"; else ufw allow "$rule"; fi >/dev/null 2>&1; done < /etc/ssh/sentinela-ufw-aberto
logger -t sentinela "SSH reaberto para todos" 2>/dev/null
SENTINELA_EOF
systemctl stop sentinela-reabrir.timer >/dev/null 2>&1; systemctl reset-failed sentinela-reabrir.timer sentinela-reabrir.service >/dev/null 2>&1
systemd-run --quiet --unit=sentinela-reabrir --on-active={{SECS}} /bin/sh $R || fail "não foi possível agendar a reabertura automática"
T=$(printf '\t'); while IFS="$T" read -r rule c; do [ -n "$rule" ] && ufw delete allow "$rule" >/dev/null 2>&1; done < $SAVE
echo "SENTINELA_FECHADAS:$(cut -f1 $SAVE | tr '\n' ',')"
echo SENTINELA_OK
`

const restrictConfirmScript = `systemctl stop sentinela-reabrir.timer >/dev/null 2>&1
systemctl reset-failed sentinela-reabrir.timer sentinela-reabrir.service >/dev/null 2>&1
rm -f /etc/ssh/sentinela-reabrir.sh
systemctl is-active --quiet sentinela-reabrir.timer || echo SENTINELA_OK
`

const restrictUndoNowScript = `systemctl stop sentinela-reabrir.timer >/dev/null 2>&1
[ -f /etc/ssh/sentinela-reabrir.sh ] && sh /etc/ssh/sentinela-reabrir.sh && rm -f /etc/ssh/sentinela-reabrir.sh && echo SENTINELA_OK
`

// Reabrir: recoloca as regras abertas guardadas e tira as regras sentinela-restrito.
// Sem regras guardadas (não havia nenhuma aberta), abre a porta para todos.
const reopenScript = `P={{PORT}}; SAVE=/etc/ssh/sentinela-ufw-aberto
command -v ufw >/dev/null 2>&1 || { echo "SENTINELA_ERR:ufw não encontrado"; exit 1; }
if [ -s $SAVE ] && grep -q . $SAVE; then
  T=$(printf '\t'); while IFS="$T" read -r rule c; do [ -n "$rule" ] || continue; if [ -n "$c" ]; then ufw allow "$rule" comment "$c"; else ufw allow "$rule"; fi >/dev/null 2>&1; done < $SAVE
else
  ufw allow $P/tcp >/dev/null 2>&1
fi
while n=$(ufw status numbered | grep 'sentinela-restrito' | head -1 | sed -E 's/^\[ *([0-9]+)\].*/\1/'); [ -n "$n" ]; do
  ufw --force delete "$n" >/dev/null 2>&1 || break
done
rm -f $SAVE /etc/ssh/sentinela-reabrir.sh
echo SENTINELA_OK
`

func (a *App) hRestrict(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Password string   `json:"password"`
		Extra    []string `json:"extra_ips"`
	}
	if !readJSON(w, r, &in, 1<<14) || !a.confirmAdmin(w, r, in.Password) {
		return
	}
	s, ok := a.getServer(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "Servidor não encontrado.")
		return
	}
	if msg := hardenBlocked(&s); msg != "" {
		writeErr(w, 422, msg)
		return
	}
	var extra []string
	for _, x := range in.Extra {
		if x = strings.TrimSpace(x); x == "" {
			continue
		}
		pf, err := netip.ParsePrefix(x)
		if err != nil {
			ip, err2 := netip.ParseAddr(x)
			if err2 != nil {
				writeErr(w, 422, "IP inválido: "+x)
				return
			}
			pf = netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen())
		}
		if pf.Bits() < 16 && pf.Addr().Is4() || pf.Bits() < 32 && pf.Addr().Is6() {
			writeErr(w, 422, "Faixa grande demais: "+x+" (use no máximo /16 em IPv4).")
			return
		}
		extra = append(extra, pf.Masked().String())
	}
	unlock, ok := a.lockServer(s.ID)
	if !ok {
		writeErr(w, 409, "Já existe uma alteração em andamento neste servidor.")
		return
	}
	defer unlock()
	c, p, pr, err := a.open(&s)
	if err != nil {
		writeErr(w, 422, "Teste de conexão falhou; nada foi alterado. "+err.Error())
		return
	}
	defer c.Close()
	ip, sshPort, err := sshConn(c)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	ips := append([]string{ip.String()}, extra...)
	script := strings.NewReplacer("{{PORT}}", strconv.Itoa(sshPort), "{{IPS}}", strings.Join(ips, " "), "{{SECS}}", strconv.Itoa(revertAfter)).Replace(restrictScript)
	out, err := runAsRoot(c, pr, p.Password, script, nil)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	var c2 *ssh.Client
	for i := 0; i < 3 && c2 == nil; i++ {
		time.Sleep(time.Second)
		if c2, _, err = a.dial(p); err == nil {
			if _, err = runProbe(c2); err != nil {
				c2.Close()
				c2 = nil
			}
		}
	}
	if c2 == nil {
		if _, rerr := runAsRoot(c, pr, p.Password, restrictUndoNowScript, nil); rerr == nil {
			writeErr(w, 422, "Depois de fechar, o painel não conseguiu entrar ("+err.Error()+"). O SSH foi reaberto; está como antes.")
		} else {
			writeErr(w, 422, "Depois de fechar, o painel não conseguiu entrar. A reabertura automática devolve o acesso em até 2 minutos.")
		}
		return
	}
	defer c2.Close()
	if _, err := runAsRoot(c2, pr, p.Password, restrictConfirmScript, nil); err != nil {
		writeErr(w, 422, "A restrição funcionou, mas não consegui cancelar a reabertura automática; em até 2 minutos o SSH volta a ficar aberto. "+err.Error())
		return
	}
	closed := strings.Trim(marker(out, "SENTINELA_FECHADAS:"), ",")
	now := time.Now().UTC()
	a.store.UpdateNow(func(d *Data) {
		if x := d.server(s.ID); x != nil {
			x.RestrictedAt, x.RestrictedIPs = &now, ips
			d.addEvent(Event{ServerID: x.ID, Kind: "admin", IP: a.clientIP(r), Detail: "SSH restrito a " + strings.Join(ips, ", ") + " (regras abertas fechadas: " + closed + ")"})
		}
	})
	a.notify("ssh_change", "🔒 "+s.Name+": SSH restrito ao painel e a "+strconv.Itoa(len(extra))+" IP(s) extra(s)")
	writeJSON(w, 200, map[string]any{"ips": ips, "closed": closed})
}

func (a *App) hReopen(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Password string `json:"password"`
	}
	if !readJSON(w, r, &in, 1<<12) || !a.confirmAdmin(w, r, in.Password) {
		return
	}
	s, ok := a.getServer(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "Servidor não encontrado.")
		return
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
	_, sshPort, err := sshConn(c)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	if _, err := runAsRoot(c, pr, p.Password, strings.ReplaceAll(reopenScript, "{{PORT}}", strconv.Itoa(sshPort)), nil); err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	a.store.UpdateNow(func(d *Data) {
		if x := d.server(s.ID); x != nil {
			x.RestrictedAt, x.RestrictedIPs = nil, nil
			d.addEvent(Event{ServerID: x.ID, Kind: "admin", IP: a.clientIP(r), Detail: "SSH reaberto para todos os IPs"})
		}
	})
	a.notify("ssh_change", "🔓 "+s.Name+": SSH reaberto para todos os IPs")
	writeJSON(w, 200, map[string]bool{"ok": true})
}
