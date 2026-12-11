package server

// Acessos de pessoas: cada pessoa ganha uma chave SSH própria num servidor, como root
// (ou o usuário cadastrado) ou num usuário Linux só dela, sem sudo. A chave pode ser
// gerada pelo painel (a privada é mostrada uma única vez e não é guardada) ou colada
// pela pessoa (só a pública). Remover tira só a linha dela do authorized_keys.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

type Person struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Login     string    `json:"login"` // usuário Linux com que a pessoa entra
	OwnUser   bool      `json:"own_user"`
	KeyFP     string    `json:"key_fp"`
	Generated bool      `json:"generated"` // true: chave criada pelo painel
	CreatedAt time.Time `json:"created_at"`
}

var reLoginName = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,30}$`)

// Usuários de sistema que nunca podem ser criados/removidos por aqui.
var reservedLogins = map[string]bool{"root": true, "daemon": true, "bin": true, "sys": true, "sync": true, "games": true,
	"man": true, "lp": true, "mail": true, "news": true, "uucp": true, "proxy": true, "www-data": true, "backup": true,
	"list": true, "irc": true, "nobody": true, "systemd-network": true, "sshd": true, "ubuntu": true, "admin": true, "sudo": true}

// Grava a chave no authorized_keys de um usuário. Com own=1 cria o usuário (sem sudo,
// senha travada) se ainda não existir; se já existir e tiver sudo, recusa.
// A linha da chave só tem base64, espaço e o comentário fixo sentinela-pessoa-<id>.
const personAddScript = `set -u
U='{{USER}}'; OWN={{OWN}}; LINE='{{LINE}}'
fail() { echo "SENTINELA_ERR:$*"; exit 1; }
if [ "$OWN" = 1 ]; then
  if ! id "$U" >/dev/null 2>&1; then
    useradd -m -s /bin/bash "$U" || fail "não foi possível criar o usuário $U"
    passwd -l "$U" >/dev/null 2>&1
    echo "SENTINELA_CREATED:1"
  fi
  if id -nG "$U" | tr ' ' '\n' | grep -qxE 'sudo|wheel|admin|root'; then fail "o usuário $U já existe e tem sudo; escolha outro nome"; fi
fi
H=$(getent passwd "$U" | cut -d: -f6); [ -n "$H" ] && [ -d "$H" ] || fail "usuário $U sem pasta pessoal"
G=$(id -gn "$U")
install -d -m 700 -o "$U" -g "$G" "$H/.ssh"
touch "$H/.ssh/authorized_keys"; chown "$U:$G" "$H/.ssh/authorized_keys"; chmod 600 "$H/.ssh/authorized_keys"
grep -qxF "$LINE" "$H/.ssh/authorized_keys" || echo "$LINE" >> "$H/.ssh/authorized_keys"
echo SENTINELA_OK
`

// Tira a linha da pessoa. Com own=1 e sem outras chaves sobrando, apaga o usuário que o painel criou.
const personDelScript = `set -u
U='{{USER}}'; OWN={{OWN}}; TAG='{{TAG}}'
H=$(getent passwd "$U" | cut -d: -f6)
if [ -n "$H" ] && [ -f "$H/.ssh/authorized_keys" ]; then
  T=$(mktemp) && grep -v -e " $TAG\$" "$H/.ssh/authorized_keys" > "$T"; cat "$T" > "$H/.ssh/authorized_keys"; rm -f "$T"
fi
if [ "$OWN" = 1 ] && id "$U" >/dev/null 2>&1 && [ -f /etc/sentinela/criados ] && grep -qx "$U" /etc/sentinela/criados; then
  if ! grep -q . "$H/.ssh/authorized_keys" 2>/dev/null; then
    pkill -KILL -u "$U" 2>/dev/null; userdel -r "$U" 2>/dev/null && echo "SENTINELA_DELETED:1"
    T=$(mktemp) && grep -vx "$U" /etc/sentinela/criados > "$T"; cat "$T" > /etc/sentinela/criados; rm -f "$T"
  fi
fi
echo SENTINELA_OK
`

// Marca usuários criados pelo painel, para nunca apagar um usuário que já existia.
const personMarkCreated = `mkdir -p /etc/sentinela && touch /etc/sentinela/criados && (grep -qx '{{USER}}' /etc/sentinela/criados || echo '{{USER}}' >> /etc/sentinela/criados); echo SENTINELA_OK
`

func (a *App) hPeopleAdd(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Password   string `json:"password"`
		Name       string `json:"name"`
		OwnUser    bool   `json:"own_user"`
		Login      string `json:"login"`
		PublicKey  string `json:"public_key"` // vazio = o painel gera
		Passphrase string `json:"passphrase"` // opcional, cifra o arquivo gerado
	}
	if !readJSON(w, r, &in, 1<<14) || !a.confirmAdmin(w, r, in.Password) {
		return
	}
	in.Name, in.Login = strings.TrimSpace(in.Name), strings.TrimSpace(strings.ToLower(in.Login))
	if in.Name == "" || len(in.Name) > 60 {
		writeErr(w, 422, "Informe o nome da pessoa (até 60 letras).")
		return
	}
	s, ok := a.getServer(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "Servidor não encontrado.")
		return
	}
	login := s.User
	if in.OwnUser {
		if !reLoginName.MatchString(in.Login) || reservedLogins[in.Login] {
			writeErr(w, 422, "Nome de usuário inválido. Use letras minúsculas, números, _ ou - (ex.: joao), sem nomes de sistema.")
			return
		}
		login = in.Login
	}
	if len(in.Passphrase) > 0 && len(in.Passphrase) < 8 {
		writeErr(w, 422, "A senha do arquivo precisa de pelo menos 8 caracteres.")
		return
	}

	pid := randHex(6)
	tag := "sentinela-pessoa-" + pid
	var pubKey ssh.PublicKey
	var keyPEM, testPEM string // testPEM: mesma chave sem senha, só em memória, para provar o login
	if strings.TrimSpace(in.PublicKey) != "" {
		k, _, opts, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(in.PublicKey)))
		if err != nil || len(opts) > 0 {
			writeErr(w, 422, "Chave pública inválida. Cole a linha inteira do arquivo .pub (começa com ssh-ed25519, ssh-rsa ou ecdsa-…).")
			return
		}
		if k.Type() == ssh.KeyAlgoRSA {
			if ck, ok := k.(ssh.CryptoPublicKey); ok {
				if rk, ok := ck.CryptoPublicKey().(interface{ Size() int }); ok && rk.Size()*8 < 2048 {
					writeErr(w, 422, "Chave RSA fraca (menos de 2048 bits). Gere uma ed25519.")
					return
				}
			}
		}
		pubKey = k
	} else {
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		var blk *pem.Block
		var err error
		comment := in.Name + " (" + s.Name + ")"
		if in.Passphrase != "" {
			blk, err = ssh.MarshalPrivateKeyWithPassphrase(priv, comment, []byte(in.Passphrase))
		} else {
			blk, err = ssh.MarshalPrivateKey(priv, comment)
		}
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		keyPEM = string(pem.EncodeToMemory(blk))
		testPEM = keyPEM
		if in.Passphrase != "" {
			plain, _ := ssh.MarshalPrivateKey(priv, comment)
			testPEM = string(pem.EncodeToMemory(plain))
		}
		pubKey, _ = ssh.NewPublicKey(pub)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pubKey))) + " " + tag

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
	own := "0"
	if in.OwnUser {
		own = "1"
	}
	out, err := runAsRoot(c, pr, p.Password, strings.NewReplacer("{{USER}}", login, "{{OWN}}", own, "{{LINE}}", line).Replace(personAddScript), nil)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	if marker(out, "SENTINELA_CREATED:") == "1" {
		runAsRoot(c, pr, p.Password, strings.ReplaceAll(personMarkCreated, "{{USER}}", login), nil)
	}
	// Com chave gerada dá para provar que o login funciona.
	if testPEM != "" {
		tp := connParams{Host: s.Host, Port: s.Port, User: login, AuthType: "key", Key: testPEM}
		tp.HostKey, _ = decodeHostKey(s.HostKey)
		if c2, _, derr := a.dial(tp); derr != nil {
			runAsRoot(c, pr, p.Password, strings.NewReplacer("{{USER}}", login, "{{OWN}}", own, "{{TAG}}", tag).Replace(personDelScript), nil)
			writeErr(w, 422, "A chave foi gravada, mas o login com ela falhou ("+derr.Error()+"). Desfeito; nada mudou.")
			return
		} else {
			c2.Close()
		}
	}
	person := Person{ID: pid, Name: in.Name, Login: login, OwnUser: in.OwnUser, KeyFP: ssh.FingerprintSHA256(pubKey),
		Generated: keyPEM != "", CreatedAt: time.Now().UTC()}
	how := "chave colada"
	if person.Generated {
		how = "chave gerada pelo painel"
	}
	a.store.UpdateNow(func(d *Data) {
		if x := d.server(s.ID); x != nil {
			x.People = append(x.People, person)
			d.addEvent(Event{ServerID: x.ID, Kind: "admin", IP: a.clientIP(r), User: login,
				Detail: "Acesso criado para " + in.Name + " (" + login + ", " + how + ", " + person.KeyFP + ")"})
		}
	})
	a.notify("ssh_change", "👤 "+s.Name+": acesso SSH criado para "+in.Name+" (usuário "+login+")")
	writeJSON(w, 200, map[string]any{"person": person, "private_key": keyPEM, "host": s.Host, "port": s.Port})
}

func (a *App) hPeopleDel(w http.ResponseWriter, r *http.Request) {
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
	var person *Person
	for i := range s.People {
		if s.People[i].ID == r.PathValue("pid") {
			person = &s.People[i]
		}
	}
	if person == nil {
		writeErr(w, 404, "Acesso não encontrado.")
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
	own := "0"
	if person.OwnUser {
		own = "1"
	}
	out, err := runAsRoot(c, pr, p.Password, strings.NewReplacer("{{USER}}", person.Login, "{{OWN}}", own, "{{TAG}}", "sentinela-pessoa-"+person.ID).Replace(personDelScript), nil)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	extra := ""
	if marker(out, "SENTINELA_DELETED:") == "1" {
		extra = "; usuário " + person.Login + " apagado"
	}
	a.store.UpdateNow(func(d *Data) {
		if x := d.server(s.ID); x != nil {
			kept := x.People[:0]
			for _, pp := range x.People {
				if pp.ID != person.ID {
					kept = append(kept, pp)
				}
			}
			x.People = kept
			d.addEvent(Event{ServerID: x.ID, Kind: "admin", IP: a.clientIP(r), User: person.Login, Detail: "Acesso removido de " + person.Name + extra})
		}
	})
	a.notify("ssh_change", "👤 "+s.Name+": acesso SSH de "+person.Name+" removido"+extra)
	writeJSON(w, 200, map[string]string{"info": strings.TrimPrefix(extra, "; ")})
}

func decodeHostKey(b64 string) ([]byte, error) {
	if b64 == "" {
		return nil, errors.New("sem host key")
	}
	return base64.StdEncoding.DecodeString(b64)
}
