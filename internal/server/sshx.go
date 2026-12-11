package server

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

type connParams struct {
	Host       string
	Port       int
	User       string
	AuthType   string // password | key | panel_key
	Password   string
	Key        string
	Passphrase string
	HostKey    []byte // chave fixada; nil = primeiro contato (aceita e devolve)
}

// HostKeyError: a chave do servidor não é a que foi fixada no cadastro.
type HostKeyError struct{ FP string }

func (e *HostKeyError) Error() string {
	return "A identidade (host key) do servidor mudou. Nova impressão digital: " + e.FP +
		". Se você reinstalou o servidor, use \"Confiar na nova chave\"; se não, pode ser uma interceptação."
}

func (a *App) authMethods(p connParams) ([]ssh.AuthMethod, error) {
	switch p.AuthType {
	case "password":
		if p.Password == "" {
			return nil, errors.New("informe a senha")
		}
		return []ssh.AuthMethod{
			ssh.Password(p.Password),
			ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
				ans := make([]string, len(qs))
				for i := range ans {
					ans[i] = p.Password
				}
				return ans, nil
			}),
		}, nil
	case "key":
		var signer ssh.Signer
		var err error
		if p.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(p.Key), []byte(p.Passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(p.Key))
		}
		if err != nil {
			return nil, errors.New("chave privada inválida ou frase secreta incorreta: " + err.Error())
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
	case "panel_key":
		return []ssh.AuthMethod{ssh.PublicKeys(a.panelSigner)}, nil
	}
	return nil, errors.New("tipo de autenticação desconhecido")
}

// dial conecta e autentica. Devolve também a chave pública apresentada pelo servidor.
func (a *App) dial(p connParams) (*ssh.Client, ssh.PublicKey, error) {
	auth, err := a.authMethods(p)
	if err != nil {
		return nil, nil, err
	}
	var seen ssh.PublicKey
	var mismatch *HostKeyError
	cfg := &ssh.ClientConfig{
		User:    p.User,
		Auth:    auth,
		Timeout: 10 * time.Second,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			seen = key
			if p.HostKey != nil && !bytes.Equal(p.HostKey, key.Marshal()) {
				mismatch = &HostKeyError{FP: ssh.FingerprintSHA256(key)}
				return mismatch
			}
			return nil
		},
	}
	// Pede só o tipo da chave fixada: o Go prefere ECDSA, e o servidor pode ganhar uma chave
	// ECDSA nova numa atualização do openssh (a antiga continua lá) e parecer "chave trocada".
	if pk, err := ssh.ParsePublicKey(p.HostKey); err == nil {
		cfg.HostKeyAlgorithms = []string{pk.Type()}
		if pk.Type() == ssh.KeyAlgoRSA {
			cfg.HostKeyAlgorithms = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
		}
	}
	addr := net.JoinHostPort(p.Host, strconv.Itoa(p.Port))
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return nil, nil, friendlyErr(err, addr)
	}
	conn.SetDeadline(time.Now().Add(20 * time.Second)) // limite para o handshake
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		conn.Close()
		if mismatch != nil {
			return nil, seen, mismatch
		}
		return nil, seen, friendlyErr(err, addr)
	}
	conn.SetDeadline(time.Time{})
	return ssh.NewClient(c, chans, reqs), seen, nil
}

func friendlyErr(err error, addr string) error {
	m := err.Error()
	switch {
	case strings.Contains(m, "unable to authenticate"):
		return errors.New("O servidor recusou o usuário, a senha ou a chave.")
	case strings.Contains(m, "i/o timeout"), strings.Contains(m, "deadline exceeded"):
		return fmt.Errorf("Sem resposta de %s (tempo esgotado). Confira IP, porta e firewall.", addr)
	case strings.Contains(m, "connection refused"):
		return fmt.Errorf("Conexão recusada em %s. A porta está certa?", addr)
	case strings.Contains(m, "no such host"):
		return fmt.Errorf("Endereço não encontrado: %s", addr)
	case strings.Contains(m, "no route to host"), strings.Contains(m, "network is unreachable"):
		return fmt.Errorf("Sem rota até %s.", addr)
	}
	return errors.New("Falha na conexão SSH: " + m)
}

// sshRun executa um comando e devolve a saída (stdout+stderr).
func sshRun(c *ssh.Client, cmd string, stdin []byte, timeout time.Duration) (string, error) {
	s, err := c.NewSession()
	if err != nil {
		return "", err
	}
	defer s.Close()
	if stdin != nil {
		s.Stdin = bytes.NewReader(stdin)
	}
	type res struct {
		out []byte
		err error
	}
	ch := make(chan res, 1)
	go func() {
		out, err := s.CombinedOutput(cmd)
		ch <- res{out, err}
	}()
	select {
	case r := <-ch:
		return string(r.out), r.err
	case <-time.After(timeout):
		return "", errors.New("tempo esgotado executando comando no servidor")
	}
}

type probe struct {
	System    string // ex.: Linux 6.8.0 x86_64
	Arch      string // amd64 | arm64 | ""
	Systemd   bool
	Privilege string // root | sudo-nopass | sudo-pass
}

const probeCmd = `uname -srm; uname -m; ` +
	`if command -v systemctl >/dev/null 2>&1; then echo systemd; else echo nosystemd; fi; ` +
	`if [ "$(id -u)" = 0 ]; then echo root; elif sudo -n true 2>/dev/null; then echo sudo-nopass; else echo sudo-pass; fi`

func runProbe(c *ssh.Client) (probe, error) {
	out, err := sshRun(c, probeCmd, nil, 20*time.Second)
	l := strings.Split(strings.TrimSpace(out), "\n")
	if err != nil || len(l) < 4 {
		return probe{}, errors.New("Conectou, mas o servidor não executou o comando de teste: " + strings.TrimSpace(out))
	}
	l = l[len(l)-4:] // ignora banners/motd impressos antes
	p := probe{System: strings.TrimSpace(l[0]), Systemd: strings.TrimSpace(l[2]) == "systemd", Privilege: strings.TrimSpace(l[3])}
	switch strings.TrimSpace(l[1]) {
	case "x86_64", "amd64":
		p.Arch = "amd64"
	case "aarch64", "arm64":
		p.Arch = "arm64"
	}
	return p, nil
}

// ---- Chave SSH do próprio painel (ed25519) ----

func (a *App) loadPanelKey() error {
	var enc string
	a.store.View(func(d *Data) { enc = d.PanelKeyEnc })
	var seed []byte
	if enc != "" {
		s, err := a.vault.Open(enc, "panelkey")
		if err != nil {
			return fmt.Errorf("chave do painel: %w", err)
		}
		seed, _ = base64.StdEncoding.DecodeString(s)
	}
	if len(seed) != ed25519.SeedSize {
		seed = make([]byte, ed25519.SeedSize)
		if _, err := randRead(seed); err != nil {
			return err
		}
		sealed := a.vault.Seal(base64.StdEncoding.EncodeToString(seed), "panelkey")
		a.store.UpdateNow(func(d *Data) { d.PanelKeyEnc = sealed })
	}
	priv := ed25519.NewKeyFromSeed(seed)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return err
	}
	pub, err := ssh.NewPublicKey(priv.Public().(ed25519.PublicKey))
	if err != nil {
		return err
	}
	a.panelSigner = signer
	a.panelPub = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " sentinela-painel"
	return nil
}

// installPanelKey autoriza a chave do painel no servidor (idempotente).
func (a *App) installPanelKey(c *ssh.Client) error { return authorizeKey(c, a.panelPub) }

// ---- Instalação do agente ----

const installScript = `set -e
install -m 0755 "$1/agent" /usr/local/bin/sentinela-agent
mkdir -p /etc/sentinela
( umask 077; cat > /etc/sentinela/agent.json <<'SENTINELA_EOF'
%s
SENTINELA_EOF
)
cat > /etc/systemd/system/sentinela-agent.service <<'SENTINELA_EOF'
[Unit]
Description=Sentinela - agente de monitoramento
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/sentinela-agent -config /etc/sentinela/agent.json
Restart=always
RestartSec=10
Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
SENTINELA_EOF
systemctl daemon-reload
systemctl enable sentinela-agent >/dev/null 2>&1
systemctl restart sentinela-agent
echo SENTINELA_OK
`

const uninstallScript = `systemctl disable --now sentinela-agent >/dev/null 2>&1
rm -f /etc/systemd/system/sentinela-agent.service /usr/local/bin/sentinela-agent
rm -rf /etc/sentinela
systemctl daemon-reload
echo SENTINELA_OK
`

// runAsRoot envia um script e o executa como root (direto, sudo sem senha ou sudo com senha).
func runAsRoot(c *ssh.Client, pr probe, sudoPassword, script string, agentBin []byte) (string, error) {
	return runAsRootT(c, pr, sudoPassword, script, agentBin, 90*time.Second)
}

// runAsRootT é o runAsRoot com limite de tempo escolhido (ex.: docker compose up -d).
func runAsRootT(c *ssh.Client, pr probe, sudoPassword, script string, agentBin []byte, timeout time.Duration) (string, error) {
	dir, err := sshRun(c, "umask 077; mktemp -d", nil, 15*time.Second)
	dir = strings.TrimSpace(dir)
	if err != nil || !strings.HasPrefix(dir, "/") || strings.ContainsAny(dir, " '\"\n") {
		return "", errors.New("não foi possível criar pasta temporária no servidor")
	}
	defer sshRun(c, "rm -rf '"+dir+"'", nil, 15*time.Second)

	if agentBin != nil {
		if out, err := sshRun(c, "cat > '"+dir+"/agent'", agentBin, 120*time.Second); err != nil {
			return "", errors.New("falha ao enviar o agente: " + strings.TrimSpace(out))
		}
	}
	if out, err := sshRun(c, "cat > '"+dir+"/run.sh'", []byte(script), 30*time.Second); err != nil {
		return "", errors.New("falha ao enviar o script: " + strings.TrimSpace(out))
	}
	run := "sh '" + dir + "/run.sh' '" + dir + "'"
	var stdin []byte
	switch pr.Privilege {
	case "root":
	case "sudo-nopass":
		run = "sudo -n " + run
	default:
		if sudoPassword == "" {
			return "", errors.New("o usuário não é root e o sudo pede senha; cadastre a senha do usuário (ela fica cifrada) para o painel poder usar o sudo")
		}
		run = "sudo -S -p '' " + run
		stdin = []byte(sudoPassword + "\n")
	}
	out, err := sshRun(c, run, stdin, timeout)
	if !strings.Contains(out, "SENTINELA_OK") {
		msg := marker(out, "SENTINELA_ERR:")
		if msg == "" {
			msg = strings.TrimSpace(out)
		}
		if msg == "" && err != nil {
			msg = err.Error()
		}
		return out, errors.New("o script falhou no servidor: " + msg)
	}
	return out, nil
}

// installAgent copia o binário pela conexão SSH e ativa o serviço. Devolve o token gerado.
func (a *App) installAgent(c *ssh.Client, pr probe, sudoPassword string) (token string, err error) {
	if a.cfg.PublicURL == "" {
		return "", errors.New("defina SENTINELA_PUBLIC_URL (endereço pelo qual os servidores alcançam o painel) antes de instalar agentes")
	}
	if !pr.Systemd {
		return "", errors.New("o agente precisa de systemd, que não foi encontrado neste servidor")
	}
	if pr.Arch == "" {
		return "", errors.New("arquitetura não suportada pelo agente (apenas x86_64 e arm64)")
	}
	bin, err := os.ReadFile(filepath.Join(a.cfg.AgentDir, "sentinela-agent-linux-"+pr.Arch))
	if err != nil {
		return "", errors.New("binário do agente não encontrado no painel: " + err.Error())
	}
	token = randHex(32)
	cfg, _ := json.MarshalIndent(map[string]any{"url": a.cfg.PublicURL, "token": token, "interval": 60}, "", "  ")
	if _, err := runAsRoot(c, pr, sudoPassword, fmt.Sprintf(installScript, cfg), bin); err != nil {
		return "", err
	}
	return token, nil
}
