package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

var reContainer = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)

// terminalCommand traduz o botão clicado em um comando fixo. Nada digitado
// pelo navegador vira linha de comando aqui (só o nome do container, validado).
func terminalCommand(mode, arg string) (cmd, label string, err error) {
	switch mode {
	case "shell":
		return "", "Terminal", nil
	case "htop":
		return `sh -c 'command -v htop >/dev/null 2>&1 && exec htop || exec top'`, "htop", nil
	case "docker-stats":
		return "docker stats", "docker stats", nil
	case "docker-logs":
		if !reContainer.MatchString(arg) {
			return "", "", errors.New("nome de container inválido")
		}
		return "docker logs --tail 200 -f " + arg, "logs de " + arg, nil
	case "docker-exec":
		if !reContainer.MatchString(arg) {
			return "", "", errors.New("nome de container inválido")
		}
		return "docker exec -it " + arg + ` sh -c 'command -v bash >/dev/null 2>&1 && exec bash || exec sh'`, "terminal em " + arg, nil
	case "kube-logs", "kube-exec":
		ns, pod, ok := kubeTerminalArg(arg)
		if !ok {
			return "", "", errors.New("pod inválido")
		}
		if mode == "kube-logs" {
			return "sh -c '" + kubeShellCmd + "exec $K -n " + ns + " logs --tail 200 -f --all-containers " + pod + "'", "logs de " + arg, nil
		}
		return "sh -c '" + kubeShellCmd + "exec $K -n " + ns + " exec -it " + pod + " -- sh -c \"command -v bash >/dev/null 2>&1 && exec bash || exec sh\"'", "terminal em " + arg, nil
	}
	return "", "", errors.New("modo desconhecido")
}

func clampInt(s string, def, min, max int) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	if n < min {
		return min
	}
	if n > max {
		return max
	}
	return n
}

// hTerminal liga o navegador (xterm.js) a uma sessão SSH com terminal.
// Navegador -> painel: JSON {"t":"i","d":"teclas"} ou {"t":"r","c":cols,"r":linhas}.
// Painel -> navegador: bytes crus do terminal.
func (a *App) hTerminal(w http.ResponseWriter, r *http.Request) {
	if !a.sessionOK(r) {
		http.Error(w, "não autenticado", http.StatusUnauthorized)
		return
	}
	// Navegadores enviam cookies em WebSockets de qualquer origem: exige a mesma origem.
	if o, err := url.Parse(r.Header.Get("Origin")); err != nil || o.Host != r.Host {
		http.Error(w, "origem recusada", http.StatusForbidden)
		return
	}
	q := r.URL.Query()
	s, ok := a.getServer(q.Get("server"))
	if !ok {
		http.Error(w, "servidor não encontrado", http.StatusNotFound)
		return
	}
	cmd, label, err := terminalCommand(q.Get("mode"), q.Get("arg"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	cols, rows := clampInt(q.Get("cols"), 120, 20, 500), clampInt(q.Get("rows"), 32, 5, 200)

	ws, err := wsUpgrade(w, r)
	if err != nil {
		return
	}
	defer ws.Close()
	out := wsWriter{ws}
	fail := func(msg string) {
		out.Write([]byte("\r\n\x1b[31m" + msg + "\x1b[0m\r\n"))
		ws.Write(wsClose, nil)
	}
	out.Write([]byte("\x1b[90mConectando a " + s.User + "@" + s.Host + "…\x1b[0m\r\n"))

	p, err := a.params(&s)
	if err != nil {
		fail(err.Error())
		return
	}
	client, _, err := a.dial(p)
	if err != nil {
		fail(err.Error())
		return
	}
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		fail("Não foi possível abrir a sessão: " + err.Error())
		return
	}
	defer sess.Close()
	modes := ssh.TerminalModes{ssh.ECHO: 1, ssh.TTY_OP_ISPEED: 38400, ssh.TTY_OP_OSPEED: 38400}
	if err := sess.RequestPty("xterm-256color", rows, cols, modes); err != nil {
		fail("O servidor recusou o terminal: " + err.Error())
		return
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		fail(err.Error())
		return
	}
	sess.Stdout, sess.Stderr = out, out
	// Comandos docker precisam de root (ou do grupo docker). Usuário com sudo sem senha: sudo -n.
	// Com sudo que pede senha não dá para digitar pelo terminal do painel sem expor a senha.
	if (strings.HasPrefix(cmd, "docker ") || strings.Contains(cmd, kubeShellCmd)) && s.Privilege != "root" {
		if s.Privilege == "sudo-pass" {
			out.Write([]byte("\x1b[33mEste usuário precisa de senha para o sudo. Se ele não estiver no grupo docker, o comando vai falhar.\x1b[0m\r\n"))
		} else {
			cmd = "sudo -n " + cmd
		}
	}
	if cmd == "" {
		err = sess.Shell()
	} else {
		err = sess.Start(cmd)
	}
	if err != nil {
		fail("Não foi possível iniciar: " + err.Error())
		return
	}

	start := time.Now().UTC()
	ip := a.clientIP(r)
	a.store.Update(func(d *Data) {
		if x := d.server(s.ID); x != nil {
			x.LastPanelAccess = &start
		}
	})
	done := make(chan struct{})
	go func() { // o programa remoto terminou (ex.: saiu do htop): fecha o navegador
		sess.Wait()
		ws.Write(wsClose, nil)
		ws.Close()
		close(done)
	}()
	for {
		op, msg, err := ws.Read()
		if err != nil {
			break
		}
		if op != wsText {
			continue
		}
		var m struct {
			T string `json:"t"`
			D string `json:"d"`
			C int    `json:"c"`
			R int    `json:"r"`
		}
		if json.Unmarshal(msg, &m) != nil {
			continue
		}
		switch m.T {
		case "i":
			stdin.Write([]byte(m.D))
		case "r":
			if m.C >= 20 && m.C <= 500 && m.R >= 5 && m.R <= 200 {
				sess.WindowChange(m.R, m.C)
			}
		}
	}
	stdin.Close()
	sess.Close()
	client.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
	a.store.Update(func(d *Data) {
		d.addEvent(Event{Time: start, ServerID: s.ID, Kind: "panel_session", User: "admin", IP: ip,
			Detail: label, Seconds: int(time.Since(start).Seconds())})
	})
}
