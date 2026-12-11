package server

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"unicode"
)

const (
	maxEnvVars  = 500
	maxEnvValue = 64 << 10
)

// envScript lê as variáveis de UM container. Comando fixo; só o nome (validado) entra.
// JSON em vez de uma variável por linha: valores com quebra de linha não confundem a leitura.
const envScript = `docker container inspect --format '{{json .Config.Env}}' %s || exit 1
echo SENTINELA_OK
`

type envVar struct {
	Name      string `json:"name"`
	ValueMask string `json:"value_mask"`
}

// parseEnv acha a linha JSON na saída e separa NOME=valor (corta em maxEnvVars).
func parseEnv(out string) (map[string]string, bool) {
	for _, l := range strings.Split(out, "\n") {
		var list []string
		if l = strings.TrimSpace(l); (l == "null" || strings.HasPrefix(l, "[")) && json.Unmarshal([]byte(l), &list) == nil {
			m := map[string]string{}
			for _, kv := range list {
				if k, v, _ := strings.Cut(kv, "="); k != "" && len(m) < maxEnvVars {
					m[k] = v
				}
			}
			return m, true
		}
	}
	return nil, false
}

type envReq struct{ Password, Reveal string }

// hContainerEnv lista as variáveis de um container com valores mascarados; com
// "reveal" devolve o valor de uma só, exigindo a senha do painel (ou sessão elevada).
func (a *App) hContainerEnv(w http.ResponseWriter, r *http.Request) {
	var in envReq
	if !readJSON(w, r, &in, 1<<12) {
		return
	}
	s, ok := a.getServer(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "Servidor não encontrado.")
		return
	}
	name := r.PathValue("name")
	if !reContainer.MatchString(name) {
		writeErr(w, 422, "Nome de container inválido.")
		return
	}
	a.serveEnv(w, r, s, in, strings.Replace(envScript, "%s", name, 1), "container "+name)
}

// serveEnv roda o script de leitura (saída JSON de Env) e devolve os nomes mascarados ou,
// com in.Reveal, o valor de uma variável (senha ou sessão elevada, evento e aviso).
// what: "container X" / "serviço X", só para mensagens.
func (a *App) serveEnv(w http.ResponseWriter, r *http.Request, s Server, in envReq, script, what string) {
	if in.Reveal != "" && !a.revealAllowed(w, r, in) {
		return
	}
	c, p, pr, err := a.open(&s)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	defer c.Close()
	out, err := runAsRoot(c, pr, p.Password, script, nil)
	if err != nil {
		if strings.Contains(strings.ToLower(out), "no such") {
			writeErr(w, 404, strings.ToUpper(what[:1])+what[1:]+" não encontrado neste servidor.")
			return
		}
		writeErr(w, 422, err.Error())
		return
	}
	env, ok := parseEnv(out)
	if !ok {
		writeErr(w, 422, "Resposta inesperada do docker inspect.")
		return
	}
	if in.Reveal == "" {
		list := []envVar{}
		for k, v := range env {
			mask := "••••••" // fixa: o tamanho também é dado do segredo
			if v == "" {
				mask = "(vazia)"
			}
			list = append(list, envVar{k, mask})
		}
		sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
		writeJSON(w, 200, list)
		return
	}
	v, ok := env[in.Reveal]
	if !ok {
		writeErr(w, 404, "Variável "+in.Reveal+" não existe em "+what+".")
		return
	}
	if len(v) > maxEnvValue {
		writeErr(w, 422, "Valor grande demais para exibir (mais de 64 KiB).")
		return
	}
	a.revealed(r, s, in.Reveal, what)
	writeJSON(w, 200, map[string]string{"name": in.Reveal, "value": v})
}

// revealAllowed confere o nome e a senha (ou sessão elevada) antes de mostrar um valor; responde em erro.
func (a *App) revealAllowed(w http.ResponseWriter, r *http.Request, in envReq) bool {
	// O nome é só chave de mapa (não vai ao shell); o docker aceita "spring.profiles.active".
	if len(in.Reveal) > 256 || strings.ContainsRune(in.Reveal, '=') || strings.IndexFunc(in.Reveal, unicode.IsControl) >= 0 {
		writeErr(w, 422, "Nome de variável inválido.")
		return false
	}
	sid := ""
	if c, err := r.Cookie("sentinela_sid"); err == nil {
		sid = c.Value
	}
	switch {
	case in.Password != "":
		if !a.confirmAdmin(w, r, in.Password) {
			return false
		}
		a.sess.elevate(sid)
	case !a.sess.elevated(sid):
		writeJSON(w, 403, map[string]any{"error": "Confirme a senha do painel.", "need_password": true})
		return false
	}
	return true
}

// revealed registra no histórico e avisa que um valor foi exibido.
func (a *App) revealed(r *http.Request, s Server, name, what string) {
	a.store.Update(func(d *Data) {
		d.addEvent(Event{ServerID: s.ID, Kind: "reveal", IP: a.clientIP(r), Detail: "Variável " + name + " de " + what + " exibida"})
	})
	a.notify("reveal", "👁️ Variável "+name+" do "+what+" em "+s.Name+" exibida no painel (IP "+a.clientIP(r)+")")
}
