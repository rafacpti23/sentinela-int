package server

// Canvas: o que o usuário desenha por cima do que os agentes descobrem.
//   - posição de cada nó (arrastar e soltar);
//   - serviços: nós que não são servidores com SSH (PostgreSQL gerenciado, Cloudflare, API externa…);
//   - conexões manuais entre dois nós, com porta e protocolo;
//   - redes: grupos com nome (VPC, Swarm overlay, borda Cloudflare…), e em qual rede fica cada nó.
// Nada disso toca nos servidores: é só desenho e documentação no painel.

import (
	"net/http"
	"regexp"
	"strings"
	"time"
)

type Canvas struct {
	Pos      map[string]Point  `json:"pos"`      // id do nó -> posição
	Services []*Service        `json:"services"` // nós manuais
	Links    []*Link           `json:"links"`    // conexões manuais
	Groups   []*Group          `json:"groups"`   // redes com nome
	NodeNet  map[string]string `json:"node_net"` // id do nó -> id do grupo (sobrepõe a rede descoberta)
}

type Point struct {
	X     float64 `json:"x"`
	Y     float64 `json:"y"`
	Reset bool    `json:"reset,omitempty"` // só na entrada: apaga a posição salva
}

type Service struct {
	ID    string `json:"id"` // "svc:<hex>"
	Name  string `json:"name"`
	Kind  string `json:"kind"` // db, cache, web, queue, docker, app, cloud…
	Host  string `json:"host,omitempty"`
	Port  int    `json:"port,omitempty"`
	Notes string `json:"notes,omitempty"`
}

type Link struct {
	ID       string    `json:"id"`
	From     string    `json:"from"`
	To       string    `json:"to"`
	Port     int       `json:"port"`
	Protocol string    `json:"protocol"` // tcp, udp, http, https, grpc, ws…
	Label    string    `json:"label,omitempty"`
	Created  time.Time `json:"created"`
}

type Group struct {
	ID    string `json:"id"` // "grp:<hex>"
	Name  string `json:"name"`
	Kind  string `json:"kind"` // edge, overlay, vpc, local, custom
	CIDR  string `json:"cidr,omitempty"`
	Color string `json:"color,omitempty"`
}

var (
	reKind     = regexp.MustCompile(`^[a-z]{2,12}$`)
	reProto    = regexp.MustCompile(`^[a-z0-9]{2,10}$`)
	reColor    = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
	reNodeID   = regexp.MustCompile(`^(svc:|ip:|grp:)?[0-9a-zA-Z.:_-]{1,64}$`)
	validKinds = map[string]bool{"db": true, "cache": true, "web": true, "ssh": true, "queue": true, "search": true, "docker": true,
		"files": true, "voip": true, "metrics": true, "vpn": true, "mail": true, "dns": true, "app": true, "cloud": true, "gpu": true, "proxy": true}
	groupKinds = map[string]bool{"edge": true, "overlay": true, "vpc": true, "local": true, "custom": true}
)

func (d *Data) canvas() *Canvas {
	if d.Canvas == nil {
		d.Canvas = &Canvas{}
	}
	c := d.Canvas
	if c.Pos == nil {
		c.Pos = map[string]Point{}
	}
	if c.NodeNet == nil {
		c.NodeNet = map[string]string{}
	}
	return c
}

// nodeExists: servidor cadastrado, serviço manual, ou máquina vista na rede (ip:).
func (d *Data) nodeExists(id string) bool {
	if strings.HasPrefix(id, "ip:") {
		return reNodeID.MatchString(id)
	}
	if d.server(id) != nil {
		return true
	}
	for _, s := range d.canvas().Services {
		if s.ID == id {
			return true
		}
	}
	return false
}

// ---------- posições ----------

func (a *App) hCanvasPos(w http.ResponseWriter, r *http.Request) {
	var in map[string]Point
	if !readJSON(w, r, &in, 1<<18) {
		return
	}
	if len(in) > 2000 {
		writeErr(w, 422, "posições demais")
		return
	}
	a.store.Update(func(d *Data) {
		c := d.canvas()
		for id, p := range in {
			if !reNodeID.MatchString(id) {
				continue
			}
			if p.Reset { // volta a ser arrumado automaticamente
				delete(c.Pos, id)
				continue
			}
			if p.X < -1e5 || p.X > 1e5 || p.Y < -1e5 || p.Y > 1e5 {
				continue
			}
			c.Pos[id] = Point{X: float64(int(p.X)), Y: float64(int(p.Y))}
		}
	})
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---------- serviços ----------

func (a *App) hServiceSave(w http.ResponseWriter, r *http.Request) {
	var in Service
	if !readJSON(w, r, &in, 1<<14) {
		return
	}
	in.Name, in.Host, in.Notes = strings.TrimSpace(in.Name), strings.TrimSpace(in.Host), strings.TrimSpace(in.Notes)
	switch {
	case in.Name == "" || len(in.Name) > 60:
		writeErr(w, 422, "Informe o nome do serviço (até 60 letras).")
		return
	case !validKinds[in.Kind]:
		writeErr(w, 422, "Tipo de serviço inválido.")
		return
	case in.Port < 0 || in.Port > 65535:
		writeErr(w, 422, "Porta inválida.")
		return
	case len(in.Host) > 120 || strings.ContainsAny(in.Host, " /\\@"):
		writeErr(w, 422, "Endereço inválido.")
		return
	case len(in.Notes) > 500:
		writeErr(w, 422, "Observação longa demais.")
		return
	}
	found := false
	a.store.UpdateNow(func(d *Data) {
		c := d.canvas()
		if in.ID != "" {
			for _, s := range c.Services {
				if s.ID == in.ID {
					*s, found = in, true
				}
			}
			return
		}
		in.ID, found = "svc:"+randHex(6), true
		c.Services = append(c.Services, &in)
	})
	if !found {
		writeErr(w, 404, "Serviço não encontrado.")
		return
	}
	writeJSON(w, 200, in)
}

func (a *App) hServiceDel(w http.ResponseWriter, r *http.Request) {
	id := "svc:" + r.PathValue("id")
	a.store.UpdateNow(func(d *Data) {
		c := d.canvas()
		kept := c.Services[:0]
		for _, s := range c.Services {
			if s.ID != id {
				kept = append(kept, s)
			}
		}
		c.Services = kept
		c.dropNode(id)
	})
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// dropNode tira as referências a um nó apagado (posição, rede, conexões).
func (c *Canvas) dropNode(id string) {
	delete(c.Pos, id)
	delete(c.NodeNet, id)
	kept := c.Links[:0]
	for _, l := range c.Links {
		if l.From != id && l.To != id {
			kept = append(kept, l)
		}
	}
	c.Links = kept
}

// ---------- conexões manuais ----------

func (a *App) hLinkSave(w http.ResponseWriter, r *http.Request) {
	var in Link
	if !readJSON(w, r, &in, 1<<12) {
		return
	}
	in.Protocol, in.Label = strings.ToLower(strings.TrimSpace(in.Protocol)), strings.TrimSpace(in.Label)
	switch {
	case in.From == in.To:
		writeErr(w, 422, "A conexão precisa ligar dois nós diferentes.")
		return
	case in.Port < 1 || in.Port > 65535:
		writeErr(w, 422, "Informe a porta (1 a 65535).")
		return
	case !reProto.MatchString(in.Protocol):
		writeErr(w, 422, "Protocolo inválido (ex.: tcp, udp, http, https, grpc).")
		return
	case len(in.Label) > 40:
		writeErr(w, 422, "Rótulo longo demais (até 40).")
		return
	}
	ok := true
	a.store.UpdateNow(func(d *Data) {
		if !d.nodeExists(in.From) || !d.nodeExists(in.To) {
			ok = false
			return
		}
		in.ID, in.Created = "lnk:"+randHex(6), time.Now().UTC()
		d.canvas().Links = append(d.canvas().Links, &in)
	})
	if !ok {
		writeErr(w, 422, "Um dos lados da conexão não existe mais.")
		return
	}
	writeJSON(w, 200, in)
}

func (a *App) hLinkDel(w http.ResponseWriter, r *http.Request) {
	id := "lnk:" + r.PathValue("id")
	a.store.UpdateNow(func(d *Data) {
		c := d.canvas()
		kept := c.Links[:0]
		for _, l := range c.Links {
			if l.ID != id {
				kept = append(kept, l)
			}
		}
		c.Links = kept
	})
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---------- redes (grupos) ----------

func (a *App) hGroupSave(w http.ResponseWriter, r *http.Request) {
	var in Group
	if !readJSON(w, r, &in, 1<<12) {
		return
	}
	in.Name, in.CIDR = strings.TrimSpace(in.Name), strings.TrimSpace(in.CIDR)
	switch {
	case in.Name == "" || len(in.Name) > 40:
		writeErr(w, 422, "Informe o nome da rede (até 40 letras).")
		return
	case !groupKinds[in.Kind]:
		writeErr(w, 422, "Tipo de rede inválido.")
		return
	case in.Color != "" && !reColor.MatchString(in.Color):
		writeErr(w, 422, "Cor inválida.")
		return
	case len(in.CIDR) > 43:
		writeErr(w, 422, "Faixa inválida.")
		return
	}
	found := false
	a.store.UpdateNow(func(d *Data) {
		c := d.canvas()
		if in.ID != "" {
			for _, g := range c.Groups {
				if g.ID == in.ID {
					*g, found = in, true
				}
			}
			return
		}
		in.ID, found = "grp:"+randHex(6), true
		c.Groups = append(c.Groups, &in)
	})
	if !found {
		writeErr(w, 404, "Rede não encontrada.")
		return
	}
	writeJSON(w, 200, in)
}

func (a *App) hGroupDel(w http.ResponseWriter, r *http.Request) {
	id := "grp:" + r.PathValue("id")
	a.store.UpdateNow(func(d *Data) {
		c := d.canvas()
		kept := c.Groups[:0]
		for _, g := range c.Groups {
			if g.ID != id {
				kept = append(kept, g)
			}
		}
		c.Groups = kept
		for n, g := range c.NodeNet {
			if g == id {
				delete(c.NodeNet, n)
			}
		}
	})
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// hNodeNet põe um nó numa rede com nome (ou tira, com group vazio).
func (a *App) hNodeNet(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Node  string `json:"node"`
		Group string `json:"group"`
	}
	if !readJSON(w, r, &in, 1<<10) {
		return
	}
	ok := true
	a.store.UpdateNow(func(d *Data) {
		c := d.canvas()
		if !d.nodeExists(in.Node) {
			ok = false
			return
		}
		if in.Group == "" {
			delete(c.NodeNet, in.Node)
			return
		}
		for _, g := range c.Groups {
			if g.ID == in.Group {
				c.NodeNet[in.Node] = in.Group
				return
			}
		}
		ok = false
	})
	if !ok {
		writeErr(w, 422, "Nó ou rede não encontrados.")
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}
