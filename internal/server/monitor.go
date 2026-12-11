package server

import (
	"net"
	"strconv"
	"time"
)

// monitorLoop detecta servidores que caíram ou voltaram e dispara alertas.
func (a *App) monitorLoop() {
	tick := 0
	for range time.Tick(30 * time.Second) {
		tick++
		a.checkAgents()
		if tick%4 == 0 { // a cada 2 min, testa a porta SSH de quem não tem agente
			a.checkPorts()
		}
	}
}

func (a *App) transition(d *Data, s *Server, state, why string) (alert string) {
	if s.State == state {
		return ""
	}
	prev := s.State
	s.State = state
	if prev == "" && state == "online" {
		return "" // primeiro contato não é alerta
	}
	if state == "offline" {
		alert = "🔴 " + s.Name + " está FORA DO AR (" + why + ")"
	} else {
		alert = "🟢 " + s.Name + " voltou a responder"
	}
	d.addEvent(Event{ServerID: s.ID, Kind: "alert", Detail: alert})
	return alert
}

func (a *App) checkAgents() {
	var alerts []string
	a.store.Update(func(d *Data) {
		for _, s := range d.Servers {
			if st := agentStatus(s); st == "online" || st == "offline" {
				if m := a.transition(d, s, st, "agente sem enviar dados há mais de 3 min"); m != "" {
					alerts = append(alerts, m)
				}
			}
		}
	})
	for _, m := range alerts {
		a.notify("down", m)
	}
}

func (a *App) checkPorts() {
	targets := map[string]string{}
	a.store.View(func(d *Data) {
		for _, s := range d.Servers {
			if s.AgentTokenHash == "" {
				targets[s.ID] = net.JoinHostPort(s.Host, strconv.Itoa(s.Port))
			}
		}
	})
	states := map[string]string{}
	for id, addr := range targets {
		states[id] = "offline"
		if c, err := net.DialTimeout("tcp", addr, 8*time.Second); err == nil {
			c.Close()
			states[id] = "online"
		}
	}
	var alerts []string
	a.store.Update(func(d *Data) {
		for id, st := range states {
			if s := d.server(id); s != nil && s.AgentTokenHash == "" {
				if m := a.transition(d, s, st, "porta SSH não responde"); m != "" {
					alerts = append(alerts, m)
				}
			}
		}
	})
	for _, m := range alerts {
		a.notify("down", m)
	}
}
