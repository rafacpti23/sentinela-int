package server

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"sentinela/internal/report"
)

// Container no mesmo IP do servidor (outra porta SSH, sem agente) não herda as conexões do
// servidor: a entrada vista pelo worker vem do servidor principal, que já a informou como saída.
func TestNetMapSharedHostIP(t *testing.T) {
	for _, order := range [][]string{{"integ", "cont"}, {"cont", "integ"}} {
		st, _ := OpenStore(t.TempDir())
		a := &App{store: st}
		srv := map[string]*Server{
			"integ": {ID: "integ", Name: "painel", Host: "203.0.113.10", Report: &report.Report{Net: report.Net{
				Addrs: []report.NetAddr{{CIDR: "203.0.113.10/24"}},
				Conns: []report.NetConn{{Peer: "198.51.100.23", PeerPort: 443, Out: true, Count: 3}}}}},
			"cont": {ID: "cont", Name: "container", Host: "203.0.113.10", Port: 2299},
			"ora": {ID: "ora", Name: "worker", Host: "198.51.100.23", Report: &report.Report{Net: report.Net{
				Conns: []report.NetConn{{Peer: "203.0.113.10", Local: 443, Count: 3}}}}},
		}
		st.Update(func(d *Data) { d.Servers = []*Server{srv[order[0]], srv[order[1]], srv["ora"]} })
		w := httptest.NewRecorder()
		a.hNetMap(w, httptest.NewRequest("GET", "/", nil))
		var out struct{ Edges []mapEdge }
		json.Unmarshal(w.Body.Bytes(), &out)
		if len(out.Edges) != 1 || out.Edges[0].From != "integ" || out.Edges[0].To != "ora" {
			t.Fatalf("ordem %v: ligações %+v", order, out.Edges)
		}
	}
}
