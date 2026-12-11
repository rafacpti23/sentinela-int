package server

// Mapa da rede: junta o que cada agente vê (interfaces, vizinhos ARP e conexões
// estabelecidas) num grafo de servidores, redes privadas e ligações.

import (
	"net/http"
	"net/netip"
	"sort"
	"strconv"
)

// Serviços conhecidos por porta; o ícone é escolhido na interface pelo "kind".
var knownPorts = map[int][2]string{
	22: {"SSH", "ssh"}, 25: {"SMTP", "mail"}, 53: {"DNS", "dns"}, 80: {"HTTP", "web"}, 443: {"HTTPS", "web"},
	3000: {"App (3000)", "app"}, 5000: {"App (5000)", "app"}, 8000: {"App (8000)", "app"}, 8080: {"HTTP alt", "web"}, 8443: {"HTTPS alt", "web"},
	3306: {"MySQL", "db"}, 5432: {"PostgreSQL", "db"}, 1433: {"SQL Server", "db"}, 1521: {"Oracle", "db"},
	27017: {"MongoDB", "db"}, 5984: {"CouchDB", "db"}, 9042: {"Cassandra", "db"}, 8086: {"InfluxDB", "db"},
	6379: {"Redis", "cache"}, 11211: {"Memcached", "cache"},
	5672: {"RabbitMQ", "queue"}, 9092: {"Kafka", "queue"}, 4222: {"NATS", "queue"}, 1883: {"MQTT", "queue"},
	9200: {"Elasticsearch", "search"}, 7700: {"Meilisearch", "search"},
	2375: {"Docker API", "docker"}, 2376: {"Docker API", "docker"}, 2377: {"Docker Swarm", "docker"}, 7946: {"Docker Swarm", "docker"},
	6443: {"Kubernetes", "docker"}, 2049: {"NFS", "files"}, 445: {"SMB", "files"}, 9000: {"MinIO/S3", "files"},
	5060: {"SIP", "voip"}, 5061: {"SIP TLS", "voip"},
	9090: {"Prometheus", "metrics"}, 9100: {"Node exporter", "metrics"}, 3100: {"Loki", "metrics"},
	51820: {"WireGuard", "vpn"}, 1194: {"OpenVPN", "vpn"},
}

func serviceOf(port int, process string) (name, kind string) {
	if k, ok := knownPorts[port]; ok {
		return k[0], k[1]
	}
	if process != "" {
		return process + " (" + strconv.Itoa(port) + ")", "app"
	}
	return "porta " + strconv.Itoa(port), "app"
}

type mapNode struct {
	ID       string   `json:"id"` // id do servidor, ou "ip:<endereço>" para máquina não cadastrada
	Name     string   `json:"name"`
	Known    bool     `json:"known"`
	Status   string   `json:"status,omitempty"`
	IPs      []string `json:"ips"`
	Networks []string `json:"networks"`
}

type mapEdge struct {
	From     string `json:"from"` // quem abre a conexão
	To       string `json:"to"`
	Port     int    `json:"port"`
	Service  string `json:"service"`
	Kind     string `json:"kind"`
	Process  string `json:"process,omitempty"`
	Count    int    `json:"count"`
	External bool   `json:"external"` // pela internet (IP público), entre provedores diferentes
}

// hNetMap monta o grafo que a tela principal desenha:
//   - um nó por servidor cadastrado, com os IPs e as redes privadas que o agente informou;
//   - um nó "ip:<endereço>" para cada máquina vista na rede privada que não está cadastrada
//     (os roteadores informados pelo agente ficam de fora);
//   - uma ligação por conexão de saída observada (seta do cliente para o serviço). Conexões
//     de entrada só completam o lado que não tem agente, para não contar duas vezes;
//   - o "canvas" salvo (posições, serviços, conexões manuais e redes com nome).
func (a *App) hNetMap(w http.ResponseWriter, r *http.Request) {
	var nodes []*mapNode
	byIP := map[string]*mapNode{}
	type conns struct {
		node *mapNode
		srv  *Server
	}
	var all []conns
	a.store.View(func(d *Data) {
		for _, s := range d.Servers {
			n := &mapNode{ID: s.ID, Name: s.Name, Known: true, Status: agentStatus(s), IPs: []string{}, Networks: []string{}}
			// Mesmo IP em dois cadastros (ex.: container com SSH em outra porta no mesmo host):
			// o IP fica com o primeiro, e o endereço informado pelo agente sempre vence.
			if ip, err := netip.ParseAddr(s.Host); err == nil && byIP[ip.Unmap().String()] == nil {
				byIP[ip.Unmap().String()] = n
			}
			if s.Report != nil {
				for _, ad := range s.Report.Net.Addrs {
					pf, err := netip.ParsePrefix(ad.CIDR)
					if err != nil {
						continue
					}
					n.IPs = append(n.IPs, pf.Addr().String())
					byIP[pf.Addr().String()] = n
					if pf.Addr().IsPrivate() {
						n.Networks = append(n.Networks, pf.Masked().String())
					}
				}
			}
			n.Networks = uniq(n.Networks)
			nodes = append(nodes, n)
			srv := *s
			all = append(all, conns{n, &srv})
		}
	})

	// Vizinhos: máquinas vistas na rede privada que não são servidores cadastrados.
	ghost := func(ip string, nets []string) *mapNode {
		if n := byIP[ip]; n != nil {
			return n
		}
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			return nil
		}
		var net []string
		for _, c := range nets {
			if pf, err := netip.ParsePrefix(c); err == nil && pf.Contains(addr) {
				net = append(net, c)
			}
		}
		n := &mapNode{ID: "ip:" + ip, Name: ip, IPs: []string{ip}, Networks: net}
		byIP[ip] = n
		nodes = append(nodes, n)
		return n
	}
	// Roteadores e serviços da nuvem (o "via" das rotas de cada servidor) não são servidores.
	gw := map[string]bool{}
	for _, c := range all {
		if c.srv.Report != nil {
			for _, g := range c.srv.Report.Net.Gateways {
				gw[g] = true
			}
		}
	}
	for _, c := range all {
		if c.srv.Report == nil {
			continue
		}
		// Agente antigo (sem rotas): cai na regra antiga, .1 e .254 tratados como roteador.
		oldAgent := c.srv.Report.Net.Gateways == nil
		for _, ip := range c.srv.Report.Net.Neighbors {
			addr, err := netip.ParseAddr(ip)
			if err != nil || gw[ip] || (oldAgent && isGatewayLike(addr)) {
				continue
			}
			ghost(ip, c.node.Networks)
		}
	}

	// Ligações: cada conexão de saída vira uma seta; as de entrada só completam
	// o lado que não tem agente (o outro servidor não informou nada).
	type ek struct {
		from, to string
		port     int
	}
	edges := map[ek]*mapEdge{}
	add := func(from, to *mapNode, port int, proc string, count int, ext bool) {
		if from == nil || to == nil || from == to {
			return
		}
		k := ek{from.ID, to.ID, port}
		e := edges[k]
		if e == nil {
			svc, kind := serviceOf(port, proc)
			e = &mapEdge{From: from.ID, To: to.ID, Port: port, Service: svc, Kind: kind, External: ext}
			edges[k] = e
		}
		if proc != "" && e.Process == "" {
			e.Process = proc
		}
		if count > e.Count {
			e.Count = count
		}
	}
	reported := map[string]bool{}
	for _, c := range all {
		if c.srv.Report != nil {
			reported[c.node.ID] = true
		}
	}
	for _, c := range all {
		if c.srv.Report == nil {
			continue
		}
		for _, cn := range c.srv.Report.Net.Conns {
			addr, err := netip.ParseAddr(cn.Peer)
			if err != nil {
				continue
			}
			ext := !addr.IsPrivate()
			var peer *mapNode
			if ext {
				peer = byIP[addr.String()] // externa: só liga a servidores cadastrados
			} else {
				peer = ghost(cn.Peer, c.node.Networks)
			}
			if cn.Out {
				add(c.node, peer, cn.PeerPort, cn.Process, cn.Count, ext)
			} else if peer != nil && !reported[peer.ID] {
				add(peer, c.node, cn.Local, "", cn.Count, ext)
			}
		}
	}

	out := struct {
		Nodes    []*mapNode `json:"nodes"`
		Edges    []*mapEdge `json:"edges"`
		Networks []string   `json:"networks"`
		Canvas   Canvas     `json:"canvas"`
	}{Nodes: nodes, Edges: []*mapEdge{}, Networks: []string{}}
	a.store.View(func(d *Data) {
		c := d.canvas()
		out.Canvas = Canvas{Pos: c.Pos, NodeNet: c.NodeNet, Services: c.Services, Links: c.Links, Groups: c.Groups}
	})
	if out.Canvas.Services == nil {
		out.Canvas.Services = []*Service{}
	}
	if out.Canvas.Links == nil {
		out.Canvas.Links = []*Link{}
	}
	if out.Canvas.Groups == nil {
		out.Canvas.Groups = []*Group{}
	}
	var nets []string
	for _, n := range nodes {
		n.Networks = uniq(n.Networks)
		nets = append(nets, n.Networks...)
	}
	out.Networks = uniq(nets)
	for _, e := range edges {
		out.Edges = append(out.Edges, e)
	}
	sort.Slice(out.Edges, func(i, j int) bool {
		if out.Edges[i].From != out.Edges[j].From {
			return out.Edges[i].From < out.Edges[j].From
		}
		return out.Edges[i].Port < out.Edges[j].Port
	})
	if out.Nodes == nil {
		out.Nodes = []*mapNode{}
	}
	writeJSON(w, 200, out)
}

// isGatewayLike: .1 e .254 de uma rede costumam ser o roteador do provedor, não um servidor.
func isGatewayLike(ip netip.Addr) bool {
	b := ip.As4()
	return ip.Is4() && (b[3] == 1 || b[3] == 254)
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
