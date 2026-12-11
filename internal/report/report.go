// Package report define o formato que o agente envia ao painel.
package report

import "time"

type Report struct {
	AgentVersion string     `json:"agent_version"`
	CollectedAt  time.Time  `json:"collected_at"`
	Host         Host       `json:"host"`
	Load         [3]float64 `json:"load"`
	CPUPct       float64    `json:"cpu_pct"`
	MemTotalMB   int64      `json:"mem_total_mb"`
	MemUsedMB    int64      `json:"mem_used_mb"`
	DiskTotalGB  float64    `json:"disk_total_gb"`
	DiskUsedGB   float64    `json:"disk_used_gb"`
	Fail2ban     Fail2ban   `json:"fail2ban"`
	Firewall     Firewall   `json:"firewall"`
	Ports        []Port     `json:"ports"`
	Services     []string   `json:"services"`
	Docker       Docker     `json:"docker"`
	Kube         Kube       `json:"kube,omitzero"` // agente 0.5.0+
	SSHD         SSHD       `json:"sshd"`
	Updates      Updates    `json:"updates"`
	Logins       []Login    `json:"logins,omitempty"`
	Sessions     []Session  `json:"sessions"`
	Errors       []string   `json:"errors,omitempty"`
	Failed       []Failed   `json:"failed"`
	Net          Net        `json:"net"`
}

type Host struct {
	Hostname  string `json:"hostname"`
	OS        string `json:"os"`
	Kernel    string `json:"kernel"`
	Arch      string `json:"arch"`
	UptimeSec int64  `json:"uptime_sec"`
	CPUs      int    `json:"cpus"`
}

type Fail2ban struct {
	Installed bool   `json:"installed"`
	Active    bool   `json:"active"`
	Jails     []Jail `json:"jails"`
}

type Jail struct {
	Name   string   `json:"name"`
	Banned int      `json:"banned"`
	IPs    []string `json:"ips,omitempty"` // IPs banidos agora
}

// Net: o que o servidor enxerga da rede, para o mapa.
type Net struct {
	Addrs     []NetAddr `json:"addrs"`     // IPv4 das interfaces físicas (sem Docker/loopback)
	Neighbors []string  `json:"neighbors"` // IPs vistos na tabela ARP nas redes privadas
	Conns     []NetConn `json:"conns"`     // conexões TCP estabelecidas com IPs privados
	Gateways  []string  `json:"gateways"`  // próximos saltos das rotas (roteador, metadados da nuvem)
}

type NetAddr struct {
	Iface string `json:"iface"`
	CIDR  string `json:"cidr"` // ex.: 10.20.30.24/24
}

// NetConn: Local é a porta neste servidor; Peer:PeerPort o outro lado.
// Out=true quando este servidor iniciou a conexão (cliente).
type NetConn struct {
	Peer     string `json:"peer"`
	PeerPort int    `json:"peer_port"`
	Local    int    `json:"local"`
	Out      bool   `json:"out"`
	Process  string `json:"process,omitempty"`
	Count    int    `json:"count"`
}

// Failed: tentativas de login SSH recusadas, agrupadas por IP (janela das últimas 24 h).
type Failed struct {
	IP    string    `json:"ip"`
	Users []string  `json:"users"` // até 5 usuários tentados
	Count int       `json:"count"`
	Last  time.Time `json:"last"`
}

type Firewall struct {
	Kind    string   `json:"kind"` // ufw, firewalld, nftables, iptables, nenhum
	Active  bool     `json:"active"`
	Default string   `json:"default"` // política de entrada
	Rules   []string `json:"rules"`
}

type Port struct {
	Proto   string `json:"proto"`
	Addr    string `json:"addr"`
	Port    int    `json:"port"`
	Process string `json:"process"`
	Public  bool   `json:"public"` // escuta fora do loopback
}

type Docker struct {
	Installed       bool        `json:"installed"`
	Running         bool        `json:"running"`
	Containers      []Container `json:"containers"`
	Truncated       int         `json:"truncated,omitempty"` // containers cortados pelo limite
	Images          []Image     `json:"images,omitempty"`
	ImagesTruncated int         `json:"images_truncated,omitempty"`
	Swarm           SwarmInfo   `json:"swarm,omitzero"`
}

// Container: campos novos (agente 0.4.0+) ficam vazios com agente antigo.
type Container struct {
	ID         string   `json:"id,omitempty"` // 12 caracteres
	Name       string   `json:"name"`
	Image      string   `json:"image"`
	State      string   `json:"state"`
	Status     string   `json:"status"`
	Ports      string   `json:"ports"`
	Project    string   `json:"project,omitempty"` // com.docker.compose.project
	Stack      string   `json:"stack,omitempty"`   // com.docker.stack.namespace
	Service    string   `json:"service,omitempty"` // serviço do Swarm ou do compose
	Created    string   `json:"created,omitempty"`
	Health     string   `json:"health,omitempty"`  // healthy, unhealthy, starting ou vazio
	Restart    string   `json:"restart,omitempty"` // política de reinício
	Networks   []string `json:"networks,omitempty"`
	Mounts     []string `json:"mounts,omitempty"` // só o destino dentro do container
	CPUPct     float64  `json:"cpu_pct,omitempty"`
	MemMB      float64  `json:"mem_mb,omitempty"`
	MemLimitMB float64  `json:"mem_limit_mb,omitempty"`
}

type Image struct {
	ID      string  `json:"id"` // 12 caracteres
	Repo    string  `json:"repo"`
	Tag     string  `json:"tag"`
	SizeMB  float64 `json:"size_mb"`
	Created string  `json:"created"`
	InUse   bool    `json:"in_use"`
}

type SwarmInfo struct {
	Role     string         `json:"role,omitempty"` // manager, worker ou vazio (fora do Swarm)
	Services []SwarmService `json:"services,omitempty"`
	Stacks   []string       `json:"stacks,omitempty"`
}

type SwarmService struct {
	Name     string `json:"name"`
	Mode     string `json:"mode"`
	Replicas string `json:"replicas"` // ex.: 2/2
	Image    string `json:"image"`
	Ports    string `json:"ports"`
}

type SSHD struct {
	Port            string `json:"port"`
	PermitRootLogin string `json:"permit_root_login"`
	PasswordAuth    string `json:"password_auth"`
}

type Updates struct {
	Manager        string `json:"manager"`
	Pending        int    `json:"pending"`
	Security       int    `json:"security"`
	RebootRequired bool   `json:"reboot_required"`
}

type Login struct {
	Time   time.Time `json:"time"`
	User   string    `json:"user"`
	IP     string    `json:"ip"`
	Method string    `json:"method"`
}

type Session struct {
	User  string `json:"user"`
	TTY   string `json:"tty"`
	Since string `json:"since"`
	From  string `json:"from"`
}

// Kube: Kubernetes visto pelo kubectl do servidor (k3s ou kubeconfig do root). Só leitura.
type Kube struct {
	Installed   bool         `json:"installed"`
	Error       string       `json:"error,omitempty"` // kubectl existe mas não respondeu
	Version     string       `json:"version,omitempty"`
	Namespaces  []string     `json:"namespaces,omitempty"`
	Deployments []KubeDeploy `json:"deployments,omitempty"`
	Pods        []KubePod    `json:"pods,omitempty"`
	Truncated   int          `json:"truncated,omitempty"` // pods cortados pelo limite
}

type KubeDeploy struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Replicas  int    `json:"replicas"`
	Ready     int    `json:"ready"`
	Image     string `json:"image"`
	Container string `json:"container"` // primeiro container (o que o painel edita)
}

type KubePod struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Deploy    string `json:"deploy,omitempty"`
	Status    string `json:"status"` // Running, Pending, ImagePullBackOff, CrashLoopBackOff…
	Ready     string `json:"ready"`  // ex.: 1/1
	Restarts  int    `json:"restarts"`
	Node      string `json:"node,omitempty"`
	Image     string `json:"image,omitempty"`
}
