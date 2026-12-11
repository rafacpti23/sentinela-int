package agent

// Kubernetes (agente 0.5.0): só leitura pelo kubectl do servidor. k3s grava o kubeconfig em
// /etc/rancher/k3s/k3s.yaml; senão vale o do root (~/.kube/config) ou KUBECONFIG.

import (
	"encoding/json"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"sentinela/internal/report"
)

const maxPods = 300

// kubectl devolve o comando a usar ("" se não houver).
func kubectl() []string {
	if has("kubectl") {
		if os.Getenv("KUBECONFIG") == "" {
			// o serviço do agente roda sem HOME: procura o kubeconfig do k3s e o do root
			for _, f := range []string{"/etc/rancher/k3s/k3s.yaml", "/root/.kube/config", "/etc/rancher/rke2/rke2.yaml", "/etc/kubernetes/admin.conf"} {
				if _, err := os.Stat(f); err == nil {
					return []string{"kubectl", "--kubeconfig", f}
				}
			}
		}
		return []string{"kubectl"}
	}
	if has("k3s") {
		return []string{"k3s", "kubectl"}
	}
	return nil
}

func kube() report.Kube {
	k := report.Kube{}
	cmd := kubectl()
	if cmd == nil {
		return k
	}
	k.Installed = true
	get := func(what string) (string, error) {
		return run(15*time.Second, cmd[0], append(cmd[1:], "get", what, "-A", "-o", "json", "--request-timeout=10s")...)
	}
	out, err := get("deployments")
	if err != nil {
		k.Error = "kubectl não respondeu (cluster parado ou sem acesso)"
		return k
	}
	k.Deployments = parseKubeDeploys(out)
	if out, err := get("pods"); err == nil {
		k.Pods, k.Truncated = parseKubePods(out)
	}
	if out, err := run(10*time.Second, cmd[0], append(cmd[1:], "get", "namespaces", "-o", "jsonpath={.items[*].metadata.name}", "--request-timeout=8s")...); err == nil {
		k.Namespaces = strings.Fields(out)
	}
	if out, err := run(10*time.Second, cmd[0], append(cmd[1:], "version", "-o", "json", "--request-timeout=8s")...); err == nil {
		var v struct {
			Server struct{ GitVersion string } `json:"serverVersion"`
		}
		if json.Unmarshal([]byte(out), &v) == nil {
			k.Version = v.Server.GitVersion
		}
	}
	return k
}

type kubeMeta struct {
	DeletionTimestamp string `json:"deletionTimestamp"`
	Name              string `json:"name"`
	Namespace         string `json:"namespace"`
	OwnerReferences   []struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	} `json:"ownerReferences"`
}

type kubeContainer struct {
	Name  string `json:"name"`
	Image string `json:"image"`
}

func parseKubeDeploys(out string) []report.KubeDeploy {
	var l struct {
		Items []struct {
			Metadata kubeMeta `json:"metadata"`
			Spec     struct {
				Replicas *int `json:"replicas"`
				Template struct {
					Spec struct {
						Containers []kubeContainer `json:"containers"`
					} `json:"spec"`
				} `json:"template"`
			} `json:"spec"`
			Status struct {
				ReadyReplicas int `json:"readyReplicas"`
			} `json:"status"`
		} `json:"items"`
	}
	res := []report.KubeDeploy{}
	if json.Unmarshal([]byte(out), &l) != nil {
		return res
	}
	for _, it := range l.Items {
		d := report.KubeDeploy{Namespace: it.Metadata.Namespace, Name: it.Metadata.Name, Ready: it.Status.ReadyReplicas, Replicas: 1}
		if it.Spec.Replicas != nil {
			d.Replicas = *it.Spec.Replicas
		}
		if cs := it.Spec.Template.Spec.Containers; len(cs) > 0 {
			d.Image, d.Container = cs[0].Image, cs[0].Name
		}
		res = append(res, d)
	}
	sort.Slice(res, func(i, j int) bool {
		return res[i].Namespace+"/"+res[i].Name < res[j].Namespace+"/"+res[j].Name
	})
	return res
}

func parseKubePods(out string) ([]report.KubePod, int) {
	var l struct {
		Items []struct {
			Metadata kubeMeta `json:"metadata"`
			Spec     struct {
				NodeName   string          `json:"nodeName"`
				Containers []kubeContainer `json:"containers"`
			} `json:"spec"`
			Status struct {
				Phase                 string `json:"phase"`
				Reason                string `json:"reason"` // Evicted, NodeLost…
				InitContainerStatuses []struct {
					State struct {
						Waiting    *struct{ Reason string } `json:"waiting"`
						Terminated *struct {
							Reason   string
							ExitCode int
						} `json:"terminated"`
					} `json:"state"`
				} `json:"initContainerStatuses"`
				ContainerStatuses []struct {
					Ready        bool `json:"ready"`
					RestartCount int  `json:"restartCount"`
					State        struct {
						Waiting    *struct{ Reason string } `json:"waiting"`
						Terminated *struct{ Reason string } `json:"terminated"`
					} `json:"state"`
				} `json:"containerStatuses"`
			} `json:"status"`
		} `json:"items"`
	}
	res := []report.KubePod{}
	if json.Unmarshal([]byte(out), &l) != nil {
		return res, 0
	}
	for _, it := range l.Items {
		p := report.KubePod{Namespace: it.Metadata.Namespace, Name: it.Metadata.Name, Node: it.Spec.NodeName, Status: it.Status.Phase}
		if len(it.Spec.Containers) > 0 {
			p.Image = it.Spec.Containers[0].Image
		}
		// dono: ReplicaSet "<deploy>-<hash>" vira o deployment
		for _, o := range it.Metadata.OwnerReferences {
			if o.Kind == "ReplicaSet" {
				if i := strings.LastIndex(o.Name, "-"); i > 0 {
					p.Deploy = o.Name[:i]
				}
			}
		}
		ready := 0
		for _, c := range it.Status.ContainerStatuses {
			if c.Ready {
				ready++
			}
			p.Restarts += c.RestartCount
			if c.State.Waiting != nil && c.State.Waiting.Reason != "" {
				p.Status = c.State.Waiting.Reason
			} else if c.State.Terminated != nil && c.State.Terminated.Reason != "" && c.State.Terminated.Reason != "Completed" && p.Status == "Running" {
				p.Status = c.State.Terminated.Reason
			}
		}
		for _, c := range it.Status.InitContainerStatuses {
			if c.State.Waiting != nil && c.State.Waiting.Reason != "" && c.State.Waiting.Reason != "PodInitializing" {
				p.Status = "Init:" + c.State.Waiting.Reason
			} else if c.State.Terminated != nil && c.State.Terminated.ExitCode != 0 {
				p.Status = "Init:" + c.State.Terminated.Reason
			}
		}
		if it.Status.Reason != "" {
			p.Status = it.Status.Reason
		}
		if it.Metadata.DeletionTimestamp != "" {
			p.Status = "Terminating"
		}
		p.Ready = strconv.Itoa(ready) + "/" + strconv.Itoa(len(it.Spec.Containers))
		res = append(res, p)
	}
	// no corte ficam primeiro os pods de aplicação (fora de kube-*); a lista volta à ordem por nome
	sys := func(p report.KubePod) bool { return strings.HasPrefix(p.Namespace, "kube-") }
	sort.Slice(res, func(i, j int) bool {
		if sys(res[i]) != sys(res[j]) {
			return !sys(res[i])
		}
		return res[i].Namespace+"/"+res[i].Name < res[j].Namespace+"/"+res[j].Name
	})
	if len(res) > maxPods {
		return res[:maxPods], len(res) - maxPods
	}
	return res, 0
}
