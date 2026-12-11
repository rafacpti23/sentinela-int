package agent

import (
	"os"
	"testing"
)

// Saídas reais do kubectl (k3s v1.31 na VM de teste).
func TestParseKube(t *testing.T) {
	b, _ := os.ReadFile("testdata/k8s-deploy.json")
	ds := parseKubeDeploys(string(b))
	var web, broken *struct{ r, ok int }
	for _, d := range ds {
		if d.Namespace == "loja" && d.Name == "web" {
			web = &struct{ r, ok int }{d.Replicas, d.Ready}
			if d.Image != "nginx:alpine" || d.Container != "nginx" {
				t.Errorf("web: %+v", d)
			}
		}
		if d.Name == "quebrado" {
			broken = &struct{ r, ok int }{d.Replicas, d.Ready}
		}
	}
	if web == nil || web.r != 2 || web.ok != 2 || broken == nil || broken.ok != 0 {
		t.Fatalf("deployments: %+v", ds)
	}
	b, _ = os.ReadFile("testdata/k8s-pods.json")
	ps, cut := parseKubePods(string(b))
	n := 0
	for _, p := range ps {
		if p.Deploy == "web" && p.Status == "Running" && p.Ready == "1/1" {
			n++
		}
		if p.Deploy == "quebrado" && p.Status != "ImagePullBackOff" && p.Status != "ErrImagePull" {
			t.Errorf("quebrado: %+v", p)
		}
	}
	if n != 2 || cut != 0 {
		t.Errorf("pods: %+v", ps)
	}
	if len(parseKubeDeploys("lixo")) != 0 || parseKubeDeploys("lixo") == nil {
		t.Error("lixo")
	}
}

func TestParseKubePodStatus(t *testing.T) {
	js := `{"items":[
{"metadata":{"name":"a","namespace":"x","deletionTimestamp":"2026-01-01T00:00:00Z"},"spec":{"containers":[{}]},"status":{"phase":"Running","containerStatuses":[{"ready":true}]}},
{"metadata":{"name":"b","namespace":"x"},"spec":{"containers":[{}]},"status":{"phase":"Failed","reason":"Evicted"}},
{"metadata":{"name":"c","namespace":"x"},"spec":{"containers":[{}]},"status":{"phase":"Pending","initContainerStatuses":[{"state":{"waiting":{"reason":"CrashLoopBackOff"}}}],"containerStatuses":[{"state":{"waiting":{"reason":"PodInitializing"}}}]}},
{"metadata":{"name":"d","namespace":"kube-system"},"spec":{"containers":[{}]},"status":{"phase":"Running"}}]}`
	ps, _ := parseKubePods(js)
	want := map[string]string{"a": "Terminating", "b": "Evicted", "c": "Init:CrashLoopBackOff", "d": "Running"}
	for _, p := range ps {
		if want[p.Name] != p.Status {
			t.Errorf("%s: %s, esperava %s", p.Name, p.Status, want[p.Name])
		}
	}
	if ps[0].Namespace != "x" { // aplicação antes de kube-*
		t.Errorf("ordem: %+v", ps)
	}
}
