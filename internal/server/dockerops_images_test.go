package server

import (
	"strings"
	"testing"
)

func TestImageRefAndIDs(t *testing.T) {
	for ref, ok := range map[string]bool{
		"nginx": true, "nginx:1.27": true, "ghcr.io/org/app:2.1": true, "10.0.0.5:5000/x/y:latest": true,
		"nginx@sha256:" + strings.Repeat("a", 64): true, "app:V1.2": true, "node:20-Alpine": true,
		"": false, "Nginx": false, "Org/app:v1": false, "nginx latest": false, "nginx;rm": false, "a'b": false, "-x": false,
		"nginx@sha256:abc": false, "$(id)": false, "a\nb": false,
	} {
		if reImageRef.MatchString(ref) != ok {
			t.Errorf("ref %q: esperado %v", ref, ok)
		}
	}
	if ids, ok := validImageIDs([]string{"0123456789ab", "0123456789ab", strings.Repeat("f", 64)}); !ok || len(ids) != 2 {
		t.Errorf("ids válidos: %v %v", ids, ok)
	}
	for _, bad := range [][]string{nil, {"0123456789a"}, {"0123456789AB"}, {"sha256:0123456789ab"}, {"0123456789ab;x"}, make([]string, 41)} {
		if _, ok := validImageIDs(bad); ok {
			t.Errorf("ids inválidos aceitos: %q", bad)
		}
	}
}

func TestPrunePreviewAndResult(t *testing.T) {
	s := &Server{}
	out := "[sudo] x\n" +
		"I\tsha256:aaaaaaaaaaaa1111\t1048576\tnginx:1.27\n" +
		"I\tsha256:bbbbbbbbbbbb2222\t2097152\t\n" +
		"I\tsha256:cccccccccccc3333\t1048576\tghcr.io/x/sentinela:2\n" +
		"I\tsha256:dddddddddddd4444\t1048576\tredis:7\n" +
		"I\tsha256:eeeeeeeeeeee5555\t1048576\t\ttraefik@sha256:" + strings.Repeat("a", 64) + "\n" +
		"I\tsha256:ffffffffffff6666\t1048576\t\tghcr.io/x/app@sha256:" + strings.Repeat("b", 64) + "\n" +
		"U\tsha256:dddddddddddd4444\nSENTINELA_OK\n"
	imgs, total := parsePrunePreview(s, out)
	if len(imgs) != 3 || imgs[0].ID != "aaaaaaaaaaaa" || !imgs[1].Dangling || imgs[2].Tags != "ghcr.io/x/app" || imgs[2].Dangling || total != 4 {
		t.Fatalf("preview = %+v %v", imgs, total)
	}
	rm, fail := parsePrune("R\taaaaaaaaaaaa\nF\tbbbbbbbbbbbb\tError: image is being used  \nSENTINELA_OK\n")
	if len(rm) != 1 || len(fail) != 1 || fail[0].Error != "Error: image is being used" {
		t.Fatalf("prune = %v %+v", rm, fail)
	}
	ps := pruneScript([]string{"aaaaaaaaaaaa"})
	if !strings.HasSuffix(ps, "echo SENTINELA_OK\n") || !strings.Contains(ps, `refs="$refs $r"`) || !strings.Contains(ps, "docker image rm ${refs:-$i} 2>&1") {
		t.Errorf("script de limpeza:\n%s", ps)
	}
	if !strings.Contains(imagesPreviewScript, "docker inspect --format 'U\t{{.Image}}' 2>/dev/null || true\n") {
		t.Error("prévia: inspect dos containers ainda derruba o script")
	}
}

func TestPulledImage(t *testing.T) {
	for ref, want := range map[string]string{"nginx": "nginx latest", "10.0.0.5:5000/x/y:V1": "10.0.0.5:5000/x/y V1", "10.0.0.5:5000/x/y": "10.0.0.5:5000/x/y latest",
		"traefik@sha256:" + strings.Repeat("a", 64): "traefik <none>"} {
		im := pulledImage(ref, "lixo\nP\tsha256:0123456789abcdef\t2097152\t2026-10-01T00:00:00Z\nSENTINELA_OK\n")
		if im == nil || im.Repo+" "+im.Tag != want || im.ID != "0123456789ab" || im.SizeMB != 2 {
			t.Errorf("%s: %+v", ref, im)
		}
	}
	if pulledImage("nginx", "SENTINELA_OK\n") != nil {
		t.Error("sem linha P devolveu imagem")
	}
}

// Formato real do Docker 29 com "range": vírgula no fim das tags e dos digests.
func TestPrunePreviewRangeFormat(t *testing.T) {
	s := &Server{}
	out := "I\tsha256:aaaaaaaaaaaa1111\t1048576\thello-world:latest,\thello-world@sha256:" + strings.Repeat("b", 64) + ",\n" +
		"I\tsha256:cccccccccccc3333\t1048576\t\ttraefik@sha256:" + strings.Repeat("a", 64) + ",\n" +
		"I\tsha256:dddddddddddd4444\t1048576\tnginx:1.27-alpine,meu/app:1,\t\n" +
		"U\tsha256:dddddddddddd4444\n"
	got, _ := parsePrunePreview(s, out)
	if len(got) != 1 || got[0].Tags != "hello-world:latest" {
		t.Fatalf("esperava só hello-world:latest sem vírgula, veio %+v", got)
	}
}
