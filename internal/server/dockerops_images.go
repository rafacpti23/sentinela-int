package server

// Ações em imagens (etapa 2): baixar uma tag e limpar imagens sem uso.
// Comando fixo; ref e ids passam por regex antes de entrar no script.

import (
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"sentinela/internal/report"
)

var (
	// repositório em minúsculas; a tag (depois do último ":") aceita maiúsculas, como no Docker
	reImageRef = regexp.MustCompile(`^[a-z0-9][a-z0-9._/:-]{0,254}?(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(@sha256:[a-f0-9]{64})?$`)
	reImageID  = regexp.MustCompile(`^[a-f0-9]{12,64}$`)
)

const maxPruneIDs = 40 // lote que cabe nos 90 s do runAsRoot; a interface manda em lotes

// Docker 29: RepoTags/RepoDigests chegam ao template como []interface{} e "join" falha;
// por isso "range" (funciona em qualquer versão), com a vírgula final tirada no parse.
// Todas as imagens (id, bytes, tags, digests) e o id da imagem de cada container (pega também o Swarm,
// que usa digest). Num manager, também as imagens dos serviços (atual e anterior, do rollback):
// serviço com 0 réplicas ou rollback ainda dependem delas.
const imagesPreviewScript = "docker image ls -q --no-trunc | sort -u | xargs -r docker image inspect --format 'I\t{{.Id}}\t{{.Size}}\t{{range .RepoTags}}{{.}},{{end}}\t{{range .RepoDigests}}{{.}},{{end}}' || exit 1\n" +
	"docker ps -aq --no-trunc | xargs -r docker inspect --format 'U\t{{.Image}}' 2>/dev/null || true\n" +
	"if [ \"$(docker info --format '{{.Swarm.ControlAvailable}}' 2>/dev/null)\" = true ]; then\n" +
	"  docker service ls -q | xargs -r docker service inspect --format '{{.Spec.TaskTemplate.ContainerSpec.Image}}{{if .PreviousSpec}}\n{{.PreviousSpec.TaskTemplate.ContainerSpec.Image}}{{end}}' | sort -u |\n" +
	"    while read -r ref; do [ -n \"$ref\" ] && docker image inspect --format 'U\t{{.Id}}' \"$ref\" 2>/dev/null; done\n" +
	"fi\n" +
	"echo SENTINELA_OK\n"

type pruneImage struct {
	ID       string  `json:"id"` // 12 caracteres
	Tags     string  `json:"tags"`
	SizeMB   float64 `json:"size_mb"`
	Dangling bool    `json:"dangling"`
}

// parsePrunePreview: imagens que nenhum container usa e que não são protegidas.
func parsePrunePreview(s *Server, out string) ([]pruneImage, float64) {
	used := map[string]bool{}
	var imgs []pruneImage
	for _, l := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimRight(l, "\r"), "\t")
		id := ""
		if len(f) > 1 {
			id = strings.TrimPrefix(f[1], "sha256:")
		}
		if len(id) < 12 {
			continue
		}
		id = id[:12]
		switch {
		case f[0] == "U":
			used[id] = true
		case f[0] == "I" && len(f) >= 4:
			n, _ := strconv.ParseFloat(f[2], 64)
			tags := strings.TrimSuffix(f[3], ",") // "range" deixa vírgula no fim
			if len(f) >= 5 {
				f[4] = strings.TrimSuffix(f[4], ",")
			}
			if tags == "" && len(f) >= 5 && f[4] != "" { // baixada pelo digest (Swarm): mostra e protege pelo repositório
				var repos []string
				for _, d := range strings.Split(f[4], ",") {
					repos = append(repos, d[:max(strings.Index(d, "@"), 0)])
				}
				tags = strings.Join(repos, ",")
			}
			imgs = append(imgs, pruneImage{ID: id, Tags: tags, SizeMB: n / (1 << 20), Dangling: tags == ""})
		}
	}
	res, total := []pruneImage{}, 0.0
next:
	for _, im := range imgs {
		if used[im.ID] {
			continue
		}
		for _, t := range strings.Split(im.Tags, ",") {
			if t != "" && protectedReason(s, "", t) != "" {
				continue next
			}
		}
		res = append(res, im)
		total += im.SizeMB
	}
	return res, total
}

// validImageIDs: 1 a 40 ids hexadecimais (12 a 64 caracteres), sem repetidos.
func validImageIDs(ids []string) ([]string, bool) {
	if len(ids) == 0 || len(ids) > maxPruneIDs {
		return nil, false
	}
	seen, out := map[string]bool{}, []string{}
	for _, id := range ids {
		if !reImageID.MatchString(id) {
			return nil, false
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out, true
}

// pruneScript apaga uma imagem por vez (sem -f): imagem em uso falha sozinha e as outras seguem.
// As imagens traefik/sentinela são conferidas de novo no servidor e recusadas. Apaga pelas
// referências (tags e digests; o id só sem refs): pelo id, imagem com tags de repositórios diferentes falha.
func pruneScript(ids []string) string {
	return "for i in " + strings.Join(ids, " ") + "; do\n" +
		"  p= refs=\n  for r in $(docker image inspect --format '{{range .RepoTags}}{{.}} {{end}}{{range .RepoDigests}}{{.}} {{end}}' \"$i\" 2>/dev/null); do\n" +
		"    refs=\"$refs $r\"\n    case \"$r\" in traefik*|sentinela*|*/traefik*|*/sentinela*) p=$r;; esac\n  done\n" +
		"  if [ -n \"$p\" ]; then printf 'F\\t%s\\t%s\\n' \"$i\" \"imagem $p protegida automaticamente\"\n" +
		"  elif e=$(docker image rm ${refs:-$i} 2>&1); then printf 'R\\t%s\\n' \"$i\"; else printf 'F\\t%s\\t%s\\n' \"$i\" \"$(echo \"$e\" | tr '\\t\\n' '  ')\"; fi\n" +
		"done\necho SENTINELA_OK\n"
}

type pruneFail struct {
	ID    string `json:"id"`
	Error string `json:"error"`
}

func parsePrune(out string) ([]string, []pruneFail) {
	removed, failed := []string{}, []pruneFail{}
	for _, l := range strings.Split(out, "\n") {
		f := strings.SplitN(strings.TrimRight(l, "\r"), "\t", 3)
		switch {
		case f[0] == "R" && len(f) == 2:
			removed = append(removed, f[1])
		case f[0] == "F" && len(f) == 3:
			failed = append(failed, pruneFail{ID: f[1], Error: strings.TrimSpace(f[2])})
		}
	}
	return removed, failed
}

// pulledImage monta a linha da tabela de imagens a partir do inspect depois do pull (nil se não veio).
func pulledImage(ref, out string) *report.Image {
	for _, l := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimRight(l, "\r"), "\t")
		if len(f) < 4 || f[0] != "P" || len(strings.TrimPrefix(f[1], "sha256:")) < 12 {
			continue
		}
		n, _ := strconv.ParseFloat(f[2], 64)
		repo, tag := ref, "latest" // como o docker image ls: digest sem tag aparece como <none>
		if i := strings.LastIndex(ref, "@"); i >= 0 {
			repo, tag = ref[:i], "<none>"
		} else if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
			repo, tag = ref[:i], ref[i+1:]
		}
		return &report.Image{ID: strings.TrimPrefix(f[1], "sha256:")[:12], Repo: repo, Tag: tag, SizeMB: n / (1 << 20), Created: f[3]}
	}
	return nil
}

// hImagePull baixa uma imagem (sem senha).
func (a *App) hImagePull(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Ref string `json:"ref"`
	}
	if !readJSON(w, r, &in, 1<<12) {
		return
	}
	if !reImageRef.MatchString(in.Ref) {
		writeErr(w, 422, "Imagem inválida: use nome[:tag] ou nome@sha256:…, nome em minúsculas e sem espaços.")
		return
	}
	s, ok := a.dockerGuard(w, r, "", false)
	if !ok {
		return
	}
	// ponytail: runAsRoot corta em 90 s (fixo em sshx.go); para 5 min, dar prazo próprio ao runAsRoot.
	out, ok := a.dockerAction(w, r, s, "docker pull -q '"+in.Ref+"' || exit 1\n"+
		"docker image inspect --format 'P\t{{.Id}}\t{{.Size}}\t{{.Created}}' '"+in.Ref+"'\necho SENTINELA_OK\n", "Imagem baixada: "+in.Ref, nil)
	if !ok {
		return
	}
	writeJSON(w, 200, map[string]any{"pulled": in.Ref, "image": pulledImage(in.Ref, out)})
}

// hImagePrunePreview mostra o que a limpeza apagaria (só leitura, sem senha).
func (a *App) hImagePrunePreview(w http.ResponseWriter, r *http.Request) {
	s, ok := a.dockerGuard(w, r, "", false)
	if !ok {
		return
	}
	c, p, pr, err := a.open(&s)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	defer c.Close()
	out, err := runAsRoot(c, pr, p.Password, imagesPreviewScript, nil)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	imgs, total := parsePrunePreview(&s, out)
	writeJSON(w, 200, map[string]any{"images": imgs, "total_mb": total})
}

// hImagePrune apaga exatamente os ids recebidos (senha do painel).
func (a *App) hImagePrune(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Password string   `json:"password"`
		IDs      []string `json:"ids"`
	}
	if !readJSON(w, r, &in, 1<<16) {
		return
	}
	ids, ok := validImageIDs(in.IDs)
	if !ok {
		writeErr(w, 422, "Lista de imagens inválida (1 a 40 ids hexadecimais).")
		return
	}
	s, ok := a.dockerGuard(w, r, in.Password, true)
	if !ok {
		return
	}
	out, ok := a.dockerAction(w, r, s, pruneScript(ids), "Limpeza de imagens: "+strconv.Itoa(len(ids))+" pedida(s)", nil)
	if !ok {
		return
	}
	removed, failed := parsePrune(out)
	writeJSON(w, 200, map[string]any{"removed": removed, "failed": failed})
}
