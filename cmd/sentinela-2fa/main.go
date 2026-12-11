// sentinela-2fa: gera o código do 2FA do painel sem o celular (recuperação).
//
// Precisa de duas coisas: a chave mestra do painel e o arquivo de dados
// (/data/sentinela.json). Quem tem as duas consegue entrar no painel, então
// rode só em máquina sua. Veja docs/recuperar-2fa.md.
//
//	go run ./cmd/sentinela-2fa -key ~/chave-mestra.txt -data sentinela.json
//	ssh meu-servidor 'cat /var/lib/docker/volumes/sentinela_data/_data/sentinela.json' | go run ./cmd/sentinela-2fa -key ~/chave-mestra.txt
package main

import (
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"sentinela/internal/server"
)

func main() {
	keyPath := flag.String("key", "", "arquivo com a chave mestra (base64, a SENTINELA_MASTER_KEY)")
	dataPath := flag.String("data", "-", "arquivo de dados do painel (sentinela.json); \"-\" lê da entrada padrão")
	showSecret := flag.Bool("secret", false, "mostra o segredo e o link otpauth:// (para cadastrar num app autenticador); redirecione para um arquivo protegido")
	flag.Parse()
	if *keyPath == "" {
		fail("informe -key com o arquivo da chave mestra")
	}
	rawKey, err := os.ReadFile(*keyPath)
	if err != nil {
		fail("lendo a chave mestra: " + err.Error())
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(rawKey)), "SENTINELA_MASTER_KEY=")))
	if err != nil || len(key) != 32 {
		fail("chave mestra inválida: precisa ser 32 bytes em base64")
	}
	var in io.Reader = os.Stdin
	if *dataPath != "-" {
		f, err := os.Open(*dataPath)
		if err != nil {
			fail("lendo os dados: " + err.Error())
		}
		defer f.Close()
		in = f
	}
	var d struct {
		Admin *struct {
			TOTPEnc     string `json:"totp_enc"`
			TOTPEnabled bool   `json:"totp_enabled"`
		} `json:"admin"`
	}
	if err := json.NewDecoder(in).Decode(&d); err != nil || d.Admin == nil {
		fail("arquivo de dados inválido ou painel ainda não configurado")
	}
	if !d.Admin.TOTPEnabled {
		fail("o 2FA não está ativado no painel: entre só com a senha")
	}
	if *showSecret {
		secret, err := server.TOTPSecret(key, d.Admin.TOTPEnc)
		if err != nil {
			fail("não foi possível decifrar (" + err.Error() + "). A chave mestra é a mesma do painel?")
		}
		fmt.Printf("segredo: %s\nlink:    otpauth://totp/Sentinela:admin?secret=%s&issuer=Sentinela\n", secret, secret)
		return
	}
	now := time.Now()
	codes, err := server.TOTPCodes(key, d.Admin.TOTPEnc, now, 3)
	if err != nil {
		fail("não foi possível gerar o código (" + err.Error() + "). A chave mestra é a mesma do painel?")
	}
	step := now.Unix() / 30
	for i, c := range codes {
		// o painel aceita um intervalo antes e um depois (±30 s)
		fmt.Printf("%s  vale até %s\n", c, time.Unix((step+int64(i)+2)*30, 0).Format("15:04:05"))
	}
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "sentinela-2fa:", msg)
	os.Exit(1)
}
