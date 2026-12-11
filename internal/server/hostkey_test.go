package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"net"
	"testing"

	"golang.org/x/crypto/ssh"
)

// Servidor com chave RSA fixada que ganhou ECDSA nova (atualização do openssh): o painel
// ainda conecta pela RSA em vez de acusar "chave trocada".
func TestDialPinnedRSAWithNewECDSA(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rs, _ := ssh.NewSignerFromKey(rk)
	es, _ := ssh.NewSignerFromKey(ek)
	cfg := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil }}
	cfg.AddHostKey(rs)
	cfg.AddHostKey(es)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				_, ch, rq, err := ssh.NewServerConn(c, cfg)
				if err == nil {
					go ssh.DiscardRequests(rq)
					for n := range ch {
						n.Reject(ssh.Prohibited, "")
					}
				}
			}()
		}
	}()
	port := l.Addr().(*net.TCPAddr).Port
	for _, pin := range []ssh.Signer{rs, es} {
		c, k, err := (&App{}).dial(connParams{Host: "127.0.0.1", Port: port, User: "u", AuthType: "password", Password: "p", HostKey: pin.PublicKey().Marshal()})
		if err != nil {
			t.Fatalf("fixada %s: %v", pin.PublicKey().Type(), err)
		}
		c.Close()
		if k.Type() != pin.PublicKey().Type() {
			t.Fatalf("fixada %s, veio %s", pin.PublicKey().Type(), k.Type())
		}
	}
}
