package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func fixtureCert(t *testing.T) Certificate {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	b, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	k, _ := x509.MarshalPKCS8PrivateKey(key)
	return Certificate{Name: "leaf", Domain: "localhost", PEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b})), Key: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k}))}
}
func realRuntime(t *testing.T) *Runtime {
	src := os.Getenv("TEST_CORES")
	if src == "" {
		t.Skip("TEST_CORES not set")
	}
	r := newRuntime(t.TempDir())
	if e := os.Symlink(src, filepath.Join(r.dir, "cores")); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { r.apply(nil) })
	return r
}
func port(t *testing.T) int {
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}
func sample(t *testing.T, core, protocol string) Spec {
	i := Instance{Name: "test", Core: core, Protocol: protocol, Enabled: true, Port: port(t), Target: "example.com", DNS: []string{"1.1.1.1"}, Rules: []Rule{{Domain: "example.net", Action: "block"}, {Domain: "example.org", Action: "socks5", Server: "127.0.0.1", Port: 1080}}}
	if !i.reality() && i.Protocol != "socks5" {
		i.Cert = "leaf"
	}
	s := Spec{Certificates: []Certificate{fixtureCert(t)}, Users: []User{{Name: "alice", Enabled: true, Instances: []string{"test"}}}, Instances: []Instance{i}}
	if e := s.normalize(); e != nil {
		t.Fatal(e)
	}
	return s
}
func TestCores(t *testing.T) {
	for core, protocols := range map[string][]string{"xray": {"vless", "vmess", "trojan", "socks5", "reality", "xhttp"}, "sing-box": {"vless", "vmess", "trojan", "socks5", "hysteria2", "tuic", "anytls", "naive", "reality"}} {
		for _, protocol := range protocols {
			t.Run(core+"-"+protocol, func(t *testing.T) {
				r := realRuntime(t)
				s := sample(t, core, protocol)
				if e := r.apply(s.jobs("local", nil)); e != nil {
					t.Fatal(e)
				}
				if core == "xray" && s.Instances[0].protocol() == "vless" {
					old := r.running["test"]
					s.Users = append(s.Users, User{Name: "bob", Enabled: true, Instances: []string{"test"}})
					s.normalize()
					if e := r.apply(s.jobs("local", nil)); e != nil || r.running["test"] != old {
						t.Fatal("hot add", e)
					}
					s.Users = s.Users[:1]
					if e := r.apply(s.jobs("local", nil)); e != nil || r.running["test"] != old {
						t.Fatal("hot remove", e)
					}
				}
			})
		}
	}
}
