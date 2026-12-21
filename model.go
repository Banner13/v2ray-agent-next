package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/google/uuid"
	"net"
	"regexp"
	"slices"
	"strings"
	"time"
)

type M = map[string]any
type Spec struct {
	Nodes        []string
	Instances    []Instance
	Users        []User
	Certificates []Certificate
}
type Instance struct {
	Name, Node, Core, Protocol, Listen, Host string
	Port                                     int
	Enabled                                  bool
	Cert, Target, PrivateKey, ShortID, Path  string
	Rules                                    []Rule
	DNS                                      []string
}
type Rule struct {
	Domain, Action, Server, Username, Password string
	Port                                       int
}
type User struct {
	Name, ID, Password, Token string
	Enabled                   bool
	Instances                 []string
	Expires, Quota            int64
}
type Certificate struct {
	Name, Domain, PEM, Key string
	Automatic              bool
}
type Usage map[string]int64
type Work struct {
	Instance Instance
	Users    []User
	TLS      *Certificate
}
type Assignment map[string]Work

var ident = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$`)
var hostName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]{0,251}$`)

func hostOK(s string) bool { return hostName.MatchString(s) || net.ParseIP(s) != nil }
func token(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}
func encode(x any) []byte {
	b, e := json.Marshal(x)
	if e != nil {
		panic(e)
	}
	return b
}
func digest(x any) string { return fmt.Sprintf("%x", sha256.Sum256(encode(x))) }
func clone[T any](x T) T {
	var y T
	if err := json.Unmarshal(encode(x), &y); err != nil {
		panic(err)
	}
	return y
}
func (u User) active(usage Usage) bool {
	return u.Enabled && (u.Expires == 0 || time.Now().Unix() < u.Expires) && (u.Quota == 0 || usage[u.ID] < u.Quota)
}
func (i Instance) reality() bool { return i.Protocol == "reality" || i.Protocol == "xhttp" }
func (i Instance) udp() bool     { return i.Protocol == "hysteria2" || i.Protocol == "tuic" }
func (i Instance) protocol() string {
	if i.reality() {
		return "vless"
	}
	if i.Protocol == "socks5" {
		return "socks"
	}
	return i.Protocol
}
func (i Instance) publicKey() string {
	b, _ := base64.RawURLEncoding.DecodeString(i.PrivateKey)
	k, e := ecdh.X25519().NewPrivateKey(b)
	if e != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes())
}
func (c Certificate) leaf() (*x509.Certificate, error) {
	pair, e := tls.X509KeyPair([]byte(c.PEM), []byte(c.Key))
	if e != nil {
		return nil, e
	}
	return x509.ParseCertificate(pair.Certificate[0])
}

// Omitted generated credentials keep their value on repeated declarative applies.
func (s *Spec) inherit(old Spec) {
	for n := range s.Users {
		u := &s.Users[n]
		for _, v := range old.Users {
			if v.Name == u.Name && (u.ID == "" || u.ID == v.ID) {
				u.ID = v.ID
				if u.Password == "" {
					u.Password = v.Password
				}
				if u.Token == "" {
					u.Token = v.Token
				}
				break
			}
		}
	}
	for n := range s.Instances {
		i := &s.Instances[n]
		for _, v := range old.Instances {
			if v.Name == i.Name && i.reality() && v.reality() {
				if i.PrivateKey == "" {
					i.PrivateKey = v.PrivateKey
				}
				if i.ShortID == "" {
					i.ShortID = v.ShortID
				}
			}
		}
	}
	for n := range s.Certificates {
		c := &s.Certificates[n]
		for _, v := range old.Certificates {
			if c.Automatic && c.Name == v.Name && v.Domain == c.Domain && c.PEM == "" && c.Key == "" {
				c.PEM = v.PEM
				c.Key = v.Key
			}
		}
	}
}
func (s *Spec) normalize() error {
	if s.Nodes == nil {
		s.Nodes = []string{"local"}
	}
	if s.Users == nil {
		s.Users = []User{}
	}
	if s.Instances == nil {
		s.Instances = []Instance{}
	}
	if s.Certificates == nil {
		s.Certificates = []Certificate{}
	}
	nodes := map[string]bool{}
	names := map[string]bool{}
	ports := map[string]bool{}
	certs := map[string]bool{}
	for _, n := range s.Nodes {
		if n == "ca" || n == "controller" || !ident.MatchString(n) || nodes[n] {
			return fmt.Errorf("节点名称无效或重复 %q", n)
		}
		nodes[n] = true
	}
	if !nodes["local"] {
		return fmt.Errorf("必须保留 local 节点")
	}
	for _, c := range s.Certificates {
		if !ident.MatchString(c.Name) || certs[c.Name] || !hostOK(c.Domain) {
			return fmt.Errorf("证书名称或域名无效")
		}
		certs[c.Name] = true
		if c.Automatic && c.PEM == "" && c.Key == "" {
			continue
		}
		leaf, e := c.leaf()
		if e != nil || leaf.VerifyHostname(c.Domain) != nil {
			return fmt.Errorf("%s 证书与密钥或域名不匹配", c.Name)
		}
	}
	for j := range s.Instances {
		i := &s.Instances[j]
		if i.Node == "" {
			i.Node = "local"
		}
		if i.Listen == "" {
			i.Listen = "127.0.0.1"
		}
		if i.Host == "" {
			i.Host = i.Listen
		}
		if !ident.MatchString(i.Name) || names[i.Name] || !nodes[i.Node] || net.ParseIP(i.Listen) == nil || !hostOK(i.Host) || i.Port < 1 || i.Port > 65535 {
			return fmt.Errorf("实例 %q 名称、节点、地址或端口无效", i.Name)
		}
		names[i.Name] = true
		key := fmt.Sprintf("%s:%d:%t", i.Node, i.Port, i.udp())
		if i.Enabled && ports[key] {
			return fmt.Errorf("%s 端口冲突", i.Name)
		}
		if i.Enabled {
			ports[key] = true
		}
		supported := map[string][]string{"xray": {"vless", "vmess", "trojan", "socks5", "reality", "xhttp"}, "sing-box": {"vless", "vmess", "trojan", "socks5", "hysteria2", "tuic", "anytls", "naive", "reality"}}
		if !slices.Contains(supported[i.Core], i.Protocol) {
			return fmt.Errorf("%s 不支持 %s", i.Core, i.Protocol)
		}
		if i.reality() {
			if !hostOK(i.Target) || i.Cert != "" {
				return fmt.Errorf("Reality 需要目标主机名，不能指定证书")
			}
			if i.PrivateKey == "" {
				k, e := ecdh.X25519().GenerateKey(rand.Reader)
				if e != nil {
					return e
				}
				i.PrivateKey = base64.RawURLEncoding.EncodeToString(k.Bytes())
			}
			if i.ShortID == "" {
				i.ShortID = token(8)
			}
			if _, e := hex.DecodeString(i.ShortID); e != nil || len(i.ShortID) > 16 || i.publicKey() == "" {
				return fmt.Errorf("无效的 Reality 参数")
			}
			if i.Path == "" {
				i.Path = "/"
			}
			if !strings.HasPrefix(i.Path, "/") {
				return fmt.Errorf("路径须以 / 开头")
			}
		} else if i.Cert != "" {
			if !certs[i.Cert] || i.Protocol == "socks5" {
				return fmt.Errorf("%s 证书引用无效", i.Name)
			}
		} else if i.udp() || i.Protocol == "anytls" || i.Protocol == "naive" || !net.ParseIP(i.Listen).IsLoopback() {
			return fmt.Errorf("%s 需要 TLS 证书，明文服务仅允许回环地址", i.Name)
		}
		for _, d := range i.DNS {
			if net.ParseIP(d) == nil {
				return fmt.Errorf("DNS 服务器必须为 IP 地址")
			}
		}
		for _, r := range i.Rules {
			if !hostOK(r.Domain) || !slices.Contains([]string{"direct", "block", "socks5"}, r.Action) || r.Action == "socks5" && (!hostOK(r.Server) || r.Port < 1 || r.Port > 65535) {
				return fmt.Errorf("无效路由规则 %s", i.Name)
			}
		}
	}
	unique := map[string]bool{}
	for j := range s.Users {
		u := &s.Users[j]
		if u.ID == "" {
			u.ID = uuid.NewString()
		}
		if u.Token == "" {
			u.Token = token(32)
		}
		if u.Password == "" {
			u.Password = token(20)
		}
		if !ident.MatchString(u.Name) || uuid.Validate(u.ID) != nil || len(u.Token) < 32 || strings.ContainsAny(u.Token, "/?# ") || len(u.Password) < 8 || u.Quota < 0 || u.Expires < 0 {
			return fmt.Errorf("用户 %q 身份、凭据或额度无效", u.Name)
		}
		for _, v := range []string{u.Name, u.ID, u.Token, u.Password} {
			if unique[credentialKey(v)] {
				return fmt.Errorf("账号或凭据重复")
			}
			unique[credentialKey(v)] = true
		}
		for _, n := range u.Instances {
			if u.Quota > 0 && slices.ContainsFunc(s.Instances, func(i Instance) bool { return i.Name == n && i.Protocol == "socks5" && i.Core == "xray" }) {
				return fmt.Errorf("Xray SOCKS5 不支持用户流量额度")
			}
			if !names[n] {
				return fmt.Errorf("用户 %s 引用了不存在的实例 %s", u.Name, n)
			}
		}
	}
	return nil
}
func (s Spec) jobs(node string, usage Usage) Assignment {
	jobs := Assignment{}
	for _, i := range s.Instances {
		if i.Node != node || !i.Enabled {
			continue
		}
		w := Work{Instance: i}
		for _, u := range s.Users {
			if u.active(usage) && slices.Contains(u.Instances, i.Name) {
				u.Token = ""
				u.Instances = nil
				if i.protocol() == "vless" || i.protocol() == "vmess" {
					u.Password = ""
				}
				w.Users = append(w.Users, u)
			}
		}
		// Never start an unauthenticated listener when all accounts expire.
		if len(w.Users) == 0 {
			continue
		}
		for _, c := range s.Certificates {
			if c.Name == i.Cert {
				w.TLS = &c
				break
			}
		}
		jobs[i.Name] = w
	}
	return jobs
}
func changes(a, b Spec) []string {
	result := []string{}
	for _, pair := range [][3]any{{"节点", a.Nodes, b.Nodes}, {"实例", a.Instances, b.Instances}, {"用户", a.Users, b.Users}, {"证书", a.Certificates, b.Certificates}} {
		if digest(pair[1]) != digest(pair[2]) {
			result = append(result, pair[0].(string))
		}
	}
	return result
}
