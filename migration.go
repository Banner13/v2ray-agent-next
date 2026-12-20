package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"

	"github.com/google/uuid"
)

// Import only managed inbound metadata. Never resolve paths supplied by legacy JSON.
type legacy struct {
	Inbounds []struct {
		Type, Protocol, Listen, Tag string
		Port                        int
		ListenPort                  int `json:"listen_port"`
		Settings                    struct{ Clients, Accounts []map[string]any }
		Users                       []map[string]any
		StreamSettings              struct {
			Network, Security string
			RealitySettings   struct {
				PrivateKey            string
				ShortIDs, ServerNames []string
			}
			XHTTPSettings struct{ Path string }
		}
		TLS struct {
			Enabled bool
			Server  string `json:"server_name"`
			Reality struct {
				Enabled bool
				Key     string   `json:"private_key"`
				Short   []string `json:"short_id"`
			}
		}
	}
}

func field(m M, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok && v != "" {
			return v
		}
	}
	return ""
}
func migrate(src, dst string) error {
	spec := Spec{Nodes: []string{"local"}, Certificates: []Certificate{}, Users: []User{}, Instances: []Instance{}}
	warnings := []string{"草稿全部停用，请重新核对地址、证书、传输层、分流及账号。不会读取旧证书文件或迁移防火墙规则。"}
	paths, _ := filepath.Glob(filepath.Join(src, "xray", "conf", "*.json"))
	paths = append(paths, filepath.Join(src, "docker", "config.json"))
	sb := filepath.Join(src, "sing-box", "conf", "config.json")
	if _, e := os.Stat(sb); e == nil {
		paths = append(paths, sb)
	} else {
		parts, _ := filepath.Glob(filepath.Join(src, "sing-box", "conf", "config", "*.json"))
		paths = append(paths, parts...)
	}
	if info, e := os.Stat(src); e == nil && !info.IsDir() {
		paths = []string{src}
	}
	clean := regexp.MustCompile(`[^a-zA-Z0-9_.-]`)
	for _, path := range paths {
		info, e := os.Lstat(path)
		if e != nil || !info.Mode().IsRegular() || info.Size() > 8<<20 {
			continue
		}
		b, e := os.ReadFile(path)
		var old legacy
		if e != nil || json.Unmarshal(b, &old) != nil {
			warnings = append(warnings, "无法解析 "+filepath.Base(path))
			continue
		}
		for _, in := range old.Inbounds {
			i := Instance{Core: "xray", Name: fmt.Sprintf("import-%d", len(spec.Instances)+1), Listen: "127.0.0.1", Host: "127.0.0.1", Protocol: in.Protocol, Port: in.Port}
			accounts := append(in.Settings.Clients, in.Settings.Accounts...)
			if in.Type != "" {
				i.Core = "sing-box"
				i.Protocol = in.Type
				i.Port = in.ListenPort
				accounts = in.Users
			}
			if i.Protocol == "socks" {
				i.Protocol = "socks5"
			}
			if i.Protocol == "vless" && in.StreamSettings.Security == "reality" {
				i.Protocol = "reality"
				r := in.StreamSettings.RealitySettings
				i.PrivateKey = r.PrivateKey
				if len(r.ServerNames) > 0 {
					i.Target = r.ServerNames[0]
				}
				if len(r.ShortIDs) > 0 {
					i.ShortID = r.ShortIDs[0]
				}
				if in.StreamSettings.Network == "xhttp" {
					i.Protocol = "xhttp"
					i.Path = in.StreamSettings.XHTTPSettings.Path
				}
			}
			if in.TLS.Reality.Enabled {
				i.Protocol = "reality"
				i.Target = in.TLS.Server
				i.PrivateKey = in.TLS.Reality.Key
				if len(in.TLS.Reality.Short) > 0 {
					i.ShortID = in.TLS.Reality.Short[0]
				}
			}
			if i.Port < 1 || !slices.Contains([]string{"vless", "reality", "xhttp", "vmess", "trojan", "hysteria2", "tuic", "naive", "anytls", "socks5"}, i.Protocol) {
				warnings = append(warnings, "跳过 "+in.Tag+" "+i.Protocol)
				continue
			}
			if !i.reality() && (in.TLS.Enabled || in.StreamSettings.Security == "tls" || i.udp() || i.Protocol == "anytls" || i.Protocol == "naive") {
				i.Cert = "REPLACE_ME"
				warnings = append(warnings, i.Name+" 请导入并选择 TLS 证书")
			}
			if !slices.Contains([]string{"", "tcp", "raw", "xhttp"}, in.StreamSettings.Network) {
				warnings = append(warnings, i.Name+" 不支持原传输方式 "+in.StreamSettings.Network)
			}
			spec.Instances = append(spec.Instances, i)
			for _, a := range accounts {
				id := field(a, "id", "uuid")
				password := field(a, "pass", "password")
				j := slices.IndexFunc(spec.Users, func(u User) bool { return id != "" && u.ID == id || password != "" && u.Password == password })
				if j < 0 {
					name := clean.ReplaceAllString(field(a, "email", "user", "username", "name"), "-")
					if !ident.MatchString(name) || slices.ContainsFunc(spec.Users, func(u User) bool { return u.Name == name }) {
						name = fmt.Sprintf("account-%d", len(spec.Users)+1)
					}
					if uuid.Validate(id) != nil {
						id = uuid.NewString()
						if i.protocol() == "vless" || i.Protocol == "vmess" {
							warnings = append(warnings, name+" 已重新生成 UUID")
						}
					}
					if len(password) < 8 {
						password = token(20)
						if i.protocol() != "vless" && i.Protocol != "vmess" {
							warnings = append(warnings, name+" 已重新生成密码")
						}
					}
					j = len(spec.Users)
					spec.Users = append(spec.Users, User{Name: name, ID: id, Password: password, Token: token(32), Enabled: true})
				}
				spec.Users[j].Instances = append(spec.Users[j].Instances, i.Name)
			}
		}
	}
	for _, w := range warnings {
		fmt.Fprintln(os.Stderr, w)
	}
	if len(spec.Instances) == 0 {
		return errors.New("未找到可导入的入站")
	}
	b, _ := json.MarshalIndent(spec, "", "  ")
	return createOnly(dst, b)
}
