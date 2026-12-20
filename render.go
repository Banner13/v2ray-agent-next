package main

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

type CoreAdapter interface {
	Render(Work, int, string) M
	Args(bool, string) []string
}
type xray struct{}
type singBox struct{}

var adapters = map[string]CoreAdapter{"xray": xray{}, "sing-box": singBox{}}

func (xray) Args(check bool, path string) []string {
	a := []string{"run"}
	if check {
		a = append(a, "-test")
	}
	return append(a, "-c", path)
}
func (singBox) Args(check bool, path string) []string {
	verb := "run"
	if check {
		verb = "check"
	}
	return []string{verb, "-c", path}
}
func addr(host string, p int) string { return net.JoinHostPort(host, strconv.Itoa(p)) }
func (xray) Render(w Work, api int, _ string) M {
	i := w.Instance
	clients := []M{}
	for _, u := range w.Users {
		a := M{"email": u.ID, "id": u.ID}
		switch i.Protocol {
		case "socks5":
			a = M{"user": u.Name, "pass": u.Password}
		case "trojan":
			a = M{"password": u.Password, "email": u.ID}
		case "reality":
			a["flow"] = "xtls-rprx-vision"
		}
		clients = append(clients, a)
	}
	settings := M{"clients": clients}
	if i.protocol() == "vless" {
		settings["decryption"] = "none"
	}
	if i.Protocol == "socks5" {
		settings = M{"auth": "password", "accounts": clients}
	}
	stream := M{"network": "tcp"}
	if i.reality() {
		stream["security"] = "reality"
		stream["realitySettings"] = M{"target": addr(i.Target, 443), "serverNames": []string{i.Target}, "privateKey": i.PrivateKey, "shortIds": []string{i.ShortID}}
		if i.Protocol == "xhttp" {
			stream["network"] = "xhttp"
			stream["xhttpSettings"] = M{"path": i.Path}
		}
	} else if w.TLS != nil {
		stream["security"] = "tls"
		stream["tlsSettings"] = M{"certificates": []M{{"certificate": strings.Split(strings.TrimSpace(w.TLS.PEM), "\n"), "key": strings.Split(strings.TrimSpace(w.TLS.Key), "\n")}}}
	}
	in := M{"tag": "entry", "listen": i.Listen, "port": i.Port, "protocol": i.protocol(), "settings": settings, "streamSettings": stream}
	outs := []M{{"protocol": "freedom", "tag": "direct"}, {"protocol": "blackhole", "tag": "block"}}
	rules := []M{}
	for j, r := range i.Rules {
		dest := r.Action
		if dest == "socks5" {
			dest = fmt.Sprintf("out%d", j)
			server := M{"address": r.Server, "port": r.Port}
			if r.Username != "" {
				server["users"] = []M{{"user": r.Username, "pass": r.Password}}
			}
			outs = append(outs, M{"protocol": "socks", "tag": dest, "settings": M{"servers": []M{server}}})
		}
		rules = append(rules, M{"type": "field", "domain": []string{"domain:" + r.Domain}, "outboundTag": dest})
	}
	cfg := M{"log": M{"loglevel": "warning"}, "inbounds": []M{in}, "outbounds": outs, "routing": M{"rules": rules}, "stats": M{}, "policy": M{"levels": M{"0": M{"statsUserUplink": true, "statsUserDownlink": true}}, "system": M{"statsInboundUplink": true, "statsInboundDownlink": true}}, "api": M{"tag": "api", "listen": addr("127.0.0.1", api), "services": []string{"StatsService", "HandlerService"}}}
	if len(i.DNS) > 0 {
		cfg["dns"] = M{"servers": i.DNS}
		outs[0]["settings"] = M{"domainStrategy": "UseIP"}
	}
	return cfg
}
func (singBox) Render(w Work, api int, secret string) M {
	i := w.Instance
	users := []M{}
	for _, u := range w.Users {
		a := M{"name": u.ID, "password": u.Password}
		switch i.Protocol {
		case "socks5", "naive":
			a = M{"username": u.Name, "password": u.Password}
		case "vless", "vmess", "reality":
			a = M{"name": u.ID, "uuid": u.ID}
			if i.reality() {
				a["flow"] = "xtls-rprx-vision"
			}
		case "tuic":
			a["uuid"] = u.ID
		}
		users = append(users, a)
	}
	in := M{"type": i.protocol(), "tag": "entry", "listen": i.Listen, "listen_port": i.Port, "users": users}
	if i.reality() {
		in["tls"] = M{"enabled": true, "server_name": i.Target, "reality": M{"enabled": true, "handshake": M{"server": i.Target, "server_port": 443}, "private_key": i.PrivateKey, "short_id": []string{i.ShortID}}}
	} else if w.TLS != nil {
		in["tls"] = M{"enabled": true, "certificate": w.TLS.PEM, "key": w.TLS.Key}
	}
	outs := []M{{"type": "direct", "tag": "direct"}}
	rules := []M{}
	for j, r := range i.Rules {
		rule := M{"domain_suffix": []string{r.Domain}, "action": "route", "outbound": r.Action}
		if r.Action == "block" {
			rule = M{"domain_suffix": []string{r.Domain}, "action": "reject"}
		}
		if r.Action == "socks5" {
			dest := fmt.Sprintf("out%d", j)
			rule["outbound"] = dest
			outs = append(outs, M{"type": "socks", "tag": dest, "server": r.Server, "server_port": r.Port, "username": r.Username, "password": r.Password})
		}
		rules = append(rules, rule)
	}
	route := M{"rules": rules, "final": "direct"}
	cfg := M{"log": M{"level": "warn"}, "inbounds": []M{in}, "outbounds": outs, "route": route, "services": []M{{"type": "api", "listen": "127.0.0.1", "listen_port": api, "secret": secret}}}
	if len(i.DNS) > 0 {
		servers := []M{}
		for j, d := range i.DNS {
			servers = append(servers, M{"type": "udp", "tag": fmt.Sprintf("ns%d", j), "server": d})
		}
		cfg["dns"] = M{"servers": servers}
		route["default_domain_resolver"] = "ns0"
	}
	return cfg
}
