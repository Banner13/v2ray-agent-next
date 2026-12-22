package main

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/skip2/go-qrcode"
	"go.yaml.in/yaml/v3"
)

func link(i Instance, u User, sni string) string {
	q := url.Values{}
	p := i.protocol()
	id := u.ID
	transport := "tcp"
	security := "none"
	if sni != "" {
		security = "tls"
		q.Set("sni", sni)
	}
	switch i.Protocol {
	case "reality", "xhttp":
		security = "reality"
		q.Set("sni", i.Target)
		q.Set("pbk", i.publicKey())
		q.Set("sid", i.ShortID)
		q.Set("fp", "chrome")
		if i.Protocol == "xhttp" {
			transport = "xhttp"
			q.Set("path", i.Path)
		} else {
			q.Set("flow", "xtls-rprx-vision")
		}
	case "trojan", "anytls", "hysteria2":
		id = url.User(u.Password).String()
	case "naive":
		p = "naive+https"
		id = url.UserPassword(u.Name, u.Password).String()
	case "tuic":
		id = url.UserPassword(u.ID, u.Password).String()
	case "socks5":
		p = "socks5"
		id = url.UserPassword(u.Name, u.Password).String()
	case "vmess":
		if security == "none" {
			security = ""
		}
		return "vmess://" + base64.StdEncoding.EncodeToString(encode(M{"v": "2", "ps": i.Name, "add": i.Host, "port": strconv.Itoa(i.Port), "id": u.ID, "aid": "0", "scy": "auto", "net": "tcp", "type": "none", "tls": security, "sni": sni}))
	}
	if p == "vless" {
		q.Set("encryption", "none")
	}
	if p == "vless" || p == "trojan" {
		q.Set("type", transport)
		q.Set("security", security)
	}
	return p + "://" + id + "@" + addr(i.Host, i.Port) + "?" + q.Encode() + "#" + url.PathEscape(i.Name)
}
func profiles(i Instance, u User, sni string) (M, M) {
	sb := M{"type": i.protocol(), "tag": i.Name, "server": i.Host, "server_port": i.Port}
	mh := M{"type": i.protocol(), "name": i.Name, "server": i.Host, "port": i.Port}
	for _, m := range []M{sb, mh} {
		switch i.protocol() {
		case "socks", "naive":
			m["username"] = u.Name
			m["password"] = u.Password
		case "vmess", "vless":
			m["uuid"] = u.ID
		case "tuic":
			m["uuid"] = u.ID
			m["password"] = u.Password
		default:
			m["password"] = u.Password
		}
	}
	if i.Protocol == "socks5" {
		mh["type"] = "socks5"
	}
	if i.Protocol == "vmess" {
		mh["alterId"] = 0
		mh["cipher"] = "auto"
		sb["security"] = "auto"
	}
	if i.Protocol == "naive" {
		mh = nil
	}
	if i.reality() {
		sni = i.Target
	}
	if sni != "" {
		t := M{"enabled": true, "server_name": sni}
		sb["tls"] = t
		if mh != nil {
			mh["tls"] = true
			mh["sni"] = sni
			if i.protocol() == "vless" || i.protocol() == "vmess" {
				mh["servername"] = sni
			}
		}
		if i.reality() {
			t["utls"] = M{"enabled": true, "fingerprint": "chrome"}
			t["reality"] = M{"enabled": true, "public_key": i.publicKey(), "short_id": i.ShortID}
			mh["client-fingerprint"] = "chrome"
			mh["reality-opts"] = M{"public-key": i.publicKey(), "short-id": i.ShortID}
			if i.Protocol == "xhttp" {
				sb = nil
				mh["network"] = "xhttp"
				mh["xhttp-opts"] = M{"path": i.Path}
			} else {
				mh["flow"] = "xtls-rprx-vision"
				sb["flow"] = "xtls-rprx-vision"
			}
		}
	}
	return sb, mh
}
func (s Spec) subscription(u User, format string) ([]byte, string) {
	return s.subscriptionWithOptions(u, format, subscriptionOptions{})
}
func (s Spec) subscriptionWithOptions(u User, format string, options subscriptionOptions) ([]byte, string) {
	if format == "shadowrocket" && options.Routing == "" {
		options.Routing = "cn"
	}
	list := []string{}
	sing := []M{}
	clash := []M{}
	names := []string{}
	for _, i := range s.Instances {
		if !i.Enabled || !slices.Contains(u.Instances, i.Name) {
			continue
		}
		sni := ""
		for _, c := range s.Certificates {
			if c.Name == i.Cert {
				sni = c.Domain
			}
		}
		list = append(list, link(i, u, sni))
		sb, mh := profiles(i, u, sni)
		if sb != nil {
			sing = append(sing, sb)
		}
		if mh != nil {
			clash = append(clash, mh)
			names = append(names, i.Name)
		}
	}
	switch format {
	case "sing-box":
		if len(sing) > 0 {
			if options.Routing != "" {
				return encode(singBoxClient(sing, options)), "application/json"
			}
			return encode(M{"outbounds": sing}), "application/json"
		}
	case "clash":
		if len(names) > 0 {
			cfg := M{"proxies": clash, "proxy-groups": []M{{"name": "Agent", "type": "select", "proxies": names}}, "rules": []string{"MATCH,Agent"}}
			if options.Routing != "" {
				cfg = clashClient(clash, options)
			}
			b, _ := yaml.Marshal(cfg)
			return b, "text/yaml"
		}
	case "shadowrocket":
		if len(list) > 0 {
			return shadowrocketClient(options), "text/plain; charset=utf-8"
		}
	case "raw":
		if len(list) > 0 {
			return []byte(strings.Join(list, "\n")), "text/plain"
		}
	case "", "base64":
		if len(list) > 0 {
			return []byte(base64.StdEncoding.EncodeToString([]byte(strings.Join(list, "\n")))), "text/plain"
		}
	}
	return nil, ""
}
func (c *Controller) subscribe(w http.ResponseWriter, r *http.Request) {
	if !c.auth.allow(r, "subscription", 90) {
		http.Error(w, "rate limited", 429)
		return
	}
	format, options, err := subscriptionQuery(r.URL.Query())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	c.Lock()
	defer c.Unlock()
	for _, u := range c.state.Spec.Users {
		if u.Token != r.PathValue("token") || !u.active(c.state.Usage) {
			continue
		}
		b, kind := c.state.Spec.subscriptionWithOptions(u, format, options)
		if len(b) == 0 {
			break
		}
		w.Header().Set("Content-Type", kind)
		if format == "shadowrocket" {
			w.Header().Set("Content-Disposition", `attachment; filename="agent-next.conf"`)
		}
		w.Header().Set("Subscription-Userinfo", fmt.Sprintf("upload=0; download=%d; total=%d; expire=%d", c.state.Usage[u.ID], u.Quota, u.Expires))
		tag := `"` + digest(b) + `"`
		w.Header().Set("ETag", tag)
		if r.Header.Get("If-None-Match") == tag {
			w.WriteHeader(304)
			return
		}
		w.Write(b)
		return
	}
	http.NotFound(w, r)
}
func qr(w http.ResponseWriter, s string) {
	png, e := qrcode.Encode(s, qrcode.Medium, 300)
	if e != nil {
		http.Error(w, "二维码生成失败", 400)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Write(png)
}
