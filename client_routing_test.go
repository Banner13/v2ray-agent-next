package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

func TestSubscriptionRoutingQuery(t *testing.T) {
	for _, query := range []string{"", "format=base64", "format=raw", "format=clash", "format=sing-box&routing=cn&ads=1", "format=clash&routing=global", "format=shadowrocket"} {
		q, _ := url.ParseQuery(query)
		_, o, e := subscriptionQuery(q)
		if e != nil || query == "format=shadowrocket" && o.Routing != "cn" {
			t.Fatalf("valid query rejected: %s: %v", query, e)
		}
	}
	for _, query := range []string{"format=other", "format=raw&routing=cn", "format=base64&ads=1", "format=sing-box&ads=1", "format=clash&routing=other", "format=shadowrocket&ads=true"} {
		q, _ := url.ParseQuery(query)
		if _, _, e := subscriptionQuery(q); e == nil {
			t.Fatalf("invalid query accepted: %s", query)
		}
	}
}

func TestClientRoutingPolicies(t *testing.T) {
	s := sample(t, "xray", "trojan")
	u := s.Users[0]
	for _, mode := range []string{"cn", "global"} {
		for _, ads := range []bool{false, true} {
			o := subscriptionOptions{Routing: mode, Ads: ads}
			for _, format := range []string{"sing-box", "clash", "shadowrocket"} {
				b, _ := s.subscriptionWithOptions(u, format, o)
				if len(b) == 0 {
					t.Fatal("empty profile", format)
				}
				if strings.Contains(string(b), "category-ads-all") || strings.Contains(string(b), "AdvertisingLite") {
					if !ads {
						t.Fatal("ads enabled without opt-in", format)
					}
				} else if ads {
					t.Fatal("missing requested ad blocking", format)
				}
				if strings.Contains(string(b), "geosite-cn") || strings.Contains(string(b), "ChinaMax") {
					if mode != "cn" {
						t.Fatal("China bypass in global profile", format)
					}
				} else if mode == "cn" {
					t.Fatal("missing China rules", format)
				}
				if format == "shadowrocket" {
					if !bytes.Contains(b, []byte("FINAL,PROXY")) || bytes.Contains(b, []byte(u.Password)) || bytes.Contains(b, []byte("[MITM]")) {
						t.Fatal("invalid standalone Shadowrocket configuration")
					}
					continue
				}
				var cfg M
				if format == "sing-box" {
					if e := json.Unmarshal(b, &cfg); e != nil {
						t.Fatal(e)
					}
					route := cfg["route"].(map[string]any)
					if route["final"] != clientSelect {
						t.Fatal("traffic bypasses default proxy")
					}
					// Domain service exceptions must precede broad China rules.
					if mode == "cn" && bytes.Index(b, []byte(`"rule_set":"geosite-youtube"`)) > bytes.Index(b, []byte(`"rule_set":"geosite-cn"`)) {
						t.Fatal("service exceptions lose to China rules")
					}
				} else {
					if e := yaml.Unmarshal(b, &cfg); e != nil {
						t.Fatal(e)
					}
					rules := cfg["rules"].([]any)
					if rules[len(rules)-1] != "MATCH,"+clientSelect {
						t.Fatal("traffic bypasses default proxy")
					}
				}
			}
		}
	}
	legacy, _ := s.subscription(u, "sing-box")
	var old M
	if json.Unmarshal(legacy, &old) != nil || len(old) != 1 || old["outbounds"] == nil {
		t.Fatal("node-only subscription changed")
	}
	legacy, _ = s.subscription(u, "clash")
	if !bytes.Contains(legacy, []byte("MATCH,Agent")) || bytes.Contains(legacy, []byte("rule-providers")) {
		t.Fatal("legacy Clash subscription changed")
	}
}

func TestRoutedSubscriptionAccess(t *testing.T) {
	c := testCtl(t, false)
	s := sample(t, "xray", "reality")
	orphan := clone(s.Instances[0])
	orphan.Name, orphan.Host = "unassigned", "unassigned.invalid"
	disabled := clone(s.Instances[0])
	disabled.Name, disabled.Host, disabled.Enabled = "disabled", "disabled.invalid", false
	s.Instances = append(s.Instances, orphan, disabled)
	s.Users[0].Instances = append(s.Users[0].Instances, disabled.Name)
	c.state.Spec = s
	u := s.Users[0]
	request := func(format string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "http://localhost/s/"+u.Token+"?format="+format+"&routing=cn", nil)
		w := httptest.NewRecorder()
		c.handler().ServeHTTP(w, r)
		return w
	}
	for _, format := range []string{"sing-box", "clash", "shadowrocket"} {
		w := request(format)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		for _, secret := range []string{u.Token, s.Instances[0].PrivateKey, s.Certificates[0].Key, orphan.Host, disabled.Host} {
			if secret != "" && strings.Contains(w.Body.String(), secret) {
				t.Fatal("subscription leaked excluded data", format)
			}
		}
		if format == "shadowrocket" && !strings.Contains(w.Header().Get("Content-Disposition"), ".conf") {
			t.Fatal("missing configuration filename")
		}
		if w.Header().Get("ETag") == "" || w.Header().Get("Subscription-Userinfo") == "" {
			t.Fatal("missing subscription metadata")
		}
		for _, mode := range []string{"cn", "global"} {
			req := httptest.NewRequest("GET", "http://localhost/s/"+u.Token+"?format="+format+"&routing="+mode, nil)
			req.Header.Set("If-None-Match", w.Header().Get("ETag"))
			cached := httptest.NewRecorder()
			c.handler().ServeHTTP(cached, req)
			want := 200
			if mode == "cn" {
				want = 304
			}
			if cached.Code != want {
				t.Fatal("routing variants share an incorrect cache response", format, mode, cached.Code)
			}
		}
		for _, state := range []string{"disabled", "expired", "quota", "revoked", "no-instances"} {
			c.state.Spec = clone(s)
			c.state.Usage = Usage{}
			switch state {
			case "disabled":
				c.state.Spec.Users[0].Enabled = false
			case "expired":
				c.state.Spec.Users[0].Expires = 1
			case "quota":
				c.state.Spec.Users[0].Quota = 1
				c.state.Usage[u.ID] = 1
			case "revoked":
				c.state.Spec.Users[0].Token = token(32)
			case "no-instances":
				c.state.Spec.Users[0].Instances = nil
			}
			if got := request(format).Code; got != 404 {
				t.Fatal(format, state, got)
			}
		}
		c.state.Spec = s
		c.state.Usage = Usage{}
	}
}

func TestRoutedSubscriptionProtocolFiltering(t *testing.T) {
	for _, item := range []struct{ core, protocol, format string }{{"xray", "xhttp", "sing-box"}, {"sing-box", "naive", "clash"}} {
		s := sample(t, item.core, item.protocol)
		if b, _ := s.subscriptionWithOptions(s.Users[0], item.format, subscriptionOptions{Routing: "cn"}); len(b) != 0 {
			t.Fatal("generated profile without compatible nodes", item)
		}
	}
	// A user instance named after a built-in policy must remain a selectable node.
	s := sample(t, "xray", "trojan")
	s.Instances[0].Name = "DIRECT"
	s.Users[0].Instances = []string{"DIRECT"}
	b, _ := s.subscriptionWithOptions(s.Users[0], "clash", subscriptionOptions{Routing: "cn"})
	if !bytes.Contains(b, []byte("节点·DIRECT")) {
		t.Fatal("proxy name collides with built-in policy")
	}
}

func TestFullSingBoxClientChecks(t *testing.T) {
	r := realRuntime(t)
	for _, protocol := range []string{"vless", "vmess", "socks5", "trojan", "tuic", "hysteria2", "naive", "anytls", "reality"} {
		for _, mode := range []string{"cn", "global"} {
			t.Run(protocol+"/"+mode, func(t *testing.T) {
				s := sample(t, "sing-box", protocol)
				b, _ := s.subscriptionWithOptions(s.Users[0], "sing-box", subscriptionOptions{Routing: mode, Ads: true})
				path := filepath.Join(t.TempDir(), "client.json")
				if e := writeFile(path, b); e != nil {
					t.Fatal(e)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				if out, e := exec.CommandContext(ctx, r.binary("sing-box"), "check", "-c", path).CombinedOutput(); e != nil {
					t.Fatalf("%v: %s", e, out)
				}
			})
		}
	}
}

func TestFullMihomoClientChecks(t *testing.T) {
	binary := os.Getenv("TEST_MIHOMO")
	if binary == "" {
		t.Skip("TEST_MIHOMO not set")
	}
	for _, protocol := range []string{"vless", "vmess", "socks5", "trojan", "tuic", "hysteria2", "anytls", "reality", "xhttp"} {
		t.Run(protocol, func(t *testing.T) {
			core := "sing-box"
			if slices.Contains([]string{"reality", "xhttp"}, protocol) {
				core = "xray"
			}
			s := sample(t, core, protocol)
			b, _ := s.subscriptionWithOptions(s.Users[0], "clash", subscriptionOptions{Routing: "cn", Ads: true})
			var cfg M
			if e := yaml.Unmarshal(b, &cfg); e != nil {
				t.Fatal(e)
			}
			dir := t.TempDir()
			// Use local representative data to validate the core schema offline.
			for name, raw := range cfg["rule-providers"].(map[string]any) {
				provider := raw.(map[string]any)
				content := "payload:\n  - '+.example.com'\n"
				if provider["behavior"] == "ipcidr" {
					content = "payload:\n  - '192.0.2.0/24'\n"
				}
				path := filepath.Join(dir, name+".yaml")
				if e := os.WriteFile(path, []byte(content), 0600); e != nil {
					t.Fatal(e)
				}
				provider["type"], provider["path"] = "file", path
				delete(provider, "url")
				delete(provider, "proxy")
			}
			b, _ = yaml.Marshal(cfg)
			path := filepath.Join(dir, "client.yaml")
			if e := os.WriteFile(path, b, 0600); e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if out, e := exec.CommandContext(ctx, binary, "-t", "-d", dir, "-f", path).CombinedOutput(); e != nil {
				t.Fatalf("%v: %s", e, out)
			}
		})
	}
}
