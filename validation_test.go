package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

func TestProfileChecks(t *testing.T) {
	r := realRuntime(t)
	for _, p := range []string{"vless", "vmess", "socks5", "trojan", "tuic", "hysteria2", "naive", "anytls", "reality"} {
		t.Run(p, func(t *testing.T) {
			s := sample(t, "sing-box", p)
			b, _ := s.subscription(s.Users[0], "sing-box")
			path := filepath.Join(r.dir, "out.json")
			if e := writeFile(path, b); e != nil {
				t.Fatal(e)
			}
			if out, e := exec.Command(r.binary("sing-box"), "check", "-c", path).CombinedOutput(); e != nil {
				t.Fatal(string(out))
			}
		})
	}
}
func TestStableReapply(t *testing.T) {
	s := sample(t, "xray", "reality")
	decl := clone(s)
	decl.Instances[0].PrivateKey = ""
	decl.Instances[0].ShortID = ""
	decl.Users[0].Token = ""
	decl.Users[0].ID = ""
	decl.Users[0].Password = ""
	decl.inherit(s)
	if e := decl.normalize(); e != nil || digest(s) != digest(decl) {
		t.Fatal("changed credentials", e)
	}
	decl.Instances = append(decl.Instances, decl.Instances[0])
	if decl.normalize() == nil {
		t.Fatal("duplicate accepted")
	}
	decl = sample(t, "xray", "socks5")
	decl.Instances[0].Listen = "0.0.0.0"
	if decl.normalize() == nil {
		t.Fatal("unencrypted public listener")
	}
	decl = sample(t, "sing-box", "vless")
	decl.Users[0].Expires = time.Now().Unix() + 3600
	jobs := decl.jobs("local", nil)
	w := jobs["test"]
	w.Users[0].Expires = 1
	jobs["test"] = w
	if len(eligible(jobs)) != 0 {
		t.Fatal("expired offline")
	}
}
func TestMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "output.json")
	if e := migrate("examples/legacy.json", path); e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var s Spec
	if json.Unmarshal(b, &s) != nil || s.normalize() != nil || s.Instances[0].Enabled || s.Users[0].Name != "legacy-user" {
		t.Fatal("unexpected migration")
	}
	if migrate("examples/legacy.json", path) == nil {
		t.Fatal("overwrote file")
	}
}
func TestTOTP(t *testing.T) {
	c := testCtl(t, false)
	h := c.handler()
	post := func(name, code string, status int) []byte {
		r := httptest.NewRequest("POST", "http://localhost/auth/"+name, bytes.NewReader(encode(M{"Password": "local-test-only-012345", "Code": code})))
		if name != "login" {
			r.Header.Set("Authorization", "Bearer "+strings.Repeat("a", 32))
		}
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatal(name, w.Code)
		}
		return w.Body.Bytes()
	}
	var key struct{ Secret string }
	if json.Unmarshal(post("totp", "", 200), &key) != nil {
		t.Fatal("no key")
	}
	code, e := totp.GenerateCode(key.Secret, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	post("confirm", code, 200)
	post("login", "", 401)
	post("login", code, 401)
}
func TestMeterDedup(t *testing.T) {
	c := Controller{state: Snapshot{Offsets: map[string]Usage{}, Usage: Usage{}}}
	for _, n := range []int64{5, 5, 3, 8} {
		c.meter("node", Report{Boot: "once", Traffic: Usage{"user": n}})
	}
	c.meter("node", Report{Boot: "twice", Traffic: Usage{"user": 1}})
	if c.state.Usage["user"] != 9 {
		t.Fatal("double charged")
	}
}
