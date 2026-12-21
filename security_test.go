package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func securityCall(t *testing.T, c *Controller, path, role string, data any, want int) []byte {
	t.Helper()
	method := http.MethodGet
	if data != nil {
		method = http.MethodPost
	}
	req := httptest.NewRequest(method, "http://localhost"+path, bytes.NewReader(encode(data)))
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	if role != "" {
		req.Header.Set("Authorization", "Bearer "+strings.Repeat(role, 32))
	}
	if path == "/api/events" {
		// Capture exactly the initial snapshot.
		ctx, cancel := context.WithCancel(req.Context())
		cancel()
		req = req.WithContext(ctx)
	}
	w := httptest.NewRecorder()
	c.handler().ServeHTTP(w, req)
	if w.Code != want {
		t.Fatalf("got %d, want %d", w.Code, want)
	}
	return w.Body.Bytes()
}

func TestMonitoringProjection(t *testing.T) {
	c := testCtl(t, false)
	s := sample(t, "xray", "vless")
	s.Nodes = append(s.Nodes, "edge")
	s.Instances[0].Node = "edge"
	if err := c.commit(s, 0, "admin", "apply"); err != nil {
		t.Fatal(err)
	}
	u := s.Users[0]
	c.state.Usage = Usage{u.ID: 123, "@test": 654}
	c.nodes["edge"] = Report{Running: map[string]string{"test": u.Password}, Boot: u.Token, Applied: u.ID, Error: u.ID, Traffic: Usage{u.ID: 123}}
	c.lastErr = u.Token
	c.db.audit("system", u.Password)
	for _, path := range []string{"/api/status", "/api/events", "/api/metrics", "/api/history", "/api/audit"} {
		b := securityCall(t, c, path, "v", nil, 200)
		for _, secret := range []string{u.ID, u.Password, u.Token, s.Certificates[0].Key} {
			if bytes.Contains(b, []byte(secret)) {
				t.Fatalf("sensitive value in %s", path)
			}
		}
		if path == "/api/events" || path == "/api/status" {
			if !bytes.Contains(b, []byte(`"@test":654`)) || bytes.Contains(b, []byte("Traffic")) {
				t.Fatal("wrong monitoring fields", path)
			}
		}
	}
	for _, path := range []string{"/api/keys", "/api/qr", "/api/config"} {
		securityCall(t, c, path, "v", nil, 403)
	}
	if !bytes.Contains(securityCall(t, c, "/api/status", "a", nil, 200), []byte(u.ID)) {
		t.Fatal("admin lost per-user data")
	}
}

func TestResetRecovery(t *testing.T) {
	c := testCtl(t, false)
	s := sample(t, "sing-box", "vless")
	s.Nodes = append(s.Nodes, "edge")
	s.Instances[0].Node = "edge"
	if err := c.commit(s, 0, "admin", "apply"); err != nil {
		t.Fatal(err)
	}
	old := s.Users[0]
	c.state.Usage[old.ID] = 123
	password := token(16)
	saved := securityCall(t, c, "/api/backup", "a", Request{Password: password}, 200)
	securityCall(t, c, "/api/reset", "v", Request{Base: 1, User: old.ID}, 403)
	securityCall(t, c, "/api/reset", "a", Request{Base: 0, User: old.ID}, 409)
	for i := range 2 {
		before := c.state.Spec.Users[0]
		user := before.Name
		if i == 1 {
			user = before.ID
		}
		securityCall(t, c, "/api/reset", "a", Request{Base: c.rev, User: user}, 200)
		after := c.state.Spec.Users[0]
		if after.ID == before.ID || after.Password == before.Password || after.Token == before.Token || c.state.Usage[after.ID] != 123 || c.state.Usage[before.ID] != 0 {
			t.Fatal("incomplete reset or usage lost")
		}
	}
	current := c.state.Spec.Users[0]
	restarted, err := newController(c.db)
	if err != nil {
		t.Fatal(err)
	}
	c = restarted
	for _, op := range []string{"plan", "apply"} {
		securityCall(t, c, "/api/"+op, "a", Request{Base: c.rev, Spec: s}, 422)
	}
	for _, op := range []string{"rollback", "restore"} {
		securityCall(t, c, "/api/"+op, "a", Request{Base: c.rev, ID: 1, File: saved, Password: password}, 200)
		if digest(c.state.Spec.Users[0]) != digest(current) || c.state.Usage[current.ID] != 123 {
			t.Fatalf("%s changed live credentials or usage", op)
		}
		securityCall(t, c, "/s/"+old.Token, "", nil, 404)
		securityCall(t, c, "/s/"+current.Token, "", nil, 200)
	}
	for range 2 {
		c.meter("edge", Report{Boot: "test", Traffic: Usage{old.ID: 5, current.ID: 2}})
	}
	if c.state.Usage[current.ID] != 130 || c.state.Usage[old.ID] != 0 {
		t.Fatal("late usage lost or double counted")
	}
	disabled := clone(c.state.Spec)
	disabled.Users[0].Enabled = false
	securityCall(t, c, "/api/apply", "a", Request{Base: c.rev, Spec: disabled}, 200)
	securityCall(t, c, "/api/rollback", "a", Request{Base: c.rev, ID: 1}, 200)
	if c.state.Spec.Users[0].Enabled {
		t.Fatal("disabled account re-enabled")
	}
	disabled.Users = nil
	securityCall(t, c, "/api/apply", "a", Request{Base: c.rev, Spec: disabled}, 200)
	securityCall(t, c, "/api/rollback", "a", Request{Base: c.rev, ID: 1}, 200)
	u := c.state.Spec.Users[0]
	if u.Enabled || u.ID == old.ID || u.ID == current.ID || u.Token == old.Token || u.Password == old.Password {
		t.Fatal("deleted account recovered with stale credentials")
	}
}

func TestCredentialLifecycle(t *testing.T) {
	c := testCtl(t, false)
	a := c.auth
	securityCall(t, c, "/auth/key-register-begin", "a", M{}, 401)
	securityCall(t, c, "/auth/key-register-begin", "v", M{}, 401)
	securityCall(t, c, "/auth/key-other-begin", "", M{}, 404)
	securityCall(t, c, "/auth/key-register-begin", "a", M{"Password": "local-test-only-012345"}, 200)
	if len(a.challenges) != 1 {
		t.Fatal("missing challenge")
	}
	r := httptest.NewRequest("GET", "http://localhost/api/events", nil)
	r.SetPathValue("op", "events")
	r.AddCookie(&http.Cookie{Name: "session", Value: "test"})
	v := browserSession{time.Now().Add(time.Hour), time.Now().Add(time.Minute)}
	a.sessions["test"] = v
	if a.role(r) != "admin" || a.sessions["test"] != v {
		t.Fatal("event stream changed idle timeout")
	}
	v.idle = time.Now().Add(-time.Minute)
	a.sessions["test"] = v
	if a.role(r) != "" {
		t.Fatal("idle session remained active")
	}
	a.sessions["other"] = browserSession{time.Now().Add(time.Hour), time.Now().Add(time.Minute)}
	securityCall(t, c, "/auth/sessions", "a", M{"Password": "local-test-only-012345"}, 200)
	if _, ok := a.sessions["other"]; ok || len(a.challenges) != 0 {
		t.Fatal("old sessions or challenges retained")
	}
}

func TestReloadToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	first, second := token(32), token(32)
	if err := writeFile(path, []byte(first)); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGENT_VIEWER_TOKEN", "")
	t.Setenv("AGENT_VIEWER_TOKEN_FILE", path)
	t.Setenv("AGENT_VIEWER_TOKEN_EXPIRES", time.Now().Add(time.Hour).Format(time.RFC3339))
	v, err := loadToken("viewer")
	if err != nil || !v.matches(first) {
		t.Fatal("token loading failed", err)
	}
	if err = writeFile(path, []byte(second)); err != nil {
		t.Fatal(err)
	}
	if v.matches(first) || !v.matches(second) {
		t.Fatal("rotation failed")
	}
	v.expires = time.Now().Add(-time.Second)
	if v.matches(second) {
		t.Fatal("expired token accepted")
	}
	v.expires = time.Time{}
	if err = os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if v.matches(second) {
		t.Fatal("unsafe token file permissions accepted")
	}
}

func TestCoreIsolationAndUpdates(t *testing.T) {
	t.Setenv("AGENT_ADMIN_TOKEN", token(32))
	dir := t.TempDir()
	cmd := coreCommand(context.Background(), filepath.Join(dir, "core"), dir, "version")
	if !slices.Equal(cmd.Env, []string{"PATH=/usr/bin:/bin", "HOME=" + dir}) {
		t.Fatal("unexpected environment")
	}
	for _, v := range []string{"1.14.9", "1.14.10", "1.14.10-beta", "1.15", "external", "01.16.0"} {
		if newerRelease(v, "1.14.10") {
			t.Fatal("invalid upgrade", v)
		}
	}
	if !newerRelease("1.14.10", "1.14.9") || newerRelease("1.14.10", "external") {
		t.Fatal("version order")
	}
	var rel signedRelease
	if json.Unmarshal([]byte(`{"Core":"xray","Version":"26.11.10","Expires":"2030-01-01T00:00:00Z"}`), &rel) != nil || rel.Core != "xray" || rel.Expires.IsZero() {
		t.Fatal("manifest parsing")
	}
	rel.Expires = time.Now().Add(time.Hour)
	if !rel.permitsUpgrade("26.11.9") {
		t.Fatal("valid upgrade refused")
	}
	for _, expiry := range []time.Time{{}, time.Now().Add(-time.Second)} {
		rel.Expires = expiry
		if rel.permitsUpgrade("26.11.9") {
			t.Fatal("missing or expired manifest accepted")
		}
	}
}

func TestTrustedProxyAndThrottle(t *testing.T) {
	a := Auth{rates: map[string]bucket{}}
	req := httptest.NewRequest("GET", "http://localhost/", nil)
	req.RemoteAddr = "127.0.0.1:5555"
	req.Header.Set("X-Forwarded-For", "192.0.2.4, 192.0.2.7")
	if a.clientIP(req) != "127.0.0.1" {
		t.Fatal("untrusted forwarded address")
	}
	a.proxy = net.ParseIP("127.0.0.1")
	if a.clientIP(req) != "192.0.2.7" || !a.allow(req, "auth", 1) || a.allow(req, "auth", 1) {
		t.Fatal("proxy rate limit")
	}
}
