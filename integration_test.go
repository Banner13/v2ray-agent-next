package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pb "agentnext/proto"
	"google.golang.org/grpc"
)

func TestLoopbackTraffic(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, strings.Repeat("x", 4096)) }))
	defer srv.Close()
	for _, core := range []string{"sing-box", "xray"} {
		t.Run(core, func(t *testing.T) {
			r := realRuntime(t)
			s := sample(t, core, "vless")
			s.Instances[0].Cert = ""
			s.Instances[0].DNS = nil
			target := srv.URL
			if core == "xray" {
				target = mockExit(t, &s)
			}
			if e := r.apply(s.jobs("local", nil)); e != nil {
				t.Fatal(e)
			}
			// Use a real client core to exercise the generated profile on loopback only.
			out, _ := profiles(s.Instances[0], s.Users[0], "")
			p := port(t)
			path := filepath.Join(r.dir, "client.json")
			cfg := M{"inbounds": []M{{"type": "socks", "listen": "127.0.0.1", "listen_port": p}}, "outbounds": []M{out}}
			if e := writeFile(path, encode(cfg)); e != nil {
				t.Fatal(e)
			}
			cmd := exec.Command(r.binary("sing-box"), "run", "-c", path)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			if e := cmd.Start(); e != nil {
				t.Fatal(e)
			}
			defer func() {
				cmd.Process.Kill()
				cmd.Wait()
				if t.Failed() {
					t.Log(stderr.String())
				}
			}()
			time.Sleep(1300 * time.Millisecond)
			proxy, _ := url.Parse("socks5://" + addr("127.0.0.1", p))
			client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}, Timeout: 5 * time.Second}
			resp, e := client.Get(target)
			if e != nil {
				t.Fatal(e)
			}
			data, e := io.ReadAll(resp.Body)
			resp.Body.Close()
			if e != nil || len(data) != 4096 {
				t.Fatal(len(data), e)
			}
			for range 35 {
				if r.stats()[s.Users[0].ID] >= 4096 {
					return
				}
				time.Sleep(100 * time.Millisecond)
			}
			t.Fatal("missing counters", r.stats())
		})
	}
}
func TestAtomicRuntime(t *testing.T) {
	r := realRuntime(t)
	s := sample(t, "xray", "vless")
	old := s.jobs("local", nil)
	if err := r.apply(old); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	s.Instances[0].Port = l.Addr().(*net.TCPAddr).Port
	if err = r.apply(s.jobs("local", nil)); err == nil || digest(r.current()) != digest(old) {
		t.Fatal("did not restore", err)
	}
}
func testCtl(t *testing.T, pg bool) *Controller {
	t.Helper()
	if !pg {
		t.Setenv("AGENT_DATABASE_URL", "")
	}
	for _, name := range []string{"AGENT_ADMIN_TOKEN_FILE", "AGENT_VIEWER_TOKEN_FILE", "AGENT_ADMIN_TOKEN_EXPIRES", "AGENT_VIEWER_TOKEN_EXPIRES", "AGENT_TRUSTED_PROXY", "AGENT_ORIGIN"} {
		t.Setenv(name, "")
	}
	t.Setenv("AGENT_ADMIN_TOKEN", strings.Repeat("a", 32))
	t.Setenv("AGENT_VIEWER_TOKEN", strings.Repeat("v", 32))
	t.Setenv("AGENT_PASSWORD", "local-test-only-012345")
	s, e := openStore(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	c, e := newController(s)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.rt.apply(nil); s.Close() })
	return c
}
func TestCluster(t *testing.T) {
	c := testCtl(t, false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dir := c.db.dir
	for _, n := range []string{"ca", "controller", "edge"} {
		if err := issue(dir, n); err != nil {
			t.Fatal(err)
		}
	}
	endpoint := addr("127.0.0.1", port(t))
	if err := c.cluster(ctx, endpoint); err != nil {
		t.Fatal(err)
	}
	s := sample(t, "xray", "vless")
	s.Nodes = append(s.Nodes, "edge")
	s.Instances[0].Node = "edge"
	if err := c.commit(s, 0, "test", "apply"); err != nil {
		t.Fatal(err)
	}
	cred, e := clusterTLS(filepath.Join(dir, "pki", "edge"), false)
	if e != nil {
		t.Fatal(e)
	}
	conn, e := grpc.NewClient(endpoint, grpc.WithTransportCredentials(cred))
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	client := pb.NewControlClient(conn)
	callCtx, done := context.WithTimeout(ctx, 4*time.Second)
	defer done()
	r := &pb.Report{Name: "other", Status: encode(Report{Boot: token(12)})}
	if _, e = client.Poll(callCtx, r); e == nil {
		t.Fatal("identity mismatch accepted")
	}
	r.Name = "edge"
	a, e := client.Poll(callCtx, r)
	if e != nil {
		t.Fatal(e)
	}
	var jobs Assignment
	if json.Unmarshal(a.Desired, &jobs) != nil || len(jobs) != 1 || jobs["test"].Users[0].Token != "" || jobs["test"].Users[0].Password != "" {
		t.Fatal("wrong assignment")
	}
	r.Applied = a.Revision
	a, e = client.Poll(callCtx, r)
	if e != nil || len(a.Desired) != 0 {
		t.Fatal("not idempotent")
	}
}
func TestWeb(t *testing.T) { webFlow(t, false) }
func TestPostgres(t *testing.T) {
	if os.Getenv("TEST_PG") == "" {
		t.Skip("isolated test database not configured")
	}
	t.Setenv("AGENT_DATABASE_URL", os.Getenv("TEST_PG"))
	webFlow(t, true)
}
func webFlow(t *testing.T, pg bool) {
	c := testCtl(t, pg)
	h := c.handler()
	invoke := func(path string, v any, role string, want int) []byte {
		t.Helper()
		method := "GET"
		if v != nil {
			method = "POST"
		}
		r := httptest.NewRequest(method, "http://localhost"+path, bytes.NewReader(encode(v)))
		r.Header.Set("Content-Type", "application/json")
		if role != "" {
			r.Header.Set("Authorization", "Bearer "+strings.Repeat(role, 32))
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("expected %d got %d %s", want, w.Code, w.Body.String())
		}
		return w.Body.Bytes()
	}
	invoke("/api/config", nil, "", 401)
	invoke("/api/config", nil, "v", 403)
	invoke("/api/status", nil, "v", 200)
	invoke("/auth/login", M{"Password": "incorrect"}, "", 401)
	invoke("/auth/login", M{"Password": "local-test-only-012345"}, "", 200)
	s := sample(t, "xray", "vless")
	s.Nodes = append(s.Nodes, "edge")
	s.Instances[0].Node = "edge"
	invoke("/api/apply", Request{Spec: s}, "v", 403)
	invoke("/api/apply", Request{Spec: s}, "a", 200)
	invoke("/api/apply", Request{Spec: s}, "a", 409)
	u := s.Users[0]
	link := "/s/" + u.Token
	for _, f := range []string{"raw", "clash", "base64", "sing-box"} {
		if len(invoke(link+"?format="+f, nil, "", 200)) == 0 {
			t.Fatal("empty subscription")
		}
	}
	invoke("/api/rotate", Request{Base: 1, User: u.ID}, "a", 200)
	invoke(link, nil, "", 404)
	invoke("/api/rollback", Request{Base: 2, ID: 1}, "a", 200)
	invoke(link, nil, "", 404)
	s.Users[0].Token = c.state.Spec.Users[0].Token
	invoke("/s/"+s.Users[0].Token, nil, "", 200)
	got, id, e := c.db.load(0)
	if e != nil || id != 3 || digest(got) != digest(s) {
		t.Fatal("load", e, id)
	}
	var encrypted []byte
	if e = c.db.QueryRow("SELECT payload FROM revisions WHERE id=1").Scan(&encrypted); e != nil || bytes.Contains(encrypted, []byte(u.Token)) {
		t.Fatal("plaintext")
	}
}
func TestBackupAndExpiry(t *testing.T) {
	s := sample(t, "sing-box", "trojan")
	password := token(12)
	data, e := backup(Snapshot{Spec: s, Usage: Usage{}, Offsets: map[string]Usage{}}, password)
	if e != nil {
		t.Fatal(e)
	}
	x, e := restore(data, password)
	if e != nil || digest(s) != digest(x.Spec) {
		t.Fatal("restore", e)
	}
	data[len(data)-1] ^= 1
	if _, e = restore(data, password); e == nil {
		t.Fatal("accepted corrupt backup")
	}
	s.Users[0].Quota = 10
	if len(s.jobs("local", Usage{s.Users[0].ID: 10})) != 0 {
		t.Fatal("quota ignored")
	}
	s.Users[0].Expires = 1
	if len(s.jobs("local", nil)) != 0 {
		t.Fatal("expiry ignored")
	}
	if _, e = tls.X509KeyPair([]byte(s.Certificates[0].PEM), []byte(s.Certificates[0].Key)); e != nil {
		t.Fatal(e)
	}
}
