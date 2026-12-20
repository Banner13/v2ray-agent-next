package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

//go:embed web/dist
var ui embed.FS

func respond(w http.ResponseWriter, x any) {
	w.Header().Set("Content-Type", "application/json")
	w.Write(encode(x))
}
func decode(r io.Reader, x any) error {
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	if e := d.Decode(x); e != nil {
		return e
	}
	if d.Decode(&struct{}{}) != io.EOF {
		return errors.New("invalid trailing input")
	}
	return nil
}

type Request struct {
	Base, ID   int64
	Spec       Spec
	Password   string
	File       []byte
	Core, User string
}

func (c *Controller) api(w http.ResponseWriter, r *http.Request) {
	role := c.auth.role(r)
	if role == "" {
		http.Error(w, "请先登录", 401)
		return
	}
	op := r.PathValue("op")
	if r.Method == "GET" {
		if op == "events" {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("X-Accel-Buffering", "no")
			tick := time.NewTicker(3 * time.Second)
			defer tick.Stop()
			for {
				c.Lock()
				data := encode(c.summary())
				c.Unlock()
				if _, e := fmt.Fprintf(w, "data: %s\n\n", data); e != nil {
					return
				}
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				select {
				case <-r.Context().Done():
					return
				case <-tick.C:
					if c.auth.role(r) == "" {
						return
					}
				}
			}
		}
		c.Lock()
		defer c.Unlock()
		switch op {
		case "status":
			respond(w, c.summary())
			return
		case "metrics":
			m := c.summary()
			w.Header().Set("Content-Type", "text/plain; version=0.0.4")
			fmt.Fprintf(w, "agent_revision %d\nagent_users %d\nagent_alerts %d\n", c.rev, len(c.state.Spec.Users), len(m["Alerts"].([]string)))
			for n, r := range m["Nodes"].(map[string]Report) {
				fmt.Fprintf(w, "agent_node_cpu_percent{node=%q} %d\nagent_node_memory_bytes{node=%q} %d\n", n, r.CPU, n, r.Memory)
			}
			for _, i := range c.state.Spec.Instances {
				fmt.Fprintf(w, "agent_instance_bytes_total{instance=%q} %d\n", i.Name, c.state.Usage["@"+i.Name])
			}
			return
		case "history":
			respond(w, c.db.history(false))
			return
		case "audit":
			respond(w, c.db.history(true))
			return
		}
		if role != "admin" {
			http.Error(w, "只读权限", 403)
			return
		}
		switch op {
		case "config":
			respond(w, M{"Revision": c.rev, "Spec": c.state.Spec, "Origin": c.auth.origin})
		case "qr":
			for _, u := range c.state.Spec.Users {
				if u.ID == r.URL.Query().Get("id") {
					base := c.auth.origin
					if base == "" {
						base = "http://" + r.Host
						if r.TLS != nil {
							base = "https://" + r.Host
						}
					}
					qr(w, base+"/s/"+u.Token)
					return
				}
			}
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
		return
	}
	if role != "admin" {
		http.Error(w, "只读权限", 403)
		return
	}
	var in Request
	if e := decode(r.Body, &in); e != nil {
		http.Error(w, e.Error(), 400)
		return
	}
	if op == "backup" {
		c.Lock()
		x := clone(c.state)
		c.Unlock()
		b, e := backup(x, in.Password)
		if e != nil {
			http.Error(w, e.Error(), 400)
			return
		}
		c.db.audit(role, "backup")
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(b)
		return
	}
	var restored Snapshot
	var binary *artifact
	var err error
	if op == "restore" {
		restored, err = restore(in.File, in.Password)
	}
	if op == "install" {
		binary, err = download(r.Context(), pinned(in.Core))
	}
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	c.Lock()
	defer c.Unlock()
	if in.Base != c.rev {
		http.Error(w, "版本冲突，请刷新后重试", 409)
		return
	}
	switch op {
	case "plan":
		in.Spec.inherit(c.state.Spec)
		if err = in.Spec.normalize(); err == nil {
			respond(w, M{"Changes": changes(c.state.Spec, in.Spec), "Spec": in.Spec, "Revision": c.rev})
			return
		}
	case "apply":
		err = c.commit(in.Spec, in.Base, role, op)
	case "rollback":
		var spec Spec
		if in.ID < 1 {
			err = errors.New("请选择有效版本")
			break
		}
		spec, _, err = c.db.load(in.ID)
		if err == nil {
			err = c.commit(spec, in.Base, role, fmt.Sprintf("rollback #%d", in.ID))
		}
	case "restore":
		prev := c.state
		c.state.Usage = restored.Usage
		c.state.Offsets = restored.Offsets
		c.state.Offsets["local/"+c.boot] = c.rt.stats()
		err = c.commit(restored.Spec, in.Base, role, op)
		if err != nil {
			c.state = prev
		}
	case "rotate":
		spec := clone(c.state.Spec)
		j := slices.IndexFunc(spec.Users, func(u User) bool { return u.ID == in.User })
		if j < 0 {
			err = errors.New("用户不存在")
			break
		}
		spec.Users[j].Token = token(32)
		err = c.commit(spec, in.Base, role, op)
	case "install":
		err = c.rt.install(pinned(in.Core), binary)
		if err == nil {
			c.db.audit(role, "install "+in.Core)
		}
	case "restart":
		old := c.rt.current()
		if err = c.rt.apply(nil); err == nil {
			err = c.rt.apply(old)
		}
		c.db.audit(role, "restart")
	case "renew":
		go c.renew(context.WithoutCancel(r.Context()))
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), 422)
		return
	}
	respond(w, M{"Revision": c.rev})
}
func (c *Controller) handler() http.Handler {
	mux := http.NewServeMux()
	root, _ := fs.Sub(ui, "web/dist")
	mux.Handle("GET /", http.FileServerFS(root))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { respond(w, M{"version": version}) })
	mux.HandleFunc("POST /auth/{op}", func(w http.ResponseWriter, r *http.Request) { c.auth.handle(w, r, c.auth.role(r)) })
	mux.HandleFunc("GET /s/{token}", c.subscribe)
	mux.HandleFunc("GET /api/{op}", c.api)
	mux.HandleFunc("POST /api/{op}", c.api)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'")
		h, _, e := net.SplitHostPort(r.Host)
		if e != nil {
			h = r.Host
		}
		external, _ := url.Parse(c.auth.origin)
		if !net.ParseIP(h).IsLoopback() && h != "localhost" && (external == nil || external.Host != r.Host) {
			http.Error(w, "invalid host", 403)
			return
		}
		if r.Method == "POST" {
			origin := r.Header.Get("Origin")
			expected := c.auth.origin
			if expected == "" {
				expected = "http://" + r.Host
				if r.TLS != nil {
					expected = "https://" + r.Host
				}
			}
			if origin != "" && origin != expected || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				http.Error(w, "请求来源或类型无效", 403)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 12<<20)
		}
		mux.ServeHTTP(w, r)
	})
}
func (c *Controller) serve(ctx context.Context, address, cluster string) error {
	h, _, e := net.SplitHostPort(address)
	if e != nil {
		return e
	}
	crt, key := os.Getenv("AGENT_TLS_CERT"), os.Getenv("AGENT_TLS_KEY")
	if !net.ParseIP(h).IsLoopback() && (crt == "" || key == "" || !strings.HasPrefix(c.auth.origin, "https://")) {
		return errors.New("非回环监听请配置 AGENT_ORIGIN 和 TLS 证书")
	}
	if cluster != "" {
		if e = c.cluster(ctx, cluster); e != nil {
			return e
		}
	}
	listener, e := net.Listen("tcp", address)
	if e != nil {
		return e
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	srv := http.Server{Handler: c.handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
	c.tick()
	go c.run(ctx)
	go func() { <-ctx.Done(); srv.Close() }()
	fmt.Println("Agent Next", version, listener.Addr(), "data", filepath.Clean(c.db.dir))
	if crt != "" {
		e = srv.ServeTLS(listener, crt, key)
	} else {
		e = srv.Serve(listener)
	}
	cancel()
	c.Lock()
	defer c.Unlock()
	c.rt.apply(nil)
	if errors.Is(e, http.ErrServerClosed) {
		return nil
	}
	return e
}
