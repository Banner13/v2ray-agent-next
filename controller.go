package main

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	pb "agentnext/proto"
	"github.com/caddyserver/certmagic"
	"go.opentelemetry.io/otel"
)

type Report struct {
	Resources
	Seen                 int64
	Running              map[string]string
	Applied, Error, Boot string
	Traffic              Usage
}
type Controller struct {
	pb.UnimplementedControlServer
	sync.Mutex
	db      *Store
	rt      *Runtime
	state   Snapshot
	retired revocations
	rev     int64
	boot    string
	nodes   map[string]Report
	lastErr string
	auth    *Auth
}

func newController(s *Store) (*Controller, error) {
	spec, id, e := s.load(0)
	if e != nil {
		return nil, e
	}
	a, e := newAuth(s)
	if e != nil {
		return nil, e
	}
	c := &Controller{db: s, rev: id, rt: newRuntime(s.dir), nodes: map[string]Report{}, boot: token(12), auth: a}
	c.state = Snapshot{Spec: spec, Usage: Usage{}, Offsets: map[string]Usage{}}
	if e = s.get("revocations", &c.retired); e != nil && !errors.Is(e, sql.ErrNoRows) {
		return nil, e
	}
	var met Snapshot
	if e = s.get("meters", &met); e == nil {
		c.state.Usage = met.Usage
		c.state.Offsets = met.Offsets
	} else if !errors.Is(e, sql.ErrNoRows) {
		return nil, e
	}
	return c, nil
}
func (c *Controller) commit(spec Spec, base int64, actor, action string) error {
	_, span := otel.Tracer("agent").Start(context.Background(), "config.apply")
	defer span.End()
	if base != c.rev {
		return errors.New("版本冲突，请刷新后重试")
	}
	if action == "apply" {
		spec.inherit(c.state.Spec)
	}
	if e := spec.normalize(); e != nil {
		return e
	}
	if e := c.retired.check(spec.Users); e != nil {
		return e
	}
	diff := changes(c.state.Spec, spec)
	if len(diff) == 0 && action == "apply" {
		return nil
	}
	old := c.rt.current()
	if e := c.rt.apply(spec.jobs("local", c.state.Usage)); e != nil {
		return e
	}
	next := c.state
	next.Spec = spec
	retired := c.retired.advance(c.state.Spec.Users, spec.Users, action == "reset")
	if e := c.db.save(c.rev+1, actor, action+" "+strings.Join(diff, " / "), next, retired); e != nil {
		return errors.Join(e, c.rt.apply(old))
	}
	c.retired = retired
	c.rev++
	c.state.Spec = spec
	c.lastErr = ""
	c.db.audit(actor, fmt.Sprintf("%s #%d", action, c.rev))
	return nil
}
func (c *Controller) meter(node string, r Report) {
	key := node + "/" + r.Boot
	prev := c.state.Offsets[key]
	for id, v := range r.Traffic {
		if v > prev[id] && v >= 0 {
			if account := c.billingID(id); account != "" {
				c.state.Usage[account] += v - prev[id]
			}
		}
	}
	for k := range c.state.Offsets {
		if strings.HasPrefix(k, node+"/") {
			delete(c.state.Offsets, k)
		}
	}
	if prev == nil {
		prev = Usage{}
	}
	for id, v := range r.Traffic {
		prev[id] = max(prev[id], v)
	}
	c.state.Offsets[key] = prev
}
func (c *Controller) flush() error {
	return c.db.set("meters", Snapshot{Usage: c.state.Usage, Offsets: c.state.Offsets})
}
func (c *Controller) tick() {
	c.Lock()
	defer c.Unlock()
	c.meter("local", Report{Boot: c.boot, Traffic: c.rt.stats()})
	if err := c.flush(); err != nil {
		c.lastErr = err.Error()
		return
	}
	if err := c.rt.apply(c.state.Spec.jobs("local", c.state.Usage)); err != nil {
		if c.lastErr != err.Error() {
			c.db.audit("system", err.Error())
		}
		c.lastErr = err.Error()
	} else {
		c.lastErr = ""
	}
}
func (c *Controller) alerts() []string {
	a := []string{}
	if c.lastErr != "" {
		a = append(a, c.lastErr)
	}
	for _, n := range c.state.Spec.Nodes {
		if n == "local" {
			continue
		}
		r := c.nodes[n]
		if time.Now().Unix()-r.Seen > 20 {
			a = append(a, n+" 节点离线")
		} else if r.Error != "" {
			a = append(a, n+" 配置应用失败")
		} else if digest(c.state.Spec.jobs(n, c.state.Usage)) != r.Applied {
			a = append(a, n+" 等待同步")
		}
	}
	for _, cert := range c.state.Spec.Certificates {
		leaf, err := cert.leaf()
		if err != nil || time.Until(leaf.NotAfter) < 14*24*time.Hour {
			a = append(a, cert.Name+" 证书待更新")
		}
	}
	for _, u := range c.state.Spec.Users {
		if u.Enabled && !u.active(c.state.Usage) {
			a = append(a, u.Name+" 到期或达到额度")
		}
	}
	return a
}

// Construct a separate monitoring response. Never forward user counters,
// worker-supplied strings, raw errors or credentials to viewers.
func (c *Controller) summaryFor(role string) M {
	if role == "admin" {
		return c.summary()
	}
	type nodeStats struct {
		Resources
		Seen    int64
		Running int
	}
	now := time.Now().Unix()
	nodes := map[string]nodeStats{"local": {resources(), now, len(c.rt.current())}}
	for _, name := range c.state.Spec.Nodes {
		if name != "local" {
			r := c.nodes[name]
			nodes[name] = nodeStats{r.Resources, r.Seen, len(r.Running)}
		}
	}
	usage := Usage{}
	for _, i := range c.state.Spec.Instances {
		usage["@"+i.Name] = c.state.Usage["@"+i.Name]
	}
	return M{"Revision": c.rev, "Nodes": nodes, "Usage": usage, "AlertCount": len(c.alerts()), "Time": now, "Users": len(c.state.Spec.Users), "Instances": len(c.state.Spec.Instances)}
}

func (c *Controller) summary() M {
	nodes := clone(c.nodes)
	for name := range nodes {
		if !slices.Contains(c.state.Spec.Nodes, name) {
			delete(nodes, name)
		}
	}
	nodes["local"] = Report{Resources: resources(), Seen: time.Now().Unix(), Running: c.rt.status(), Applied: fmt.Sprint(c.rev)}
	return M{"Revision": c.rev, "Nodes": nodes, "Usage": c.state.Usage, "Alerts": c.alerts(), "Versions": versions(c.db.dir), "Time": time.Now().Unix(), "Users": len(c.state.Spec.Users), "Instances": len(c.state.Spec.Instances)}
}
func (c *Controller) run(ctx context.Context) {
	tick := time.NewTicker(4 * time.Second)
	defer tick.Stop()
	hourly := time.NewTicker(time.Hour)
	defer hourly.Stop()
	daily := time.NewTicker(24 * time.Hour)
	defer daily.Stop()
	go c.renew(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			c.tick()
		case <-hourly.C:
			go c.renew(ctx)
		case <-daily.C:
			if password := os.Getenv("AGENT_BACKUP_PASSWORD"); password != "" {
				if e := c.autoBackup(password); e != nil {
					log.Print("backup failed: ", e)
					c.db.audit("system", "backup failed")
				}
			}
			if os.Getenv("AGENT_AUTO_UPDATE") == "1" {
				go c.update(ctx)
			}
		}
	}
}
func (c *Controller) autoBackup(password string) error {
	c.Lock()
	x := clone(c.state)
	c.Unlock()
	b, e := backup(x, password)
	if e != nil {
		return e
	}
	dir := filepath.Join(c.db.dir, "backups")
	if e = writeFile(filepath.Join(dir, time.Now().UTC().Format("20060102")+".age"), b); e != nil {
		return e
	}
	files, _ := filepath.Glob(filepath.Join(dir, "????????.age"))
	if len(files) > 7 {
		for _, f := range files[:len(files)-7] {
			if err := os.Remove(f); err != nil {
				return err
			}
		}
	}
	c.db.audit("system", "backup completed")
	return nil
}
func (c *Controller) renew(ctx context.Context) {
	c.Lock()
	certs := clone(c.state.Spec.Certificates)
	c.Unlock()
	for _, cert := range certs {
		if !cert.Automatic || os.Getenv("AGENT_ACME_AGREE") != "1" {
			continue
		}
		leaf, e := cert.leaf()
		if e == nil && time.Until(leaf.NotAfter) > 30*24*time.Hour {
			continue
		}
		cfg := certmagic.NewDefault()
		if e = cfg.ManageSync(ctx, []string{cert.Domain}); e != nil {
			c.db.audit("system", "ACME failed "+cert.Name)
			continue
		}
		key, e := cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: cert.Domain})
		if e != nil || key == nil {
			continue
		}
		updated, e := fromTLS(cert, *key)
		if e != nil {
			continue
		}
		c.Lock()
		spec := clone(c.state.Spec)
		j := slices.Index(spec.Certificates, cert)
		if j >= 0 {
			spec.Certificates[j] = updated
			if e = c.commit(spec, c.rev, "system", "ACME"); e != nil {
				c.db.audit("system", "certificate apply failed")
			}
		}
		c.Unlock()
	}
}
