package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	pb "agentnext/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"
)

type Process struct {
	work   Work
	api    int
	secret string
	cmd    *exec.Cmd
	done   chan struct{}
	cancel context.CancelFunc
}
type Runtime struct {
	dir     string
	running map[string]*Process
	mu      sync.Mutex
	totals  Usage
}

func newRuntime(dir string) *Runtime {
	return &Runtime{dir: dir, running: map[string]*Process{}, totals: Usage{}}
}
func (r *Runtime) add(id string, n int64) {
	if n > 0 && id != "" {
		r.mu.Lock()
		r.totals[id] += n
		r.mu.Unlock()
	}
}
func (r *Runtime) stats() Usage { r.mu.Lock(); defer r.mu.Unlock(); return clone(r.totals) }
func (p *Process) alive() bool {
	select {
	case <-p.done:
		return false
	default:
		return true
	}
}
func (p *Process) stop() {
	p.cancel()
	if !p.alive() {
		return
	}
	p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-p.done:
	case <-time.After(3 * time.Second):
		p.cmd.Process.Kill()
		<-p.done
	}
}
func (r *Runtime) file(n string) string      { return filepath.Join(r.dir, "instances", n, "config.json") }
func (r *Runtime) binary(name string) string { return filepath.Join(r.dir, "cores", name) }
func coreCommand(ctx context.Context, binary, dir string, args ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, binary, args...)
	c.Dir = dir
	c.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + c.Dir}
	c.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	return c
}
func (r *Runtime) command(p *Process, path string, test bool, ctx context.Context) *exec.Cmd {
	name := p.work.Instance.Core
	return coreCommand(ctx, r.binary(name), filepath.Dir(path), adapters[name].Args(test, path)...)
}
func (r *Runtime) stage(w Work) (*Process, error) {
	i := w.Instance
	if w.TLS != nil {
		c, e := w.TLS.leaf()
		if e != nil || time.Now().After(c.NotAfter) || time.Now().Before(c.NotBefore) {
			return nil, fmt.Errorf("%s 证书不可用", i.Name)
		}
	}
	if _, e := os.Stat(r.binary(i.Core)); e != nil {
		return nil, fmt.Errorf("请先安装 %s 核心", i.Core)
	}
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		return nil, e
	}
	p := &Process{work: w, api: l.Addr().(*net.TCPAddr).Port, secret: token(24)}
	defer l.Close()
	path := r.file(i.Name) + ".new.json"
	if e = writeFile(path, encode(adapters[i.Core].Render(w, p.api, p.secret))); e != nil {
		return nil, e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	output, e := r.command(p, path, true, ctx).CombinedOutput()
	if e != nil {
		os.Remove(path)
		if os.Getenv("AGENT_TEST_DEBUG") == "1" {
			fmt.Fprintln(os.Stderr, string(output))
		}
		return nil, fmt.Errorf("%s 核心校验失败 (%v)", i.Name, e)
	}
	return p, nil
}
func (r *Runtime) start(p *Process) error {
	i := p.work.Instance
	path := r.file(i.Name)
	if err := writeFile(path, encode(adapters[i.Core].Render(p.work, p.api, p.secret))); err != nil {
		return err
	}
	p.cmd = r.command(p, path, false, context.Background())
	p.done = make(chan struct{})

	if os.Getenv("AGENT_TEST_DEBUG") == "1" {
		p.cmd.Stdout = os.Stderr
		p.cmd.Stderr = os.Stderr
	}
	if err := p.cmd.Start(); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	p.cancel = cancel
	go func() { p.cmd.Wait(); close(p.done); cancel() }()
	for range 80 {
		time.Sleep(50 * time.Millisecond)
		if !p.alive() {

			return fmt.Errorf("%s 启动失败，请检查端口", i.Name)
		}
		c, err := net.DialTimeout("tcp", addr("127.0.0.1", p.api), 100*time.Millisecond)
		if err == nil {
			c.Close()
			time.Sleep(100 * time.Millisecond)
			if p.alive() {
				go r.watch(ctx, p, p.work)
				return nil
			}
		}
	}
	p.stop()
	return fmt.Errorf("%s 管理接口超时", i.Name)
}
func (r *Runtime) current() Assignment {
	out := Assignment{}
	for n, p := range r.running {
		if p.alive() {
			out[n] = p.work
		}
	}
	return out
}
func (r *Runtime) apply(jobs Assignment) error {
	old := r.current()
	if err := r.switchTo(jobs); err != nil {
		if re := r.switchTo(old); re != nil {
			return fmt.Errorf("%v，恢复失败 %v", err, re)
		}
		return err
	}
	return nil
}
func (r *Runtime) switchTo(jobs Assignment) error {
	staged := map[string]*Process{}
	defer func() {
		for n := range staged {
			os.Remove(r.file(n) + ".new.json")
		}
	}()
	for n, w := range jobs {
		if p := r.running[n]; p != nil && p.alive() && digest(p.work) == digest(w) {
			continue
		}
		p, e := r.stage(w)
		if e != nil {
			return e
		}
		staged[n] = p
	}
	for n, p := range r.running {
		_, keep := jobs[n]
		next := staged[n]
		if next == nil && keep {
			continue
		}
		if next != nil && p.alive() && p.updateUsers(next.work) == nil {
			p.work = next.work
			if err := writeFile(r.file(n), encode(adapters["xray"].Render(p.work, p.api, p.secret))); err != nil {
				return err
			}
			os.Remove(r.file(n) + ".new.json")
			delete(staged, n)
			continue
		}
		p.stop()
		delete(r.running, n)
		os.Remove(r.file(n))
	}
	for n, p := range staged {
		if err := r.start(p); err != nil {
			os.Remove(r.file(n))
			return err
		}
		r.running[n] = p
	}
	return nil
}
func (p *Process) client() (*grpc.ClientConn, error) {
	return grpc.NewClient("passthrough:///"+addr("127.0.0.1", p.api), grpc.WithTransportCredentials(insecure.NewCredentials()))
}
func typed(t string, msg proto.Message) *pb.Typed {
	b, _ := proto.Marshal(msg)
	return &pb.Typed{Type: t, Value: b}
}
func (p *Process) updateUsers(w Work) error {
	i := w.Instance
	if i.Core != "xray" || i.protocol() != "vless" || digest(p.work.Instance) != digest(i) || digest(w.TLS) != digest(p.work.TLS) {
		return fmt.Errorf("需要重启")
	}
	c, e := p.client()
	if e != nil {
		return e
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	call := func(name string, msg proto.Message) error {
		return c.Invoke(ctx, "/xray.app.proxyman.command.HandlerService/AlterInbound", &pb.Alter{Tag: "entry", Operation: typed("xray.app.proxyman.command."+name+"UserOperation", msg)}, &emptypb.Empty{})
	}
	has := func(users []User, id string) bool {
		return slices.ContainsFunc(users, func(u User) bool { return u.ID == id })
	}
	for _, u := range p.work.Users {
		if !has(w.Users, u.ID) {
			if e = call("Remove", &pb.Remove{Email: u.ID}); e != nil {
				return e
			}
		}
	}
	for _, u := range w.Users {
		if !has(p.work.Users, u.ID) {
			a := &pb.Account{Id: u.ID, Encryption: "none"}
			if i.Protocol == "reality" {
				a.Flow = "xtls-rprx-vision"
			}
			if e = call("Add", &pb.Add{User: &pb.User{Email: u.ID, Account: typed("xray.proxy.vless.Account", a)}}); e != nil {
				return e
			}
		}
	}
	return nil
}
func (r *Runtime) watch(ctx context.Context, p *Process, w Work) {
	c, e := p.client()
	if e != nil {
		return
	}
	defer c.Close()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if w.Instance.Core == "xray" {
				result := &pb.Counters{}
				qctx, cancel := context.WithTimeout(ctx, time.Second)
				e = c.Invoke(qctx, "/xray.app.stats.command.StatsService/QueryStats", &pb.Query{Reset_: true}, result)
				cancel()
				if e == nil {
					for _, v := range result.Stat {
						parts := strings.Split(v.Name, ">>>")
						if len(parts) != 4 {
							continue
						}
						if parts[0] == "user" {
							r.add(parts[1], v.Value)
						}
						if parts[0] == "inbound" && parts[1] == "entry" {
							r.add("@"+w.Instance.Name, v.Value)
						}
					}
				}
			} else {
				r.stream(ctx, c, p.secret, w)
			}
		}
	}
}
func (r *Runtime) stream(ctx context.Context, c *grpc.ClientConn, secret string, w Work) {
	ctx, cancel := context.WithCancel(metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+secret))
	defer cancel()
	stream, e := c.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true}, "/daemon.StartedService/SubscribeConnections")
	if e != nil {
		return
	}
	if stream.SendMsg(&pb.Watch{Interval: int64(time.Second)}) != nil {
		return
	}
	stream.CloseSend()
	users := map[string]string{}
	for _, u := range w.Users {
		users[u.Name] = u.ID
		users[u.ID] = u.ID
	}
	ids := map[string]string{}
	counted := Usage{}
	for {
		var events pb.Events
		if err := stream.RecvMsg(&events); err != nil {
			if os.Getenv("AGENT_TEST_DEBUG") == "1" {
				fmt.Fprintln(os.Stderr, err)
			}
			return
		}

		if events.Reset_ {
			ids = map[string]string{}
			counted = Usage{}
		}
		for _, v := range events.Events {
			if conn := v.Connection; conn != nil {
				ids[conn.Id] = users[conn.User]
				if v.Id == "" {
					v.Id = conn.Id
				}
			}
			n := v.UplinkDelta + v.DownlinkDelta
			if conn := v.Connection; conn != nil {
				total := conn.UplinkTotal + conn.DownlinkTotal
				n = max(0, total-counted[v.Id])
				if events.Reset_ {
					n = 0
				}
				counted[v.Id] = total
			} else {
				counted[v.Id] += n
			}
			r.add(ids[v.Id], n)
			r.add("@"+w.Instance.Name, n)
			if v.Type == 2 {
				delete(ids, v.Id)
				delete(counted, v.Id)
			}
		}
	}
}
func (r *Runtime) status() map[string]string {
	out := map[string]string{}
	for k, p := range r.running {
		if p.alive() {
			out[k] = "running:" + strconv.Itoa(p.cmd.Process.Pid)
		} else {
			out[k] = "stopped"
		}
	}
	return out
}
