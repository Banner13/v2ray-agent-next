package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/caddyserver/certmagic"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/libdns/cloudflare"
	"github.com/spf13/cobra"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	sdk "go.opentelemetry.io/otel/sdk/trace"
	"go.yaml.in/yaml/v3"
)

const version = "1.0.1"

var dir, address, cluster, endpoint string

func main() {
	syscall.Umask(0077)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	root := &cobra.Command{Use: "agent", Version: version, Short: "Agent Next · 网络服务管理", SilenceUsage: true}
	root.PersistentFlags().StringVar(&dir, "data", "./state", "数据目录")
	root.PersistentFlags().StringVar(&endpoint, "url", "http://127.0.0.1:9080", "管理服务地址")
	add := func(use, help string, count int, fn func([]string) error) *cobra.Command {
		cmd := &cobra.Command{Use: use, Short: help, Args: cobra.ExactArgs(count), RunE: func(_ *cobra.Command, args []string) error {
			var e error
			dir, e = filepath.Abs(dir)
			if e != nil {
				return e
			}
			return fn(args)
		}}
		root.AddCommand(cmd)
		return cmd
	}
	serve := add("serve", "启动控制器与 Web 界面", 0, func(_ []string) error {
		return withStore(func(s *Store) error {
			if os.Getenv("AGENT_ADMIN_TOKEN") == "" && os.Getenv("AGENT_ADMIN_TOKEN_FILE") == "" {
				path := filepath.Join(dir, "admin.token")
				_, e := os.Lstat(path)
				if os.IsNotExist(e) {
					e = createOnly(path, []byte(token(32)))
				}
				if e != nil {
					return e
				}
				if e = os.Setenv("AGENT_ADMIN_TOKEN_FILE", path); e != nil {
					return e
				}
			}
			if os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT") != "" {
				exporter, e := otlptracehttp.New(ctx)
				if e != nil {
					return e
				}
				tp := sdk.NewTracerProvider(sdk.WithBatcher(exporter))
				defer tp.Shutdown(context.Background())
				otel.SetTracerProvider(tp)
			}
			certmagic.Default.Storage = &certmagic.FileStorage{Path: filepath.Join(dir, "acme")}
			certmagic.DefaultACME.Email = os.Getenv("AGENT_ACME_EMAIL")
			certmagic.DefaultACME.Agreed = os.Getenv("AGENT_ACME_AGREE") == "1"
			if t := os.Getenv("AGENT_DNS_TOKEN"); t != "" {
				certmagic.DefaultACME.DNS01Solver = &certmagic.DNS01Solver{DNSManager: certmagic.DNSManager{DNSProvider: &cloudflare.Provider{APIToken: t}}}
			}
			c, e := newController(s)
			if e != nil {
				return e
			}
			return c.serve(ctx, address, cluster)
		})
	})
	serve.Flags().StringVar(&address, "listen", "127.0.0.1:9080", "Web 监听地址")
	serve.Flags().StringVar(&cluster, "cluster", "", "mTLS gRPC 监听地址")
	add("issue NAME", "签发 ca、controller 或节点身份", 1, func(a []string) error { return issue(dir, a[0]) })
	add("node NAME HOST:PORT", "运行远程节点", 2, func(a []string) error {
		if !ident.MatchString(a[0]) {
			return errors.New("节点名称错误")
		}
		return withStore(func(s *Store) error { return worker(ctx, s, a[0], a[1]) })
	})
	add("install CORE", "离线控制器下安装固定版本的 xray 或 sing-box", 1, func(a []string) error {
		return withStore(func(s *Store) error {
			r := pinned(a[0])
			b, e := download(ctx, r)
			if e != nil {
				return e
			}
			return newRuntime(dir).install(r, b)
		})
	})
	add("migrate DIRECTORY FILE", "只读导入旧目录为待审核配置", 2, func(a []string) error { return migrate(a[0], a[1]) })
	add("tui", "终端监控", 0, func(_ []string) error { _, e := tea.NewProgram(panel{}).Run(); return e })
	for name, desc := range map[string]string{"status": "运行状态", "history": "版本历史", "config": "导出完整配置（含密钥）", "audit": "审计事件", "plan FILE": "预览 JSON/YAML 变更", "apply FILE": "发布配置", "rollback ID": "恢复历史版本", "backup FILE": "加密备份", "restore FILE": "恢复备份", "restart": "重启本机实例", "rotate USER": "重置用户订阅", "reset USER": "重置用户 UUID、密码与订阅令牌", "renew": "触发证书维护"} {
		add(name, desc, len(strings.Fields(name))-1, func(a []string) error { return cli(strings.Fields(name)[0], a) })
	}
	if root.ExecuteContext(ctx) != nil {
		os.Exit(1)
	}
}
func withStore(fn func(*Store) error) error {
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	info, e := os.Stat(dir)
	if e != nil {
		return e
	}
	if info.Mode().Perm()&0077 != 0 {
		return errors.New("数据目录必须为私有目录 (0700)")
	}
	f, e := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return e
	}
	defer f.Close()
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errors.New("该目录已有服务运行")
	}
	s, e := openStore(dir)
	if e != nil {
		return e
	}
	defer s.Close()
	return fn(s)
}
func call(op string, x any) ([]byte, error) {
	method := "GET"
	var body io.Reader
	if x != nil {
		method = "POST"
		body = bytes.NewReader(encode(x))
	}
	req, e := http.NewRequest(method, strings.TrimSuffix(endpoint, "/")+"/api/"+op, body)
	if e != nil {
		return nil, e
	}
	if req.URL.Scheme != "https" && req.URL.Hostname() != "127.0.0.1" && req.URL.Hostname() != "localhost" {
		return nil, errors.New("远程 API 需使用 HTTPS")
	}
	admin, e := loadToken("admin")
	if e != nil {
		return nil, e
	}
	if admin.value == "" && admin.path == "" {
		admin.path = filepath.Join(dir, "admin.token")
	}
	t := admin.read()
	if t == "" {
		return nil, errors.New("管理员令牌缺失、过短或文件权限不安全")
	}
	req.Header.Set("Authorization", "Bearer "+t)
	req.Header.Set("Content-Type", "application/json")
	resp, e := (&http.Client{Timeout: 3 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if e != nil {
		return nil, e
	}
	defer resp.Body.Close()
	b, e := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return nil, errors.New(string(b))
	}
	return b, e
}
func cli(op string, args []string) error {
	var input any
	switch op {
	case "status", "history", "config", "audit":
	default:
		b, e := call("status", nil)
		if e != nil {
			return e
		}
		var s struct{ Revision int64 }
		if e = json.Unmarshal(b, &s); e != nil {
			return e
		}
		q := Request{Base: s.Revision}
		switch op {
		case "plan", "apply":
			data, e := os.ReadFile(args[0])
			if e != nil {
				return e
			}
			var y map[string]any
			if e = yaml.Unmarshal(data, &y); e != nil {
				return e
			}
			if _, ok := y["Spec"]; ok {
				var doc struct {
					Revision int64
					Spec     Spec
					Origin   string
					Changes  []string
				}
				if e = decode(bytes.NewReader(encode(y)), &doc); e != nil {
					return e
				}
				q.Base = doc.Revision
				q.Spec = doc.Spec
			} else if e = decode(bytes.NewReader(encode(y)), &q.Spec); e != nil {
				return e
			}
		case "rollback":
			q.ID, e = strconv.ParseInt(args[0], 10, 64)
			if e != nil {
				return e
			}
		case "rotate", "reset":
			q.User = args[0]
		case "restore", "backup":
			q.Password = os.Getenv("AGENT_BACKUP_PASSWORD")
			if op == "restore" {
				q.File, e = os.ReadFile(args[0])
				if e != nil {
					return e
				}
			}
		}
		input = q
	}
	b, e := call(op, input)
	if e != nil {
		return e
	}
	if op == "backup" {
		return createOnly(args[0], b)
	}
	var pretty bytes.Buffer
	if e = json.Indent(&pretty, b, "", "  "); e != nil {
		return e
	}
	fmt.Println(pretty.String())
	return nil
}
func createOnly(path string, b []byte) error {
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	defer f.Close()
	_, e = f.Write(b)
	return e
}

type panel struct{ display string }

func (panel) Init() tea.Cmd { return refresh }
func refresh() tea.Msg {
	b, e := call("status", nil)
	if e != nil {
		return e.Error()
	}
	var buf bytes.Buffer
	json.Indent(&buf, b, "", "  ")
	return buf.String()
}
func (p panel) View() string { return "Agent Next · 运行状态  [q 退出]\n" + p.display + "\n" }
func (p panel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch v := msg.(type) {
	case tea.KeyMsg:
		if v.String() == "q" || v.String() == "ctrl+c" {
			return p, tea.Quit
		}
	case string:
		p.display = v
		return p, tea.Tick(3*time.Second, func(time.Time) tea.Msg { return refresh() })
	}
	return p, nil
}
