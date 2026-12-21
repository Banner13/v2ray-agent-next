package main

import (
	"crypto/subtle"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"syscall"
	"time"
)

type apiToken struct {
	value, path string
	expires     time.Time
}

// Configuration is fixed at startup, but file-backed tokens can be rotated
// by atomic replacement. Never fall back to a stale value on read failure.
func loadToken(role string) (apiToken, error) {
	name := "AGENT_" + strings.ToUpper(role) + "_TOKEN"
	t := apiToken{value: os.Getenv(name), path: os.Getenv(name + "_FILE")}
	if t.value != "" && t.path != "" {
		return t, errors.New(name + " 和 " + name + "_FILE 不能同时设置")
	}
	if raw := os.Getenv(name + "_EXPIRES"); raw != "" {
		var err error
		t.expires, err = time.Parse(time.RFC3339, raw)
		if err != nil {
			return t, errors.New(name + "_EXPIRES 须为 RFC3339 时间")
		}
	}
	if (t.value != "" || t.path != "") && t.read() == "" {
		return t, errors.New(name + " 需至少 32 个字符，令牌文件须为私有普通文件")
	}
	return t, nil
}

func (t apiToken) read() string {
	value := t.value
	if t.path != "" {
		file, err := os.OpenFile(t.path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return ""
		}
		defer file.Close()
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 4096 {
			return ""
		}
		b, err := io.ReadAll(io.LimitReader(file, 4097))
		if err != nil || len(b) > 4096 {
			return ""
		}
		value = strings.TrimSpace(string(b))
	}
	if len(value) < 32 || strings.ContainsAny(value, " \t\r\n") {
		return ""
	}
	return value
}

func (t apiToken) matches(value string) bool {
	if !t.expires.IsZero() && !time.Now().Before(t.expires) {
		return false
	}
	expected := t.read()
	return expected != "" && subtle.ConstantTimeCompare([]byte(value), []byte(expected)) == 1
}

func (a *Auth) bearerRole(r *http.Request) string {
	value, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(value) < 32 {
		return ""
	}
	admin, viewer := a.admin.matches(value), a.viewer.matches(value)
	switch {
	case admin && !viewer:
		return "admin"
	case viewer && !admin:
		return "viewer"
	default:
		return ""
	}
}
