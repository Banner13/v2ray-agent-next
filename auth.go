package main

import (
	"bytes"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	wa "github.com/go-webauthn/webauthn/webauthn"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"
)

type Account struct {
	ID             string
	Password       []byte
	TOTP, LastCode string
	LastStep       int64
	Keys           []wa.Credential
}

func (a Account) WebAuthnID() []byte                   { return []byte(a.ID) }
func (a Account) WebAuthnName() string                 { return "admin" }
func (a Account) WebAuthnDisplayName() string          { return "Administrator" }
func (a Account) WebAuthnCredentials() []wa.Credential { return a.Keys }

type challenge struct {
	v     *wa.SessionData
	reg   bool
	owner string
	until time.Time
}
type bucket struct {
	count   int
	expires time.Time
}
type browserSession struct {
	expires, idle time.Time
}
type enrollment struct {
	secret, owner string
	until         time.Time
}

type Auth struct {
	sync.Mutex
	db            *Store
	account       Account
	sessions      map[string]browserSession
	challenges    map[string]challenge
	pending       enrollment
	admin, viewer apiToken
	proxy         net.IP
	rateMu        sync.Mutex
	rates         map[string]bucket
	origin        string
}

func newAuth(s *Store) (*Auth, error) {
	a := &Auth{db: s, sessions: map[string]browserSession{}, challenges: map[string]challenge{}, rates: map[string]bucket{}, origin: os.Getenv("AGENT_ORIGIN")}
	var e error
	if a.admin, e = loadToken("admin"); e != nil {
		return nil, e
	}
	if a.viewer, e = loadToken("viewer"); e != nil {
		return nil, e
	}
	if a.viewer.matches(a.admin.read()) {
		return nil, errors.New("管理员和只读令牌必须不同")
	}
	if raw := os.Getenv("AGENT_TRUSTED_PROXY"); raw != "" {
		a.proxy = net.ParseIP(raw)
		if a.proxy == nil {
			return nil, errors.New("AGENT_TRUSTED_PROXY 须为单个 IP")
		}
	}
	if a.origin != "" {
		u, err := url.Parse(a.origin)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || a.origin != "https://"+u.Host {
			return nil, errors.New("AGENT_ORIGIN 须为 HTTPS 根地址，不含路径或末尾斜线")
		}
	}
	e = s.get("account", &a.account)
	if errors.Is(e, sql.ErrNoRows) {
		password := os.Getenv("AGENT_PASSWORD")
		if password == "" {
			password = token(16)
			if e = writeFile(filepath.Join(s.dir, "initial-password"), []byte(password+"\n")); e != nil {
				return nil, e
			}
		}
		if len(password) < 12 {
			return nil, errors.New("AGENT_PASSWORD 至少 12 位")
		}
		a.account.ID = token(24)
		a.account.Password, e = bcrypt.GenerateFromPassword([]byte(password), 12)
		if e != nil {
			return nil, e
		}
		e = s.set("account", a.account)
	}
	return a, e
}
func (a *Auth) clientIP(r *http.Request) string {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if a.proxy != nil && a.proxy.Equal(net.ParseIP(ip)) {
		chain := r.Header.Values("X-Forwarded-For")
		if len(chain) > 0 {
			last := chain[len(chain)-1]
			if client := net.ParseIP(strings.TrimSpace(last[strings.LastIndexByte(last, ',')+1:])); client != nil {
				return client.String()
			}
		}
	}
	return ip
}

func (a *Auth) allow(r *http.Request, group string, max int) bool {
	a.rateMu.Lock()
	defer a.rateMu.Unlock()
	now := time.Now()
	if len(a.rates) >= 4096 {
		for k, b := range a.rates {
			if !now.Before(b.expires) {
				delete(a.rates, k)
			}
		}
	}
	consume := func(k string, limit int) bool {
		v, found := a.rates[k]
		if !found && len(a.rates) >= 4096 {
			return false
		}
		if !now.Before(v.expires) {
			v = bucket{expires: now.Add(time.Minute)}
		}
		if v.count >= limit {
			return false
		}
		v.count++
		a.rates[k] = v
		return true
	}
	return consume(group+"/"+a.clientIP(r), max) && (group != "auth" || consume("auth-global", 120))
}
func cookie(r *http.Request, key string) string {
	v, e := r.Cookie(key)
	if e != nil {
		return ""
	}
	return v.Value
}
func (a *Auth) role(r *http.Request) string {
	if r.Header.Get("Authorization") != "" {
		return a.bearerRole(r)
	}
	a.Lock()
	defer a.Unlock()
	return a.sessionRole(r)
}

// The event stream rechecks expiry without turning background traffic into activity.
func (a *Auth) sessionRole(r *http.Request) string {
	id := cookie(r, "session")
	v := a.sessions[id]
	now := time.Now()
	if !now.Before(v.idle) || !now.Before(v.expires) {
		delete(a.sessions, id)
		return ""
	}
	if r.PathValue("op") != "events" {
		v.idle = now.Add(30 * time.Minute)
		a.sessions[id] = v
	}
	return "admin"
}
func (a *Auth) put(w http.ResponseWriter, r *http.Request, key, value string, age int) {
	http.SetCookie(w, &http.Cookie{Name: key, Value: value, Path: "/", MaxAge: age, HttpOnly: true, Secure: r.TLS != nil || strings.HasPrefix(a.origin, "https://"), SameSite: http.SameSiteStrictMode})
}
func (a *Auth) session(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	delete(a.sessions, cookie(r, "session"))
	for k, t := range a.sessions {
		if !now.Before(t.expires) || !now.Before(t.idle) {
			delete(a.sessions, k)
		}
	}
	id := token(32)
	a.sessions[id] = browserSession{now.Add(8 * time.Hour), now.Add(30 * time.Minute)}
	a.put(w, r, "session", id, 28800)
}
func (a *Auth) invalidate() {
	clear(a.sessions)
	clear(a.challenges)
	a.pending = enrollment{}
}

func (u *Account) verifyCode(code string) bool {
	if u.TOTP == "" || len(code) != 6 || code == u.LastCode {
		return false
	}
	step := time.Now().Unix() / 30
	for _, n := range []int64{step, step - 1, step + 1} {
		if n <= u.LastStep {
			continue
		}
		want, err := totp.GenerateCode(u.TOTP, time.Unix(n*30, 0))
		if err == nil && subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			u.LastCode, u.LastStep = code, n
			return true
		}
	}
	return false
}
func keyID(k wa.Credential) string { return base64.RawURLEncoding.EncodeToString(k.ID) }
func (a *Auth) keys() []string {
	a.Lock()
	defer a.Unlock()
	keys := []string{}
	for _, k := range a.account.Keys {
		keys = append(keys, keyID(k))
	}
	return keys
}

func (a *Auth) handle(w http.ResponseWriter, r *http.Request) {
	op := r.PathValue("op")
	if op != "logout" && !a.allow(r, "auth", 15) {
		http.Error(w, "尝试次数过多", 429)
		return
	}
	// Finish reading the bounded body before taking the account lock.
	var v struct{ Password, Code, NewPassword, Key string }
	if op == "key-register-finish" || op == "key-login-finish" {
		body, e := io.ReadAll(r.Body)
		if e != nil {
			http.Error(w, "请求无效", 400)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
	} else if op != "logout" && decode(r.Body, &v) != nil {
		http.Error(w, "请求无效", 400)
		return
	}
	a.Lock()
	defer a.Unlock()
	owner := cookie(r, "session")
	role := ""
	if r.Header.Get("Authorization") != "" {
		role = a.bearerRole(r)
		owner = digest(r.Header.Get("Authorization"))
	} else {
		role = a.sessionRole(r)
	}
	ip := a.clientIP(r)
	audit := func(action string) { a.db.audit("admin@"+ip, action) }
	fail := func() { a.db.audit("anonymous@"+ip, "authentication failed"); http.Error(w, "身份验证失败", 401) }
	u := a.account
	valid := func() bool {
		return len(v.Password) <= 72 && bcrypt.CompareHashAndPassword(u.Password, []byte(v.Password)) == nil &&
			(u.TOTP == "" || u.verifyCode(v.Code))
	}
	switch op {
	case "login":
		if !valid() {
			fail()
			return
		}
		if u.TOTP != "" {
			if a.db.set("account", u) != nil {
				fail()
				return
			}
			a.account = u
		}
		a.session(w, r)
		audit("login")
	case "logout":
		if role == "admin" {
			delete(a.sessions, cookie(r, "session"))
			delete(a.challenges, cookie(r, "challenge"))
			if a.pending.owner == owner {
				a.pending = enrollment{}
			}
			audit("logout")
		}
		a.put(w, r, "session", "", -1)
		a.put(w, r, "challenge", "", -1)
	case "password", "totp", "confirm", "disable", "key-remove", "sessions", "key-register-begin":
		if role != "admin" || !valid() {
			fail()
			return
		}
		switch op {
		case "password":
			if len(v.NewPassword) < 12 || len(v.NewPassword) > 72 {
				http.Error(w, "新密码须为 12 至 72 字节", 400)
				return
			}
			hash, err := bcrypt.GenerateFromPassword([]byte(v.NewPassword), 12)
			if err != nil {
				fail()
				return
			}
			u.Password = hash
		case "totp":
			if u.TOTP != "" {
				fail()
				return
			}
			key, err := totp.Generate(totp.GenerateOpts{Issuer: "Agent Next", AccountName: "admin"})
			if err != nil {
				fail()
				return
			}
			a.pending = enrollment{key.Secret(), owner, time.Now().Add(5 * time.Minute)}
			respond(w, M{"URI": key.URL(), "Secret": a.pending.secret})
			return
		case "confirm":
			if u.TOTP != "" || a.pending.owner != owner || !time.Now().Before(a.pending.until) {
				fail()
				return
			}
			u.TOTP = a.pending.secret
			if !u.verifyCode(v.Code) {
				fail()
				return
			}
		case "disable":
			if u.TOTP == "" {
				fail()
				return
			}
			u.TOTP, u.LastCode, u.LastStep = "", "", 0
		case "key-remove":
			index := slices.IndexFunc(u.Keys, func(k wa.Credential) bool { return keyID(k) == v.Key })
			if index < 0 {
				http.Error(w, "通行密钥不存在", 404)
				return
			}
			u.Keys = slices.Delete(slices.Clone(u.Keys), index, index+1)
		case "key-register-begin":
			if u.TOTP != "" {
				if a.db.set("account", u) != nil {
					fail()
					return
				}
				a.account = u
			}
			if a.passkey(w, r, role, op, owner) != nil {
				fail()
			}
			return
		}
		if a.db.set("account", u) != nil {
			fail()
			return
		}
		a.account = u
		a.invalidate()
		a.session(w, r)
		if op == "key-remove" {
			audit("passkey removed")
		} else {
			audit(op)
		}
		if op == "password" {
			os.Remove(filepath.Join(a.db.dir, "initial-password"))
		}
	case "key-login-begin", "key-login-finish", "key-register-finish":
		if a.passkey(w, r, role, op, owner) != nil {
			fail()
		} else if op == "key-register-finish" {
			audit("passkey registered")
		} else if op == "key-login-finish" {
			audit("login passkey")
		}
		return
	default:
		http.NotFound(w, r)
		return
	}
	respond(w, M{"OK": true})
}
func (a *Auth) passkey(w http.ResponseWriter, r *http.Request, role, op, owner string) error {
	origin := a.origin
	if origin == "" {
		origin = "http://" + r.Host
		if r.TLS != nil {
			origin = "https://" + r.Host
		}
	}
	u, e := url.Parse(origin)
	if e != nil {
		return e
	}
	svc, e := wa.New(&wa.Config{RPID: u.Hostname(), RPDisplayName: "Agent Next", RPOrigins: []string{origin}})
	if e != nil {
		return e
	}
	reg := strings.HasPrefix(op, "key-register")
	if reg && role != "admin" {
		return errors.New("unauthorized")
	}
	if strings.HasSuffix(op, "-begin") {
		var opt any
		var v *wa.SessionData
		if reg {
			var exclude []protocol.CredentialDescriptor
			for _, k := range a.account.Keys {
				exclude = append(exclude, k.Descriptor())
			}
			opt, v, e = svc.BeginRegistration(a.account, wa.WithExclusions(exclude), wa.WithAuthenticatorSelection(protocol.AuthenticatorSelection{UserVerification: protocol.VerificationRequired}))
		} else {
			opt, v, e = svc.BeginLogin(a.account, wa.WithUserVerification(protocol.VerificationRequired))
		}
		if e != nil {
			return e
		}
		for id, q := range a.challenges {
			if time.Now().After(q.until) {
				delete(a.challenges, id)
			}
		}
		id := token(24)
		a.challenges[id] = challenge{v, reg, owner, time.Now().Add(2 * time.Minute)}
		a.put(w, r, "challenge", id, 120)
		respond(w, opt)
		return nil
	}
	id := cookie(r, "challenge")
	q := a.challenges[id]
	delete(a.challenges, id)
	if q.reg != reg || reg && q.owner != owner || q.v == nil || time.Now().After(q.until) {
		return errors.New("expired")
	}
	account := clone(a.account)
	if reg {
		credential, e := svc.FinishRegistration(account, *q.v, r)
		if e != nil {
			return e
		}
		if slices.ContainsFunc(account.Keys, func(k wa.Credential) bool { return bytes.Equal(k.ID, credential.ID) }) {
			return errors.New("duplicate credential")
		}
		account.Keys = append(account.Keys, *credential)
	} else {
		credential, e := svc.FinishLogin(account, *q.v, r)
		if e != nil {
			return e
		}
		for j, k := range account.Keys {
			if bytes.Equal(k.ID, credential.ID) {
				account.Keys[j] = *credential
			}
		}
	}
	if e = a.db.set("account", account); e != nil {
		return e
	}
	a.account = account
	if reg {
		a.invalidate()
	}
	a.put(w, r, "challenge", "", -1)
	a.session(w, r)
	respond(w, M{"OK": true})
	return nil
}
