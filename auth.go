package main

import (
	"bytes"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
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
	Keys           []wa.Credential
}

func (a Account) WebAuthnID() []byte                   { return []byte(a.ID) }
func (a Account) WebAuthnName() string                 { return "admin" }
func (a Account) WebAuthnDisplayName() string          { return "Administrator" }
func (a Account) WebAuthnCredentials() []wa.Credential { return a.Keys }

type challenge struct {
	v     *wa.SessionData
	reg   bool
	until time.Time
}
type bucket struct {
	count   int
	expires time.Time
}
type Auth struct {
	sync.Mutex
	db         *Store
	account    Account
	sessions   map[string]time.Time
	challenges map[string]challenge
	pending    string
	rates      map[string]bucket
	origin     string
}

func newAuth(s *Store) (*Auth, error) {
	a := &Auth{db: s, sessions: map[string]time.Time{}, challenges: map[string]challenge{}, rates: map[string]bucket{}, origin: os.Getenv("AGENT_ORIGIN")}
	e := s.get("account", &a.account)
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
func (a *Auth) allow(r *http.Request, group string, max int) bool {
	a.Lock()
	defer a.Unlock()
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	k := ip + "_" + group
	now := time.Now()
	if len(a.rates) > 4096 {
		for k, b := range a.rates {
			if now.After(b.expires) {
				delete(a.rates, k)
			}
		}
	}
	v := a.rates[k]
	if now.After(v.expires) {
		v = bucket{expires: now.Add(time.Minute)}
	}
	v.count++
	a.rates[k] = v
	return v.count <= max
}
func cookie(r *http.Request, key string) string {
	v, e := r.Cookie(key)
	if e != nil {
		return ""
	}
	return v.Value
}
func (a *Auth) role(r *http.Request) string {
	raw := r.Header.Get("Authorization")
	if strings.HasPrefix(raw, "Bearer ") {
		for _, role := range []string{"admin", "viewer"} {
			expected := os.Getenv("AGENT_" + strings.ToUpper(role) + "_TOKEN")
			if len(expected) >= 32 && subtle.ConstantTimeCompare([]byte(raw[7:]), []byte(expected)) == 1 {
				return role
			}
		}
		return ""
	}
	a.Lock()
	defer a.Unlock()
	if time.Now().Before(a.sessions[cookie(r, "session")]) {
		return "admin"
	}
	return ""
}
func (a *Auth) put(w http.ResponseWriter, r *http.Request, key, value string, age int) {
	http.SetCookie(w, &http.Cookie{Name: key, Value: value, Path: "/", MaxAge: age, HttpOnly: true, Secure: r.TLS != nil || strings.HasPrefix(a.origin, "https://"), SameSite: http.SameSiteStrictMode})
}
func (a *Auth) session(w http.ResponseWriter, r *http.Request) {
	for k, t := range a.sessions {
		if time.Now().After(t) {
			delete(a.sessions, k)
		}
	}
	id := token(32)
	a.sessions[id] = time.Now().Add(8 * time.Hour)
	a.put(w, r, "session", id, 28800)
	a.db.audit("admin", "login")
}
func (a *Auth) handle(w http.ResponseWriter, r *http.Request, role string) {
	if !a.allow(r, "auth", 15) {
		http.Error(w, "尝试次数过多", 429)
		return
	}
	a.Lock()
	defer a.Unlock()
	op := r.PathValue("op")
	var v struct{ Password, Code, NewPassword string }
	if !strings.HasPrefix(op, "key-") {
		_ = json.NewDecoder(r.Body).Decode(&v)
	}
	valid := func() bool { return bcrypt.CompareHashAndPassword(a.account.Password, []byte(v.Password)) == nil }
	fail := func() { a.db.audit("anonymous", "authentication failed"); http.Error(w, "身份验证失败", 401) }
	switch op {
	case "login":
		if !valid() {
			fail()
			return
		}
		if a.account.TOTP != "" {
			if v.Code == a.account.LastCode || !totp.Validate(v.Code, a.account.TOTP) {
				fail()
				return
			}
			a.account.LastCode = v.Code
			if a.db.set("account", a.account) != nil {
				fail()
				return
			}
		}
		a.session(w, r)
	case "logout":
		delete(a.sessions, cookie(r, "session"))
		a.put(w, r, "session", "", -1)
	case "password", "totp", "confirm", "disable":
		if role != "admin" || !valid() {
			fail()
			return
		}
		u := a.account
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
			a.pending = key.Secret()
			respond(w, M{"URI": key.URL(), "Secret": a.pending})
			return
		case "confirm":
			if a.pending == "" || !totp.Validate(v.Code, a.pending) {
				fail()
				return
			}
			u.TOTP = a.pending
			u.LastCode = v.Code
			a.pending = ""
		case "disable":
			if !totp.Validate(v.Code, u.TOTP) {
				fail()
				return
			}
			u.TOTP = ""
			u.LastCode = ""
		}
		if a.db.set("account", u) != nil {
			fail()
			return
		}
		a.account = u
		clear(a.sessions)
		a.session(w, r)
		a.db.audit("admin", op)
		if op == "password" {
			os.Remove(filepath.Join(a.db.dir, "initial-password"))
		}
	default:
		if !strings.HasPrefix(op, "key-") {
			http.NotFound(w, r)
			return
		}
		if e := a.passkey(w, r, role, op); e != nil {
			fail()
		}
		return
	}
	respond(w, M{"OK": true})
}
func (a *Auth) passkey(w http.ResponseWriter, r *http.Request, role, op string) error {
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
			opt, v, e = svc.BeginRegistration(a.account)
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
		a.challenges[id] = challenge{v, reg, time.Now().Add(2 * time.Minute)}
		a.put(w, r, "challenge", id, 120)
		respond(w, opt)
		return nil
	}
	id := cookie(r, "challenge")
	q := a.challenges[id]
	delete(a.challenges, id)
	if q.reg != reg || q.v == nil || time.Now().After(q.until) {
		return errors.New("expired")
	}
	account := clone(a.account)
	if reg {
		credential, e := svc.FinishRegistration(account, *q.v, r)
		if e != nil {
			return e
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
	a.session(w, r)
	respond(w, M{"OK": true})
	return nil
}
