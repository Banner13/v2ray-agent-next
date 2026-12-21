package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"filippo.io/age"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

func writeFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".pending-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	ce := f.Close()
	if err != nil {
		return err
	}
	if ce != nil {
		return ce
	}
	return os.Rename(f.Name(), path)
}

type Store struct {
	*sql.DB
	dir  string
	seal cipher.AEAD
}
type Revision struct {
	ID, At        int64
	Actor, Action string
}
type Snapshot struct {
	Spec    Spec
	Usage   Usage
	Offsets map[string]Usage
}

func openStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	keypath := filepath.Join(dir, "master.key")
	key, e := os.ReadFile(keypath)
	if errors.Is(e, os.ErrNotExist) {
		key = make([]byte, 32)
		if _, e = rand.Read(key); e != nil {
			return nil, e
		}
		f, err := os.OpenFile(keypath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return nil, err
		}
		_, e = f.Write(key)
		f.Close()
	}
	if e != nil {
		return nil, e
	}
	block, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	seal, e := cipher.NewGCMWithRandomNonce(block)
	if e != nil {
		return nil, e
	}
	driver, dsn := "pgx", os.Getenv("AGENT_DATABASE_URL")
	if dsn == "" {
		driver = "sqlite"
		dsn = filepath.Join(dir, "agent.db") + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"
	}
	db, e := sql.Open(driver, dsn)
	if e != nil {
		return nil, e
	}
	db.SetMaxOpenConns(1)
	for _, q := range []string{
		"CREATE TABLE IF NOT EXISTS revisions (id BIGINT PRIMARY KEY, created BIGINT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, payload BYTEA NOT NULL)",
		"CREATE TABLE IF NOT EXISTS records (name TEXT PRIMARY KEY, payload BYTEA NOT NULL)",
		"CREATE TABLE IF NOT EXISTS events (created BIGINT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL)",
	} {
		if _, e = db.Exec(q); e != nil {
			db.Close()
			return nil, e
		}
	}
	return &Store{db, dir, seal}, nil
}
func (s *Store) lock(name string, x any) []byte {
	return s.seal.Seal(nil, nil, encode(x), []byte(name))
}
func (s *Store) unlock(name string, b []byte, x any) error {
	p, e := s.seal.Open(nil, nil, b, []byte(name))
	if e != nil {
		return fmt.Errorf("无法解密 %s，请核对 master.key", name)
	}
	return json.Unmarshal(p, x)
}
func (s *Store) get(name string, x any) error {
	var b []byte
	e := s.QueryRow("SELECT payload FROM records WHERE name=$1", name).Scan(&b)
	if e != nil {
		return e
	}
	return s.unlock(name, b, x)
}
func (s *Store) set(name string, x any) error {
	_, e := s.Exec("INSERT INTO records(name,payload) VALUES($1,$2) ON CONFLICT(name) DO UPDATE SET payload=excluded.payload", name, s.lock(name, x))
	return e
}
func (s *Store) load(id int64) (Spec, int64, error) {
	var spec Spec
	var b []byte
	e := s.QueryRow("SELECT id,payload FROM revisions WHERE id=$1 OR $1=0 ORDER BY id DESC LIMIT 1", id).Scan(&id, &b)
	if errors.Is(e, sql.ErrNoRows) && id == 0 {
		return spec, 0, spec.normalize()
	}
	if e != nil {
		return spec, 0, e
	}
	e = s.unlock(fmt.Sprint(id), b, &spec)
	return spec, id, e
}
func (s *Store) save(id int64, actor, action string, x Snapshot, retired revocations) error {
	tx, err := s.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec("INSERT INTO revisions VALUES($1,$2,$3,$4,$5)", id, time.Now().Unix(), actor, action, s.lock(fmt.Sprint(id), x.Spec))
	if err != nil {
		return err
	}
	_, err = tx.Exec("INSERT INTO records(name,payload) VALUES($1,$2) ON CONFLICT(name) DO UPDATE SET payload=excluded.payload", "meters", s.lock("meters", Snapshot{Usage: x.Usage, Offsets: x.Offsets}))
	if err != nil {
		return err
	}
	_, err = tx.Exec("INSERT INTO records(name,payload) VALUES($1,$2) ON CONFLICT(name) DO UPDATE SET payload=excluded.payload", "revocations", s.lock("revocations", retired))
	if err != nil {
		return err
	}
	return tx.Commit()
}
func (s *Store) audit(actor, action string) {
	if _, err := s.Exec("INSERT INTO events VALUES($1,$2,$3)", time.Now().Unix(), actor, action); err != nil {
		log.Print("审计记录写入失败，请检查数据库")
	}
}
func (s *Store) history(events bool) []Revision {
	q := "SELECT id,created,actor,action FROM revisions ORDER BY id DESC LIMIT 100"
	if events {
		q = "SELECT 0,created,actor,action FROM events ORDER BY created DESC LIMIT 100"
	}
	rows, e := s.Query(q)
	if e != nil {
		return nil
	}
	defer rows.Close()
	r := []Revision{}
	for rows.Next() {
		var v Revision
		if rows.Scan(&v.ID, &v.At, &v.Actor, &v.Action) == nil {
			r = append(r, v)
		}
	}
	return r
}
func backup(x Snapshot, password string) ([]byte, error) {
	if len(password) < 12 {
		return nil, errors.New("备份口令至少 12 位")
	}
	rec, e := age.NewScryptRecipient(password)
	if e != nil {
		return nil, e
	}
	var buf bytes.Buffer
	w, e := age.Encrypt(&buf, rec)
	if e != nil {
		return nil, e
	}
	if _, e = w.Write(encode(x)); e != nil {
		return nil, e
	}
	if e = w.Close(); e != nil {
		return nil, e
	}
	return buf.Bytes(), nil
}
func restore(b []byte, password string) (Snapshot, error) {
	var x Snapshot
	id, e := age.NewScryptIdentity(password)
	if e != nil {
		return x, e
	}
	id.SetMaxWorkFactor(18)
	r, e := age.Decrypt(bytes.NewReader(b), id)
	if e != nil {
		return x, e
	}
	p, e := io.ReadAll(io.LimitReader(r, 32<<20))
	if e != nil {
		return x, e
	}
	if e = json.Unmarshal(p, &x); e != nil {
		return x, e
	}
	if x.Usage == nil || x.Offsets == nil || !slices.Contains(x.Spec.Nodes, "local") {
		return x, errors.New("无效备份")
	}
	return x, x.Spec.normalize()
}

// Only fixed event categories are safe to expose to monitoring clients.
func auditCategory(action string) string {
	op, _, _ := strings.Cut(action, " ")
	switch op {
	case "login", "logout", "password", "authentication", "passkey", "confirm", "disable",
		"apply", "rotate", "reset", "restore", "rollback", "backup", "ACME", "install",
		"renew", "restart", "updated", "signed", "sessions":
		return op
	default:
		return "system event"
	}
}
