package main

import (
	pb "agentnext/proto"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"time"
)

func fromTLS(c Certificate, key tls.Certificate) (Certificate, error) {
	b, e := x509.MarshalPKCS8PrivateKey(key.PrivateKey)
	if e != nil {
		return c, e
	}
	c.Key = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b}))
	c.PEM = ""
	for _, der := range key.Certificate {
		c.PEM += string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	return c, nil
}
func issue(dir, name string) error {
	if !ident.MatchString(name) || name == "local" {
		return errors.New("无效身份")
	}
	dst := filepath.Join(dir, "pki", name)
	if _, e := os.Stat(dst); !os.IsNotExist(e) {
		return errors.New("身份已存在")
	}
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return e
	}
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	if e != nil {
		return e
	}
	cert := &x509.Certificate{Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().AddDate(1, 0, 0), SerialNumber: serial, KeyUsage: x509.KeyUsageDigitalSignature}
	parent, signer := cert, key
	var root []byte
	if name == "ca" {
		cert.BasicConstraintsValid = true
		cert.IsCA = true
		cert.KeyUsage |= x509.KeyUsageCertSign
		cert.NotAfter = time.Now().AddDate(5, 0, 0)
	} else {
		ca := filepath.Join(dir, "pki", "ca")
		pair, e := tls.LoadX509KeyPair(filepath.Join(ca, "cert.pem"), filepath.Join(ca, "key.pem"))
		if e != nil {
			return e
		}
		parent, e = x509.ParseCertificate(pair.Certificate[0])
		if e != nil {
			return e
		}
		signer = pair.PrivateKey.(ed25519.PrivateKey)
		root = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]})
		if name == "controller" {
			cert.DNSNames = []string{"controller"}
			cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		} else {
			cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
	}
	b, e := x509.CreateCertificate(rand.Reader, cert, parent, pub, signer)
	if e != nil {
		return e
	}
	c, e := fromTLS(Certificate{}, tls.Certificate{PrivateKey: key, Certificate: [][]byte{b}})
	if e != nil {
		return e
	}
	if e = writeFile(filepath.Join(dst, "key.pem"), []byte(c.Key)); e != nil {
		return e
	}
	if e = writeFile(filepath.Join(dst, "cert.pem"), []byte(c.PEM)); e != nil {
		return e
	}
	if root != nil {
		return writeFile(filepath.Join(dst, "ca.pem"), root)
	}
	return nil
}
func clusterTLS(dir string, server bool) (credentials.TransportCredentials, error) {
	k, e := tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"))
	if e != nil {
		return nil, e
	}
	root, e := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if e != nil {
		return nil, e
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(root) {
		return nil, errors.New("invalid CA")
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{k}, RootCAs: pool, ServerName: "controller"}
	if server {
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return credentials.NewTLS(cfg), nil
}
func (c *Controller) cluster(ctx context.Context, address string) error {
	cred, e := clusterTLS(filepath.Join(c.db.dir, "pki", "controller"), true)
	if e != nil {
		return e
	}
	l, e := net.Listen("tcp", address)
	if e != nil {
		return e
	}
	g := grpc.NewServer(grpc.Creds(cred))
	pb.RegisterControlServer(g, c)
	go func() { <-ctx.Done(); g.Stop() }()
	go func() {
		if e := g.Serve(l); e != nil {
			log.Print(e)
		}
	}()
	return nil
}
func (c *Controller) Poll(ctx context.Context, r *pb.Report) (*pb.Assignment, error) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return nil, errors.New("unauthorized")
	}
	ti, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(ti.State.VerifiedChains) == 0 || ti.State.PeerCertificates[0].Subject.CommonName != r.Name || r.Name == "local" {
		return nil, errors.New("identity mismatch")
	}
	c.Lock()
	defer c.Unlock()
	jobs := Assignment{}
	if slices.Contains(c.state.Spec.Nodes, r.Name) {
		var status Report
		if json.Unmarshal(r.Status, &status) != nil || len(status.Boot) != 24 {
			return nil, errors.New("invalid report")
		}
		status.Seen = time.Now().Unix()
		status.Applied = r.Applied
		jobs = c.state.Spec.jobs(r.Name, c.state.Usage)
		allowed := map[string]bool{}
		for n, w := range jobs {
			allowed["@"+n] = true
			for _, u := range w.Users {
				allowed[u.ID] = true
			}
		}
		for k, v := range status.Traffic {
			if v < 0 || !allowed[k] && !allowed[c.billingID(k)] {
				delete(status.Traffic, k)
			}
		}
		c.meter(r.Name, status)
		jobs = c.state.Spec.jobs(r.Name, c.state.Usage)
		c.nodes[r.Name] = status
	}
	a := &pb.Assignment{Revision: digest(jobs)}
	if r.Applied != a.Revision {
		a.Desired = encode(jobs)
	}
	return a, nil
}

// Expiry remains enforceable across a controller outage.
func eligible(jobs Assignment) Assignment {
	active := Assignment{}
	for n, w := range jobs {
		w.Users = slices.DeleteFunc(slices.Clone(w.Users), func(u User) bool { return !u.active(nil) })
		if len(w.Users) > 0 {
			active[n] = w
		}
	}
	return active
}
func worker(ctx context.Context, s *Store, name, endpoint string) error {
	cred, e := clusterTLS(filepath.Join(s.dir, "pki", name), false)
	if e != nil {
		return e
	}
	conn, e := grpc.NewClient(endpoint, grpc.WithTransportCredentials(cred))
	if e != nil {
		return e
	}
	defer conn.Close()
	client := pb.NewControlClient(conn)
	rt := newRuntime(s.dir)
	defer rt.apply(nil)
	boot := token(12)
	var previous Assignment
	if s.get("last-good", &previous) == nil {
		if e = rt.apply(eligible(previous)); e != nil {
			log.Print(e)
		}
	}
	lastErr := ""
	for {
		live := rt.current()
		report := Report{Resources: resources(), Running: rt.status(), Traffic: rt.stats(), Boot: boot, Error: lastErr}
		timeout, cancel := context.WithTimeout(ctx, 5*time.Second)
		a, err := client.Poll(timeout, &pb.Report{Name: name, Applied: digest(live), Status: encode(report)})
		cancel()
		if err != nil {
			log.Print("controller unavailable: ", err)
			if previous != nil {
				if e := rt.apply(eligible(previous)); e != nil {
					log.Print(e)
				}
			}
		} else if len(a.Desired) > 0 {
			var jobs Assignment
			if json.Unmarshal(a.Desired, &jobs) != nil || a.Revision != digest(jobs) {
				return errors.New("invalid assignment")
			}
			for n, w := range jobs {
				if n != w.Instance.Name || w.Instance.Node != name || !ident.MatchString(n) || adapters[w.Instance.Core] == nil {
					return fmt.Errorf("invalid job %s", n)
				}
			}
			if e = rt.apply(jobs); e != nil {
				lastErr = e.Error()
				log.Print(e)
			} else {
				lastErr = ""
				previous = jobs
				if e = s.set("last-good", jobs); e != nil {
					return e
				}
			}
		} else {
			lastErr = ""
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(3 * time.Second):
		}
	}
}
