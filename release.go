package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

type Release struct{ Core, Version, Arch, URL, SHA256 string }

func pinned(core string) Release {
	arch := runtime.GOARCH
	if core == "xray" {
		suffix := map[string]string{"amd64": "64", "arm64": "arm64-v8a"}[arch]
		return Release{core, "26.11.9", arch, "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-" + suffix + ".zip", map[string]string{"amd64": "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82", "arm64": "64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be"}[arch]}
	}
	return Release{core, "1.14.10", arch, "https://github.com/SagerNet/sing-box/releases/download/v1.14.10/sing-box-1.14.10-linux-" + arch + ".tar.gz", map[string]string{"amd64": "735c69efe07748af75f29ab5cb6c75b233980cc8591cb8439b037e2d1d1d00ef", "arm64": "93eb704158172adbc85b44670a3dc547db43efd4613a99400e84fdc079de7578"}[arch]}
}
func fetch(ctx context.Context, url string, limit int64) ([]byte, error) {
	if !strings.HasPrefix(url, "https://") {
		return nil, errors.New("HTTPS required")
	}
	req, e := http.NewRequestWithContext(ctx, "GET", url, nil)
	if e != nil {
		return nil, e
	}
	client := &http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 8 || req.URL.Scheme != "https" {
			return errors.New("unsafe redirect")
		}
		return nil
	}}
	resp, e := client.Do(req)
	if e != nil {
		return nil, e
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if int64(len(b)) > limit {
		return nil, errors.New("file too large")
	}
	return b, e
}

type artifact struct{ binary, cronet []byte }

func unpack(r Release, b []byte) (*artifact, error) {
	if fmt.Sprintf("%x", sha256.Sum256(b)) != r.SHA256 {
		return nil, errors.New("SHA256 mismatch")
	}
	const max = 192 << 20
	if r.Core == "xray" {
		z, e := zip.NewReader(bytes.NewReader(b), int64(len(b)))
		if e != nil {
			return nil, e
		}
		f, e := z.Open("xray")
		if e != nil {
			return nil, e
		}
		defer f.Close()
		data, e := io.ReadAll(io.LimitReader(f, max))
		return &artifact{binary: data}, e
	}
	gz, e := gzip.NewReader(bytes.NewReader(b))
	if e != nil {
		return nil, e
	}
	defer gz.Close()
	tr := tar.NewReader(io.LimitReader(gz, max))
	a := &artifact{}
	for {
		h, e := tr.Next()
		if e != nil {
			return nil, e
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		switch filepath.Base(h.Name) {
		case "sing-box":
			a.binary, e = io.ReadAll(tr)
		case "libcronet.so":
			a.cronet, e = io.ReadAll(tr)
		}
		if e != nil {
			return nil, e
		}
		if len(a.binary) > 0 && len(a.cronet) > 0 {
			return a, nil
		}
	}
}
func download(ctx context.Context, r Release) (*artifact, error) {
	if adapters[r.Core] == nil || r.Arch != runtime.GOARCH || len(r.SHA256) != 64 {
		return nil, errors.New("invalid release")
	}
	b, e := fetch(ctx, r.URL, 128<<20)
	if e != nil {
		return nil, e
	}
	return unpack(r, b)
}
func versions(dir string) map[string]string {
	result := map[string]string{}
	for n := range adapters {
		path := filepath.Join(dir, "cores", n)
		if _, err := os.Stat(path); err == nil {
			b, _ := os.ReadFile(path + ".version")
			result[n] = strings.TrimSpace(string(b))
			if result[n] == "" {
				result[n] = "external"
			}
		}
	}
	return result
}
func (r *Runtime) install(rel Release, a *artifact) error {
	path := r.binary(rel.Core)
	tmp := path + ".next"
	if err := writeFile(tmp, a.binary); err != nil {
		return err
	}
	defer os.Remove(tmp)
	if err := os.Chmod(tmp, 0700); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, e := coreCommand(ctx, tmp, filepath.Dir(tmp), "version").Output()
	if e != nil || !bytes.Contains(out, []byte(" "+rel.Version+"\n")) && !bytes.Contains(out, []byte(" "+rel.Version+" ")) {
		return errors.New("core version mismatch")
	}
	old := r.current()
	keep := clone(old)
	for n, w := range old {
		if w.Instance.Core == rel.Core {
			delete(keep, n)
		}
	}
	lib := filepath.Join(filepath.Dir(path), "libcronet.so")
	var libOld bool
	had := false
	if _, e = os.Stat(path); e == nil {
		if e = os.Rename(path, path+".previous"); e != nil {
			return e
		}
		had = true
	}
	if len(a.cronet) > 0 {
		if _, err := os.Stat(lib); err == nil {
			e = os.Rename(lib, lib+".previous")
			libOld = e == nil
		} else {
			e = nil
		}
		if e == nil {
			e = writeFile(lib, a.cronet)
		}
	} else {
		e = nil
	}
	if e == nil {
		e = os.Rename(tmp, path)
	}
	if e == nil {
		if e = r.apply(keep); e == nil {
			e = r.apply(old)
		}
	}
	if e != nil {
		if had {
			if err := os.Rename(path+".previous", path); err != nil {
				return errors.Join(e, err)
			}
		} else {
			os.Remove(path)
		}
		if libOld {
			e = errors.Join(e, os.Rename(lib+".previous", lib))
		}
		return errors.Join(e, r.apply(old))
	}
	return writeFile(path+".version", []byte(rel.Version))
}

type signedRelease struct {
	Release
	Expires time.Time
}

// Both supported projects use three numeric components for stable releases.
// Skip unknown/external builds instead of guessing their ordering.
func newerRelease(next, current string) bool {
	parse := func(v string) []uint64 {
		parts := strings.Split(v, ".")
		if len(parts) != 3 {
			return nil
		}
		numbers := make([]uint64, 3)
		for i, part := range parts {
			n, err := strconv.ParseUint(part, 10, 32)
			if err != nil || strconv.FormatUint(n, 10) != part {
				return nil
			}
			numbers[i] = n
		}
		return numbers
	}
	a, b := parse(next), parse(current)
	return a != nil && b != nil && slices.Compare(a, b) > 0
}

func (r signedRelease) permitsUpgrade(current string) bool {
	return time.Now().Before(r.Expires) && newerRelease(r.Version, current)
}

func (c *Controller) update(ctx context.Context) {
	url := os.Getenv("AGENT_RELEASE_URL")
	pub, _ := base64.StdEncoding.DecodeString(os.Getenv("AGENT_RELEASE_KEY"))
	fail := func() { c.db.audit("system", "signed update failed") }
	if len(pub) != ed25519.PublicKeySize {
		fail()
		return
	}
	b, e := fetch(ctx, url, 65536)
	if e != nil {
		fail()
		return
	}
	sig, e := fetch(ctx, url+".sig", 1024)
	if e != nil || !ed25519.Verify(pub, b, sig) {
		fail()
		return
	}
	var list []signedRelease
	if json.Unmarshal(b, &list) != nil {
		fail()
		return
	}
	for _, r := range list {
		current := versions(c.db.dir)[r.Core]
		if r.Arch != runtime.GOARCH || current == "" || current == r.Version {
			continue
		}
		if !r.permitsUpgrade(current) {
			fail()
			continue
		}
		payload, err := download(ctx, r.Release)
		if err != nil {
			fail()
			continue
		}
		c.Lock()
		if !r.permitsUpgrade(versions(c.db.dir)[r.Core]) {
			c.Unlock()
			fail()
			continue
		}
		err = c.rt.install(r.Release, payload)
		c.Unlock()
		if err != nil {
			fail()
		} else {
			c.db.audit("system", "updated "+r.Core+" "+r.Version)
		}
	}
}
