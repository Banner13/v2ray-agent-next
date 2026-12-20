package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestEdgeReconnect(t *testing.T) {
	if os.Getenv("TEST_CORES") == "" {
		t.Skip("TEST_CORES not configured")
	}
	c := testCtl(t, false)
	edgeDir := t.TempDir()
	if err := os.Symlink(os.Getenv("TEST_CORES"), filepath.Join(edgeDir, "cores")); err != nil {
		t.Fatal(err)
	}
	s, err := openStore(edgeDir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, n := range []string{"ca", "controller", "edge"} {
		if err := issue(c.db.dir, n); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(c.db.dir, "pki"), filepath.Join(edgeDir, "pki")); err != nil {
		t.Fatal(err)
	}
	control := addr("127.0.0.1", port(t))
	ctl, down := context.WithCancel(context.Background())
	defer down()
	if err := c.cluster(ctl, control); err != nil {
		t.Fatal(err)
	}
	spec := sample(t, "sing-box", "vless")
	spec.Nodes = append(spec.Nodes, "edge")
	spec.Instances[0].Node = "edge"
	if err = c.commit(spec, 0, "test", "apply"); err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- worker(ctx, s, "edge", control) }()
	defer func() {
		stop()
		if err := <-result; err != nil {
			t.Error(err)
		}
	}()
	await := func(want bool) {
		for range 100 {
			conn, e := net.DialTimeout("tcp", addr("127.0.0.1", spec.Instances[0].Port), 50*time.Millisecond)
			if e == nil {
				conn.Close()
			}
			if (e == nil) == want {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("listener not in expected state %v", want)
	}
	await(true)
	down()
	time.Sleep(3200 * time.Millisecond)
	await(true)
	c.Lock()
	spec.Users[0].Enabled = false
	err = c.commit(spec, c.rev, "test", "apply")
	c.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err = c.cluster(ctx, control); err != nil {
		t.Fatal(err)
	}
	await(false)
}
