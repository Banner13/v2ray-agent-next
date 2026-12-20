package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Xray rejects direct loopback destinations. Exercise a configured route to
// a local fixture that speaks SOCKS5 and responds without dialing anywhere.
func mockExit(t *testing.T, s *Spec) string {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	s.Instances[0].Rules = []Rule{{Domain: "example.org", Action: "socks5", Server: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port}}
	go func() {
		conn, e := l.Accept()
		if e != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		var b [512]byte
		read := func(n int) bool { _, e := io.ReadFull(conn, b[:n]); return e == nil }
		if !read(2) || b[0] != 5 || !read(int(b[1])) {
			return
		}
		conn.Write([]byte{5, 0})
		if !read(5) || b[3] != 3 {
			return
		}
		n := int(b[4])
		if !read(n+2) || string(b[:n]) != "example.org" {
			return
		}
		conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
		if _, e = http.ReadRequest(bufio.NewReader(conn)); e != nil {
			return
		}
		fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n%s", strings.Repeat("x", 4096))
	}()
	return "http://example.org/"
}
