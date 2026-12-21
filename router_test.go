package main

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestRules(t *testing.T) {
	for _, tc := range []struct{ pattern, yes, no string }{
		{"example.com", "WWW.EXAMPLE.COM.", "badexample.com"},
		{"*.example.com", "foo.example.com", "example.com"},
		{"=example.com", "example.com", "a.example.com"},
		{"пример.рф", "xn--e1afmkfd.xn--p1ai", "example.com"},
		{"192.168.*.*", "192.168.3.74", "192.167.3.74"},
		{"10.*.4.*", "10.3.4.17", "10.3.5.17"},
		{"10.1.0.0/16", "10.1.3.4", "10.2.3.4"},
		{"2001:db8::/32", "2001:db8:0:1::", "2001:db9::1"},
		{"2001:db8::*", "2001:db8::abc", "2001:db8:1::abc"},
		{"2001:*:2::*", "2001:a:2::fff", "2001:a:3::fff"},
		{"::1", "0:0:0:0:0:0:0:1", "127.0.0.1"},
		{"192.0.2.1", "::ffff:192.0.2.1", "192.0.2.10"},
	} {
		r, e := parseRule(tc.pattern)
		check(t, e)
		for _, v := range []string{tc.yes, tc.no} {
			h, e := host(v)
			check(t, e)
			p := policy{bypass: list{rules: []rule{r}}}
			got, _ := p.route(h)
			if (got == bypass) != (v == tc.yes) {
				t.Errorf("%s matched %s as %s", tc.pattern, h, got)
			}
		}
	}
	for _, bad := range []string{"", "192.168.*.300", "2001::*a", "10.0.0.0/33", "../test", "foo bar", "a..b"} {
		if _, e := parseRule(bad); e == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func fixture(t *testing.T) *router {
	t.Helper()
	dir := t.TempDir()
	for _, side := range []string{vpn, bypass} {
		check(t, os.Mkdir(filepath.Join(dir, side), 0700))
	}
	data, e := os.ReadFile("config/config.yaml")
	check(t, e)
	check(t, os.WriteFile(filepath.Join(dir, "config.yaml"), data, 0600))
	r, e := newRouter(dir)
	check(t, e)
	return r
}

func TestReload(t *testing.T) {
	s := fixture(t).store
	s.realms = append(s.realms, "alice")
	check(t, s.update(edit{"_", bypass, "add", []string{"example.org", "192.168.*.*"}}))
	check(t, s.update(edit{"_", vpn, "add", []string{"api.example.org", "192.168.0.0/24"}}))
	want := func(u, h, expected string) {
		t.Helper()
		got, _ := (*s.current.Load())[u].route(h)
		if got != expected {
			t.Fatalf("%s %s got %s", u, h, got)
		}
	}
	want("_", "example.org", bypass)
	want("alice", "example.org", vpn)
	want("_", "api.example.org", vpn)
	want("_", "192.168.0.1", vpn)
	want("_", "192.168.1.1", bypass)
	check(t, s.update(edit{"_", vpn, "move", []string{"api.example.org"}}))
	want("_", "api.example.org", bypass)
	check(t, s.update(edit{"_", bypass, "delete", []string{"example.org"}}))
	want("_", "example.org", vpn)
	if e := s.update(edit{"../bad", vpn, "add", []string{"example.org"}}); e == nil {
		t.Fatal("accepted invalid realm")
	}
	check(t, os.WriteFile(s.path("_", bypass), []byte("!!!"), 0600))
	if e := s.load(); e == nil {
		t.Fatal("bad file accepted")
	}
	want("_", "api.example.org", bypass)
}

func TestTimeoutDoesNotRetryDirect(t *testing.T) {
	r := fixture(t)
	listen := func() *net.TCPListener {
		l, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		check(t, e)
		t.Cleanup(func() { l.Close() })
		return l
	}
	upstream, proxy, dest := listen(), listen(), listen()
	r.VPN = upstream.Addr().String()
	r.Connect = 150 * time.Millisecond
	go func() {
		c, e := proxy.Accept()
		if e == nil {
			r.serve(c)
		}
	}()
	c, e := net.DialTimeout("tcp", proxy.Addr().String(), time.Second)
	check(t, e)
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	dst := target{"127.0.0.1", dest.Addr().(*net.TCPAddr).Port}
	_, e = c.Write(append([]byte{5, 1, 0, 5, 1, 0}, dst.wire()...))
	check(t, e)
	b, e := readBytes(c, 12)
	check(t, e)
	if b[3] == 0 {
		t.Fatal("unexpected success")
	}
	dest.SetDeadline(time.Now().Add(30 * time.Millisecond))
	if d, e := dest.Accept(); e == nil {
		d.Close()
		t.Fatal("direct fallback")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.failures) != 1 || r.failures[0].Host != dst.host || !strings.Contains(r.failures[0].Error, "timeout") {
		t.Fatal(r.failures)
	}
}
