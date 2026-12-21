package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"strconv"
	"time"
)

type target struct {
	host string
	port int
}

func (t target) String() string { return net.JoinHostPort(t.host, strconv.Itoa(t.port)) }
func (t target) wire() []byte {
	var b []byte
	if a, e := netip.ParseAddr(t.host); e == nil {
		kind := byte(4)
		if a.Is4() {
			kind = 1
		}
		b = append([]byte{kind}, a.AsSlice()...)
	} else {
		b = append([]byte{3, byte(len(t.host))}, t.host...)
	}
	return binary.BigEndian.AppendUint16(b, uint16(t.port))
}

func readBytes(r io.Reader, n int) ([]byte, error) {
	b := make([]byte, n)
	_, e := io.ReadFull(r, b)
	return b, e
}

func field(r io.Reader) ([]byte, error) {
	n, e := readBytes(r, 1)
	if e != nil {
		return nil, e
	}
	return readBytes(r, int(n[0]))
}

func readTarget(r io.Reader) (t target, err error) {
	k, e := readBytes(r, 1)
	if e != nil {
		return t, e
	}
	switch k[0] {
	case 1, 4:
		n := 4
		if k[0] == 4 {
			n = 16
		}
		b, e := readBytes(r, n)
		if e != nil {
			return t, e
		}
		t.host = net.IP(b).String()
	case 3:
		b, e := field(r)
		if e != nil {
			return t, e
		}
		t.host, e = host(string(b))
		if e != nil {
			return t, e
		}
	default:
		return t, fmt.Errorf("invalid address type")
	}
	p, e := readBytes(r, 2)
	t.port = int(binary.BigEndian.Uint16(p))
	return t, e
}

func (r *router) auth(c net.Conn) (string, bool) {
	v, e := readBytes(c, 1)
	if e != nil || v[0] != 5 {
		return "", false
	}
	methods, e := field(c)
	if e != nil {
		return "", false
	}
	if len(r.Users) > 0 && bytes.Contains(methods, []byte{2}) {
		c.Write([]byte{5, 2})
		v, e := readBytes(c, 1)
		if e != nil || v[0] != 1 {
			return "", false
		}
		u, e := field(c)
		if e != nil {
			return "", false
		}
		p, e := field(c)
		expected, ok := r.Users[string(u)]
		if e != nil || !ok || subtle.ConstantTimeCompare(p, []byte(expected)) != 1 {
			c.Write([]byte{1, 1})
			return "", false
		}
		c.Write([]byte{1, 0})
		return string(u), true
	}
	if r.Anonymous && bytes.Contains(methods, []byte{0}) {
		c.Write([]byte{5, 0})
		return "_", true
	}
	c.Write([]byte{5, 255})
	return "", false
}

func reply(c net.Conn, status byte, t target) {
	if t.host == "" {
		t.host = "0.0.0.0"
	}
	c.Write(append([]byte{5, status, 0}, t.wire()...))
}

func (r *router) serve(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(r.Connect))
	u, ok := r.auth(c)
	if !ok {
		return
	}
	head, e := readBytes(c, 3)
	if e != nil || head[0] != 5 || head[2] != 0 {
		return
	}
	t, e := readTarget(c)
	if e != nil {
		reply(c, 8, target{})
		return
	}
	if head[1] == 3 {
		r.associate(c, u, t)
		return
	}
	if head[1] != 1 {
		reply(c, 7, target{})
		return
	}
	c.SetDeadline(time.Time{})
	route, rule := (*r.store.current.Load())[u].route(t.host)
	logRoute(u, t, "tcp", route, rule)
	ctx, cancel := context.WithTimeout(context.Background(), r.Connect)
	defer cancel()
	var out net.Conn
	if route == vpn {
		out, _, e = r.upstream(ctx, 1, t)
	} else {
		out, e = r.direct.DialContext(ctx, "tcp", t.String())
	}
	if e != nil {
		r.fail(u, t, "tcp", route, e)
		reply(c, 1, target{})
		return
	}
	defer out.Close()
	reply(c, 0, target{})
	done := make(chan struct{})
	go func() { io.Copy(out, c); out.(*net.TCPConn).CloseWrite(); close(done) }()
	io.Copy(c, out)
	c.(*net.TCPConn).CloseWrite()
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	<-done
}

func logRoute(u string, t target, proto, route, rule string) {
	log.Printf("user=%s domain=%s port=%d proto=%s route=%s rule=%s", u, t.host, t.port, proto, route, rule)
}

// Preserve the requested name for remote resolution by Gluetun.
func (r *router) upstream(ctx context.Context, cmd byte, t target) (net.Conn, target, error) {
	var bound target
	c, e := (&net.Dialer{}).DialContext(ctx, "tcp", r.VPN)
	if e != nil {
		return nil, bound, fmt.Errorf("VPN unavailable: %w", e)
	}
	success := false
	defer func() {
		if !success {
			c.Close()
		}
	}()
	deadline, _ := ctx.Deadline()
	c.SetDeadline(deadline)
	if _, e = c.Write([]byte{5, 1, 0}); e != nil {
		return nil, bound, e
	}
	h, e := readBytes(c, 2)
	if e != nil {
		return nil, bound, e
	}
	if h[0] != 5 || h[1] != 0 {
		return nil, bound, fmt.Errorf("VPN authentication rejected")
	}
	if _, e = c.Write(append([]byte{5, cmd, 0}, t.wire()...)); e != nil {
		return nil, bound, e
	}
	h, e = readBytes(c, 3)
	if e != nil {
		return nil, bound, e
	}
	if h[0] != 5 || h[1] != 0 || h[2] != 0 {
		return nil, bound, fmt.Errorf("VPN SOCKS reply %d", h[1])
	}
	bound, e = readTarget(c)
	if e != nil {
		return nil, bound, e
	}
	c.SetDeadline(time.Time{})
	success = true
	return c, bound, nil
}
