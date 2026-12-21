package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// A dedicated published port ties each UDP association to its TCP realm.
func (r *router) associate(c net.Conn, u string, requested target) {
	var listener *net.UDPConn
	for p := r.First; p <= r.Last; p++ {
		sock, e := net.ListenUDP("udp", &net.UDPAddr{Port: p})
		if e == nil {
			listener = sock
			break
		}
	}
	if listener == nil {
		reply(c, 1, target{})
		return
	}
	defer listener.Close()
	c.SetDeadline(time.Time{})
	reply(c, 0, target{r.Advertise, listener.LocalAddr().(*net.UDPAddr).Port})
	go func() { io.Copy(io.Discard, c); listener.Close() }()
	peer := c.RemoteAddr().(*net.TCPAddr).IP
	var client *net.UDPAddr
	var flows sync.Map
	defer func() { flows.Range(func(_, v any) bool { v.(*flow).close(); return true }) }()
	buf := make([]byte, 65535)
	for {
		n, src, e := listener.ReadFromUDP(buf)
		if e != nil {
			return
		}
		if !peer.Equal(src.IP) || requested.port != 0 && requested.port != src.Port || client != nil && client.Port != src.Port {
			continue
		}
		t, data, e := datagram(buf[:n])
		if e != nil {
			continue
		}
		client = src
		route, rule := (*r.store.current.Load())[u].route(t.host)
		val, ok := flows.Load(t)
		f, _ := val.(*flow)
		if ok && f.route != route {
			f.close()
			ok = false
		}
		if !ok {
			logRoute(u, t, "udp", route, rule)
			f, e = r.openFlow(t, route)
			if e != nil {
				r.fail(u, t, "udp", route, e)
				continue
			}
			flows.Store(t, f)
			go r.responses(&flows, f, listener, src, u, t)
		}
		f.socket.SetReadDeadline(time.Now().Add(r.Idle))
		if route == vpn {
			packet := append(append([]byte{0, 0, 0}, t.wire()...), data...)
			_, e = f.socket.WriteToUDP(packet, f.relay)
		} else {
			_, e = f.socket.Write(data)
		}
		if e != nil {
			r.fail(u, t, "udp", route, e)
			flows.CompareAndDelete(t, f)
			f.close()
		}
	}
}

func datagram(b []byte) (target, []byte, error) {
	if len(b) < 4 || b[0] != 0 || b[1] != 0 || b[2] != 0 {
		return target{}, nil, fmt.Errorf("invalid or fragmented datagram")
	}
	rd := bytes.NewReader(b[3:])
	t, e := readTarget(rd)
	return t, b[len(b)-rd.Len():], e
}

type flow struct {
	route   string
	socket  *net.UDPConn
	control net.Conn
	relay   *net.UDPAddr
}

func (f *flow) close() {
	f.socket.Close()
	if f.control != nil {
		f.control.Close()
	}
}

func (r *router) openFlow(t target, route string) (*flow, error) {
	ctx, cancel := context.WithTimeout(context.Background(), r.Connect)
	defer cancel()
	if route == bypass {
		c, e := r.direct.DialContext(ctx, "udp", t.String())
		if e != nil {
			return nil, e
		}
		return &flow{route: route, socket: c.(*net.UDPConn)}, nil
	}
	sock, e := net.ListenUDP("udp", nil)
	if e != nil {
		return nil, e
	}
	ctrl, bound, e := r.upstream(ctx, 3, target{"0.0.0.0", sock.LocalAddr().(*net.UDPAddr).Port})
	if e != nil {
		sock.Close()
		return nil, e
	}
	relay := &net.UDPAddr{IP: ctrl.RemoteAddr().(*net.TCPAddr).IP, Port: bound.port}
	f := &flow{route: route, socket: sock, control: ctrl, relay: relay}
	go func() { io.Copy(io.Discard, ctrl); sock.Close() }()
	return f, nil
}

func (r *router) responses(flows *sync.Map, f *flow, l *net.UDPConn, client *net.UDPAddr, u string, t target) {
	defer f.close()
	defer flows.CompareAndDelete(t, f)
	buf := make([]byte, 65535)
	received := false
	for {
		n, src, e := f.socket.ReadFromUDP(buf)
		if e != nil {
			if ne, ok := e.(net.Error); ok && ne.Timeout() && !received {
				r.fail(u, t, "udp", f.route, fmt.Errorf("timeout: no UDP response"))
			}
			return
		}
		packet := buf[:n]
		if f.route == vpn {
			if !f.relay.IP.Equal(src.IP) || src.Port != f.relay.Port {
				continue
			}
			if _, _, e := datagram(packet); e != nil {
				continue
			}
		} else {
			sender := target{src.IP.String(), src.Port}
			packet = append(append([]byte{0, 0, 0}, sender.wire()...), packet...)
		}
		received = true
		f.socket.SetReadDeadline(time.Now().Add(r.Idle))
		if _, e = l.WriteToUDP(packet, client); e != nil {
			return
		}
	}
}
