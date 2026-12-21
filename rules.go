package main

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/net/idna"
)

const vpn = "vpn"
const bypass = "bypass"

type rule struct {
	text        string
	prefix      netip.Prefix
	mask, value [16]byte
	bits        int
}

func host(s string) (string, error) {
	s = strings.TrimSuffix(s, ".")
	if a, e := netip.ParseAddr(s); e == nil && a.Zone() == "" {
		return a.Unmap().String(), nil
	}
	h, e := idna.Lookup.ToASCII(s)
	if e != nil || h == "" || len(h) > 253 || strings.Contains(h, "..") || strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") {
		return "", fmt.Errorf("invalid host %q", s)
	}
	return strings.ToLower(h), nil
}

func parseRule(s string) (rule, error) {
	r := rule{text: s}
	if p, e := netip.ParsePrefix(s); e == nil {
		r.prefix = p.Masked()
		r.text = r.prefix.String()
		return r, nil
	}
	if strings.Contains(s, "*") && (strings.Contains(s, ":") || strings.Trim(s, "0123456789.*") == "") {
		// Expand compressed IPv6 twice. Only wildcard groups differ between the two addresses.
		high := "255"
		if strings.Contains(s, ":") {
			high = "ffff"
		}
		for _, v := range strings.FieldsFunc(s, func(c rune) bool { return c == '.' || c == ':' }) {
			if strings.Contains(v, "*") && v != "*" {
				return r, fmt.Errorf("invalid wildcard %q", s)
			}
		}
		a, e := netip.ParseAddr(strings.ReplaceAll(s, "*", "0"))
		b, f := netip.ParseAddr(strings.ReplaceAll(s, "*", high))
		if e != nil || f != nil || a.Zone() != "" || a.BitLen() != b.BitLen() {
			return r, fmt.Errorf("invalid mask %q", s)
		}
		r.bits = a.BitLen()
		r.value = a.As16()
		top := b.As16()
		for i := range top {
			r.mask[i] = ^(top[i] ^ r.value[i])
		}
		return r, nil
	}
	mode := ""
	for _, m := range []string{"*.", "="} {
		if strings.HasPrefix(s, m) {
			mode = m
			s = s[len(m):]
			break
		}
	}
	h, e := host(s)
	if e != nil {
		return r, e
	}
	if a, e := netip.ParseAddr(h); e == nil {
		if mode == "*." {
			return r, fmt.Errorf("invalid IP suffix")
		}
		r.prefix = netip.PrefixFrom(a, a.BitLen())
		mode = ""
	}
	r.text = mode + h
	return r, nil
}

func (r rule) matches(h string, a netip.Addr) bool {
	if r.prefix.IsValid() {
		return r.prefix.Contains(a)
	}
	if r.bits != 0 {
		if a.BitLen() != r.bits {
			return false
		}
		for i, v := range a.As16() {
			if v&r.mask[i] != r.value[i] {
				return false
			}
		}
		return true
	}
	if a.IsValid() {
		return false
	}
	if strings.HasPrefix(r.text, "=") {
		return h == r.text[1:]
	}
	return h == r.text || strings.HasSuffix(h, "."+strings.TrimPrefix(r.text, "*."))
}

type list struct {
	raw   string
	lines []string
	rules []rule
}

type policy map[string]list
type snapshot map[string]policy

func (p policy) route(h string) (string, string) {
	a, _ := netip.ParseAddr(h)
	for _, side := range []string{vpn, bypass} {
		for _, r := range p[side].rules {
			if r.matches(h, a) {
				return side, r.text
			}
		}
	}
	return vpn, "default"
}

type store struct {
	dir     string
	realms  []string
	mu      sync.Mutex
	current atomic.Pointer[snapshot]
}

func (s *store) path(u, k string) string { return filepath.Join(s.dir, k, u+".rules") }
func (s *store) load() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reload()
}

func (s *store) reload() error {
	all := snapshot{}
	previous := s.current.Load()
	for _, u := range s.realms {
		p := policy{}
		for _, k := range []string{vpn, bypass} {
			path := s.path(u, k)
			data, e := os.ReadFile(path)
			if e != nil && !os.IsNotExist(e) {
				return e
			}
			if previous != nil {
				old := (*previous)[u][k]
				if old.raw == string(data) {
					p[k] = old
					continue
				}
			}
			l := list{raw: string(data)}
			for i, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
				t := strings.TrimSpace(line)
				if t != "" && !strings.HasPrefix(t, "#") {
					r, e := parseRule(t)
					if e != nil {
						return fmt.Errorf("%s:%d: %w", path, i+1, e)
					}
					l.rules = append(l.rules, r)
					line = r.text
				}
				if line != "" || len(data) > 0 {
					l.lines = append(l.lines, line)
				}
			}
			p[k] = l
		}
		all[u] = p
	}
	s.current.Store(&all)
	return nil
}

func writeList(path string, lines []string) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".rules-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	for _, line := range lines {
		if _, e = fmt.Fprintln(f, line); e != nil {
			f.Close()
			return e
		}
	}
	if e = f.Close(); e != nil {
		return e
	}
	return os.Rename(f.Name(), path)
}

type edit struct {
	User, Side, Action string
	Rules              []string
}

func (s *store) update(x edit) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.reload(); e != nil {
		return e
	}
	p := (*s.current.Load())[x.User]
	if p == nil || (x.Side != vpn && x.Side != bypass) {
		return fmt.Errorf("unknown realm or list")
	}
	selected := map[string]bool{}
	var keys []string
	for _, v := range x.Rules {
		r, e := parseRule(strings.TrimSpace(v))
		if e != nil {
			return e
		}
		if !selected[r.text] {
			keys = append(keys, r.text)
			selected[r.text] = true
		}
	}
	src := x.Side
	dst := vpn
	if src == vpn {
		dst = bypass
	}
	switch x.Action {
	case "add":
		dst = src
	case "move", "delete":
	default:
		return fmt.Errorf("unknown action")
	}
	// Add first so an interrupted move cannot leave the rule missing from both lists.
	if x.Action != "delete" {
		lines := append([]string{}, p[dst].lines...)
		seen := map[string]bool{}
		for _, line := range lines {
			seen[line] = true
		}
		for _, v := range keys {
			if !seen[v] {
				lines = append(lines, v)
			}
		}
		if e := writeList(s.path(x.User, dst), lines); e != nil {
			return e
		}
	}
	if x.Action != "add" {
		var lines []string
		for _, v := range p[src].lines {
			if !selected[v] {
				lines = append(lines, v)
			}
		}
		if e := writeList(s.path(x.User, src), lines); e != nil {
			return e
		}
	}
	return s.reload()
}
