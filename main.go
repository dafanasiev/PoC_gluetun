package main

import (
	"context"
	"crypto/rand"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

type config struct {
	Listen, Web, VPN, DNS string
	Connect               time.Duration `yaml:"connect_timeout"`
	Idle                  time.Duration `yaml:"udp_idle"`
	Advertise             string        `yaml:"udp_advertise"`
	First                 int           `yaml:"udp_first"`
	Last                  int           `yaml:"udp_last"`
	Anonymous             bool          `yaml:"allow_anonymous"`
	Users                 map[string]string
}

type failure struct {
	ID                                    string
	Time, User, Host, Proto, Route, Error string
	Port                                  int
}

type router struct {
	config
	store    *store
	direct   net.Dialer
	mu       sync.Mutex
	failures []failure
}

func newRouter(dir string) (*router, error) {
	f, e := os.Open(filepath.Join(dir, "config.yaml"))
	if e != nil {
		return nil, e
	}
	defer f.Close()
	r := &router{store: &store{dir: dir, realms: []string{"_"}}}
	d := yaml.NewDecoder(f)
	d.KnownFields(true)
	if e = d.Decode(&r.config); e != nil {
		return nil, e
	}
	for key, v := range map[string]string{"dns": r.DNS, "vpn": r.VPN, "listen": r.Listen, "web": r.Web} {
		h, p, e := net.SplitHostPort(v)
		n, _ := strconv.Atoi(p)
		if e != nil || n < 1 || n > 65535 || (h == "" && (key == "dns" || key == "vpn")) {
			return nil, fmt.Errorf("invalid %s address %q", key, v)
		}
	}
	if net.ParseIP(r.Advertise) == nil || r.First < 1 || r.Last > 65535 || r.First > r.Last || r.Idle <= 0 || r.Connect <= 0 {
		return nil, fmt.Errorf("invalid UDP settings or timeout")
	}
	valid := regexp.MustCompile("^[a-zA-Z0-9_-]{1,64}$")
	for u, p := range r.Users {
		if !valid.MatchString(u) || u == "_" || len(p) == 0 || len(p) > 255 {
			return nil, fmt.Errorf("invalid user or password for %q", u)
		}
		r.store.realms = append(r.store.realms, u)
	}
	if len(r.Users) == 0 && !r.Anonymous {
		return nil, fmt.Errorf("no authentication method")
	}
	sort.Strings(r.store.realms[1:])
	r.direct.Resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, r.DNS)
	}}
	return r, r.store.load()
}

func (r *router) fail(u string, t target, proto, route string, e error) {
	log.Printf("user=%s domain=%s port=%d proto=%s route=%s error=%q", u, t.host, t.port, proto, route, e)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failures = append(r.failures, failure{ID: rand.Text(), Time: time.Now().Format(time.RFC3339), User: u, Host: t.host, Proto: proto, Route: route, Error: e.Error(), Port: t.port})
	if len(r.failures) > 1000 {
		r.failures = r.failures[1:]
	}
}

func main() {
	dir := flag.String("config", "/config", "configuration directory")
	flag.Parse()
	r, e := newRouter(*dir)
	if e != nil {
		log.Fatal(e)
	}
	l, e := net.Listen("tcp", r.Listen)
	if e != nil {
		log.Fatal(e)
	}
	log.Printf("SOCKS5 %s web %s VPN %s DNS %s", r.Listen, r.Web, r.VPN, r.DNS)
	go func() {
		srv := http.Server{Addr: r.Web, Handler: r.web(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second}
		log.Fatal(srv.ListenAndServe())
	}()
	go func() {
		last := ""
		for range time.Tick(time.Second) {
			if err := r.store.load(); err != nil {
				if err.Error() != last {
					log.Printf("keeping previous rules: %s", err)
					last = err.Error()
				}
			} else {
				last = ""
			}
		}
	}()
	for {
		c, e := l.Accept()
		if e != nil {
			log.Fatal(e)
		}
		go r.serve(c)
	}
}
