package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"net/http"
	"slices"
	"time"
)

//go:embed index.html
var page []byte

func (r *router) web() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Write(page)
	})
	mux.HandleFunc("GET /api", func(w http.ResponseWriter, q *http.Request) {
		u := q.URL.Query().Get("user")
		if u == "" {
			u = "_"
		}
		p := (*r.store.current.Load())[u]
		if p == nil {
			http.Error(w, "unknown realm", 400)
			return
		}
		state := map[string]any{"users": r.store.realms}
		for k, l := range p {
			lines := []string{}
			for _, v := range l.rules {
				lines = append(lines, v.text)
			}
			state[k] = lines
		}
		if s := q.URL.Query().Get("host"); s != "" {
			h, e := host(s)
			if e != nil {
				http.Error(w, e.Error(), 400)
				return
			}
			state["route"], state["rule"] = p.route(h)
		}
		var failures []failure
		r.mu.Lock()
		for i := len(r.failures) - 1; i >= 0; i-- {
			if r.failures[i].User == u {
				failures = append(failures, r.failures[i])
			}
		}
		r.mu.Unlock()
		state["failures"] = failures
		// Closing a bare TCP probe makes Gluetun report an incomplete SOCKS handshake.
		// UDP ASSOCIATE completes the request without contacting an external host.
		ctx, cancel := context.WithTimeout(q.Context(), time.Second)
		defer cancel()
		c, _, e := r.upstream(ctx, 3, target{host: "0.0.0.0"})
		if e == nil {
			c.Close()
		}
		state["reachable"] = e == nil
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(state)
	})
	mux.HandleFunc("DELETE /api/failures/{id}", func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("X-Router") != "edit" {
			http.Error(w, "missing header", 403)
			return
		}
		id, user := q.PathValue("id"), q.URL.Query().Get("user")
		r.mu.Lock()
		i := slices.IndexFunc(r.failures, func(f failure) bool { return f.ID == id && (user == "" || user == f.User) })
		if i >= 0 {
			r.failures = slices.Delete(r.failures, i, i+1)
		}
		r.mu.Unlock()
		if i < 0 {
			http.NotFound(w, q)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("DELETE /api/failures", func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("X-Router") != "edit" {
			http.Error(w, "missing header", 403)
			return
		}
		u := q.URL.Query().Get("user")
		if (*r.store.current.Load())[u] == nil {
			http.Error(w, "unknown realm", 400)
			return
		}
		r.mu.Lock()
		r.failures = slices.DeleteFunc(r.failures, func(f failure) bool { return f.User == u })
		r.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /api", func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("X-Router") != "edit" {
			http.Error(w, "missing header", 403)
			return
		}
		var x edit
		if e := json.NewDecoder(http.MaxBytesReader(w, q.Body, 1<<20)).Decode(&x); e != nil {
			http.Error(w, e.Error(), 400)
			return
		}
		fromFailures := x.Action == "addFromFailures"
		if fromFailures {
			if x.Side != bypass || len(x.Rules) != 1 {
				http.Error(w, "expected one bypass destination", 400)
				return
			}
			x.Action = "add"
		}
		if e := r.store.update(x); e != nil {
			http.Error(w, e.Error(), 400)
			return
		}
		if fromFailures {
			r.mu.Lock()
			r.failures = slices.DeleteFunc(r.failures, func(f failure) bool {
				return f.User == x.User && f.Host == x.Rules[0]
			})
			r.mu.Unlock()
		}
		w.WriteHeader(204)
	})
	return mux
}
