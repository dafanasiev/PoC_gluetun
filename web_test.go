package main

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestClearFailures(t *testing.T) {
	r := fixture(t)
	r.store.realms = append(r.store.realms, "alice")
	check(t, r.store.load())
	r.failures = []failure{{User: "alice"}, {User: "_"}, {User: "alice"}}
	handler := r.web()
	for _, tc := range []struct {
		user       string
		authorized bool
		status     int
	}{
		{"alice", false, 403}, {"unknown", true, 400}, {"", true, 400}, {"alice", true, 204}, {"alice", true, 204},
	} {
		req := httptest.NewRequest(http.MethodDelete, "/api/failures?user="+tc.user, nil)
		if tc.authorized {
			req.Header.Set("X-Router", "edit")
		}
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != tc.status {
			t.Fatalf("%+v: status %d", tc, res.Code)
		}
		if tc.status != 204 && len(r.failures) != 3 {
			t.Fatal("failed request changed history")
		}
	}
	if len(r.failures) != 1 || r.failures[0].User != "_" {
		t.Fatal(r.failures)
	}
}

func TestBypassFromFailures(t *testing.T) {
	r := fixture(t)
	r.failures = []failure{{User: "_", Host: "example.org"}, {User: "alice", Host: "example.org"}, {User: "_", Host: "other.org"}, {User: "_", Host: "example.org"}}
	req := httptest.NewRequest(http.MethodPost, "/api", strings.NewReader(`{"User":"_","Side":"bypass","Action":"addFromFailures","Rules":["example.org"]}`))
	req.Header.Set("X-Router", "edit")
	res := httptest.NewRecorder()
	r.web().ServeHTTP(res, req)
	if res.Code != 204 {
		t.Fatal(res.Code, res.Body.String())
	}
	if route, _ := (*r.store.current.Load())["_"].route("example.org"); route != bypass {
		t.Fatal(route)
	}
	if len(r.failures) != 2 || r.failures[0].User != "alice" || r.failures[1].Host != "other.org" {
		t.Fatal(r.failures)
	}
}

func TestDeleteFailureByID(t *testing.T) {
	r := fixture(t)
	r.failures = []failure{{ID: "first", User: "_"}, {ID: "second", User: "_"}}
	handler := r.web()
	for _, tc := range []struct {
		path   string
		status int
	}{
		{"first?user=alice", 404}, {"first", 204}, {"first", 404},
	} {
		req := httptest.NewRequest(http.MethodDelete, "/api/failures/"+tc.path, nil)
		req.Header.Set("X-Router", "edit")
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != tc.status {
			t.Fatalf("%s: %d", tc.path, res.Code)
		}
	}
	if len(r.failures) != 1 || r.failures[0].ID != "second" {
		t.Fatal(r.failures)
	}
}

func TestRefreshCompletesSOCKSRequest(t *testing.T) {
	r := fixture(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	check(t, err)
	defer l.Close()
	r.VPN = l.Addr().String()
	res := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.web().ServeHTTP(res, httptest.NewRequest(http.MethodGet, "/api", nil))
	}()
	l.(*net.TCPListener).SetDeadline(time.Now().Add(2 * time.Second))
	c, err := l.Accept()
	check(t, err)
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	expect := func(want []byte) {
		got := make([]byte, len(want))
		_, err := io.ReadFull(c, got)
		check(t, err)
		if !bytes.Equal(got, want) {
			t.Fatalf("received %x; want %x", got, want)
		}
	}
	expect([]byte{5, 1, 0})
	_, err = c.Write([]byte{5, 0})
	check(t, err)
	expect([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	_, err = c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 4, 56})
	check(t, err)
	if _, err = c.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("expected association close, got %v", err)
	}
	<-done
	if !strings.Contains(res.Body.String(), `"reachable":true`) {
		t.Fatal(res.Body.String())
	}
}
