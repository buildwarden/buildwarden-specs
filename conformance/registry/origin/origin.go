// Package origin is the harness's https origin for a driver registry's
// client under test. It serves the registries the client's cases make, each
// at a path of its own that is never used again, and records what the client
// asked of each. It listens on 127.0.0.1 alone, with the certificate it is
// given, and beside it on a second port in plain http, where a redirect a
// client must not follow leads (driver-registry REG-3).
package origin

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// Address is where an origin listens.
const Address = "127.0.0.1"

// Origin is the server.
type Origin struct {
	secure, plain net.Listener
	servers       []*http.Server

	mu     sync.Mutex
	mounts map[string]*Mount
}

// Start starts an origin whose certificate, for Address, is cert.
func Start(cert tls.Certificate) (*Origin, error) {
	o := &Origin{mounts: map[string]*Mount{}}
	var err error
	if o.secure, err = net.Listen("tcp", Address+":0"); err != nil {
		return nil, err
	}
	if o.plain, err = net.Listen("tcp", Address+":0"); err != nil {
		_ = o.secure.Close()
		return nil, err
	}
	conf := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	for _, ln := range []net.Listener{tls.NewListener(o.secure, conf), o.plain} {
		// A client's own errors (a handshake it broke off) are what a case
		// observes of the client, not a log.
		srv := &http.Server{Handler: o, ReadHeaderTimeout: 30 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
		o.servers = append(o.servers, srv)
		go func() { _ = srv.Serve(ln) }()
	}
	return o, nil
}

// Close stops the origin and ends every request in progress.
func (o *Origin) Close() error {
	var errs []error
	for _, s := range o.servers {
		errs = append(errs, s.Close())
	}
	return errors.Join(errs...)
}

// Request is one request a client made.
type Request struct {
	Method string
	// Path is the path below the mount's base, with no leading slash, and
	// Query what followed a "?".
	Path, Query string
	// Secure is false for a request to the plain http port.
	Secure bool
}

// Mount is one path of the origin.
type Mount struct {
	// Base is the mount's https URL and Plain its http one, with no
	// trailing slash.
	Base, Plain string

	mu       sync.Mutex
	handlers map[string]http.Handler
	fallback http.Handler
	requests []Request
}

// Mount makes a new path, which answers 404 until it is given something to
// serve.
func (o *Origin) Mount() *Mount {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	id := hex.EncodeToString(b)
	m := &Mount{
		Base:     "https://" + o.secure.Addr().String() + "/" + id,
		Plain:    "http://" + o.plain.Addr().String() + "/" + id,
		handlers: map[string]http.Handler{},
		fallback: http.NotFoundHandler(),
	}
	o.mu.Lock()
	o.mounts[id] = m
	o.mu.Unlock()
	return m
}

// Handle serves the path rel, below the base, by h.
func (m *Mount) Handle(rel string, h http.Handler) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.handlers[rel] = h
}

// HandleRest serves every path that has no handler of its own by h, which
// sees the path below the base.
func (m *Mount) HandleRest(h http.Handler) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.fallback = h
}

// Requests are the requests made below the base, in order.
func (m *Mount) Requests() []Request {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.requests)
}

func (o *Origin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id, rel, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	o.mu.Lock()
	m := o.mounts[id]
	o.mu.Unlock()
	if m == nil {
		http.NotFound(w, r)
		return
	}
	m.mu.Lock()
	m.requests = append(m.requests, Request{Method: r.Method, Path: rel, Query: r.URL.RawQuery, Secure: r.TLS != nil})
	h, ok := m.handlers[rel]
	if !ok {
		h = http.StripPrefix("/"+id, m.fallback)
	}
	m.mu.Unlock()
	h.ServeHTTP(w, r)
}
