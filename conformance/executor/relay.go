package executor

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/miekg/dns"
)

// The ports the stand-in relay serves on, besides DNS on 53: the reserved
// hosts' and the control plane's (relay-guest-api), and two TLS servers that a
// guest's OpenSSL is pointed at, with a certificate of the relay's authority
// and with one of the second root's.
const (
	hostPort      = 80
	controlPort   = 8300
	relayTLSPort  = 443
	secondTLSPort = 8443
)

// standInWord is the first argument of a process that is the stand-in relay.
const standInWord = "bw-conformance-stand-in-relay"

// relayPlan is the file the stand-in relay reads what it serves from, in its
// container.
const relayPlan = "/relay.json"

// Answer is how the stand-in relay answers a request.
type Answer struct {
	// Status is the answer's status; 0 is 200.
	Status int
	Body   []byte
	// Wait is how long the relay waits before it answers.
	Wait time.Duration
	// Cut announces a longer body than the relay sends before it closes the
	// connection, and Drop closes it with no answer at all.
	Cut, Drop bool
}

// Request is a request the stand-in relay received.
type Request struct {
	// At is when it had been read whole, and Done when it had been answered.
	At, Done time.Time
	Method   string
	Proto    string
	// Host is the reserved host it names, or ":8300" for one to the control
	// plane at the relay's address; anything else as the request has it.
	Host string
	// Path is its path with its query, as it was sent.
	Path   string
	Type   string
	Length int64
	Body   []byte
}

// String is the request as Answers names one, with its query.
func (r Request) String() string { return r.Method + " " + r.Host + r.Path }

// plan is what one stand-in relay serves.
type plan struct {
	// Answers are by method, host and path, such as "GET artifacts/ca.pem"
	// and "POST :8300/v1/output": each request takes the next, and the last
	// one is every later request's.
	Answers map[string][]Answer
	// The certificates, with their keys, of the two TLS servers.
	RelayTLS, SecondTLS pair
}

type pair struct{ Cert, Key []byte }

// Main returns at once unless this process is a stand-in relay, which a
// container of the suite's own runs a copy of this program as. For one it
// serves until the container ends.
func Main() {
	if len(os.Args) != 2 || os.Args[1] != standInWord {
		return
	}
	fmt.Fprintln(os.Stderr, "the stand-in relay:", serve())
	os.Exit(1)
}

// mark is a line of the stand-in relay's record that is no request: it has
// written every request that it had when it was asked for its Mark-th mark.
type mark struct{ Mark int }

// settleLimit is how long a mark waits for a request that is still being
// answered, such as one of a guest that runs on.
const settleLimit = 5 * time.Second

// serve is the stand-in relay. It writes each request it has answered to its
// standard output as a line of JSON, which is how the suite reads them, and a
// mark at each SIGHUP: an answer can reach the guest, and the guest end, before
// the line about it is written.
func serve() error {
	b, err := os.ReadFile(relayPlan)
	if err != nil {
		return err
	}
	r := &standIn{taken: map[string]int{}, out: json.NewEncoder(os.Stdout)}
	if err := json.Unmarshal(b, &r.plan); err != nil {
		return err
	}
	if r.self, err = ownAddress(); err != nil {
		return err
	}
	asked := make(chan os.Signal, 1)
	signal.Notify(asked, syscall.SIGHUP)
	go func() {
		for n := 1; ; n++ {
			<-asked
			r.mark(n)
		}
	}()
	failed := make(chan error)
	pc, err := net.ListenPacket("udp", ":53")
	if err != nil {
		return err
	}
	go func() { failed <- (&dns.Server{PacketConn: pc, Handler: r.names()}).ActivateAndServe() }()
	for port, c := range map[int]*pair{
		hostPort: nil, controlPort: nil, relayTLSPort: &r.plan.RelayTLS, secondTLSPort: &r.plan.SecondTLS,
	} {
		l, err := net.Listen("tcp", ":"+strconv.Itoa(port))
		if err != nil {
			return err
		}
		srv := &http.Server{
			Handler: r.port(port), ReadHeaderTimeout: time.Minute,
			// A client that refuses the certificate is what a case looks for.
			ErrorLog: log.New(io.Discard, "", 0),
		}
		if c != nil {
			cert, err := tls.X509KeyPair(c.Cert, c.Key)
			if err != nil {
				return err
			}
			l = tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{cert}})
		}
		go func() { failed <- srv.Serve(l) }()
	}
	fmt.Fprintln(os.Stderr, serving)
	return <-failed
}

// serving is what the stand-in writes once every port listens.
const serving = "the stand-in relay serves"

// ownAddress is this container's one IPv4 address.
func ownAddress() (netip.Addr, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return netip.Addr{}, err
	}
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && !p.Addr().IsLoopback() {
			return p.Addr(), nil
		}
	}
	return netip.Addr{}, errors.New("the container has no IPv4 address")
}

type standIn struct {
	plan plan
	self netip.Addr
	mu   sync.Mutex
	// taken counts the requests of each kind.
	taken map[string]int
	// open counts the requests that out has no line for yet.
	open int
	out  *json.Encoder
}

// mark writes the nth mark once no request is open.
func (r *standIn) mark(n int) {
	for end := time.Now().Add(settleLimit); ; time.Sleep(5 * time.Millisecond) {
		r.mu.Lock()
		if r.open == 0 || time.Now().After(end) {
			_ = r.out.Encode(mark{n})
			r.mu.Unlock()
			return
		}
		r.mu.Unlock()
	}
}

// names answers every name with the relay's own address, as a relay's
// resolver does the reserved names.
func (r *standIn) names() dns.Handler {
	return dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg).SetReply(q)
		for _, one := range q.Question {
			if one.Qtype == dns.TypeA {
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: one.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   r.self.AsSlice(),
				})
			}
		}
		_ = w.WriteMsg(m)
	})
}

// port serves one TCP port. The TLS ones answer everything.
func (r *standIn) port(port int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if port != hostPort && port != controlPort {
			return
		}
		body, err := io.ReadAll(q.Body)
		if err != nil {
			return
		}
		got := Request{
			At: time.Now(), Method: q.Method, Proto: q.Proto, Host: strings.TrimSuffix(q.Host, ":80"),
			Path: q.RequestURI, Type: q.Header.Get("Content-Type"), Length: q.ContentLength, Body: body,
		}
		if q.Host == net.JoinHostPort(r.self.String(), strconv.Itoa(controlPort)) {
			got.Host = ":" + strconv.Itoa(controlPort)
		}
		r.answer(w, q.URL.Path, got, q.Context().Done())
	})
}

func (r *standIn) answer(w http.ResponseWriter, path string, got Request, gone <-chan struct{}) {
	key := got.Method + " " + got.Host + path
	r.mu.Lock()
	a := Answer{Status: http.StatusNotFound}
	if all := r.plan.Answers[key]; len(all) > 0 {
		a = all[min(r.taken[key], len(all)-1)]
	}
	r.taken[key]++
	r.open++
	r.mu.Unlock()
	select {
	case <-time.After(a.Wait):
	case <-gone: // the client has given up
	}
	if !a.Drop {
		w.Header().Set("Content-Length", strconv.Itoa(len(a.Body)+map[bool]int{true: 16}[a.Cut]))
		if a.Status == 0 {
			a.Status = http.StatusOK
		}
		w.WriteHeader(a.Status)
		_, _ = w.Write(a.Body)
		_ = http.NewResponseController(w).Flush()
	}
	got.Done = time.Now()
	r.mu.Lock()
	_ = r.out.Encode(got)
	r.open--
	r.mu.Unlock()
	if a.Drop || a.Cut {
		panic(http.ErrAbortHandler) // closes the connection
	}
}
