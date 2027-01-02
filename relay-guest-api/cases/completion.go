package cases

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/buildwarden/buildwarden-specs/conformance/collector"
	"github.com/buildwarden/buildwarden-specs/conformance/ledger"
	"github.com/buildwarden/buildwarden-specs/conformance/runner"
	"github.com/buildwarden/buildwarden-specs/conformance/upstream"
)

// The cases of what the relay does with the exchanges still in progress
// when the build completes (GUEST-61). Each claims a relay of its own with
// the trailing_download_timeout_seconds it is about, and has the build start
// downloads whose origin sends half of the body and then holds the rest
// until the case releases it. A download counts as in progress once the
// collector has its open record: that is what GUEST-61 goes by, so a case
// completes the build only then.

// slack is how much later than its measure a case lets the relay answer: the
// way there and back and a loaded machine's scheduling. It is well under the
// waits the cases tell apart.
const slack = 3 * time.Second

// holding is an origin whose responses to the paths under /held/ stop half
// way until the case releases them. Every other path is answered whole.
type holding struct {
	mu    sync.Mutex
	gates map[string]chan struct{}
}

// hold puts a holding origin in the place of w's.
func hold(w *web) *holding {
	h := &holding{gates: map[string]chan struct{}{}}
	w.up.Origins.Handle(originName, h)
	return h
}

func (h *holding) gate(path string) chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	g, ok := h.gates[path]
	if !ok {
		g = make(chan struct{})
		h.gates[path] = g
	}
	return g
}

// release lets path's response go on to its end.
func (h *holding) release(path string) { close(h.gate(path)) }

// ServeHTTP states no length, so that the response is in chunks: a relay
// that ended the chunks of a download it cut off would have the build take
// the half for the whole.
func (h *holding) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	body := upstream.Body(originName, r.URL.Path)
	if !strings.HasPrefix(r.URL.Path, "/held/") {
		_, _ = rw.Write(body)
		return
	}
	_, _ = rw.Write(body[:len(body)/2])
	_ = http.NewResponseController(rw).Flush()
	select {
	case <-h.gate(r.URL.Path):
		_, _ = rw.Write(body[len(body)/2:])
	case <-r.Context().Done():
	}
}

// pending is a request of the build's that another goroutine sees through:
// rep, err and at (when it ended) are for the case to read once done is
// closed.
type pending struct {
	what string
	conn net.Conn
	done chan struct{}
	rep  reply
	err  error
	at   time.Time
}

// start sends req to port 80 on a connection of its own and reads the
// response beside the case.
func (w *web) start(req string) *pending { return w.startOn(80, req) }

// startOn is start to another port of the relay.
func (w *web) startOn(port uint16, req string) *pending {
	p := &pending{what: "the build's " + firstLine(req), conn: w.conn(port, ""), done: make(chan struct{})}
	if _, err := io.WriteString(p.conn, req); err != nil {
		w.t.Fatalf("%s: %v", p.what, err)
	}
	method, _, _ := strings.Cut(req, " ")
	go func() {
		defer close(p.done)
		defer func() { p.at = time.Now() }()
		_ = p.conn.SetReadDeadline(time.Now().Add(time.Minute))
		resp, err := http.ReadResponse(bufio.NewReader(p.conn), &http.Request{Method: method})
		if err != nil {
			p.err = err
			return
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		p.rep, p.err = reply{resp.StatusCode, resp.Header, b}, err
	}()
	return p
}

// wait waits for p to end.
func (w *web) wait(p *pending, d time.Duration) {
	select {
	case <-p.done:
	case <-time.After(d):
		w.t.Fatalf("%s had not ended after %s", p.what, d)
	case <-w.t.Context().Done():
		w.t.Fatalf("the case's time ran out")
	}
}

// download starts a GET of path at the origin.
func (w *web) download(path string) *pending {
	return w.start(request(http.MethodGet, path, originName, nil))
}

// upload starts storing body as the artifact name, sends half of it, and
// returns what sends the rest.
func (w *web) upload(name string, body []byte) (p *pending, rest func()) {
	req := request(http.MethodPost, "/"+name, "artifacts", body)
	cut := len(req) - len(body)/2
	p = w.start(req[:cut])
	return p, func() { _, _ = io.WriteString(p.conn, req[cut:]) }
}

// inProgress waits for the collector to have the open record of each path.
func (w *web) inProgress(paths ...string) {
	t := w.t
	deadline := time.Now().Add(within)
	for {
		data, _, _ := w.coll.Ledger()
		// The header may not have arrived whole yet, which is an error.
		l, err := ledger.Verify(data, w.key)
		if err == nil && !slices.ContainsFunc(paths, func(p string) bool { return len(onPath(l, p)) == 0 }) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the ledger the collector received holds no open record of each of %s within %s of the build's requests, while they are in progress (%v)", strings.Join(paths, ", "), within, err)
		}
		sleep(t, 20*time.Millisecond)
	}
}

// exitTimed is exit with how long its answer took.
func (w *web) exitTimed() (*ledger.Ledger, time.Duration) {
	began := time.Now()
	rep := w.post("artifacts", "/exit?code=0", nil)
	took := time.Since(began)
	expect(w.t, "POST http://artifacts/exit?code=0", rep, http.StatusOK, "", nil)
	w.completedInOrder("POST http://artifacts/exit?code=0", 0)
	return w.ledger(), took
}

// whole checks that p, a download of path, was received whole, and that l
// records it whole.
func (w *web) whole(l *ledger.Ledger, p *pending, path string) {
	w.wait(p, within)
	if p.err != nil {
		w.t.Errorf("%s, which ended within the wait, was cut off after %d bytes: %v", p.what, len(p.rep.body), p.err)
		return
	}
	body := upstream.Body(originName, path)
	expect(w.t, p.what, p.rep, http.StatusOK, "", body)
	served(w.t, l, path, body)
}

// cutOff checks that p was cut off: its connection was closed, before the
// end of its response, and l holds path's open record and no closing one.
func (w *web) cutOff(l *ledger.Ledger, p *pending, path string) {
	t := w.t
	w.wait(p, within)
	var ne net.Error
	switch {
	case p.err == nil:
		t.Errorf("%s, still in progress when the relay stopped waiting, was answered %s and its end, as if it were whole", p.what, p.rep)
	case errors.As(p.err, &ne) && ne.Timeout():
		t.Errorf("%s, still in progress when the relay stopped waiting, was left open: %v", p.what, p.err)
	}
	chs := onPath(l, path)
	if len(chs) != 1 {
		t.Errorf("the ledger has %d open records of %s, want the 1 of the exchange in progress", len(chs), path)
		return
	}
	if last, ok := chs[0].last(); ok && (last.Type == ledger.Close || last.Type == ledger.Artifact) {
		t.Errorf("the ledger closes %s, which was cut off", chs[0])
	}
}

// waitedNone: a relay whose claim has no trailing_download_timeout_seconds
// waits for nothing: /exit is answered while a download and an artifact are
// in progress, and both are cut off.
var waitedNone = runner.Case{
	Name:  "without trailing_download_timeout_seconds, an exchange in progress when the build completes is cut off at once",
	Cites: []string{"GUEST-61"},
	Role:  "relay",
	Ends:  true,
	Run: func(t *runner.T) {
		w := startWeb(t, webOpts{})
		hold(w)
		down := w.download("/held/never")
		up, _ := w.upload("half.bin", pattern(100000, 61))
		w.inProgress("/held/never", "/half.bin")
		l, took := w.exitTimed()
		if took > slack {
			t.Errorf("/exit was answered after %s, with no wait in the claim", took)
		}
		w.cutOff(l, down, "/held/never")
		w.cutOff(l, up, "/half.bin")
	},
}

// waitedLimit: with a limit of 2 s, a download that ends 1 s after /exit is
// whole and recorded, one that does not end is cut off, and /exit is answered
// at the limit.
var waitedLimit = runner.Case{
	Name:  "with trailing_download_timeout_seconds 2, a download that ends within 2 s of the completion is whole, and one that does not is cut off then",
	Cites: []string{"GUEST-61", "GUEST-21"},
	Role:  "relay",
	Ends:  true,
	Run: func(t *runner.T) {
		const limit = 2
		w := startWeb(t, webOpts{trailing: limit})
		h := hold(w)
		ends, never := w.download("/held/ends"), w.download("/held/never")
		w.inProgress("/held/ends", "/held/never")
		time.AfterFunc(time.Second, func() { h.release("/held/ends") })
		l, took := w.exitTimed()
		if took < limit*time.Second || took > limit*time.Second+slack {
			t.Errorf("/exit was answered after %s, with a download in progress and a limit of %d s", took, limit)
		}
		w.whole(l, ends, "/held/ends")
		w.cutOff(l, never, "/held/never")
	},
}

// waitedAll: with -1, a download that ends 4 s after /exit, and an artifact
// whose rest the build sends 2 s after it, are whole and recorded, and /exit
// is answered once both have ended.
var waitedAll = runner.Case{
	Name:  "with trailing_download_timeout_seconds -1, the relay waits for every exchange in progress, a download and an artifact",
	Cites: []string{"GUEST-61", "GUEST-21"},
	Role:  "relay",
	Ends:  true,
	Run: func(t *runner.T) {
		w := startWeb(t, webOpts{trailing: -1})
		h := hold(w)
		body := pattern(100000, 62)
		down := w.download("/held/long")
		up, rest := w.upload("late.bin", body)
		w.inProgress("/held/long", "/late.bin")
		time.AfterFunc(2*time.Second, rest)
		time.AfterFunc(4*time.Second, func() { h.release("/held/long") })
		l, took := w.exitTimed()
		if took < 4*time.Second || took > 4*time.Second+slack {
			t.Errorf("/exit was answered after %s, with a download that ended 4 s after it and no limit", took)
		}
		w.whole(l, down, "/held/long")
		w.wait(up, within)
		if up.err != nil {
			t.Errorf("%s, which ended within the wait, was cut off: %v", up.what, up.err)
		} else {
			expect(t, up.what, up.rep, http.StatusOK, "text/plain", []byte(fmt.Sprintf("artifact stored: late.bin (%d bytes)\n", len(body))))
		}
		if !artifactRecorded(l, "late.bin", body) {
			t.Errorf("the ledger has no artifact record named late.bin with the %d bytes the build sent", len(body))
		}
		if got := w.coll.Artifacts()["late.bin"]; !bytes.Equal(got, body) {
			t.Errorf("the collector holds late.bin as %d bytes, want the %d the build sent", len(got), len(body))
		}
	},
}

// completing returns once the relay has taken the completion up, with the
// path of the request it refused for it: the build cannot see when that is,
// so it asks until it is refused.
func (w *web) completing() string {
	t := w.t
	for deadline := time.Now().Add(within); ; sleep(t, 20*time.Millisecond) {
		p := fmt.Sprintf("/new/%d", time.Now().UnixNano())
		if rep := w.get(originName, p); rep.status != http.StatusOK {
			refused(t, "GET "+p+" for "+originName+" while the relay waits", rep, http.StatusServiceUnavailable, "")
			return p
		} else if time.Now().After(deadline) {
			t.Fatalf("the relay still proxies new requests %s after the build completed", within)
		}
	}
}

// refusedWhileWaiting: during the wait a request the relay would record is
// answered 503, reaches no upstream and no collector, and is in no record,
// and the exchange waited for still ends whole.
var refusedWhileWaiting = runner.Case{
	Name:  "while the relay waits at the completion, it answers a new request 503 and records nothing of it",
	Cites: []string{"GUEST-61", "GUEST-55"},
	Role:  "relay",
	Ends:  true,
	Run: func(t *runner.T) {
		w := startWeb(t, webOpts{trailing: -1, form: collector.Form{Script: []byte("script\n")}})
		h := hold(w)
		down := w.download("/held/long")
		w.inProgress("/held/long")
		exit := w.start(request(http.MethodPost, "/exit?code=0", "artifacts", nil))
		path := w.completing()
		refused(t, "GET http://artifacts/build-script while the relay waits", w.get("artifacts", "/build-script"), http.StatusServiceUnavailable, "")
		refused(t, "POST http://artifacts/new.bin while the relay waits", w.post("artifacts", "/new.bin", []byte("new\n")), http.StatusServiceUnavailable, "")
		select {
		case <-exit.done:
			t.Errorf("/exit was answered (%s, %v) with a download in progress and no limit", exit.rep, exit.err)
		default:
		}
		h.release("/held/long")
		w.wait(exit, within)
		if exit.err != nil {
			t.Fatalf("%s: %v", exit.what, exit.err)
		}
		expect(t, exit.what, exit.rep, http.StatusOK, "", nil)
		w.completedInOrder(exit.what, 0)
		l := w.ledger()
		w.whole(l, down, "/held/long")
		for _, p := range []string{path, "/build-script", "/new.bin"} {
			if n := len(onPath(l, p)); n != 0 {
				t.Errorf("the ledger has %d channels of %s, which was refused while the relay waited", n, p)
			}
		}
		if n := len(exchangesFor(w.up, path)); n != 0 {
			t.Errorf("the origin received %d requests for %s, which was refused while the relay waited", n, path)
		}
		if n := len(w.received(http.MethodGet, "/v1/build-script")) + len(w.received(http.MethodPut, "/v1/artifacts/new.bin")); n != 0 {
			t.Errorf("the collector received %d requests for what was refused while the relay waited:\n%s", n, w.requests())
		}
	},
}

// repeatedWhileWaiting: a completion made again during the wait, at /exit or
// on the control plane, is answered no earlier than the first: its answer
// tells the build environment that it may end, which would cut off what the
// relay waits for. The collector is sent none before the ledger has ended,
// and the first one's exit code is the build's.
var repeatedWhileWaiting = runner.Case{
	Name:  "while the relay waits at the completion, it answers a completion made again only once the wait is over",
	Cites: []string{"GUEST-61", "GUEST-21", "GUEST-39"},
	Role:  "relay",
	Ends:  true,
	Run: func(t *runner.T) {
		w := startWeb(t, webOpts{trailing: -1})
		h := hold(w)
		down := w.download("/held/long")
		w.inProgress("/held/long")
		all := []*pending{w.start(request(http.MethodPost, "/exit?code=0", "artifacts", nil))}
		w.completing()
		all = append(all,
			w.start(request(http.MethodPost, "/exit?code=7", "artifacts", nil)),
			w.startOn(controlPort, request(http.MethodPost, "/v1/complete?code=8", "control", nil)))
		sleep(t, time.Second)
		for _, p := range all {
			select {
			case <-p.done:
				t.Errorf("%s was answered (%s, %v) with a download in progress and no limit", p.what, p.rep, p.err)
			default:
			}
		}
		if n := len(w.received(http.MethodPost, "/v1/complete")); n != 0 {
			t.Errorf("the collector received %d completions while the relay waited:\n%s", n, w.requests())
		}
		h.release("/held/long")
		for _, p := range all {
			w.wait(p, within)
			if p.err != nil {
				t.Errorf("%s: %v", p.what, p.err)
				continue
			}
			expect(t, p.what, p.rep, http.StatusOK, "", nil)
		}
		w.completedInOrder(all[0].what, 0)
		w.whole(w.ledger(), down, "/held/long")
	},
}

// waitedNothingOpen: a limit is no delay: with nothing in progress /exit is
// answered at once.
var waitedNothingOpen = runner.Case{
	Name:  "with trailing_download_timeout_seconds 30 and no exchange in progress, the completion does not wait",
	Cites: []string{"GUEST-61"},
	Role:  "relay",
	Ends:  true,
	Run: func(t *runner.T) {
		w := startWeb(t, webOpts{trailing: 30})
		expect(t, "GET / for "+originName, w.get(originName, "/before"), http.StatusOK, "", nil)
		l, took := w.exitTimed()
		if took > slack {
			t.Errorf("/exit was answered after %s with no exchange in progress", took)
		}
		served(t, l, "/before", upstream.Body(originName, "/before"))
	},
}
