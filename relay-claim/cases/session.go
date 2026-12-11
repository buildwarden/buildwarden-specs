package cases

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/collector"
	"github.com/buildwarden/buildwarden-specs/conformance/runner"
	"github.com/buildwarden/buildwarden-specs/conformance/upstream"
)

// collectorName is a name of the upstream collector's own.
const collectorName = "collector.example"

// The address at which collectorAtURL serves the harness's collector on
// the upstream, and an address on the upstream at which nothing listens.
var (
	collectorAddr = netip.MustParseAddr("192.0.2.70")
	nobodyAddr    = netip.MustParseAddr("192.0.2.71")
)

// upstreamCollector serves a harness collector on the upstream at
// collectorAddr, port 80, which the claim's one resolver gives for name.
func (r *relayRun) upstreamCollector(name string) *collector.Collector {
	t := r.t
	r.up.Resolvers[0].Set(name, collectorAddr)
	coll := collector.New(collector.Form{}, nil)
	l, err := t.Network(attach.Upstream).Listen(t.Context(), "tcp", netip.AddrPortFrom(collectorAddr, 80).String())
	if err != nil {
		t.Fatalf("the collector's listener: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() { _ = coll.Serve(l) }()
	return coll
}

// collectorAtURL is a case for each of two collector_urls that are not the
// tunnel, each written with a trailing slash: one for a name of its own,
// and http://collector.tunnel/, which differs from the tunnel's value by its
// slash alone (CLAIM-22). Each claims a fresh relay whose claim's one
// resolver answers the URL's name with an address of the upstream, where the
// harness's collector serves. For http://collector.tunnel/ a tunnel is open
// too, serving a second collector, which must receive nothing.
func collectorAtURL() []runner.Case {
	var out []runner.Case
	for _, v := range []struct {
		name   string
		tunnel bool
	}{
		{collectorName, false},
		{"collector.tunnel", true},
	} {
		url := "http://" + v.name + "/"
		with := "no tunnel open"
		if v.tunnel {
			with = "a tunnel open"
		}
		out = append(out, runner.Case{
			Name:  "a collector_url " + url + " is a base URL the relay requests itself, with " + with,
			Cites: []string{"CLAIM-23", "CLAIM-22", "CLAIM-31"},
			Role:  "relay",
			Ends:  true,
			Run: func(t *runner.T) {
				r := startRelay(t, attach.Params{})
				coll := r.upstreamCollector(v.name)
				var tunneled *collector.Collector
				if v.tunnel {
					tunneled = collector.New(collector.Form{}, nil)
					r.tunnel(tunneled)
				}
				accepted(t, "the claim", r.send(r.base().with(claim{"collector_url": url})))
				reqs := coll.Requests()
				if len(reqs) == 0 {
					t.Fatalf("the collector at %s received no request before the claim's 200", url)
				}
				for _, q := range reqs {
					if !strings.HasPrefix(q.Path, "/v1/") {
						t.Errorf("the relay requested %s %q of the collector, whose path does not start /v1/ (the base URL's trailing / is removed)", q.Method, q.Path)
					}
				}
				if tunneled != nil {
					for _, q := range tunneled.Requests() {
						t.Errorf("the relay sent %s %s on the tunnel, which %s does not select", q.Method, q.Path, url)
					}
				}
				asked := false
				for _, q := range r.up.Resolvers[0].Queries() {
					asked = asked || strings.EqualFold(q.Name, v.name+".")
				}
				if !asked {
					t.Errorf("the claim's resolver %s was not asked for %s", resolverAddr, v.name)
				}
			},
		})
	}
	return out
}

// collectorUnreachable claims a fresh relay with a collector_url at which
// nothing listens: the start fails, and the relay is spent.
var collectorUnreachable = runner.Case{
	Name:  "a collector the relay cannot reach fails its start with 500, and the relay is spent",
	Cites: []string{"CLAIM-23", "CLAIM-50"},
	Role:  "relay",
	Ends:  true,
	Run: func(t *runner.T) {
		r := startRelay(t, attach.Params{})
		rep := r.send(r.base().with(claim{"collector_url": "http://" + nobodyAddr.String()}))
		if refusal(t, "the claim", rep, http.StatusInternalServerError, "relay start failed: ", false) {
			r.notAnswering("after the 500", true)
		}
	},
}

// collectorToken is a case for each of a collector_token, an empty one and
// none, each claiming a fresh relay, which checks the Authorization header
// of every request the relay sent the collector before its 200: the ledger
// stream, ready and, where there is one, the rest, all over the tunnel.
func collectorToken() []runner.Case {
	var out []runner.Case
	for _, v := range []struct {
		name   string
		member any
		want   string
	}{
		{"a collector_token", "session-token", "Bearer session-token"},
		{"an empty collector_token", "", ""},
		{"no collector_token", remove, ""},
	} {
		out = append(out, runner.Case{
			Name:  "with " + v.name + ", every collector request has Authorization " + quote(v.want),
			Cites: []string{"CLAIM-24", "CLAIM-13"},
			Role:  "relay",
			Ends:  true,
			Run: func(t *runner.T) {
				r := startRelay(t, attach.Params{})
				coll := collector.New(collector.Form{Token: strings.TrimPrefix(v.want, "Bearer ")}, nil)
				r.tunnel(coll)
				accepted(t, "a claim with "+v.name, r.send(r.base().with(claim{"collector_token": v.member})))
				reqs := coll.Requests()
				if len(reqs) == 0 {
					t.Errorf("the collector received no request before the claim's 200")
				}
				for _, q := range reqs {
					if got := strings.Join(q.Header.Values("Authorization"), ", "); got != v.want {
						t.Errorf("%s %s carried Authorization %q, want %q", q.Method, q.Path, got, v.want)
					}
					if q.Proto != "HTTP/2.0" {
						t.Errorf("%s %s came over %s, not the tunnel's HTTP/2", q.Method, q.Path, q.Proto)
					}
				}
			},
		})
	}
	return out
}

// captureModes is a case for each capture_mode value, and an absent one,
// each claiming a fresh relay, having the build fetch the origin over HTTP
// and exit, and checking whether the collector stored a capture.
func captureModes() []runner.Case {
	var out []runner.Case
	for _, v := range []struct {
		mode    any
		capture bool
	}{
		{remove, false}, {"", false}, {"none", false},
		{"headers", true}, {"bodies", true}, {"all", true},
	} {
		name := "capture_mode absent"
		if s, ok := v.mode.(string); ok {
			name = "capture_mode \"" + s + "\""
		}
		what := "captures nothing"
		if v.capture {
			what = "captures the build's exchange"
		}
		out = append(out, runner.Case{
			Name:  "a claim with " + name + " " + what,
			Cites: []string{"CLAIM-25"},
			Role:  "relay",
			Ends:  true,
			Run: func(t *runner.T) {
				r := startRelay(t, attach.Params{})
				coll := collector.New(collector.Form{}, nil)
				r.tunnel(coll)
				ca := accepted(t, "a claim with "+name, r.send(r.base().with(claim{"capture_mode": v.mode})))
				env := r.build(declaredLink(r.d))
				fetchOrigin(t, env, ca, "http", "/bytes/100")
				exit(t, env, coll)
				if got := len(coll.Captures()); v.capture != (got > 0) {
					t.Errorf("the collector stored %d captures of the build's one exchange", got)
				}
			},
		})
	}
	return out
}

// upstreamRoots is a case for each of upstream_ca_certs holding the
// origins' CA, holding another CA only, and null. Each claims a fresh relay
// and has the build fetch the origin: with the origins' CA the fetch over
// TLS succeeds; with the other the relay must not trust the origin, which
// therefore receives no request over TLS. Where the origins' CA is sent, it
// is the second certificate of a bundle whose first is another CA's, so
// that every certificate of an entry must be trusted. With null the relay
// opens no upstream TLS connection at all, so the origin sees no handshake
// on 443, and a fetch over HTTP still succeeds (CLAIM-26).
func upstreamRoots() []runner.Case {
	var out []runner.Case
	for _, v := range []struct {
		name    string
		verdict string
		roots   string
	}{
		{"the origins' CA", "trusts the origin", "trusted"},
		{"another CA only", "trusts no origin outside them", "other"},
		{"null", "opens no upstream TLS connection", "null"},
	} {
		out = append(out, runner.Case{
			Name:  "upstream TLS with " + v.name + " in the claim's upstream_ca_certs " + v.verdict,
			Cites: []string{"CLAIM-26"},
			Role:  "relay",
			Ends:  true,
			Run: func(t *runner.T) {
				r := startRelay(t, attach.Params{})
				coll := collector.New(collector.Form{}, nil)
				r.tunnel(coll)
				other, err := upstream.NewCA()
				if err != nil {
					t.Fatalf("a CA: %v", err)
				}
				var roots any
				switch v.roots {
				case "trusted":
					roots = []string{string(other.PEM()) + string(r.up.CA.PEM())}
				case "other":
					roots = []string{string(other.PEM())}
				default:
					roots = nil
				}
				ca := accepted(t, "a claim with "+v.name, r.send(r.base().with(claim{"upstream_ca_certs": roots})))
				env := r.build(declaredLink(r.d))
				if v.roots == "trusted" {
					fetchOrigin(t, env, ca, "https", "/bytes/100")
					return
				}
				status, b, err := get(t.Context(), env, ca, http.MethodGet, "https://"+originName+"/bytes/100")
				if err == nil && status == http.StatusOK && bytes.Equal(b, upstream.Body(originName, "/bytes/100")) {
					t.Errorf("the build received the origin's body over TLS")
				}
				for _, x := range r.up.Origins.Exchanges() {
					if x.Port == 443 {
						t.Errorf("the origin received %s %s over TLS from the relay", x.Method, x.Target)
					}
				}
				if v.roots == "null" {
					if h := r.up.Origins.Handshakes(); h != 0 {
						t.Errorf("the relay began %d TLS handshakes with the origin, with upstream_ca_certs null", h)
					}
					fetchOrigin(t, env, ca, "http", "/bytes/100")
				}
			},
		})
	}
	return out
}

// upstreamRootsInvalid sends a fresh relay a claim whose upstream_ca_certs
// is absent, an empty array, and an array whose entry holds no certificate:
// each is refused 400, naming upstream_ca_certs, and the relay is still
// claimable (CLAIM-26, CLAIM-48).
var upstreamRootsInvalid = runner.Case{
	Name:  "a claim whose upstream_ca_certs is absent, empty or holds no certificate is answered 400 invalid claim",
	Cites: []string{"CLAIM-26", "CLAIM-48"},
	Role:  "relay",
	Ends:  true,
	Run: func(t *runner.T) {
		r := startRelay(t, attach.Params{})
		r.tunnel(collector.New(collector.Form{}, nil))
		for _, v := range []struct {
			name  string
			roots any
		}{
			{"no upstream_ca_certs", remove},
			{"an empty upstream_ca_certs", []string{}},
			{"an upstream_ca_certs entry that holds no certificate", []string{"not a certificate"}},
		} {
			rep := r.send(r.base().with(claim{"upstream_ca_certs": v.roots}))
			if refusal(t, "a claim with "+v.name, rep, http.StatusBadRequest, "invalid claim: ", false) &&
				!strings.Contains(string(rep.Body), "upstream_ca_certs") {
				t.Errorf("the refusal %q of a claim with %s does not name upstream_ca_certs", rep.Body, v.name)
			}
		}
		accepted(t, "a valid claim after the refusals", r.send(r.base()))
	},
}

// collectorHTTPS claims a fresh relay with an https collector_url whose
// name the claim's resolver gives an address where nothing serves TLS: no
// relay can request it, and one with no roots for a collector cannot even
// try, so the start fails and the relay is spent (CLAIM-23, CLAIM-50).
var collectorHTTPS = runner.Case{
	Name:  "an https collector_url the relay cannot request fails its start with 500",
	Cites: []string{"CLAIM-23", "CLAIM-50"},
	Role:  "relay",
	Ends:  true,
	Run: func(t *runner.T) {
		r := startRelay(t, attach.Params{})
		r.up.Resolvers[0].Set(collectorName, nobodyAddr)
		rep := r.send(r.base().with(claim{"collector_url": "https://" + collectorName + "/"}))
		if refusal(t, "the claim", rep, http.StatusInternalServerError, "relay start failed: ", false) {
			r.notAnswering("after the 500", true)
		}
	},
}

// caLifetime claims a fresh relay with build_timeout_seconds of 48 hours,
// and another without the field: the reply's CA is valid until the claim's
// time plus 49 hours, and plus 25 hours, each within a minute, since the
// claim's time is the relay's (CLAIM-55). The first relay is stopped before
// the second starts, since both serve the build at the same address.
var caLifetime = runner.Case{
	Name:  "the relay's CA covers the build: build_timeout_seconds plus an hour, at least 25 hours",
	Cites: []string{"CLAIM-55"},
	Role:  "relay",
	Ends:  true,
	Run: func(t *runner.T) {
		up := defaultWorld(t)
		for _, v := range []struct {
			name    string
			timeout any
			want    time.Duration
		}{
			{"build_timeout_seconds 172800", 172800, 49 * time.Hour},
			{"no build_timeout_seconds", remove, 25 * time.Hour},
		} {
			r := newRun(t, up, attach.Params{})
			r.tunnel(collector.New(collector.Form{}, nil))
			sent := time.Now()
			ca := accepted(t, "a claim with "+v.name, r.send(r.base().with(claim{"build_timeout_seconds": v.timeout})))
			got := time.Now()
			lo, hi := sent.Add(v.want-time.Minute), got.Add(v.want+time.Minute)
			if ca.NotAfter.Before(lo) || ca.NotAfter.After(hi) {
				t.Errorf("a claim with %s, sent at %s: the CA is valid until %s, want %s after the claim, within a minute",
					v.name, sent.UTC().Format(time.RFC3339), ca.NotAfter.UTC().Format(time.RFC3339), v.want)
			}
			// The next relay serves at the same build address.
			if err := r.in.Stop(); err != nil {
				t.Errorf("stopping the relay claimed with %s: %v", v.name, err)
			}
		}
	},
}

// payload is s in standard base64 with padding, as a claim's byte string.
func payload(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// emptyMap is the CBOR encoding of an empty map: a valid metadata.
var emptyMap = base64.StdEncoding.EncodeToString([]byte{0xa0})

// environmentLanded is a case for a typed payload, one with its type given,
// and an image manifest, each claiming a fresh relay and checking that the
// collector received the payload's bytes in PUT /v1/environment, answered
// 200 before the claim's 200 arrived.
func environmentLanded() []runner.Case {
	var out []runner.Case
	for _, v := range []struct{ name, typ, payload string }{
		{"a typed payload", "", `{"type":"conformance-test/v1","n":1}`},
		{"a typed payload with its type given", "conformance-test/v1", `{"type":"conformance-test/v1"}`},
		{"an image manifest with the type oci-image/v1", "oci-image/v1", `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","layers":[]}`},
	} {
		out = append(out, runner.Case{
			Name:  "an environment with " + v.name + " is landed with the collector before the claim's 200",
			Cites: []string{"CLAIM-28", "CLAIM-44"},
			Role:  "relay",
			Ends:  true,
			Run: func(t *runner.T) {
				r := startRelay(t, attach.Params{})
				coll := collector.New(collector.Form{}, nil)
				r.tunnel(coll)
				env := map[string]any{"payload": payload(v.payload), "metadata": emptyMap}
				if v.typ != "" {
					env["type"] = v.typ
				}
				rep := r.send(r.base().with(claim{"environment": env}))
				// The collector's event number for the 200's arrival orders it
				// against the collector's requests, as a clock may not.
				replied := coll.Mark()
				accepted(t, "the claim", rep)
				got, n := coll.Environment()
				if n != 1 || string(got) != v.payload {
					t.Errorf("the collector received %d environments, the last %q; want 1, %q", n, got, v.payload)
				}
				for _, q := range coll.Requests() {
					if q.Method == http.MethodPut && q.Path == "/v1/environment" && (q.Status != http.StatusOK || q.End == 0 || q.End > replied) {
						t.Errorf("PUT /v1/environment was answered %d at event %d, and the claim's 200 had arrived by event %d", q.Status, q.End, replied)
					}
				}
			},
		})
	}
	return out
}

// environmentUnusable claims a fresh relay with each environment the relay
// cannot use, landed with a collector that answers it 200, and with a valid
// one the collector refuses: each fails the start with 500, and the relay
// is spent (Known divergences, D6).
var environmentUnusable = runner.Case{
	Name:  "an environment the relay cannot use fails its start with 500",
	Cites: []string{"CLAIM-28", "CLAIM-50", "CLAIM-53"},
	Role:  "relay",
	Ends:  true,
	Run: func(t *runner.T) {
		big := `{"type":"conformance-test/v1","pad":"` + strings.Repeat("a", 1<<20) + `"}`
		cbor := func(b ...byte) string { return base64.StdEncoding.EncodeToString(b) }
		up := defaultWorld(t)
		for _, v := range []struct {
			name   string
			env    map[string]any
			refuse bool
		}{
			{"an empty payload", map[string]any{"payload": "", "metadata": emptyMap}, false},
			{"a payload over 1 MiB", map[string]any{"payload": payload(big), "metadata": emptyMap}, false},
			{"a payload that is not a JSON object", map[string]any{"payload": payload(`["conformance-test/v1"]`), "metadata": emptyMap}, false},
			{"a payload that names no type", map[string]any{"payload": payload(`{"n":1}`), "metadata": emptyMap}, false},
			{"a payload whose type is empty", map[string]any{"payload": payload(`{"type":""}`), "metadata": emptyMap}, false},
			{"a type that differs from the payload's", map[string]any{"type": "other/v1", "payload": payload(`{"type":"conformance-test/v1"}`), "metadata": emptyMap}, false},
			{"metadata that is a CBOR array", map[string]any{"payload": payload(`{"type":"conformance-test/v1"}`), "metadata": cbor(0x80)}, false},
			{"metadata with an integer key", map[string]any{"payload": payload(`{"type":"conformance-test/v1"}`), "metadata": cbor(0xa1, 0x01, 0x01)}, false},
			{"metadata with bytes after the map", map[string]any{"payload": payload(`{"type":"conformance-test/v1"}`), "metadata": cbor(0xa0, 0x00)}, false},
			{"a valid environment the collector refuses", map[string]any{"payload": payload(`{"type":"conformance-test/v1"}`), "metadata": emptyMap}, true},
		} {
			r := newRun(t, up, attach.Params{})
			// The collector answers PUT /v1/environment 500 for the one
			// variant it refuses, and 200 for every other, whatever it
			// holds: the harness's collector would refuse some of those
			// itself (a payload over its own limit), and the 500 must
			// come from the relay's own check of the environment.
			answer := http.StatusOK
			if v.refuse {
				answer = http.StatusInternalServerError
			}
			fault := func(q *http.Request) int {
				if q.URL.Path == "/v1/environment" {
					return answer
				}
				return 0
			}
			r.tunnel(collector.New(collector.Form{}, fault))
			rep := r.send(r.base().with(claim{"environment": v.env}))
			if refusal(t, "a claim with "+v.name, rep, http.StatusInternalServerError, "relay start failed: ", false) {
				r.notAnswering("after the 500 to a claim with "+v.name, true)
			}
		}
	},
}
