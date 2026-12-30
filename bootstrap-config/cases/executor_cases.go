package cases

import (
	"fmt"
	"strings"

	"github.com/buildwarden/buildwarden-specs/conformance/executor"
	"github.com/buildwarden/buildwarden-specs/conformance/runner"
)

// The cases of an executor, which reads the config from its relay (BOOTCFG-7,
// and BOOTCFG-9 to BOOTCFG-13). Each runs it in a guest that trusts a second
// root beforehand: with append the guest trusts both afterwards, and with
// exclusive the relay's alone. What else initialize does is
// executor-initialize's.

const (
	configRequest = "GET artifacts/bootstrap"
	scriptRan     = "the build script ran"
)

// configured is a guest whose relay answers the config with a.
func configured(t *runner.T, a executor.Answer) *executor.Guest {
	return t.Guest(executor.Setup{Answers: map[string][]executor.Answer{
		configRequest:                {a},
		"GET artifacts/build-script": executor.Script("echo " + scriptRan + "\n"),
	}})
}

func initialize(t *runner.T, g *executor.Guest) executor.Result {
	r, err := g.Run(t.Context(), g.Initialize())
	if err != nil {
		t.Fatalf("%v", err)
	}
	return r
}

// reads holds the executor to taking the answer as a config of mode.
func reads(t *runner.T, a executor.Answer, mode string) *executor.Guest {
	g := configured(t, a)
	if err := g.TrustSecond(t.Context()); err != nil {
		t.Fatalf("%v", err)
	}
	what := describe(a)
	if r := initialize(t, g); r.Status != 0 || !strings.Contains(r.Stdout, scriptRan) {
		t.Fatalf("%s: initialize exited %d, want the build run with the mode %s", what, r.Status, mode)
	}
	relay, second, err := g.Trusts(t.Context())
	if err != nil {
		t.Fatalf("%v", err)
	}
	if !relay || second != (mode == "append") {
		t.Errorf("%s: the guest trusts the relay's root: %v, and one it trusted before: %v; that is not %s",
			what, relay, second, mode)
	}
	return g
}

// stop holds the executor to setting nothing up for each answer. It runs once
// for each in one guest, which a stop leaves as it was.
func stop(t *runner.T, as ...executor.Answer) {
	g := t.Guest(executor.Setup{Answers: map[string][]executor.Answer{
		configRequest:                as,
		"GET artifacts/build-script": executor.Script("echo " + scriptRan + "\n"),
	}})
	for _, a := range as {
		what := describe(a)
		if r := initialize(t, g); r.Status == 0 || strings.Contains(r.Stdout, scriptRan) {
			t.Errorf("%s: initialize exited %d and wrote %q, want a stop before the script", what, r.Status, r.Stdout)
		}
		if out, err := g.Must(t.Context(), "cat /etc/warden/certs.jks 2>/dev/null || true"); err != nil || out != "" {
			t.Fatalf("%s: the guest was set up all the same (%v)", what, err)
		}
	}
}

func describe(a executor.Answer) string {
	if a.Drop {
		return "a config request that is broken off"
	}
	if a.Status != 0 {
		return fmt.Sprintf("a config answered with %d and %q", a.Status, a.Body)
	}
	return fmt.Sprintf("the config %q", a.Body)
}

func body(s string) executor.Answer { return executor.Answer{Body: []byte(s)} }

var appliesMode = runner.Case{
	Name:  "an executor trusts what the config's mode says",
	Cites: []string{"BOOTCFG-7"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		reads(t, body(`{"version":1,"trust":{"mode":"exclusive"}}`), "exclusive")
		reads(t, body(`{"version":1,"trust":{"mode":"append"}}`), "append")
		// Its form is free where JSON's is.
		reads(t, body(" \n{ \"trust\" : { \"mode\" : \"\\u0065xclusive\" } ,\r\n\t\"version\" : 1 }\n "), "exclusive")
	},
}

var readsOnce = runner.Case{
	Name:  "an executor reads the config once for a build",
	Cites: []string{"BOOTCFG-9"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		g := reads(t, body(executor.Exclusive), "exclusive")
		rs, err := g.Requests(t.Context())
		if err != nil {
			t.Fatalf("%v", err)
		}
		n := 0
		for _, r := range rs {
			if r.String() == configRequest {
				n++
			}
		}
		if n != 1 {
			t.Errorf("the executor asked %s %d times, want once", configRequest, n)
		}
	},
}

var emptyConfig = runner.Case{
	Name:  "an executor takes a 404, no bytes and JSON white space as the empty config, and other white space as none",
	Cites: []string{"BOOTCFG-10"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		reads(t, executor.Answer{Status: 404, Body: []byte("no bootstrap config\n")}, "append")
		reads(t, body(""), "append")
		reads(t, body(" \t\r\n"), "append")
		// White space that is not JSON's is no empty config.
		stop(t, body("\f"), body("\v"), body("\u0085"), body("\u00a0"), body("\u2028"), body("\ufeff"))
	},
}

var refusedConfig = runner.Case{
	Name:  "an executor stops when the config is refused or broken off",
	Cites: []string{"BOOTCFG-11"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		for _, status := range []int{202, 403, 500, 503} {
			stop(t, executor.Answer{Status: status, Body: []byte(executor.Append)})
		}
		stop(t, executor.Answer{Body: []byte(executor.Append), Cut: true})
		stop(t, executor.Answer{Drop: true})
	},
}

// rejected are bodies that BOOTCFG-12 has an executor reject.
var rejected = []string{
	// Not one JSON object.
	`null`, `[]`, `1`, `"append"`, `{`, `{"version":1`, `version: 1`,
	// Something after it, or a byte order mark.
	`{"version":1}{"version":1}`, `{"version":1}]garbage`, `{"version":1}}`, `{"version":1} x`, "\ufeff{\"version\":1}",
	// The version: absent, another, and one that is no such token.
	`{}`, `{"trust":{"mode":"append"}}`, `{"version":0}`, `{"version":2}`, `{"version":1.0}`, `{"version":1e0}`,
	`{"version":"1"}`, `{"version":null}`, `{"version":true}`,
	// A value of another type.
	`{"version":1,"trust":"append"}`, `{"version":1,"trust":[]}`, `{"version":1,"trust":{"mode":1}}`,
	`{"version":1,"trust":{"mode":["append"]}}`,
	// A member that is not named here, or not so.
	`{"version":1,"network":{}}`, `{"version":1,"trust":{"mode":"append","roots":[]}}`,
	`{"VERSION":1}`, `{"version":1,"Trust":{"mode":"append"}}`, `{"version":1,"trust":{"MODE":"append"}}`,
	"{\"ver\u017fion\":1}",
	// A member given twice.
	`{"version":2,"version":1}`, `{"version":1,"version":1}`,
	`{"version":1,"trust":{"mode":"exclusive"},"trust":null}`,
	`{"version":1,"trust":{"mode":"append","mode":"append"}}`,
	// A mode that is no mode.
	`{"version":1,"trust":{"mode":"Append"}}`, `{"version":1,"trust":{"mode":"none"}}`, `{"version":1,"trust":{"mode":" append"}}`,
}

var rejects = runner.Case{
	Name:  "an executor rejects a config that this version does not allow",
	Cites: []string{"BOOTCFG-12"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		var as []executor.Answer
		for _, s := range rejected {
			as = append(as, body(s))
		}
		stop(t, as...)
	},
}

var defaults = runner.Case{
	Name:  "an executor reads a trust or a mode that is absent, null or empty as append",
	Cites: []string{"BOOTCFG-13"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		for _, s := range []string{
			`{"version":1}`, `{"version":1,"trust":null}`, `{"version":1,"trust":{}}`,
			`{"version":1,"trust":{"mode":null}}`, `{"version":1,"trust":{"mode":""}}`,
		} {
			reads(t, body(s), "append")
		}
	},
}
