package cases

import (
	"strings"
	"time"

	"github.com/buildwarden/buildwarden-specs/conformance/executor"
	"github.com/buildwarden/buildwarden-specs/conformance/runner"
)

// caFile is where the executor keeps the CA (INIT-18).
const caFile = "/usr/local/share/ca-certificates/warden-ca.crt"

var buildInOrder = runner.Case{
	Name:  "a build takes its steps in order, each request once",
	Cites: []string{"INIT-1", "INIT-9", "INIT-10", "INIT-11", "INIT-16", "INIT-18", "INIT-38", "INIT-39"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		g := t.Guest(built("echo built\n"))
		exits(t, g, 0, g.Initialize())
		rs := requests(t, g)
		var got []string
		for _, r := range rs {
			got = append(got, r.String())
			if r.Proto != "HTTP/1.1" {
				t.Errorf("%s is %s, want HTTP/1.1", r, r.Proto)
			}
		}
		want := []string{health, ca, config, jks, script, output, exit + "?code=0"}
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("the relay was asked\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		if len(rs) > 0 && len(rs[len(rs)-1].Body) != 0 {
			t.Errorf("the exit report has the body %q", rs[len(rs)-1].Body)
		}
		holdsFile(t, g, caFile, string(g.CA()))
	},
}

var exitCodes = runner.Case{
	Name:  "the script's exit code is the build's and the executor's",
	Cites: []string{"INIT-11", "INIT-38"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		for _, c := range []struct {
			script, code string
			status       int
		}{
			{"exit 3\n", "3", 3},
			{"kill -TERM $$\nsleep 10\n", "-1", 255},
		} {
			g := t.Guest(built(c.script))
			exits(t, g, c.status, g.Initialize())
			if r := oneOf(t, requests(t, g), exit); r.Path != "/exit?code="+c.code {
				t.Errorf("after %q the exit report is %s, want code %s", c.script, r, c.code)
			}
		}
	},
}

var initAlias = runner.Case{
	Name:  "init is initialize",
	Cites: []string{"INIT-2"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		g := t.Guest(executor.Setup{})
		exits(t, g, 0, executor.Command{Args: []string{g.Binary, "init", "--gateway=" + g.Gateway}})
		oneOf(t, requests(t, g), exit)
	},
}

// where is a script that says how it was run.
const where = "echo \"$0|$(pwd)|${BASH_VERSION:+bash}\"\n"

var flagForms = runner.Case{
	Name:  "each value flag has two forms, and its last value counts",
	Cites: []string{"INIT-3", "INIT-30"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		g := t.Guest(built(where))
		r := exits(t, g, 0, executor.Command{Args: []string{g.Binary, "initialize",
			"--gateway", g.Gateway, "--script=first.sh", "--script", "some/dir/second.sh",
			"--workdir=/first", "--workdir", "/work dir/deep"}})
		if want := "/tmp/second.sh|/work dir/deep|bash\n"; r.Stdout != want {
			t.Errorf("the script ran as %q, want %q", r.Stdout, want)
		}
		if out := must(t, g, "ls -d /first 2>/dev/null || true"); out != "" {
			t.Errorf("the first --workdir was made too")
		}
		// A value that looks like a flag is a value.
		g = t.Guest(built(where))
		r = exits(t, g, 0, g.Initialize("--script", "--hold"))
		if want := "/tmp/--hold|/|bash\n"; r.Stdout != want {
			t.Errorf("with --script --hold the script ran as %q, want %q", r.Stdout, want)
		}
	},
}

var flagDefaults = runner.Case{
	Name:  "a flag that is absent or empty takes its default",
	Cites: []string{"INIT-7", "INIT-8", "INIT-30"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		// Alpine has no bash, so its script runs with sh.
		for _, c := range []struct {
			system executor.System
			args   []string
			env    map[string]string
			want   string
		}{
			{system: executor.Debian, want: "/tmp/build.sh|/srv|bash\n"},
			{system: executor.Alpine, args: []string{"--script=", "--workdir="}, want: "/tmp/build.sh|/srv|\n"},
			{system: executor.Debian, env: map[string]string{"TMPDIR": "/var/tmp"}, want: "/var/tmp/build.sh|/srv|bash\n"},
		} {
			s := built(where)
			s.System, s.Env = c.system, c.env
			g := t.Guest(s)
			cmd := g.Initialize(c.args...)
			cmd.Dir = "/srv"
			if r := exits(t, g, 0, cmd); r.Stdout != c.want {
				t.Errorf("on %s with %q the script ran as %q, want %q", c.system.Name, c.args, r.Stdout, c.want)
			}
		}
	},
}

var gatewayVariable = runner.Case{
	Name:  "WARDEN_GATEWAY is the gateway without the flag, and an empty WARDEN_IP is none",
	Cites: []string{"INIT-4"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		for _, args := range [][]string{nil, {"--gateway="}} {
			g := t.Guest(executor.Setup{})
			exits(t, g, 0, executor.Command{Args: append([]string{g.Binary, "initialize"}, args...),
				Env: map[string]string{"WARDEN_GATEWAY": g.Gateway, "WARDEN_IP": ""}})
			oneOf(t, requests(t, g), exit)
		}
		// The flag comes before the variable.
		g := t.Guest(executor.Setup{})
		cmd := g.Initialize()
		cmd.Env = map[string]string{"WARDEN_GATEWAY": "10.254.0.254"}
		exits(t, g, 0, cmd)
	},
}

// refused holds one command line to a stop before anything is done.
func refused(t *runner.T, args []string, env map[string]string, names ...string) {
	g := t.Guest(answers(map[string][]executor.Answer{script: notRun()}))
	before := read(t, g, "/etc/resolv.conf")
	for i, a := range args {
		args[i] = strings.ReplaceAll(a, "<gateway>", g.Gateway)
	}
	r := run(t, g, executor.Command{Args: append([]string{g.Binary, "initialize"}, args...), Env: env})
	stopped(t, g, r, names...)
	if r.Took > atOnce {
		t.Errorf("with %q it took %s to stop", args, r.Took.Round(time.Second))
	}
	if n := len(requests(t, g)); n != 0 {
		t.Errorf("with %q the relay was asked %d times", args, n)
	}
	if after := read(t, g, "/etc/resolv.conf"); after != before {
		t.Errorf("with %q /etc/resolv.conf was changed to %q", args, after)
	}
}

var noGateway = runner.Case{
	Name:  "no gateway, or one that is no IPv4 address, stops at once",
	Cites: []string{"INIT-5", "INIT-43"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		refused(t, nil, nil)
		refused(t, []string{"--gateway="}, map[string]string{"WARDEN_GATEWAY": ""})
		for _, bad := range []string{"relay", "10.254.0.1/24", "10.254.0.256", "2001:db8::1", "--hold"} {
			refused(t, []string{"--gateway", bad}, nil, bad)
		}
		refused(t, nil, map[string]string{"WARDEN_GATEWAY": "relay"}, "relay")
	},
}

var unknownArguments = runner.Case{
	Name:  "an argument that is no flag, and a flag with no value, stop and are named",
	Cites: []string{"INIT-3", "INIT-6"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		for _, bad := range []string{"--gatway=10.254.0.1", "extra", "--hold=true", "-hold", "--script", "--workdir"} {
			refused(t, []string{"--gateway=<gateway>", bad}, nil, bad)
		}
	},
}

var buildAddress = runner.Case{
	Name:  "a build address is refused, by the flag and by the variable",
	Cites: []string{"INIT-4", "INIT-15"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		refused(t, []string{"--gateway=<gateway>", "--ip=10.254.0.2/30"}, nil)
		refused(t, []string{"--gateway=<gateway>"}, map[string]string{"WARDEN_IP": "10.254.0.2/30"})
	},
}

var resolver = runner.Case{
	Name:  "the guest's resolver is the gateway alone",
	Cites: []string{"INIT-12"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		g := t.Guest(built("getent hosts a-name.test\n"))
		r := exits(t, g, 0, g.Initialize())
		holdsFile(t, g, "/etc/resolv.conf", "nameserver "+g.Gateway+"\n")
		if !strings.HasPrefix(r.Stdout, g.Gateway) {
			t.Errorf("a name the script looks up is %q, want the relay's answer, %s", r.Stdout, g.Gateway)
		}
	},
}

// noResolver is a guest whose resolver file cannot be written, beside a relay
// whose health has the answers.
func noResolver(relay ...executor.Answer) executor.Setup {
	s := answers(map[string][]executor.Answer{health: relay, script: notRun()})
	s.ReadOnly = map[string][]byte{"/etc/resolv.conf": []byte("nameserver 10.254.0.254\n")}
	return s
}

// The network step comes before the wait for the relay, and its failure is
// reported all the same: the build's output names it. This case held an executor
// to silence before; that what stops is said on standard error, and that no
// script runs, it still holds.
var resolverUnwritable = runner.Case{
	Name:  "a resolver file that cannot be written stops, reported once the relay has answered",
	Cites: []string{"INIT-12", "INIT-16", "INIT-39", "INIT-43"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		// A relay that is still starting: a report sent at once is lost there.
		g := t.Guest(noResolver(executor.Answer{Status: 503}, executor.Answer{Status: 503}, executor.Answer{}))
		reported(t, g, run(t, g, g.Initialize()), "resolv.conf")
		rs := requests(t, g)
		tries := of(rs, health)
		if len(tries) != 3 || len(rs) != 5 {
			t.Fatalf("the relay was asked %d times, %d of them for its health; want 5 and 3: until it is answered 200, "+
				"and then the report alone", len(rs), len(tries))
		}
		if told := oneOf(t, rs, output); told.At.Before(tries[2].Done) {
			t.Errorf("the failure was reported before the relay had answered 200")
		}
	},
}

var resolverNoRelay = runner.Case{
	Name:  "a resolver file that cannot be written stops when the wait for a relay that never answers does",
	Cites: []string{"INIT-12", "INIT-17", "INIT-43"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		g := t.Guest(noResolver(executor.Answer{Status: 503}))
		r := run(t, g, g.Initialize())
		stopped(t, g, r, "resolv.conf")
		if err := near(r.Took, time.Minute, 6*time.Second); err != nil {
			t.Errorf("initialize stopped after %v", err)
		}
		unreported(t, g)
	},
}

var relayWait = runner.Case{
	Name:  "the executor waits for the relay before it asks anything else",
	Cites: []string{"INIT-16", "INIT-17"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		g := t.Guest(answers(map[string][]executor.Answer{
			health: {{Status: 503}, {Status: 503}, {Status: 404}, {Wait: 5 * time.Second}, {}},
		}))
		exits(t, g, 0, g.Initialize())
		rs := requests(t, g)
		tries := of(rs, health)
		if len(tries) != 5 {
			t.Fatalf("the relay's health was asked %d times, want 5: until it is answered 200", len(tries))
		}
		for i, want := range []time.Duration{500, 500, 500, 2500} {
			gap := tries[i+1].At.Sub(tries[i].At)
			if err := near(gap, want*time.Millisecond, 1500*time.Millisecond); err != nil {
				t.Errorf("attempt %d came %v after the one before", i+2, err)
			}
		}
		if first := oneOf(t, rs, ca); first.At.Before(tries[4].Done) {
			t.Errorf("the CA was asked for before the relay had answered 200")
		}
	},
}

var relayNeverAnswers = runner.Case{
	Name:  "the wait for the relay ends after 60 s",
	Cites: []string{"INIT-17", "INIT-43"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		g := t.Guest(answers(map[string][]executor.Answer{health: {{Status: 503}}, script: notRun()}))
		r := run(t, g, g.Initialize())
		stopped(t, g, r)
		if err := near(r.Took, time.Minute, 6*time.Second); err != nil {
			t.Errorf("initialize stopped after %v", err)
		}
		rs := requests(t, g)
		if n := len(of(rs, health)); n != len(rs) || n < 90 {
			t.Errorf("the relay was asked %d times, %d of them for its health; want about 120, and nothing else", len(rs), n)
		}
	},
}

var setupRefused = runner.Case{
	Name:  "a part of the setup that the relay refuses or breaks off stops, reported",
	Cites: []string{"INIT-9", "INIT-10", "INIT-27", "INIT-43"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		pemOf := func(body string) []byte {
			return []byte("-----BEGIN CERTIFICATE-----\n" + body + "\n-----END CERTIFICATE-----\n")
		}
		for _, c := range []struct {
			what   string
			answer executor.Answer
		}{
			{ca, executor.Answer{Status: 500, Body: pemOf("AAAA")}},
			{ca, executor.Answer{Body: []byte("not PEM\n")}},
			{ca, executor.Answer{Body: pemOf("AAAA")}},
			{config, executor.Answer{Status: 500}},
			{config, executor.Answer{Body: []byte(`{"version":2}`)}},
			{jks, executor.Answer{Status: 404}},
			{jks, executor.Answer{Body: executor.Truststore, Cut: true}},
			{script, executor.Answer{Status: 404, Body: []byte("touch " + ran + "\n")}},
			{script, executor.Answer{Drop: true}},
		} {
			t.Logf("%s answered with %+v", c.what, c.answer)
			a := map[string][]executor.Answer{script: notRun()}
			a[c.what] = []executor.Answer{c.answer}
			g := t.Guest(answers(a))
			reported(t, g, run(t, g, g.Initialize()))
			if rs := requests(t, g); kind(rs[len(rs)-3]) != c.what {
				t.Errorf("after %s was refused the relay was still asked %s", c.what, rs[len(rs)-3])
			}
		}
	},
}

var setupInGuestFails = runner.Case{
	Name:  "a work directory or a baseline file that cannot be made stops, reported",
	Cites: []string{"INIT-43"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		g := t.Guest(answers(map[string][]executor.Answer{script: notRun()}))
		reported(t, g, run(t, g, g.Initialize("--workdir=/etc/passwd/work")), "/etc/passwd")

		s := answers(map[string][]executor.Answer{script: notRun()})
		s.ReadOnly = map[string][]byte{"/etc/bazel.bazelrc": nil}
		g = t.Guest(s)
		reported(t, g, run(t, g, g.Initialize()), "bazel.bazelrc")
	},
}

var reportFails = runner.Case{
	Name:  "a report that hangs or is refused changes nothing",
	Cites: []string{"INIT-43"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		g := t.Guest(answers(map[string][]executor.Answer{
			ca:       {{Status: 500}},
			output:   {{Wait: 40 * time.Second}},
			complete: {{Status: 500}},
			script:   notRun(),
		}))
		r := run(t, g, g.Initialize())
		stopped(t, g, r)
		// Ten seconds for the output that hangs, and none for the rest.
		if err := near(r.Took, 10*time.Second, 6*time.Second); err != nil {
			t.Errorf("initialize stopped after %v", err)
		}
		// The completion is made all the same.
		oneOf(t, requests(t, g), complete)
	},
}
