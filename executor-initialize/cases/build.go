package cases

import (
	"bytes"
	"context"
	"strings"
	"time"

	"github.com/buildwarden/buildwarden-specs/conformance/executor"
	"github.com/buildwarden/buildwarden-specs/conformance/runner"
)

// The baseline's fixed values on a POSIX guest.
const (
	truststore  = "/etc/warden/certs.jks"
	javaOptions = "-Djavax.net.ssl.trustStore=" + truststore + " -Djavax.net.ssl.trustStorePassword=changeit"
	bazelRC     = "startup --host_jvm_args=-Djavax.net.ssl.trustStore=" + truststore +
		" --host_jvm_args=-Djavax.net.ssl.trustStorePassword=changeit"
)

// baselineVariables are INIT-25's, with the CA bundle's path.
func baselineVariables(bundle string) map[string]string {
	v := map[string]string{
		"SOURCE_DATE_EPOCH": "0", "UV_NATIVE_TLS": "1", "MAVEN_OPTS": javaOptions, "GRADLE_OPTS": javaOptions,
	}
	for _, n := range []string{"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS",
		"PIP_CERT", "CARGO_HTTP_CAINFO", "NIX_SSL_CERT_FILE", "HEX_CACERTS_PATH"} {
		v[n] = bundle
	}
	return v
}

// hasVariables holds the output of env to the variables.
func hasVariables(t *runner.T, env string, want map[string]string) {
	got := map[string]string{}
	for l := range strings.Lines(env) {
		k, v, _ := strings.Cut(strings.TrimSuffix(l, "\n"), "=")
		got[k] = v
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("the script has %s=%q, want %q", k, got[k], v)
		}
	}
}

// debianBundle is Alpine's too.
const debianBundle = "/etc/ssl/certs/ca-certificates.crt"

var baseline = runner.Case{
	Name:  "the script has the baseline, and the executor's environment under it",
	Cites: []string{"INIT-24", "INIT-25", "INIT-26", "INIT-27", "INIT-28", "INIT-29"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		s := built("env\n")
		// The first is the environment's own, and the second one the baseline
		// has a value for.
		s.Env = map[string]string{"FROM_THE_IMAGE": "kept", "SOURCE_DATE_EPOCH": "12"}
		g := t.Guest(s)
		searched := strings.TrimSpace(must(t, g, "echo \"$PATH\""))
		r := exits(t, g, 0, g.Initialize())
		want := baselineVariables(debianBundle)
		want["FROM_THE_IMAGE"] = "kept"
		want["PATH"] = g.Binary[:strings.LastIndex(g.Binary, "/")] + ":" + searched
		hasVariables(t, r.Stdout, want)
		holdsFile(t, g, truststore, string(executor.Truststore))
		if got := read(t, g, "/etc/bazel.bazelrc"); strings.TrimSuffix(got, "\n") != bazelRC {
			t.Errorf("/etc/bazel.bazelrc is %q, want %q", got, bazelRC)
		}
	},
}

var baselineBundle = runner.Case{
	Name:  "the baseline names the bundle of the system it is on",
	Cites: []string{"INIT-26"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		s := built("env\n")
		s.System = executor.EL9
		g := t.Guest(s)
		hasVariables(t, exits(t, g, 0, g.Initialize()).Stdout, baselineVariables("/etc/pki/tls/certs/ca-bundle.crt"))
	},
}

var scriptRun = runner.Case{
	Name:  "the script has the executor's input, and its output is one stream for the console and the relay",
	Cites: []string{"INIT-29", "INIT-31", "INIT-40", "INIT-42"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		s := built("read line\necho \"out $line\"\necho err >&2\nSOURCE_DATE_EPOCH=7 sh -c 'echo $SOURCE_DATE_EPOCH'\n")
		s.Answers[output] = []executor.Answer{{Wait: time.Second}}
		g := t.Guest(s)
		cmd := g.Initialize()
		cmd.Stdin = "typed\n"
		r := exits(t, g, 0, cmd)
		const want = "out typed\nerr\n7\n"
		if r.Stdout != want {
			t.Errorf("the console has %q, want %q", r.Stdout, want)
		}
		rs := requests(t, g)
		var sent []byte
		var last time.Time
		for _, c := range of(rs, output) {
			sent = append(sent, c.Body...)
			last = c.Done
		}
		if string(sent) != want {
			t.Errorf("the relay has the output %q, want %q", sent, want)
		}
		if e := oneOf(t, rs, exit); e.At.Before(last) {
			t.Errorf("the exit was reported before the last output had been answered")
		}
	},
}

var outputStream = runner.Case{
	Name:  "output goes to the relay as it is made, in chunks of at most 32 KiB, one at a time",
	Cites: []string{"INIT-40"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		// 300,000 bytes at once, and then a line while the script goes on.
		s := built("i=0\nwhile [ $i -lt 3000 ]; do printf '%099d\\n' $i; i=$((i+1)); done\n" +
			"sleep 1; echo early; sleep 4; echo late\n")
		s.Answers[output] = []executor.Answer{{Wait: 20 * time.Millisecond}}
		g := t.Guest(s)
		r := exits(t, g, 0, g.Initialize())
		var sent bytes.Buffer
		var before executor.Request
		var early, late time.Time
		for i, c := range of(requests(t, g), output) {
			if len(c.Body) > 32<<10 || len(c.Body) == 0 {
				t.Errorf("chunk %d has %d bytes", i+1, len(c.Body))
			}
			if c.Type != "text/plain" {
				t.Errorf("chunk %d is %q, want text/plain", i+1, c.Type)
			}
			if i > 0 && c.At.Before(before.Done) {
				t.Errorf("chunk %d was sent before the one before it was answered", i+1)
			}
			if bytes.Contains(c.Body, []byte("early")) {
				early = c.At
			}
			if bytes.Contains(c.Body, []byte("late")) {
				late = c.At
			}
			before = c
			sent.Write(c.Body)
		}
		if sent.String() != r.Stdout || sent.Len() != 300_000+len("early\nlate\n") {
			t.Errorf("the relay has %d bytes of output, and the console %d; the script wrote %d", sent.Len(), len(r.Stdout),
				300_000+len("early\nlate\n"))
		}
		if d := late.Sub(early); d < 3*time.Second {
			t.Errorf("a line written 4 s before the last one was sent %s before it", d)
		}
	},
}

var outputRefused = runner.Case{
	Name:  "a chunk of output that fails ends the sending and not the build",
	Cites: []string{"INIT-44"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		for _, a := range []executor.Answer{{Status: 500}, {Drop: true}} {
			s := built("echo one\nsleep 1\necho two\nsleep 1\necho three\nexit 4\n")
			s.Answers[output] = []executor.Answer{{}, a, {}}
			g := t.Guest(s)
			r := exits(t, g, 4, g.Initialize())
			if r.Stdout != "one\ntwo\nthree\n" {
				t.Errorf("the console has %q", r.Stdout)
			}
			rs := requests(t, g)
			if n := len(of(rs, output)); n != 2 {
				t.Errorf("the relay was sent output %d times, want 2: none after the one that failed", n)
			}
			if r.Stderr == "" {
				t.Errorf("standard error has nothing of the output that is no longer sent")
			}
			if e := oneOf(t, rs, exit); e.Path != "/exit?code=4" {
				t.Errorf("the exit report is %s, want code 4", e)
			}
		}
	},
}

var heartbeats = runner.Case{
	Name:  "a heartbeat goes every 2 s while the script runs, and its failure and the exit report's change nothing",
	Cites: []string{"INIT-41", "INIT-45"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		s := built("sleep 7\n")
		s.Answers[heartbeat] = []executor.Answer{{Status: 500}, {Wait: 3 * time.Second}, {}}
		s.Answers[exit] = []executor.Answer{{Status: 500}}
		g := t.Guest(s)
		exits(t, g, 0, g.Initialize())
		rs := requests(t, g)
		from, end := oneOf(t, rs, script).Done, oneOf(t, rs, exit).At
		beats := of(rs, heartbeat)
		if len(beats) != 3 {
			t.Fatalf("a script of 7 s had %d heartbeats, want 3", len(beats))
		}
		for i, b := range beats {
			if err := near(b.At.Sub(from), time.Duration(i+1)*2*time.Second, 900*time.Millisecond); err != nil {
				t.Errorf("heartbeat %d came after %v", i+1, err)
			}
			if b.At.After(end) {
				t.Errorf("heartbeat %d came after the exit report", i+1)
			}
		}
	},
}

var hold = runner.Case{
	Name:  "--hold sets the guest up, writes shell.env and waits",
	Cites: []string{"INIT-32", "INIT-33"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		const file = "/etc/warden/shell.env"
		g := t.Guest(answers(map[string][]executor.Answer{script: notRun()}))
		searched := strings.TrimSpace(must(t, g, "echo \"$PATH\""))
		ctx, stop := context.WithCancel(t.Context())
		ended := make(chan executor.Result, 1)
		go func() {
			r, _ := g.Run(ctx, g.Initialize("--hold", "--workdir=/it's here"))
			ended <- r
		}()
		defer func() { stop(); <-ended }()
		for start := time.Now(); ; time.Sleep(100 * time.Millisecond) {
			if _, there, err := g.Read(t.Context(), file); err != nil {
				t.Fatalf("%v", err)
			} else if there {
				break
			}
			if time.Since(start) > 30*time.Second {
				t.Fatalf("there is no %s after 30 s", file)
			}
		}
		time.Sleep(3 * time.Second) // longer than a heartbeat's interval
		select {
		case r := <-ended:
			ended <- r
			t.Errorf("initialize ended with status %d and did not hold", r.Status)
		default:
		}

		text := read(t, g, file)
		lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
		var names []string
		for _, l := range lines[:len(lines)-1] {
			name, value, ok := strings.Cut(strings.TrimPrefix(l, "export "), "=")
			if !ok || !strings.HasPrefix(l, "export ") || !strings.HasPrefix(value, "'") {
				t.Errorf("%s has the line %q", file, l)
			}
			if len(names) > 0 && names[len(names)-1] >= name {
				t.Errorf("%s has %s after %s", file, name, names[len(names)-1])
			}
			names = append(names, name)
		}
		if last := lines[len(lines)-1]; !strings.HasPrefix(last, "cd '") {
			t.Errorf("the last line of %s is %q, want the work directory's", file, last)
		}
		// A POSIX shell that sources it has the baseline and is in the directory.
		out := must(t, g, ". "+file+" && env && pwd")
		want := baselineVariables(debianBundle)
		want["PATH"] = g.Binary[:strings.LastIndex(g.Binary, "/")] + ":" + searched
		if len(names) != len(want) {
			t.Errorf("%s sets %q, want the baseline's variables and PATH", file, names)
		}
		hasVariables(t, out, want)
		if !strings.HasSuffix(out, "\n/it's here\n") {
			t.Errorf("a shell that sources %s is not in the work directory", file)
		}
		for _, r := range requests(t, g) {
			switch kind(r) {
			case health, ca, config, jks:
			default:
				t.Errorf("with --hold the relay was asked %s", r)
			}
		}
	},
}

var holdFails = runner.Case{
	Name:  "a failure with --hold stops and is not reported",
	Cites: []string{"INIT-32", "INIT-43"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		g := t.Guest(answers(map[string][]executor.Answer{jks: {{Status: 500}}, script: notRun()}))
		stopped(t, g, run(t, g, g.Initialize("--hold")))
		unreported(t, g)

		// Nor is there anything to wait for when the network step fails.
		g = t.Guest(noResolver(executor.Answer{Status: 503}, executor.Answer{Status: 503}, executor.Answer{}))
		if r := run(t, g, g.Initialize("--hold")); r.Took > atOnce {
			t.Errorf("it took %s to stop", r.Took.Round(time.Second))
		} else {
			stopped(t, g, r, "resolv.conf")
		}
		if n := len(requests(t, g)); n != 0 {
			t.Errorf("the relay was asked %d times", n)
		}
	},
}
