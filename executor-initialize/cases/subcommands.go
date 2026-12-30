package cases

import (
	"strings"

	"github.com/buildwarden/buildwarden-specs/conformance/executor"
	"github.com/buildwarden/buildwarden-specs/conformance/runner"
)

// agent is a command of the executor's in /work, in a guest whose names the
// relay answers, as they are for a build script.
func agent(t *runner.T, g *executor.Guest, args ...string) executor.Command {
	must(t, g, "mkdir -p /work && echo 'nameserver "+g.Gateway+"' > /etc/resolv.conf")
	return executor.Command{Args: append([]string{g.Binary}, args...), Dir: "/work"}
}

var fetch = runner.Case{
	Name:  "fetch saves files and directories of the build context",
	Cites: []string{"INIT-34"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		body := func(s string) []executor.Answer { return []executor.Answer{{Body: []byte(s)}} }
		context := answers(map[string][]executor.Answer{
			"GET cwd/a.txt": body("a"), "GET cwd/sub/b.txt": body("b"), "GET cwd/sub/deep/c.txt": body("c"),
			"GET cwd/sub/": body("sub/b.txt\nsub/deep/c.txt\n"),
			"GET cwd/":     body("a.txt\nsub/b.txt\nsub/deep/c.txt\n"),
			"GET cwd/bad/": body("a.txt\nmissing\nsub/b.txt\n"),
		})
		for _, c := range []struct {
			args   []string
			status int
			// files are what is under /work and /out afterwards.
			files string
		}{
			{[]string{"a.txt", "sub/b.txt"}, 0, "/work/a.txt=a /work/sub/b.txt=b"},
			{[]string{"sub/"}, 0, "/work/sub/b.txt=b /work/sub/deep/c.txt=c"},
			{[]string{"."}, 0, "/work/a.txt=a /work/sub/b.txt=b /work/sub/deep/c.txt=c"},
			{[]string{"sub/", "-o", "/out/d"}, 0, "/out/d/b.txt=b /out/d/deep/c.txt=c"},
			{[]string{".", "-o", "/out"}, 0, "/out/a.txt=a /out/sub/b.txt=b /out/sub/deep/c.txt=c"},
			{[]string{"-o", "/out/new/name", "sub/b.txt"}, 0, "/out/new/name=b"},
			{[]string{"sub/b.txt", "-o", "/out/"}, 0, "/out/b.txt=b"},
			{[]string{"a.txt", "sub/b.txt", "-o", "/out"}, 0, "/out/a.txt=a /out/b.txt=b"},
			// The next path is fetched after one that failed, a directory's
			// next file is not.
			{[]string{"missing", "a.txt"}, 1, "/work/a.txt=a"},
			{[]string{"bad/", "sub/b.txt", "-o", "/out"}, 1, "/out/a.txt=a /out/b.txt=b"},
			{nil, 1, ""},
			{[]string{"a.txt", "-o"}, 1, ""},
		} {
			t.Logf("fetch %q", c.args)
			g := t.Guest(context)
			exits(t, g, c.status, agent(t, g, append([]string{"fetch"}, c.args...)...))
			got := must(t, g, `find /work /out -type f 2>/dev/null | sort | while read -r f; do echo "$f=$(cat "$f")"; done`)
			if got := strings.Join(strings.Fields(got), " "); got != c.files {
				t.Errorf("fetch %q left %q, want %q", c.args, got, c.files)
			}
		}
	},
}

var post = runner.Case{
	Name:  "post sends a file and writes the relay's answer",
	Cites: []string{"INIT-35"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		g := t.Guest(answers(map[string][]executor.Answer{
			"POST artifacts/app.bin":   {{Body: []byte("stored\n")}},
			"POST artifacts/other/one": {{Body: []byte("stored\n")}},
			"POST artifacts/refused":   {{Status: 409, Body: []byte("no more\n")}},
		}))
		content := "\x00bytes\n\xff"
		write(t, g, "/data/app.bin", content, "644")
		for _, c := range []struct {
			args []string
			sent string
		}{
			{[]string{"/data/app.bin"}, "/app.bin"},
			{[]string{"/data/app.bin", "other/one"}, "/other/one"},
		} {
			n := len(requests(t, g))
			if r := exits(t, g, 0, agent(t, g, append([]string{"post"}, c.args...)...)); r.Stdout != "stored\n" {
				t.Errorf("post %q wrote %q, want the relay's answer", c.args, r.Stdout)
			}
			rs := requests(t, g)[n:]
			if len(rs) != 1 || rs[0].Path != c.sent || string(rs[0].Body) != content || rs[0].Type != "application/octet-stream" {
				t.Errorf("post %q sent %+v, want the file to %s as application/octet-stream", c.args, rs, c.sent)
			}
		}
		r := exits(t, g, 1, agent(t, g, "post", "/data/app.bin", "refused"))
		if !strings.Contains(r.Stderr, "409") || !strings.Contains(r.Stderr, "no more") || r.Stdout != "" {
			t.Errorf("a post that was refused wrote %q and the error %q, want the status and the answer in the error", r.Stdout, r.Stderr)
		}
		exits(t, g, 1, agent(t, g, "post"))
	},
}

var trust = runner.Case{
	Name:  "trust installs the CA as append does, whatever the config",
	Cites: []string{"INIT-36"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		g := t.Guest(executor.Setup{}) // whose config is exclusive
		secondTrusted(t, g)
		exits(t, g, 0, agent(t, g, "trust"))
		trusts(t, g, "after trust", true, true)

		g = t.Guest(answers(map[string][]executor.Answer{ca: {{Status: 500}}}))
		exits(t, g, 1, agent(t, g, "trust"))
		g = t.Guest(executor.Setup{System: executor.Bare})
		exits(t, g, 1, agent(t, g, "trust"))
	},
}

var usage = runner.Case{
	Name:  "no subcommand, or an unknown one, is an error that prints the usage",
	Cites: []string{"INIT-37"},
	Role:  roleExecutor,
	Run: func(t *runner.T) {
		g := t.Guest(executor.Setup{})
		for _, args := range [][]string{nil, {"initialise"}} {
			r := exits(t, g, 1, agent(t, g, args...))
			if r.Stderr == "" || r.Stdout != "" {
				t.Errorf("with %q it wrote %q to standard output and %q to standard error, want the usage in the latter",
					args, r.Stdout, r.Stderr)
			}
		}
	},
}
