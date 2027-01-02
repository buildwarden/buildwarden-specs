package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// trunk is a program's branch. The checks take it, and main, as the branch that
// -program names.
const trunk = "program/next"

// history makes a repository of one ledger directory, metadata-a, with this
// history, and returns it with its commits by name:
//
//	main:   c1 (v0.1.0) -- c3 (v0.2.0)
//	          \
//	trunk:     c2 (v0.2.0)
func history(t *testing.T) (repo, map[string]string) {
	t.Helper()
	for k, v := range map[string]string{
		"GIT_CONFIG_GLOBAL": os.DevNull, "GIT_CONFIG_NOSYSTEM": "1",
		"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
		"GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid",
	} {
		t.Setenv(k, v)
	}
	r, c := repo{t.TempDir()}, map[string]string{}
	git(t, r, "init", "-q", "-b", "main")
	write(t, r, "metadata-a/v1.md", "a\n")
	write(t, r, "metadata-a/v1.schema.json", "{}\n")
	write(t, r, "build-ledger/v1.md", "wire\n")
	write(t, r, "metadata-a/CHANGELOG.md", "# Changelog\n\n## v0.1.0\n")
	c["c1"] = commit(t, r, "c1")
	for _, next := range []struct{ name, branch string }{{"c2", trunk}, {"c3", "main"}} {
		git(t, r, "switch", "-q", "-C", next.branch, c["c1"])
		write(t, r, "metadata-a/CHANGELOG.md", "# Changelog\n\n## v0.2.0\n\n## v0.1.0\n")
		write(t, r, "who", next.name)
		c[next.name] = commit(t, r, next.name)
	}
	return r, c
}

func git(t *testing.T, r repo, args ...string) string {
	t.Helper()
	out, err := r.git(args...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func write(t *testing.T, r repo, name, text string) {
	t.Helper()
	p := filepath.Join(r.root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func commit(t *testing.T, r repo, msg string) string {
	t.Helper()
	git(t, r, "add", "-A")
	git(t, r, "commit", "-q", "--no-gpg-sign", "-m", msg)
	return git(t, r, "rev-parse", "HEAD")
}

func TestPairs(t *testing.T) {
	const (
		md     = "metadata-a/v1.md"
		schema = "metadata-a/v1.schema.json"
	)
	dirs := []string{"build-ledger", "metadata-a", "metadata-b"}
	for _, tc := range []struct {
		name  string
		write map[string]string
		msg   string // the commit's message; the change is left uncommitted without one
		want  string // "" for a pass
	}{
		{"nothing changed", nil, "", ""},
		{"a schema alone", map[string]string{schema: "{ }\n"}, "x", schema + " changed without " + md},
		{"a document alone", map[string]string{md: "b\n"}, "x", md + " changed without " + schema},
		{"a document alone, not committed", map[string]string{md: "b\n"}, "", md + " changed without " + schema},
		{"both", map[string]string{schema: "{ }\n", md: "b\n"}, "x", ""},
		{"a new pair, not committed", map[string]string{"metadata-b/v1.md": "b\n", "metadata-b/v1.schema.json": "{}\n"}, "", ""},
		{"the wire format, which has no schema", map[string]string{"build-ledger/v1.md": "b\n"}, "x", ""},
		{"a change log", map[string]string{"metadata-a/CHANGELOG.md": "b\n"}, "x", ""},
		{"excused", map[string]string{md: "b\n"}, "x\n\nTier1-Allow: RELAY-05 metadata-a/*: a typing error", ""},
		{"excused by a directory", map[string]string{md: "b\n"}, "x\n\nTier1-Allow: RELAY-05 metadata-a/: a typing error", ""},
		{"excused for another file", map[string]string{md: "b\n"}, "x\n\nTier1-Allow: RELAY-05 " + schema + ": a typing error",
			md + " changed without"},
		{"excused for another rule", map[string]string{md: "b\n"}, "x\n\nTier1-Allow: UX-01 metadata-a/*: a typing error",
			md + " changed without"},
		{"excused with no reason", map[string]string{md: "b\n"}, "x\n\nTier1-Allow: RELAY-05 metadata-a/*:\nmore", md + " changed without"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := history(t)
			git(t, r, "switch", "-q", "-c", "item", trunk)
			for name, text := range tc.write {
				write(t, r, name, text)
			}
			if tc.msg != "" {
				commit(t, r, tc.msg)
			}
			holds(t, r.pairs(trunk, dirs, &bytes.Buffer{}), tc.want)
		})
	}
}

// A change is judged from the branch it goes to: what the trunk itself has
// changed since main is no part of it.
func TestPairsMeasuredFromTheBase(t *testing.T) {
	r, _ := history(t)
	git(t, r, "switch", "-q", trunk)
	write(t, r, "metadata-a/v1.md", "b\n")
	commit(t, r, "the trunk's own change")
	git(t, r, "switch", "-q", "-c", "item")
	holds(t, r.pairs(trunk, []string{"metadata-a"}, &bytes.Buffer{}), "")
	holds(t, r.pairs("main", []string{"metadata-a"}, &bytes.Buffer{}), "metadata-a/v1.md changed without")
}

func TestRelease(t *testing.T) {
	const log = "metadata-a/CHANGELOG.md"
	for _, tc := range []struct {
		name    string
		head    string // the change log's head in the change; no change with ""
		tags    []string
		program bool
		want    string
	}{
		{"nothing changed", "", []string{"v0.1.0"}, true, ""},
		{"a first release", "v0.1.0", nil, true, ""},
		{"a first release of another version", "v0.2.0", nil, true, log + " names v0.2.0 at its head, and on a pre-release branch a change to metadata-a heads it with v0.1.0"},
		{"the released version", "v0.1.0", []string{"v0.1.0"}, false, "metadata-a/v0.1.0 is already tagged"},
		{"a patch on main", "v0.1.1", []string{"v0.1.0", "v0.2.0-dev.1"}, false, ""},
		{"a patch on a pre-release branch", "v0.1.1", []string{"v0.1.0"}, true, "heads it with v0.2.0, the next minor"},
		{"the next minor on a pre-release branch", "v0.2.0", []string{"v0.1.0", "v0.2.0-dev.1"}, true, ""},
		{"no version", "soon", nil, false, log + `: the first version heading is "## soon"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, c := history(t)
			git(t, r, "switch", "-q", "-c", "item", c["c1"])
			for _, v := range tc.tags {
				git(t, r, "tag", "metadata-a/"+v)
			}
			if tc.head != "" {
				write(t, r, log, "# Changelog\n\n## "+tc.head+"\n\n- A change.\n")
			}
			holds(t, r.release("main", tc.program, []string{"build-ledger", "metadata-a"}), tc.want)
		})
	}
}

func TestTag(t *testing.T) {
	for _, tc := range []struct {
		name  string
		tag   string // made for the case
		at    string
		also  string // a release tagged on main besides
		on    string // the pre-release branch, or trunk
		rerun bool
		want  string
	}{
		{name: "a release on main", tag: "metadata-a/v0.1.0", at: "c1"},
		{name: "a release on the program branch alone", tag: "metadata-a/v0.2.0", at: "c2",
			want: "is not on main: a release is a tag on main"},
		{name: "a release at another version", tag: "metadata-a/v0.3.0", at: "c3",
			want: "metadata-a/CHANGELOG.md names v0.2.0 at its head, and the tag metadata-a/v0.3.0 is of v0.3.0"},
		{name: "a pre-release on the program branch", tag: "metadata-a/v0.2.0-dev.1", at: "c2"},
		{name: "an -rc pre-release on the program branch", tag: "metadata-a/v0.2.0-rc.1", at: "c2"},
		{name: "a pre-release on main alone", tag: "metadata-a/v0.2.0-dev.1", at: "c3",
			want: "is not on program/next: a pre-release is a tag on a branch that -program names"},
		// As main is until 1.0.0, when the program's branch is named no more.
		{name: "a pre-release on main, named as the pre-release branch", tag: "metadata-a/v0.2.0-dev.1", at: "c3", on: "main"},
		{name: "a pre-release on the program branch alone, with main named", tag: "metadata-a/v0.2.0-dev.1", at: "c2", on: "main",
			want: "is not on main: a pre-release is a tag on a branch that -program names"},
		{name: "a pre-release at another version", tag: "metadata-a/v0.3.0-dev.1", at: "c2",
			want: "names v0.2.0 at its head, and the tag metadata-a/v0.3.0-dev.1 is of v0.3.0"},
		{name: "a pre-release of a released version", tag: "metadata-a/v0.2.0-dev.1", at: "c2", also: "metadata-a/v0.2.0",
			want: "metadata-a/v0.2.0 is already released"},
		{name: "a pre-release run again after its release", tag: "metadata-a/v0.2.0-dev.1", at: "c2", also: "metadata-a/v0.2.0",
			rerun: true},
		{name: "another suffix", tag: "metadata-a/v0.2.0-beta.1", at: "c2", want: "is not <directory>/vX.Y.Z"},
		{name: "a directory that is not the ledger's", tag: "relay-claim/v0.1.0", at: "c1",
			want: "names relay-claim, which is no directory of the ledger format"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, c := history(t)
			git(t, r, "tag", tc.tag, c[tc.at])
			if tc.also != "" {
				git(t, r, "tag", tc.also, c["c3"])
			}
			git(t, r, "checkout", "-q", "--detach", c[tc.at])
			on := trunk
			if tc.on != "" {
				on = tc.on
			}
			holds(t, r.tag("main", []string{on}, !tc.rerun, tc.tag, []string{"build-ledger", "metadata-a"}), tc.want)
		})
	}
}

// The files the tag check reads must be the tag's.
func TestTagCheckout(t *testing.T) {
	r, c := history(t)
	git(t, r, "tag", "metadata-a/v0.1.0", c["c1"])
	check := func() error { return r.tag("main", nil, true, "metadata-a/v0.1.0", []string{"metadata-a"}) }
	holds(t, check(), "check out the tag") // the checkout is at c3
	git(t, r, "checkout", "-q", "--detach", c["c1"])
	holds(t, check(), "")
	write(t, r, "metadata-a/v1.md", "b\n")
	holds(t, check(), "the working tree differs from the tag")
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{
		nil, {"layout", "x"}, {"docs"}, {"pairs", "metadata-a"}, {"release", "metadata-a"},
		{"tag", "metadata-a/v0.1.0", "metadata-a"}, {"tag", "-main", "main"},
		{"tag", "-main", "main", "-program", "", "metadata-a/v0.1.0", "metadata-a"},
	} {
		var out, errOut bytes.Buffer
		if status := run(t.TempDir(), args, &out, &errOut); status != 2 {
			t.Errorf("%q: status %d, want 2", args, status)
		}
	}
	var out, errOut bytes.Buffer
	if status := run(t.TempDir(), []string{"docs", "build-ledger"}, &out, &errOut); status != 1 {
		t.Errorf("a repository with no such directory: status %d, want 1", status)
	}
}
