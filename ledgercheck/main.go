// Command ledgercheck checks the ledger format's documents: the directories
// build-ledger/, metadata-<name>/ and environment-<type>/ of this repository,
// whose rule is RELAY-05 (build-ledger/README.md). The Makefile and the
// release workflow run it in its own directory, and it reads the repository
// above it:
//
//	ledgercheck docs [-into <branch>] <directory>...
//	ledgercheck pairs -base <ref> <directory>...
//	ledgercheck release -base <ref> [-program] <directory>...
//	ledgercheck tag -main <ref> [-program <ref>]... [-pushed] <tag> <directory>...
//
// The directories are the Makefile's LEDGER.
//
// docs reads the tree alone. It holds that the directories named are every
// ledger directory there is; that each holds its documents, its schemas, and
// CHANGELOG.md, go.mod and spec.go, and nothing else; that each schema has its
// document of the same version beside it, and the reverse, but in
// build-ledger/, which has no schema; that each schema is JSON Schema 2020-12
// with an $id of its own, the nine that ledgers already name unchanged; that
// the index names each schema with its document; that a working draft is
// listed as unreleased and, with -into main, that there is none; that every
// relative link resolves; and that each go.mod names its own directory and
// requires nothing.
//
// pairs holds that a schema and its document change together, from the merge
// base of <ref> and HEAD to the working tree. A Tier1-Allow trailer of a commit
// between the two excuses a file.
//
// release and tag hold these directories to the rules that speccheck (in
// conformance/internal) holds the other specifications to, but for what those
// say of the harness, which no directory here requires: release, that a
// directory changed since the merge base heads its CHANGELOG.md with a version
// newer than its newest release, on a pre-release branch the next minor; tag, that
// the tag being released is on main, or a pre-release on a pre-release branch, and
// of the version at that head.
//
// It is a module of its own, and no specification: nothing requires it, and it
// is never tagged. It is outside the directories it checks, so that a change to
// a check makes no version of the format, and outside conformance/, where a
// change would make one of the harness.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

func main() {
	os.Exit(run("..", os.Args[1:], os.Stdout, os.Stderr))
}

const usage = `usage:
  ledgercheck docs [-into <branch>] <directory>...
  ledgercheck pairs -base <ref> <directory>...
  ledgercheck release -base <ref> [-program] <directory>...
  ledgercheck tag -main <ref> [-program <ref>]... [-pushed] <tag> <directory>...
`

// run runs the command on the repository at root and returns its exit status:
// 1 when a check fails, 2 on a usage error.
func run(root string, args []string, stdout, stderr io.Writer) int {
	badUsage := func() int {
		fmt.Fprint(stderr, usage)
		return 2
	}
	if len(args) == 0 {
		return badUsage()
	}
	name := args[0]
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	r := repo{root}
	var check func(dirs []string) error
	missing := func() bool { return false } // whether a flag that must be given is not
	switch name {
	case "docs":
		into := flags.String("into", "", "the branch the change goes to, when it is known")
		check = func(dirs []string) error { return docs(os.DirFS(root), *into, dirs) }
	case "pairs":
		base := flags.String("base", "", "the ref the change is measured from")
		missing = func() bool { return *base == "" }
		check = func(dirs []string) error { return r.pairs(*base, dirs, stdout) }
	case "release":
		base := flags.String("base", "", "the ref the change is measured from")
		program := flags.Bool("program", false, "the change is a pre-release branch's")
		missing = func() bool { return *base == "" }
		check = func(dirs []string) error { return r.release(*base, *program, dirs) }
	case "tag":
		onto := flags.String("main", "", "the ref a release's commit must be on")
		var programs []string
		flags.Func("program", "a pre-release branch, one a pre-release's commit may be on; may be given more than once",
			func(ref string) error {
				if ref == "" {
					return errors.New("an empty ref")
				}
				programs = append(programs, ref)
				return nil
			})
		pushed := flags.Bool("pushed", false, "the tag has just been pushed, and is not being run again")
		missing = func() bool { return *onto == "" }
		check = func(args []string) error { return r.tag(*onto, programs, *pushed, args[0], args[1:]) }
	default:
		return badUsage()
	}
	if flags.Parse(args[1:]) != nil || missing() || flags.NArg() == 0 {
		return badUsage()
	}
	if err := check(flags.Args()); err != nil {
		fmt.Fprintf(stderr, "ledgercheck %s:\n%v\n", name, err)
		return 1
	}
	fmt.Fprintf(stdout, "ledgercheck %s: ok\n", name)
	return 0
}

// problems collects what is wrong, so that one run names all of it.
type problems []string

func (p *problems) addf(format string, args ...any) { *p = append(*p, fmt.Sprintf(format, args...)) }

func (p problems) err() error {
	if len(p) == 0 {
		return nil
	}
	return errors.New(strings.Join(p, "\n"))
}
