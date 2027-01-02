package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/mod/semver"
)

// repo is a checkout, by its root.
type repo struct{ root string }

func (r repo) git(args ...string) (string, error) {
	var out, errOut bytes.Buffer
	cmd := exec.Command("git", append([]string{"-c", "core.quotePath=false"}, args...)...)
	cmd.Dir, cmd.Stdout, cmd.Stderr = r.root, &out, &errOut
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(errOut.String()))
	}
	return strings.TrimSpace(out.String()), nil
}

// changed is the files of dirs that differ between the merge base of base and
// HEAD, which it returns too, and the working tree. Both names of a file that
// moved are among them.
func (r repo) changed(base string, dirs []string) (files []string, mergeBase string, err error) {
	mergeBase, err = r.git("merge-base", base, "HEAD")
	if err != nil {
		return nil, "", fmt.Errorf("the base %s: %w (the check needs the history; in a workflow, a checkout with fetch-depth 0)", base, err)
	}
	diff, err := r.git(append([]string{"diff", "--name-only", "--no-renames", mergeBase, "--"}, dirs...)...)
	if err != nil {
		return nil, "", err
	}
	untracked, err := r.git(append([]string{"ls-files", "--others", "--exclude-standard", "--"}, dirs...)...)
	if err != nil {
		return nil, "", err
	}
	return strings.Fields(diff + "\n" + untracked), mergeBase, nil
}

// allow is a Tier1-Allow trailer for RELAY-05.
type allow struct{ glob, reason string }

// allowRe is the trailer as buildwarden/buildwarden's tier 1 spells it. One
// with no reason is no trailer, and so excuses nothing.
var allowRe = regexp.MustCompile(`(?m)^\s*Tier1-Allow:\s*RELAY-05\s+(\S+):[ \t]*(\S.*)$`)

func (a allow) covers(file string) bool {
	if strings.HasSuffix(a.glob, "/") {
		return strings.HasPrefix(file, a.glob)
	}
	ok, err := path.Match(a.glob, file)
	return err == nil && ok
}

// pairs holds that a schema and its document change together, and prints each
// file a trailer excuses, with the reason.
func (r repo) pairs(base string, dirs []string, stdout io.Writer) error {
	files, mergeBase, err := r.changed(base, dirs)
	if err != nil {
		return err
	}
	messages, err := r.git("log", "--format=%B", mergeBase+"..HEAD")
	if err != nil {
		return err
	}
	var allows []allow
	for _, m := range allowRe.FindAllStringSubmatch(messages, -1) {
		allows = append(allows, allow{glob: m[1], reason: strings.TrimSpace(m[2])})
	}
	var p problems
	for _, file := range files {
		dir, name := path.Split(file)
		other, ok := partner(strings.TrimSuffix(dir, "/"), name)
		if !ok || slices.Contains(files, dir+other) {
			continue
		}
		if i := slices.IndexFunc(allows, func(a allow) bool { return a.covers(file) }); i >= 0 {
			fmt.Fprintf(stdout, "%s changed without %s, excused by a trailer: %s\n", file, dir+other, allows[i].reason)
			continue
		}
		p.addf("%s changed without %s: a schema and its document change together (RELAY-05). "+
			"Where one alone is right, a commit says why: Tier1-Allow: RELAY-05 %s: <reason>", file, dir+other, file)
	}
	return p.err()
}

// head is the version at the head of a directory's CHANGELOG.md.
func (r repo) head(dir string) (string, error) {
	file := dir + "/CHANGELOG.md"
	data, err := os.ReadFile(filepath.Join(r.root, filepath.FromSlash(file)))
	if err != nil {
		return "", err
	}
	v, err := changelogHead(string(data))
	if err != nil {
		return "", fmt.Errorf("%s: %w", file, err)
	}
	return v, nil
}

// tagged is the versions of a directory's tags, its pre-releases included.
func (r repo) tagged(dir string) ([]string, error) {
	tags, err := r.git("tag", "--list", dir+"/v*")
	if err != nil {
		return nil, err
	}
	var versions []string
	for _, t := range strings.Fields(tags) {
		versions = append(versions, strings.TrimPrefix(t, dir+"/"))
	}
	return versions, nil
}

// release holds the head of each changed directory's CHANGELOG.md to a version
// newer than its newest release. On a pre-release branch, which program
// says it is, it is exactly the next minor, which the pre-release tags are of.
// main is one until BuildWarden 1.0.0, and so is a program's branch.
func (r repo) release(base string, program bool, dirs []string) error {
	var p problems
	for _, dir := range dirs {
		files, _, err := r.changed(base, []string{dir})
		if err != nil {
			return err
		}
		if len(files) == 0 {
			continue
		}
		head, err := r.head(dir)
		if err != nil {
			p.addf("%v", err)
			continue
		}
		versions, err := r.tagged(dir)
		if err != nil {
			return err
		}
		newest := newestRelease(versions)
		next, err := nextMinor(newest)
		if err != nil {
			return err
		}
		if newest != "" && semver.Compare(head, newest) <= 0 {
			p.addf("%s/CHANGELOG.md names %s at its head, and %s/%s is already tagged: a change to %s adds a newer version", dir, head, dir, newest, dir)
		} else if program && head != next {
			p.addf("%s/CHANGELOG.md names %s at its head, and on a pre-release branch a change to %s heads it with %s, the next minor after its newest release", dir, head, dir, next)
		}
	}
	return p.err()
}

// tag checks the tag name, which the checkout must be at, before it is
// released: a release is on onto, main's ref; a pre-release is on one of
// programs, the pre-release branches' refs, and, when it has just been pushed, newer
// than every release; and either is of the version at the head of its
// directory's CHANGELOG.md. A pre-release that is run again by hand may be of a
// version released since.
func (r repo) tag(onto string, programs []string, pushed bool, name string, dirs []string) error {
	commit, err := r.git("rev-parse", "--verify", "refs/tags/"+name+"^{commit}")
	if err != nil {
		return fmt.Errorf("the tag %s: %w", name, err)
	}
	at, err := r.git("rev-parse", "--verify", "HEAD")
	if err != nil {
		return err
	}
	if at != commit {
		return fmt.Errorf("the checkout is at %s and the tag %s at %s: check out the tag", at, name, commit)
	}
	if dirty, err := r.git("status", "--porcelain"); err != nil {
		return err
	} else if dirty != "" {
		return fmt.Errorf("the working tree differs from the tag %s:\n%s", name, dirty)
	}
	dir, version, _ := strings.Cut(name, "/")
	if !slices.Contains(dirs, dir) {
		return fmt.Errorf("the tag %s names %s, which is no directory of the ledger format: %s", name, dir, strings.Join(dirs, " "))
	}
	of, refs, trunk := version, []string{onto}, "a release is a tag on main"
	pre := preRe.FindStringSubmatch(version)
	switch {
	case pre != nil:
		of, refs, trunk = pre[1], programs, "a pre-release is a tag on a branch that -program names"
	case !releaseRe.MatchString(version):
		return fmt.Errorf("the tag %s is not <directory>/vX.Y.Z, or a pre-release <directory>/vX.Y.Z-dev.N or -rc.N, N counting from 1", name)
	}
	head, err := r.head(dir)
	if err != nil {
		return err
	}
	if head != of {
		return fmt.Errorf("%s/CHANGELOG.md names %s at its head, and the tag %s is of %s", dir, head, name, of)
	}
	if on, err := r.onOneOf(commit, refs); err != nil {
		return err
	} else if !on {
		return fmt.Errorf("the tag %s is not on %s: %s", name, strings.Join(refs, " or "), trunk)
	}
	if pre == nil || !pushed {
		return nil
	}
	versions, err := r.tagged(dir)
	if err != nil {
		return err
	}
	if newest := newestRelease(versions); newest != "" && semver.Compare(of, newest) <= 0 {
		return fmt.Errorf("the tag %s is a pre-release of %s, and %s/%s is already released: a pre-release is of a version newer than every release of its directory", name, of, dir, newest)
	}
	return nil
}

// onOneOf reports whether commit is on one of refs. A ref that is not there is
// an error, and not a no.
func (r repo) onOneOf(commit string, refs []string) (bool, error) {
	for _, ref := range refs {
		if _, err := r.git("rev-parse", "--verify", "--quiet", ref+"^{commit}"); err != nil {
			return false, fmt.Errorf("the ref %s is not in this checkout: %w", ref, err)
		}
		_, err := r.git("merge-base", "--is-ancestor", commit, ref)
		if err == nil {
			return true, nil
		}
		// git exits 1 for a commit that is not an ancestor, and otherwise when
		// it could not tell.
		if exit := (*exec.ExitError)(nil); !errors.As(err, &exit) || exit.ExitCode() != 1 {
			return false, err
		}
	}
	return false, nil
}
