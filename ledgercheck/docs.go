package main

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"golang.org/x/mod/modfile"
)

const (
	module = "github.com/buildwarden/buildwarden-specs"
	// wire is the directory of the wire format. It has no schema, and it holds
	// the index.
	wire  = "build-ledger"
	index = wire + "/README.md"

	draft202012 = "https://json-schema.org/draft/2020-12/schema"

	// draftMark opens a working draft's status block, and draftListed is how
	// the index names a draft.
	draftMark   = "> **Working draft, unreleased.**"
	draftListed = "(working draft, unreleased)"
)

// oldIDs are the $ids of the schemas that came here from
// buildwarden/buildwarden. They are names inside signed ledgers, so they never
// change. A schema added later is not listed: its $id mirrors its path.
var oldIDs = map[string]string{
	"metadata-http-open/v1.schema.json":             oldID("http-open"),
	"metadata-http-headers/v1.schema.json":          oldID("http-headers"),
	"metadata-http-body/v1.schema.json":             oldID("http-body"),
	"metadata-artifact/v1.schema.json":              oldID("artifact"),
	"metadata-redacted/v1.schema.json":              oldID("redacted"),
	"metadata-environment/v1.schema.json":           oldID("environment"),
	"metadata-environment-container/v1.schema.json": oldID("environment-container"),
	"environment-oci-image/v1.schema.json":          oldID("environment-oci-image"),
	"environment-vm-disk-chain/v1.schema.json":      oldID("environment-vm-disk-chain"),
}

func oldID(name string) string {
	return "https://github.com/buildwarden/buildwarden/schemas/v1/" + name + ".json"
}

var (
	ledgerDirRe = regexp.MustCompile(`^(build-ledger|metadata-.+|environment-.+)$`)
	// versionFileRe is the name of a document or of a schema, with the major
	// version and the extension in its groups.
	versionFileRe = regexp.MustCompile(`^v([1-9][0-9]*)(\.md|\.schema\.json)$`)
)

// besides are the files each directory has beside its documents and schemas.
var besides = []string{"CHANGELOG.md", "go.mod", "spec.go"}

// partner is the other half of a pair: a schema's document, or a document's
// schema. ok is false for a file that has none.
func partner(dir, name string) (other string, ok bool) {
	m := versionFileRe.FindStringSubmatch(name)
	if m == nil || dir == wire {
		return "", false
	}
	if m[2] == ".md" {
		return "v" + m[1] + ".schema.json", true
	}
	return "v" + m[1] + ".md", true
}

// docs runs the checks that read the tree alone. into is the branch the change
// goes to, or "" when it is not known.
func docs(fsys fs.FS, into string, dirs []string) error {
	var p problems
	checkComplete(&p, fsys, dirs)
	indexText, err := fs.ReadFile(fsys, index)
	if err != nil {
		p.addf("the index: %v", err)
	}
	owners := map[string]string{} // the file that declares each $id
	for _, dir := range dirs {
		entries, err := fs.ReadDir(fsys, dir)
		if err != nil {
			p.addf("%v", err)
			continue
		}
		checkLayout(&p, dir, entries)
		checkModule(&p, fsys, dir)
		for _, e := range entries {
			file := path.Join(dir, e.Name())
			if e.IsDir() {
				continue // refused by checkLayout
			}
			data, err := fs.ReadFile(fsys, file)
			if err != nil {
				p.addf("%v", err)
				continue
			}
			switch {
			case strings.HasSuffix(file, ".schema.json"):
				checkSchema(&p, file, data, string(indexText), owners)
			case strings.HasSuffix(file, ".md"):
				checkLinks(&p, fsys, file, string(data))
				if versionFileRe.MatchString(e.Name()) {
					checkDraft(&p, file, string(data), string(indexText), into)
				}
			}
		}
	}
	for file := range oldIDs {
		if _, err := fs.Stat(fsys, file); err != nil {
			p.addf("%s is gone: ledgers already written name it, so it stays", file)
		}
	}
	slices.Sort(p)
	return p.err()
}

// checkComplete holds the directories named to those there are.
func checkComplete(p *problems, fsys fs.FS, dirs []string) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		p.addf("%v", err)
		return
	}
	for _, e := range entries {
		if e.IsDir() && ledgerDirRe.MatchString(e.Name()) && !slices.Contains(dirs, e.Name()) {
			p.addf("%s/ is a directory of the ledger format, and the Makefile's LEDGER does not name it", e.Name())
		}
	}
	for i, dir := range dirs {
		if !ledgerDirRe.MatchString(dir) {
			p.addf("%s is not the name of a directory of the ledger format: build-ledger, metadata-<name> or environment-<type>", dir)
		}
		if slices.Contains(dirs[:i], dir) {
			p.addf("%s is named twice", dir)
		}
	}
}

// checkLayout holds a directory to the files it may and must have.
func checkLayout(p *problems, dir string, entries []fs.DirEntry) {
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	documents := 0
	for _, e := range entries {
		name := e.Name()
		m := versionFileRe.FindStringSubmatch(name)
		switch {
		case !e.IsDir() && (slices.Contains(besides, name) || path.Join(dir, name) == index):
		case e.IsDir() || m == nil:
			p.addf("%s/%s is none of v<N>.md, v<N>.schema.json, %s", dir, name, strings.Join(besides, ", "))
		case dir == wire && m[2] == ".schema.json":
			p.addf("%s/%s: %s/ holds prose only, and no machine schema", dir, name, dir)
		default:
			documents++
			if other, ok := partner(dir, name); ok && !slices.Contains(names, other) {
				p.addf("%s/%s has no %s beside it", dir, name, other)
			}
		}
	}
	if documents == 0 {
		p.addf("%s/ has no document, v<N>.md", dir)
	}
	for _, name := range besides {
		if !slices.Contains(names, name) {
			p.addf("%s/ has no %s", dir, name)
		}
	}
}

// checkModule holds a directory's go.mod to its own name and to requiring
// nothing: the ten are versioned apart, and a requirement would tie two.
func checkModule(p *problems, fsys fs.FS, dir string) {
	file := path.Join(dir, "go.mod")
	data, err := fs.ReadFile(fsys, file)
	if err != nil {
		return // reported by checkLayout
	}
	mod, err := modfile.Parse(file, data, nil)
	if err != nil {
		p.addf("%v", err)
		return
	}
	if want := module + "/" + dir; mod.Module == nil || mod.Module.Mod.Path != want {
		p.addf("%s does not declare the module %s", file, want)
	}
	if len(mod.Require)+len(mod.Replace)+len(mod.Tool) > 0 {
		p.addf("%s requires, replaces or names a tool of another module: it requires nothing", file)
	}
}

// checkSchema holds a schema to JSON Schema 2020-12, to its $id and to its row
// of the index, and records the $id in owners.
func checkSchema(p *problems, file string, data []byte, indexText string, owners map[string]string) {
	var head struct {
		Schema string `json:"$schema"`
		ID     string `json:"$id"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		p.addf("%s: %v", file, err)
		return
	}
	if head.Schema != draft202012 {
		p.addf("%s: $schema is %q, want %q", file, head.Schema, draft202012)
		return
	}
	want, old := oldIDs[file]
	if !old {
		want = "https://" + module + "/" + file
	}
	if head.ID != want {
		p.addf("%s: $id is %q, want %q (build-ledger/README.md, $id policy)", file, head.ID, want)
		return
	}
	if other, taken := owners[head.ID]; taken {
		p.addf("%s: $id %s is %s's too", file, head.ID, other)
	}
	owners[head.ID] = file
	if err := compile(head.ID, data); err != nil {
		p.addf("%s: %v", file, err)
	}
	document := strings.TrimSuffix(file, ".schema.json") + ".md"
	rows := 0
	for _, line := range strings.Split(indexText, "\n") {
		if strings.HasPrefix(line, "| `"+head.ID+"` |") &&
			strings.Contains(line, "(../"+document+")") && strings.Contains(line, "(../"+file+")") {
			rows++
		}
	}
	if rows != 1 {
		p.addf("%s: %d rows of its table name `%s` with ../%s and ../%s, want 1", index, rows, head.ID, document, file)
	}
}

// compile reports whether data is a valid schema by its own draft.
func compile(id string, data []byte) error {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return err
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource(id, doc); err != nil {
		return err
	}
	_, err = c.Compile(id)
	return err
}

// checkDraft refuses a working draft that the index does not list as one, and
// any draft in a change to main: a draft reaches main only finalized.
func checkDraft(p *problems, file, text, indexText, into string) {
	if !strings.Contains(text, draftMark) {
		return
	}
	if into == "main" {
		p.addf("%s is a working draft: it reaches main only finalized, when the program lands", file)
	}
	link := "(../" + file + ")"
	if path.Dir(file) == wire {
		link = "(" + path.Base(file) + ")"
	}
	for _, line := range strings.Split(indexText, "\n") {
		if strings.Contains(line, link) && strings.Contains(line, draftListed) {
			return
		}
	}
	p.addf("%s does not list %s as %s", index, file, draftListed)
}

var (
	// linkRe captures the target of a Markdown link, inline or by reference.
	linkRe   = regexp.MustCompile(`\]\(([^)\s]+)\)|(?m:^\[[^\]]+\]:\s+(\S+))`)
	schemeRe = regexp.MustCompile(`^[a-z][a-z0-9+.-]*:`)
	// ownRe is a link to a file of this repository by its address on GitHub.
	ownRe  = regexp.MustCompile(`^https://` + regexp.QuoteMeta(module) + `/(blob|tree)/`)
	slugRe = regexp.MustCompile(`[^\p{L}\p{N}_ -]`)
)

// checkLinks holds every relative link of a document to a file of this
// repository and, where it names one, a heading of it. A link to this
// repository by its address is refused: it would name a branch or a tag, and
// the ledger's documents name one another by directory and major version.
func checkLinks(p *problems, fsys fs.FS, file, text string) {
	for _, m := range linkRe.FindAllStringSubmatch(prose(text), -1) {
		target := m[1] + m[2]
		if schemeRe.MatchString(target) {
			if ownRe.MatchString(target) {
				p.addf("%s: the link %s is to this repository: make it relative", file, target)
			}
			continue
		}
		name, anchor, _ := strings.Cut(target, "#")
		to := file
		if name != "" {
			to = path.Join(path.Dir(file), name)
		}
		data, err := fs.ReadFile(fsys, to)
		if err != nil {
			p.addf("%s: the link %s names no file here: %v", file, target, err)
			continue
		}
		if anchor != "" && !slices.Contains(anchors(string(data)), anchor) {
			p.addf("%s: the link %s names no heading of %s", file, target, to)
		}
	}
}

// prose is a document without its fenced code blocks, where a link is only
// text and a # starts no heading.
func prose(text string) string {
	var out []string
	fenced := false
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			fenced = !fenced
		} else if !fenced {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

// anchors are the names GitHub gives a document's headings, but for the number
// it adds to a repeated one.
func anchors(text string) []string {
	var out []string
	for _, line := range strings.Split(prose(text), "\n") {
		if title := strings.TrimLeft(line, "#"); title != line && strings.HasPrefix(title, " ") {
			slug := slugRe.ReplaceAllString(strings.ToLower(strings.TrimSpace(title)), "")
			out = append(out, strings.ReplaceAll(slug, " ", "-"))
		}
	}
	return out
}
