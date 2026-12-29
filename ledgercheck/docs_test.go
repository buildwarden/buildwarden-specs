package main

import (
	"bytes"
	"io/fs"
	"os"
	"strings"
	"testing"
	"testing/fstest"
)

// The ledger directories of the trees below: every one that oldIDs has a schema
// in, since docs refuses a tree without them.
var testDirs = []string{
	"build-ledger", "metadata-artifact", "metadata-environment",
	"metadata-environment-container", "metadata-http-body", "metadata-http-headers",
	"metadata-http-open", "metadata-redacted", "environment-oci-image",
	"environment-vm-disk-chain",
}

func file(text string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(text)} }

func schema(id string) *fstest.MapFile {
	return file(`{"$schema": "` + draft202012 + `", "$id": "` + id + `", "type": "object"}`)
}

// tree is a well-formed repository: the ten directories, each with its files,
// and another specification that a document links to.
func tree() fstest.MapFS {
	m := fstest.MapFS{"relay-release-forms/v1.md": file("# Release forms\n")}
	text := "# Index\n\n- [Wire format, v1](v1.md)\n\n| `$id` | Document | Schema |\n|---|---|---|\n"
	for _, dir := range testDirs {
		m[dir+"/CHANGELOG.md"] = file("# Changelog\n\n## v0.1.0\n")
		m[dir+"/go.mod"] = file("module " + module + "/" + dir + "\n\ngo 1.26.3\n")
		m[dir+"/spec.go"] = file("package x\n")
		m[dir+"/v1.md"] = file("# " + dir + "\n\n[the index](../build-ledger/README.md)\n")
		if dir != wire {
			id := oldIDs[dir+"/v1.schema.json"]
			m[dir+"/v1.schema.json"] = schema(id)
			text += row(id, dir, "v1")
		}
	}
	m[index] = file(text)
	return m
}

func row(id, dir, v string) string {
	return "| `" + id + "` | [" + dir + "](../" + dir + "/" + v + ".md) | [schema](../" + dir + "/" + v + ".schema.json) |\n"
}

// add appends text to a file of the tree.
func add(m fstest.MapFS, name, text string) { m[name] = file(string(m[name].Data) + text) }

// Each case breaks one thing of a tree that passes, and must be refused by a
// message that names it; one with no message must pass.
func TestDocs(t *testing.T) {
	const (
		open   = "metadata-http-open"
		openID = "https://github.com/buildwarden/buildwarden/schemas/v1/http-open.json"
		draft  = "# v2\n\n" + draftMark + " Not a released version.\n"
		newID  = "https://" + module + "/" + open + "/v2.schema.json"
	)
	for _, tc := range []struct {
		name string
		edit func(fstest.MapFS)
		into string
		dirs []string // testDirs when nil
		want string   // "" for a pass
	}{
		{name: "a well-formed tree", into: "main"},

		// The directories there are, and the files in them.
		{name: "a ledger directory that LEDGER does not name", dirs: testDirs[:9],
			want: "environment-vm-disk-chain/ is a directory of the ledger format, and the Makefile's LEDGER does not name it"},
		{name: "a name of LEDGER with no directory", dirs: append([]string{"metadata-absent"}, testDirs...),
			want: "metadata-absent"},
		{name: "a name of LEDGER that is another specification's", dirs: append([]string{"relay-release-forms"}, testDirs...),
			want: "relay-release-forms is not the name of a directory of the ledger format"},
		{name: "a directory named twice", dirs: append([]string{wire}, testDirs...), want: "build-ledger is named twice"},
		{name: "a schema without its document", edit: func(m fstest.MapFS) { delete(m, open+"/v1.md") },
			want: open + "/v1.schema.json has no v1.md beside it"},
		{name: "a document without its schema", edit: func(m fstest.MapFS) { m[open+"/v2.md"] = file("# v2\n") },
			want: open + "/v2.md has no v2.schema.json beside it"},
		{name: "a schema of the wire format", edit: func(m fstest.MapFS) { m[wire+"/v1.schema.json"] = schema("x") },
			want: "build-ledger/ holds prose only, and no machine schema"},
		{name: "a stray file", edit: func(m fstest.MapFS) { m[open+"/notes.md"] = file("n\n") },
			want: open + "/notes.md is none of"},
		{name: "a README outside build-ledger", edit: func(m fstest.MapFS) { m[open+"/README.md"] = file("n\n") },
			want: open + "/README.md is none of"},
		{name: "a directory inside one", edit: func(m fstest.MapFS) { m[open+"/v3.md/x"] = file("n\n") },
			want: open + "/v3.md is none of"},
		{name: "no package", edit: func(m fstest.MapFS) { delete(m, open+"/spec.go") }, want: open + "/ has no spec.go"},
		{name: "no document", edit: func(m fstest.MapFS) { delete(m, wire+"/v1.md") }, want: "build-ledger/ has no document"},
		{name: "no index", edit: func(m fstest.MapFS) { delete(m, index) }, want: "the index: "},

		// The modules.
		{name: "a go.mod of another directory", edit: func(m fstest.MapFS) {
			m[open+"/go.mod"] = file("module " + module + "/metadata-open\n")
		}, want: open + "/go.mod does not declare the module " + module + "/" + open},
		{name: "a go.mod that requires another of the ten", edit: func(m fstest.MapFS) {
			add(m, open+"/go.mod", "\nrequire "+module+"/build-ledger v0.1.0\n")
		}, want: open + "/go.mod requires, replaces or names a tool of another module"},

		// The schemas.
		{name: "a schema that is not JSON", edit: func(m fstest.MapFS) { m[open+"/v1.schema.json"] = file("{") },
			want: open + "/v1.schema.json: unexpected end of JSON input"},
		{name: "a schema of another draft", edit: func(m fstest.MapFS) {
			m[open+"/v1.schema.json"] = file(`{"$schema": "http://json-schema.org/draft-07/schema#", "$id": "` + openID + `"}`)
		}, want: `$schema is "http://json-schema.org/draft-07/schema#"`},
		{name: "a schema that is not valid", edit: func(m fstest.MapFS) {
			m[open+"/v1.schema.json"] = file(`{"$schema": "` + draft202012 + `", "$id": "` + openID + `", "type": 5}`)
		}, want: open + "/v1.schema.json: "},
		{name: "a schema with no $id", edit: func(m fstest.MapFS) { m[open+"/v1.schema.json"] = schema("") },
			want: open + `/v1.schema.json: $id is ""`},
		{name: "a moved schema whose $id follows it", edit: func(m fstest.MapFS) {
			m[open+"/v1.schema.json"] = schema("https://" + module + "/" + open + "/v1.schema.json")
		}, want: `want "` + openID + `"`},
		{name: "two schemas of one $id", edit: func(m fstest.MapFS) {
			m[open+"/v1.schema.json"] = schema(oldID("http-body"))
		}, want: open + `/v1.schema.json: $id is "` + oldID("http-body") + `"`},
		{name: "a moved schema that is gone, with its document", edit: func(m fstest.MapFS) {
			delete(m, open+"/v1.schema.json")
			m[open+"/v1.md"] = file("# v1\n")
		}, want: open + "/v1.schema.json is gone"},
		{name: "a later schema whose $id mirrors its path", edit: func(m fstest.MapFS) {
			m[open+"/v2.md"], m[open+"/v2.schema.json"] = file("# v2\n"), schema(newID)
			add(m, index, row(newID, open, "v2"))
		}},
		{name: "a later schema with an $id of the old form", edit: func(m fstest.MapFS) {
			m[open+"/v2.md"], m[open+"/v2.schema.json"] = file("# v2\n"), schema(oldID("http-open-2"))
		}, want: `want "` + newID + `"`},

		// The index.
		{name: "a schema the index does not name", edit: func(m fstest.MapFS) {
			m[index] = file(strings.Replace(string(m[index].Data), row(openID, open, "v1"), "", 1))
		}, want: "0 rows of its table name `" + openID + "`"},
		{name: "a row that names another document", edit: func(m fstest.MapFS) {
			m[index] = file(strings.Replace(string(m[index].Data), row(openID, open, "v1"),
				row(openID, "metadata-http-body", "v1"), 1))
		}, want: "0 rows of its table name `" + openID + "`"},

		// Working drafts.
		{name: "a listed draft, to the program trunk", into: "program/componentization", edit: func(m fstest.MapFS) {
			m[wire+"/v2.md"] = file(draft)
			add(m, index, "\n- [Wire format, v2 (working draft, unreleased)](v2.md)\n")
		}},
		{name: "a listed draft, with no branch known", edit: func(m fstest.MapFS) {
			m[wire+"/v2.md"] = file(draft)
			add(m, index, "\n- [Wire format, v2 (working draft, unreleased)](v2.md)\n")
		}},
		{name: "a listed draft, to main", into: "main", edit: func(m fstest.MapFS) {
			m[wire+"/v2.md"] = file(draft)
			add(m, index, "\n- [Wire format, v2 (working draft, unreleased)](v2.md)\n")
		}, want: "build-ledger/v2.md is a working draft: it reaches main only finalized"},
		{name: "a draft the index lists as released", into: "program/componentization", edit: func(m fstest.MapFS) {
			m[wire+"/v2.md"] = file(draft)
			add(m, index, "\n- [Wire format, v2](v2.md)\n")
		}, want: "does not list build-ledger/v2.md as (working draft, unreleased)"},
		{name: "a draft of a schema's document, listed in the table", into: "program/componentization", edit: func(m fstest.MapFS) {
			m[open+"/v2.md"], m[open+"/v2.schema.json"] = file(draft), schema(newID)
			add(m, index, strings.Replace(row(newID, open, "v2"), "v2.md) |", "v2.md) (working draft, unreleased) |", 1))
		}},

		// The links.
		{name: "a link to a heading of another directory's document", edit: func(m fstest.MapFS) {
			add(m, wire+"/v1.md", "\n## The `relay` member, below\n")
			add(m, open+"/v1.md", "\n[x](../build-ledger/v1.md#the-relay-member-below) [y](#metadata-http-open)\n")
		}},
		{name: "a link to a file that is not there", edit: func(m fstest.MapFS) {
			add(m, open+"/v1.md", "\n[x](../metadata-http-trailers/v1.md)\n")
		}, want: open + "/v1.md: the link ../metadata-http-trailers/v1.md names no file here"},
		{name: "a link out of the repository", edit: func(m fstest.MapFS) { add(m, open+"/v1.md", "\n[x](../../v1.md)\n") },
			want: "the link ../../v1.md names no file here"},
		{name: "a link to a heading that is not there", edit: func(m fstest.MapFS) {
			add(m, open+"/v1.md", "\n[x][y]\n\n[y]: ../build-ledger/v1.md#gone\n")
		}, want: "the link ../build-ledger/v1.md#gone names no heading of build-ledger/v1.md"},
		{name: "a link to a tag of this repository", edit: func(m fstest.MapFS) {
			add(m, open+"/v1.md", "\n[x](https://"+module+"/blob/build-ledger/v0.1.0/build-ledger/v1.md)\n")
		}, want: "is to this repository: make it relative"},
		{name: "a link in a code block, and one elsewhere", edit: func(m fstest.MapFS) {
			add(m, open+"/v1.md", "\n```\n[x](gone.md)\n```\n\n[y](https://example.com/z.md)\n")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, dirs := tree(), testDirs
			if tc.edit != nil {
				tc.edit(m)
			}
			if tc.dirs != nil {
				dirs = tc.dirs
			}
			holds(t, docs(m, tc.into, dirs), tc.want)
		})
	}
}

// holds fails the test unless err says want, or is nil when want is "".
func holds(t *testing.T, err error, want string) {
	t.Helper()
	switch {
	case want == "" && err != nil:
		t.Fatalf("want a pass, got:\n%v", err)
	case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
		t.Fatalf("want a failure that says %q, got: %v", want, err)
	}
}

// docs trusts oldIDs for which schemas came with an $id of the old form, so a
// schema dropped from it by mistake would be asked for an $id of the new form.
// The nine are counted here, and in the index that people read.
func TestOldIDs(t *testing.T) {
	if len(oldIDs) != 9 {
		t.Errorf("%d $ids are held, want the nine that ledgers name", len(oldIDs))
	}
	data, err := fs.ReadFile(os.DirFS(".."), index)
	if err != nil {
		t.Fatal(err)
	}
	if n := bytes.Count(data, []byte("| `https://github.com/buildwarden/buildwarden/schemas/v1/")); n != 9 {
		t.Errorf("the index's table has %d of the old $ids, want 9", n)
	}
}
