package launch

import (
	"path/filepath"

	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/executor"
	"github.com/buildwarden/buildwarden-specs/conformance/target"
	"github.com/buildwarden/buildwarden-specs/conformance/upstream"
)

type executorAttachment struct {
	noStart
	runtime string
	lab     *executor.Lab
}

// NewExecutor makes the attachment of the executor c names, with authorities
// made for it.
func NewExecutor(c executor.Config) (attach.Executor, error) {
	relay, err := upstream.NewNamedCA("BuildWarden conformance relay CA")
	if err != nil {
		return nil, err
	}
	second, err := upstream.NewNamedCA("BuildWarden conformance second root")
	if err != nil {
		return nil, err
	}
	c.Relay, c.Second = relay, second
	lab, err := executor.New(c)
	if err != nil {
		return nil, err
	}
	return &executorAttachment{noStart: noStart{c.Name, "executor"}, runtime: c.Runtime, lab: lab}, nil
}

// executorTarget is the attachment of an executor target. Its binary is a
// file and not a command, so a bare name is one beside the target file.
func executorTarget(f target.File) (attach.Attachment, error) {
	binary := filepath.FromSlash(f.Executor.Binary)
	if !filepath.IsAbs(binary) {
		binary = filepath.Join(filepath.Dir(f.Path), binary)
	}
	return NewExecutor(executor.Config{Name: f.Path, Binary: binary, Runtime: f.Executor.Runtime})
}

func (a *executorAttachment) Declared() target.Declared {
	return target.File{Role: "executor", Executor: &target.Executor{Runtime: a.runtime}}.Declared()
}

func (a *executorAttachment) Lab() *executor.Lab { return a.lab }

func (a *executorAttachment) Close() error { return a.lab.Close() }
