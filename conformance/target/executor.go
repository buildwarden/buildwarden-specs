package target

import (
	"errors"
	"fmt"
	"slices"
)

// Executor is what an executor target names: the program that initializes a
// build environment, and what runs the environments it is tried in.
type Executor struct {
	// Binary is the executor, one file, as a driver delivers it. A relative
	// path is relative to the target file's directory.
	Binary string `toml:"binary"`
	// Runtime is the container runtime that the guests run in. The harness
	// has no default.
	Runtime string `toml:"runtime"`
}

// checkExecutor checks an executor target: the program and the runtime, for a
// Linux host, whose containers are the guests.
func (f File) checkExecutor() error {
	if err := f.checkNoLauncher("executor"); err != nil {
		return err
	}
	e := f.Executor
	switch {
	case !slices.Equal(f.OS, []string{"linux"}):
		return fmt.Errorf("an executor's os is [\"linux\"] alone, whose containers are the guests it is tried in, and this target's is %q", f.OS)
	case e == nil:
		return errors.New("an executor target needs the table [executor], with binary, the executor, and runtime, the container runtime")
	case e.Binary == "":
		return errors.New("executor.binary is missing: the executor, one file")
	case e.Runtime == "":
		return errors.New("executor.runtime is missing: an executor target names the container runtime that runs its guests, and the harness has no default")
	}
	return nil
}
