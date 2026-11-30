package release

import (
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"errors"
	"fmt"
	"io"
)

// Header reads the platform an executable's header states: its format,
// ELF, Mach-O or PE, gives the operating system, and its machine the
// architecture, each as Go names it (FORM-9, FORM-21). An ELF file is taken
// to be Linux's; a file in none of the three formats, or of a machine this
// model does not name, is an error.
func Header(r io.ReaderAt) (goos, goarch string, err error) {
	if f, err := elf.NewFile(r); err == nil {
		defer f.Close()
		switch f.Machine {
		case elf.EM_X86_64:
			return "linux", "amd64", nil
		case elf.EM_AARCH64:
			return "linux", "arm64", nil
		case elf.EM_386:
			return "linux", "386", nil
		case elf.EM_ARM:
			return "linux", "arm", nil
		case elf.EM_RISCV:
			return "linux", "riscv64", nil
		case elf.EM_S390:
			return "linux", "s390x", nil
		case elf.EM_PPC64:
			if f.ByteOrder.String() == "LittleEndian" {
				return "linux", "ppc64le", nil
			}
			return "linux", "ppc64", nil
		}
		return "", "", fmt.Errorf("an ELF executable of machine %v, which this harness does not name", f.Machine)
	}
	if f, err := macho.NewFile(r); err == nil {
		defer f.Close()
		switch f.Cpu {
		case macho.CpuAmd64:
			return "darwin", "amd64", nil
		case macho.CpuArm64:
			return "darwin", "arm64", nil
		}
		return "", "", fmt.Errorf("a Mach-O executable of CPU %v, which this harness does not name", f.Cpu)
	}
	if f, err := pe.NewFile(r); err == nil {
		defer f.Close()
		switch f.Machine {
		case pe.IMAGE_FILE_MACHINE_AMD64:
			return "windows", "amd64", nil
		case pe.IMAGE_FILE_MACHINE_ARM64:
			return "windows", "arm64", nil
		case pe.IMAGE_FILE_MACHINE_I386:
			return "windows", "386", nil
		}
		return "", "", fmt.Errorf("a PE executable of machine %#x, which this harness does not name", f.Machine)
	}
	return "", "", errors.New("not an ELF, Mach-O or PE executable")
}

// Static is an error unless the ELF executable r is statically linked: it
// asks for no interpreter and needs no shared library (FORM-10).
func Static(r io.ReaderAt) error {
	f, err := elf.NewFile(r)
	if err != nil {
		return fmt.Errorf("not an ELF executable: %w", err)
	}
	defer f.Close()
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP {
			return errors.New("it asks for an interpreter (PT_INTERP): it is dynamically linked")
		}
	}
	libs, err := f.ImportedLibraries()
	if err != nil {
		return fmt.Errorf("reading its dynamic section: %w", err)
	}
	if len(libs) > 0 {
		return fmt.Errorf("it needs the shared libraries %v", libs)
	}
	return nil
}

// GOOS and GOARCH are Go's names for operating systems and architectures, as
// a manifest names a platform (FORM-7).
var (
	GOOS = []string{"aix", "android", "darwin", "dragonfly", "freebsd", "hurd", "illumos", "ios", "js",
		"linux", "netbsd", "openbsd", "plan9", "solaris", "wasip1", "windows", "zos"}
	GOARCH = []string{"386", "amd64", "arm", "arm64", "loong64", "mips", "mips64", "mips64le", "mipsle",
		"ppc64", "ppc64le", "riscv64", "s390x", "sparc64", "wasm"}
)
