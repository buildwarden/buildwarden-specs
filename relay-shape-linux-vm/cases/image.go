package cases

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"strconv"
)

// checkKernel is an error unless b is a kernel of arch in the form a loader
// boots as it is (LINUXVM-3), by its header.
func checkKernel(b []byte, arch string) error {
	switch arch {
	case "amd64":
		// Linux's Documentation/arch/x86/boot.rst, "The Real-Mode Kernel
		// Header".
		if len(b) < 0x264 || binary.LittleEndian.Uint16(b[0x1fe:]) != 0xaa55 || string(b[0x202:0x206]) != "HdrS" {
			return errors.New("it has no header of the x86 boot protocol: it is not a bzImage")
		}
		if v := binary.LittleEndian.Uint16(b[0x206:]); v < 0x020c {
			return fmt.Errorf("its boot protocol is %d.%02d, and 2.12 or later is wanted", v>>8, v&0xff)
		}
		if b[0x211]&1 == 0 {
			return errors.New("it is loaded low (LOADED_HIGH is clear): it is a zImage, not a bzImage")
		}
		if binary.LittleEndian.Uint16(b[0x236:])&1 == 0 {
			return errors.New("it has no 64-bit entry point (XLF_KERNEL_64 is clear)")
		}
		return nil
	case "arm64":
		// Linux's Documentation/arch/arm64/booting.rst, "Call the kernel
		// image".
		if len(b) >= 8 && string(b[:2]) == "MZ" && string(b[4:8]) == "zimg" {
			return errors.New("it is an EFI zboot file with the kernel compressed in it, not the Image itself")
		}
		if len(b) < 64 || string(b[0x38:0x3c]) != "ARM\x64" {
			return errors.New("it has no header of an arm64 Image")
		}
		return nil
	}
	return fmt.Errorf("the architecture %q is not one of the shape's", arch)
}

// rootFS is what the suite reads of an initramfs.
type rootFS struct {
	// init says that it has an executable regular file init at its root.
	init bool
	// sums has the SHA-256 digest of every regular file.
	sums map[string]bool
}

// The bounds of what is read of an initramfs: a name's length, which is
// Linux's PATH_MAX, and the bytes in all. A kernel unpacks the archive into
// the machine's memory, so no real one comes near.
const (
	maxName      = 4096
	maxInitramfs = 4 << 30
)

// readInitramfs reads a gzip file of one newc archive (Linux's
// Documentation/driver-api/early-userspace/buffer-format.rst), whose end may
// be padded with zeros.
func readInitramfs(r io.Reader) (rootFS, error) {
	root := rootFS{sums: map[string]bool{}}
	z, err := gzip.NewReader(r)
	if err != nil {
		return root, err
	}
	in := bufio.NewReader(io.LimitReader(z, maxInitramfs))
	for {
		head := make([]byte, 110)
		if _, err := io.ReadFull(in, head); err != nil {
			return root, fmt.Errorf("the archive ends before its trailer: %w", err)
		}
		if string(head[:6]) != "070701" {
			return root, fmt.Errorf("an entry starts %q, not with newc's 070701", head[:6])
		}
		// The thirteen fields, eight hexadecimal digits each.
		var f [13]int64
		for i := range f {
			v, err := strconv.ParseUint(string(head[6+8*i:14+8*i]), 16, 32)
			if err != nil {
				return root, fmt.Errorf("an entry's header is not hexadecimal: %w", err)
			}
			f[i] = int64(v)
		}
		mode, size, nameSize := f[1], f[6], f[11]
		if nameSize < 1 || nameSize > maxName {
			return root, fmt.Errorf("an entry's name is %d bytes", nameSize)
		}
		// The header and the name are padded to four bytes, as the data is.
		name := make([]byte, pad(110+nameSize)-110)
		if _, err := io.ReadFull(in, name); err != nil {
			return root, fmt.Errorf("an entry's name is cut short: %w", err)
		}
		name = name[:nameSize-1]
		if string(name) == "TRAILER!!!" {
			rest, err := io.ReadAll(in)
			if err != nil {
				return root, fmt.Errorf("after the archive: %w", err)
			}
			if len(bytes.Trim(rest, "\x00")) > 0 {
				return root, errors.New("something follows the archive")
			}
			return root, nil
		}
		h := sha256.New()
		if _, err := io.CopyN(h, in, size); err != nil {
			return root, fmt.Errorf("%s is cut short: %w", name, err)
		}
		if _, err := io.CopyN(io.Discard, in, pad(size)-size); err != nil {
			return root, fmt.Errorf("%s is cut short: %w", name, err)
		}
		// S_IFMT and S_IFREG.
		if mode&0o170000 == 0o100000 {
			root.sums[hex.EncodeToString(h.Sum(nil))] = true
			if path.Clean("/"+string(name)) == "/init" {
				root.init = mode&0o111 != 0
			}
		}
	}
}

// pad is n rounded up to a multiple of four.
func pad(n int64) int64 { return (n + 3) &^ 3 }
