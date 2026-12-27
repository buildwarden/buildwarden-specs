// Package standin makes stand-in drivers: the files a driver registry's
// entries name in the cases for a registry's client. One is this process's
// own executable with a statement after its end, so that a run of a suite
// needs no Go toolchain, and the file runs on its host as it is: what the
// executable's header describes, on darwin the code the linker signed, is
// unchanged, and no system reads what follows it.
//
// A program that makes them calls Main first of all, which is where a copy
// that carries a statement answers as a driver and exits. It answers
// describe of the driver contract (seam 9) as specs/driver-contract/v1.md of
// buildwarden/buildwarden has it at commit
// 22b53d25eef2082a3757bdabe9dbcc0b8ca8b658, and implements no other command.
// Each run is first reported to the Maker, on loopback, so that a case sees
// whether a client ran a file, and when it should not have.
package standin

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/buildwarden/buildwarden-specs/conformance/registry"
)

// A stand-in ends in its payload, the payload's length in 8 bytes, big
// endian, and the magic.
const magic = "\x00bw-conformance-standin\x01"

const tailLen = 8 + len(magic)

// maxPayload bounds what a file that happens to end in the magic is read
// for.
const maxPayload = 1 << 20

// reportLimit bounds a stand-in's report of its run.
const reportLimit = 10 * time.Second

// Exit statuses of a stand-in, the driver contract's (DRV-21) but the last,
// which no driver exits with.
const (
	exitDone        = 0
	exitUnsupported = 3
	exitNoReport    = 70
)

// payload is what a stand-in carries.
type payload struct {
	ID     string `json:"id"`
	Report string `json:"report"`
	// Describe is what it prints for describe.
	Describe json.RawMessage `json:"describe"`
}

// describe is a statement with the members the contract's describe requires
// beside it.
type describe struct {
	registry.Statement
	Commands     []string     `json:"commands"`
	Capabilities capabilities `json:"capabilities"`
}

type capabilities struct {
	Shell         bool   `json:"shell"`
	Keep          string `json:"keep"`
	Exited        bool   `json:"exited"`
	Containerfile string `json:"containerfile"`
}

// Main returns at once in a process whose executable is no stand-in. In one
// that is, it answers as the driver and exits.
func Main() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	p, err := read(exe)
	if err != nil || p == nil {
		// A process that cannot read its own file is no stand-in as far as it
		// can tell; NewMaker, which needs the same file, reports it.
		return
	}
	os.Exit(p.run(os.Args[1:], os.Stdout, os.Stderr))
}

func (p *payload) run(args []string, stdout, stderr io.Writer) int {
	if err := report(p.Report, Run{ID: p.ID, Args: args}); err != nil {
		fmt.Fprintf(stderr, "conformance stand-in driver: reporting its run to the harness at %s: %v\n", p.Report, err)
		return exitNoReport
	}
	if len(args) != 1 || args[0] != "describe" {
		fmt.Fprintf(stderr, "conformance stand-in driver: it implements describe alone, and was run with %q\n", args)
		return exitUnsupported
	}
	fmt.Fprintf(stdout, "%s\n", p.Describe)
	return exitDone
}

// read is the payload of the stand-in at path, or nil when the file is
// none.
func read(path string) (*payload, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() < int64(tailLen) {
		return nil, err
	}
	tail := make([]byte, tailLen)
	if _, err := f.ReadAt(tail, fi.Size()-int64(tailLen)); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint64(tail)
	if string(tail[8:]) != magic || n > maxPayload || int64(n) > fi.Size()-int64(tailLen) {
		return nil, nil
	}
	b := make([]byte, n)
	if _, err := f.ReadAt(b, fi.Size()-int64(tailLen)-int64(n)); err != nil {
		return nil, err
	}
	var p payload
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("%s ends as a stand-in does, and its statement is not JSON: %w", path, err)
	}
	return &p, nil
}

// ID is the ID of the stand-in at path, or "" when the file is none.
func ID(path string) (string, error) {
	p, err := read(path)
	if err != nil || p == nil {
		return "", err
	}
	return p.ID, nil
}

// Run is one run of a stand-in.
type Run struct {
	ID   string   `json:"id"`
	Args []string `json:"args"`
}

// report tells the maker at addr of the run r, and returns once it has it.
func report(addr string, r Run) error {
	c, err := net.DialTimeout("tcp", addr, reportLimit)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(reportLimit))
	if err := json.NewEncoder(c).Encode(r); err != nil {
		return err
	}
	if _, err := bufio.NewReader(c).ReadString('\n'); err != nil {
		return fmt.Errorf("the harness did not acknowledge it: %w", err)
	}
	return nil
}

// File is one stand-in: the bytes of a driver's file, and what a registry's
// entry says of it.
type File struct {
	// ID tells it from every other stand-in.
	ID string
	// Digest is the SHA-256 digest of its bytes, in lowercase hexadecimal.
	Digest string

	base, tail []byte
}

// Open reads the file from its start.
func (f *File) Open() *io.SectionReader { return io.NewSectionReader(f, 0, f.Size()) }

// Size is its length.
func (f *File) Size() int64 { return int64(len(f.base) + len(f.tail)) }

// ReadAt reads across the executable, which every stand-in of a maker
// shares, and the file's own tail.
func (f *File) ReadAt(p []byte, off int64) (int, error) {
	n := 0
	for _, part := range [][]byte{f.base, f.tail} {
		if off < int64(len(part)) {
			c := copy(p[n:], part[off:])
			n += c
			off += int64(c)
		}
		off -= int64(len(part))
		if n == len(p) {
			return n, nil
		}
	}
	return n, io.EOF
}

// Write writes the file at path, executable.
func (f *File) Write(path string) error {
	w, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	_, err = io.Copy(w, f.Open())
	return errors.Join(err, w.Close())
}

// Maker makes stand-ins of one executable and receives their reports.
type Maker struct {
	base []byte
	ln   net.Listener

	mu   sync.Mutex
	runs []Run
}

// NewMaker is a maker of stand-ins of this process's executable, whose main
// calls Main.
func NewMaker() (*Maker, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("the stand-in drivers are made of this program's own file: %w", err)
	}
	base, err := os.ReadFile(exe)
	if err != nil {
		return nil, fmt.Errorf("the stand-in drivers are made of this program's own file: %w", err)
	}
	return newMaker(base)
}

func newMaker(base []byte) (*Maker, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("where the stand-in drivers report their runs: %w", err)
	}
	m := &Maker{base: base, ln: ln}
	go m.serve()
	return m, nil
}

func (m *Maker) serve() {
	for {
		c, err := m.ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(reportLimit))
			var r Run
			if json.NewDecoder(io.LimitReader(c, maxPayload)).Decode(&r) != nil {
				return
			}
			m.mu.Lock()
			m.runs = append(m.runs, r)
			m.mu.Unlock()
			_, _ = io.WriteString(c, "ok\n")
		}()
	}
}

// Make makes a stand-in that states s of itself. Every call makes a
// different file, also for the same statement.
func (m *Maker) Make(s registry.Statement) (*File, error) {
	id := make([]byte, 8)
	_, _ = rand.Read(id)
	p := payload{ID: hex.EncodeToString(id), Report: m.ln.Addr().String()}
	var err error
	p.Describe, err = json.Marshal(describe{
		Statement: s, Commands: []string{"run", "reap"},
		Capabilities: capabilities{Keep: "none", Containerfile: "translate"},
	})
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	b = binary.BigEndian.AppendUint64(b, uint64(len(b)))
	f := &File{ID: p.ID, base: m.base, tail: append(b, magic...)}
	h := sha256.New()
	if _, err := io.Copy(h, f.Open()); err != nil {
		return nil, err
	}
	f.Digest = hex.EncodeToString(h.Sum(nil))
	return f, nil
}

// Runs are the runs of the stand-in id, in order.
func (m *Maker) Runs(id string) []Run {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(m.runs), func(r Run) bool { return r.ID != id })
}

// Close stops receiving reports. A stand-in run after it fails.
func (m *Maker) Close() error { return m.ln.Close() }
