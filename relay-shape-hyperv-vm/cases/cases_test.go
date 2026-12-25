package cases

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/buildwarden/buildwarden-specs/conformance"
	"github.com/buildwarden/buildwarden-specs/conformance/attach"
	"github.com/buildwarden/buildwarden-specs/conformance/launch"
	"github.com/buildwarden/buildwarden-specs/conformance/release"
	"github.com/buildwarden/buildwarden-specs/conformance/runner"
	relayshapehypervvm "github.com/buildwarden/buildwarden-specs/relay-shape-hyperv-vm"
)

// The harness's own fixture release has no shape, and a real disk is not this
// repository's to hold, so these tests write releases of their own, whose disk
// is the smallest that meets the document and would not boot.

// fatBits is which FAT a fixture's system partition has.
type fatBits int

// disk is what a fixture's disk is made of, each part changed by the faults.
type disk struct {
	boot      []byte
	fat       fatBits
	name      string // the boot file's, as its directory stores it
	partition [16]byte
	flags     uint32 // the VHDX's file parameters: 1 fixed, 2 has a parent
	log       byte
	block     int
	sector    int
}

func conformingDisk() disk {
	return disk{boot: efi(0x8664, 0x20b, 10), fat: 16, name: "BOOTX64 EFI", partition: espType, flags: 1, block: mib, sector: 512}
}

// efi is the headers alone of a PE image, over more than one cluster so that
// its chain is followed.
func efi(machine, magic, subsystem uint16) []byte {
	b := bytes.Repeat([]byte("a boot file. "), 100)
	copy(b, "MZ")
	le.PutUint32(b[0x3c:], 0x80)
	copy(b[0x80:], "PE\x00\x00")
	le.PutUint16(b[0x84:], machine)
	le.PutUint16(b[0x98:], magic)
	le.PutUint16(b[0x98+68:], subsystem)
	return b
}

// fatVolume is a FAT file system of 512-byte sectors and clusters that holds
// \EFI\BOOT\<name>, after a volume label and a long name's entry.
func (d disk) fatVolume() []byte {
	const sector, perFAT, rootEntries = 512, 64, 16
	// 4085 clusters are the fewest of FAT16; FAT32 is told by its header.
	clusters := map[fatBits]int{12: 100, 16: 5000, 32: 100}[d.fat]
	rootSectors := rootEntries * 32 / sector
	if d.fat == 32 {
		rootSectors = 0
	}
	dataAt := 1 + 2*perFAT + rootSectors
	fs := make([]byte, (dataAt+clusters)*sector)
	le.PutUint16(fs[11:], sector)
	fs[13], fs[16] = 1, 2
	le.PutUint16(fs[14:], 1)
	le.PutUint32(fs[32:], uint32(dataAt+clusters))
	fs[510], fs[511] = 0x55, 0xaa
	if d.fat == 32 {
		le.PutUint32(fs[36:], perFAT)
		le.PutUint32(fs[44:], 2)
	} else {
		le.PutUint16(fs[17:], rootEntries)
		le.PutUint16(fs[22:], perFAT)
	}

	// Cluster 2 is FAT32's root, 3 EFI, 4 EFI\BOOT, and the file's are every
	// second one from 5 on, so that only its chain finds them.
	cluster := func(n int) []byte { return fs[(dataAt+n-2)*sector:][:sector] }
	link := func(c, to int) {
		f := fs[sector:]
		switch d.fat {
		case 12:
			at, shift := c+c/2, c%2*4
			le.PutUint16(f[at:], le.Uint16(f[at:])|uint16(to&0xfff)<<shift)
		case 16:
			le.PutUint16(f[2*c:], uint16(to))
		case 32:
			le.PutUint32(f[4*c:], uint32(to)&0x0fffffff)
		}
	}
	const end = -1
	entry := func(name string, attr byte, first, size int) []byte {
		e := make([]byte, 32)
		copy(e, name)
		e[11] = attr
		le.PutUint16(e[26:], uint16(first))
		le.PutUint32(e[28:], uint32(size))
		return e
	}
	root := cluster(2)
	if d.fat != 32 {
		root = fs[(dataAt-rootSectors)*sector:]
	}
	copy(root, slices.Concat(entry("EFI        ", 0x08, 0, 0), entry("EFI        ", 0x0f, 0, 0), entry("EFI        ", 0x10, 3, 0)))
	copy(cluster(3), entry("BOOT       ", 0x10, 4, 0))
	copy(cluster(4), entry(d.name, 0x20, 5, len(d.boot)))
	for _, c := range []int{2, 3, 4} {
		link(c, end)
	}
	for c, rest := 5, d.boot; ; c += 2 {
		copy(cluster(c), rest)
		if len(rest) <= sector {
			link(c, end)
			return fs
		}
		rest = rest[sector:]
		link(c, c+2)
	}
}

// gpt is a disk whose second partition is esp, after one of another type.
func (d disk) gpt(esp []byte) []byte {
	const entries, first = 4, 8
	out := make([]byte, first*d.sector)
	table := out[2*d.sector:][:entries*128]
	copy(table, "another type....")
	le.PutUint64(table[32:], 3)
	le.PutUint64(table[40:], 3)
	copy(table[128:], d.partition[:])
	le.PutUint64(table[128+32:], first)
	le.PutUint64(table[128+40:], uint64(first+(len(esp)+d.sector-1)/d.sector-1))
	h := out[d.sector:][:92]
	copy(h, "EFI PART")
	le.PutUint32(h[12:], 92)
	le.PutUint64(h[72:], 2)
	le.PutUint32(h[80:], entries)
	le.PutUint32(h[84:], 128)
	le.PutUint32(h[88:], crc32.ChecksumIEEE(table))
	le.PutUint32(h[16:], crc32.ChecksumIEEE(h))
	out = append(out, esp...)
	return append(out, make([]byte, (d.sector-len(out)%d.sector)%d.sector)...)
}

// sealed writes the CRC-32C of a VHDX structure into it.
func sealed(s []byte) {
	le.PutUint32(s[4:], crc32.Checksum(s, crc32.MakeTable(crc32.Castagnoli)))
}

// vhdx is raw as a VHDX, its blocks in the file in the reverse order, so that
// only its table finds them, and the header whose sequence number is higher
// the second.
func (d disk) vhdx(raw []byte) []byte {
	blocks := (len(raw) + d.block - 1) / d.block
	f := make([]byte, 4*mib+blocks*d.block)
	copy(f, "vhdxfile")
	for i, at := range []int{64 * kib, 128 * kib} {
		h := f[at:][:4*kib]
		copy(h, "head")
		le.PutUint64(h[8:], uint64(i+1))
		// The older header has a log that the newer one says is replayed.
		h[48] = 1 - byte(i)
		if i == 1 {
			h[48] = d.log
		}
		sealed(h)
	}
	for _, at := range []int{192 * kib, 256 * kib} {
		r := f[at:][:64*kib]
		copy(r, "regi")
		le.PutUint32(r[8:], 2)
		for i, id := range [][16]byte{batRegion, metadataRegion} {
			copy(r[16+32*i:], id[:])
			le.PutUint64(r[32+32*i:], uint64(2+i)*mib)
			le.PutUint32(r[40+32*i:], mib)
		}
		sealed(r)
	}
	for i := range blocks {
		at := 4*mib + (blocks-1-i)*d.block
		le.PutUint64(f[2*mib+8*i:], uint64(at/mib)<<20|6)
		copy(f[at:], raw[i*d.block:min((i+1)*d.block, len(raw))])
	}
	m := f[3*mib:][:mib]
	copy(m, "metadata")
	le.PutUint16(m[10:], 3)
	for i, it := range []struct {
		id   [16]byte
		data []byte
	}{
		{fileParameters, le.AppendUint32(le.AppendUint32(nil, uint32(d.block)), d.flags)},
		{virtualDiskSize, le.AppendUint64(nil, uint64(len(raw)))},
		{logicalSector, le.AppendUint32(nil, uint32(d.sector))},
	} {
		copy(m[32+32*i:], it.id[:])
		at := 64*kib + 8*i
		le.PutUint32(m[48+32*i:], uint32(at))
		le.PutUint32(m[52+32*i:], uint32(len(it.data)))
		copy(m[at:], it.data)
	}
	return f
}

func (d disk) bytes() []byte { return d.vhdx(d.gpt(d.fatVolume())) }

// fixture is a release: its manifest as JSON decodes it, and its files.
type fixture struct {
	manifest map[string]any
	files    map[string][]byte
}

// put adds the file name with b and returns its description.
func (f *fixture) put(name string, b []byte) map[string]any {
	f.files[name] = b
	size, sum, _ := release.Digest(bytes.NewReader(b))
	return map[string]any{"name": name, "size": size, "sha256": sum}
}

func (f *fixture) entry() map[string]any {
	return f.manifest["shapes"].([]any)[0].(map[string]any)
}

func (f *fixture) roles() map[string]any { return f.entry()["files"].(map[string]any) }

// conforming is a release that meets the document.
func conforming() *fixture {
	f := &fixture{files: map[string][]byte{}}
	f.manifest = map[string]any{
		"manifest_version": 1, "relay": "fixture", "version": "0.0.0-fixture",
		"specs": []string{"relay-release-forms/v0.1.0"},
		"binaries": []any{map[string]any{"os": "linux", "arch": "amd64", "modes": []string{"vm"},
			"file": f.put("relay_linux_amd64", []byte("the relay"))}},
		"shapes": []any{map[string]any{
			"shape": shape, "os": "linux", "arch": "amd64", "memory_mib": 512,
			"files": map[string]any{
				"disk":     f.put("hyperv-vm_amd64_disk.vhdx", conformingDisk().bytes()),
				"contents": f.put("hyperv-vm_amd64_contents.json", []byte("{}")),
			},
		}},
	}
	return f
}

// open writes f to a directory and attaches it as go test attaches the
// harness's fixture release.
func (f *fixture) open(t *testing.T) attach.Release {
	t.Helper()
	dir := t.TempDir()
	for name, b := range f.files {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if f.manifest != nil {
		b, err := json.Marshal(f.manifest)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, release.ManifestName), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	r, err := launch.NewRelease("fixture", dir, dir, false)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// verdicts runs cases against a and gives each one's result, and the report.
// The runner closes a.
func verdicts(t *testing.T, a attach.Attachment, cases []runner.Case) (map[string]runner.Result, string) {
	t.Helper()
	l, err := relayshapehypervvm.Spec.Load()
	if err != nil {
		t.Fatal(err)
	}
	h, err := conformance.Version()
	if err != nil {
		t.Fatal(err)
	}
	r := runner.Runner{Spec: relayshapehypervvm.Spec.Directory, Version: l.Version, Harness: h}
	rep := r.Run(t.Context(), t.Name(), a, cases)
	var b bytes.Buffer
	_ = rep.Write(&b)
	out := map[string]runner.Result{}
	for _, c := range rep.Cases {
		out[c.Name] = c.Result
	}
	return out, b.String()
}

func wantAll(t *testing.T, name string, f *fixture, want runner.Result) {
	t.Helper()
	got, rep := verdicts(t, f.open(t), Cases)
	for _, c := range Cases {
		if got[c.Name] != want {
			t.Errorf("%s: %s is %v, want %v\n%s", name, c.Name, got[c.Name], want, rep)
		}
	}
}

func TestConformingRelease(t *testing.T) {
	wantAll(t, "whole", conforming(), runner.Pass)
	bare := conforming()
	delete(bare.roles(), "contents")
	wantAll(t, "without the optional contents", bare, runner.Pass)
}

// TestReleaseWithoutTheShape: a release that carries only a binary, or
// another shape, is not judged by this suite.
func TestReleaseWithoutTheShape(t *testing.T) {
	none, other := conforming(), conforming()
	delete(none.manifest, "shapes")
	other.entry()["shape"] = "linux-vm/v1"
	wantAll(t, "no shapes", none, runner.NotApplicable)
	wantAll(t, "another shape", other, runner.NotApplicable)
}

// TestUnreadableManifest: a release whose manifest cannot be read fails, so
// that a wrong source is never a run with nothing to check.
func TestUnreadableManifest(t *testing.T) {
	f := conforming()
	f.manifest = nil
	wantAll(t, "no manifest", f, runner.Fail)
}

// TestDisksOfOtherBuilders: the document names formats and no builder's
// choices within them, so each FAT, a larger block and a 4 KiB sector pass.
func TestDisksOfOtherBuilders(t *testing.T) {
	for name, change := range map[string]func(*disk){
		"FAT12":         func(d *disk) { d.fat = 12 },
		"FAT32":         func(d *disk) { d.fat = 32 },
		"8 MiB blocks":  func(d *disk) { d.block = 8 * mib },
		"4 KiB sectors": func(d *disk) { d.sector = 4096 },
	} {
		d := conformingDisk()
		change(&d)
		got, err := bootFile(d.bytes())
		if err != nil || !bytes.Equal(got, d.boot) {
			t.Errorf("%s: %d bytes, %v; want the boot file's %d", name, len(got), err, len(d.boot))
		}
	}
}

// TestFaults holds each case to failing a release with a fault it looks for,
// and to naming it.
func TestFaults(t *testing.T) {
	// made puts a disk with one part changed in the entry, and raw one with
	// bytes of its file changed.
	raw := func(change func([]byte) []byte) func(*fixture) {
		return func(f *fixture) {
			f.roles()["disk"] = f.put("hyperv-vm_amd64_disk.vhdx", change(conformingDisk().bytes()))
		}
	}
	made := func(change func(*disk)) func(*fixture) {
		return func(f *fixture) {
			d := conformingDisk()
			change(&d)
			f.roles()["disk"] = f.put("hyperv-vm_amd64_disk.vhdx", d.bytes())
		}
	}
	boot := func(machine, magic, subsystem uint16) func(*fixture) {
		return made(func(d *disk) { d.boot = efi(machine, magic, subsystem) })
	}
	for _, c := range []struct {
		name   string
		change func(*fixture)
		in     runner.Case
		want   string
	}{
		{"no disk", func(f *fixture) { delete(f.roles(), "disk") }, entryValid, "disk"},
		{"no memory", func(f *fixture) { delete(f.entry(), "memory_mib") }, entryValid, "memory_mib"},
		{"an arm64 entry", func(f *fixture) { f.entry()["arch"] = "arm64" }, entryValid, "arch"},
		{"two entries for amd64", func(f *fixture) { f.manifest["shapes"] = append(f.manifest["shapes"].([]any), f.entry()) }, entryValid, "more than one"},
		{"a file that is not there", func(f *fixture) { delete(f.files, "hyperv-vm_amd64_contents.json") }, filesAsStated, "hyperv-vm_amd64_contents.json"},
		{"a file of another digest", func(f *fixture) { f.files["hyperv-vm_amd64_disk.vhdx"][mib]++ }, filesAsStated, "the manifest states"},
		{"a raw disk", raw(func(b []byte) []byte { return b[4*mib:] }), diskHoldsItsBootFile, "vhdxfile"},
		{"a dynamic VHDX", made(func(d *disk) { d.flags = 0 }), diskHoldsItsBootFile, "dynamic"},
		{"a differencing VHDX", made(func(d *disk) { d.flags = 2 }), diskHoldsItsBootFile, "differencing"},
		{"a VHDX with a log to replay", made(func(d *disk) { d.log = 1 }), diskHoldsItsBootFile, "log to replay"},
		{"a VHDX cut short", raw(func(b []byte) []byte { return b[:len(b)-1] }), diskHoldsItsBootFile, "outside it"},
		{"a VHDX with no whole header", raw(func(b []byte) []byte { b[64*kib+100]++; b[128*kib+100]++; return b }), diskHoldsItsBootFile, `"head"`},
		{"no EFI system partition", made(func(d *disk) { d.partition[0]++ }), diskHoldsItsBootFile, "no EFI system partition"},
		{"no partition table", func(f *fixture) {
			f.roles()["disk"] = f.put("hyperv-vm_amd64_disk.vhdx", conformingDisk().vhdx(make([]byte, mib)))
		}, diskHoldsItsBootFile, "no GUID partition table"},
		{"a system partition that is no FAT", func(f *fixture) {
			d := conformingDisk()
			f.roles()["disk"] = f.put("hyperv-vm_amd64_disk.vhdx", d.vhdx(d.gpt(make([]byte, 4096))))
		}, diskHoldsItsBootFile, "not a FAT file system"},
		{"another boot file", made(func(d *disk) { d.name = "BOOTAA64EFI" }), diskHoldsItsBootFile, `no \EFI\BOOT\BOOTX64.EFI`},
		{"a boot file that is no PE image", made(func(d *disk) { d.boot = bytes.Repeat([]byte{1}, 600) }), diskHoldsItsBootFile, "not a PE image"},
		{"a boot file for arm64", boot(0xaa64, 0x20b, 10), diskHoldsItsBootFile, "not x86-64"},
		{"a PE32 boot file", boot(0x8664, 0x10b, 10), diskHoldsItsBootFile, "not PE32+"},
		{"a boot file that is no application", boot(0x8664, 0x20b, 11), diskHoldsItsBootFile, "not an EFI application"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := conforming()
			c.change(f)
			got, rep := verdicts(t, f.open(t), []runner.Case{c.in})
			if got[c.in.Name] != runner.Fail || !strings.Contains(rep, c.want) {
				t.Errorf("%s: %v, want a failure that says %q\n%s", c.in.Name, got[c.in.Name], c.want, rep)
			}
		})
	}
}

// FuzzBootFile holds the reader to an error, never a panic or an endless
// loop, on a disk with any one word of its structures changed: the file is
// the release's, and the suite may run on one that nobody vouches for.
func FuzzBootFile(f *testing.F) {
	whole := conformingDisk().bytes()
	f.Add(uint32(0), uint64(0))
	f.Add(uint32(2*mib), uint64(1)<<63|6)
	f.Add(uint32(3*mib+64*kib), uint64(1)<<20)
	f.Fuzz(func(t *testing.T, at uint32, v uint64) {
		b := bytes.Clone(whole)
		binary.LittleEndian.PutUint64(b[int(at)%(len(b)-8):], v)
		// The checksums are made right again, so that what they cover is
		// read too.
		for _, s := range [][2]int{{64 * kib, 4 * kib}, {128 * kib, 4 * kib}, {192 * kib, 64 * kib}, {256 * kib, 64 * kib}} {
			h := b[s[0]:][:s[1]]
			clear(h[4:8])
			sealed(h)
		}
		if boot, err := bootFile(b); err == nil {
			_ = checkEFI(boot)
		}
	})
}
