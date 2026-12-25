package cases

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
)

// The disk is read as the machine's firmware reaches its boot file, by the
// formats' own documents and by nothing of the release's builder: the VHDX
// (MS-VHDX), the partition table (UEFI 2.10, 5.3), the FAT file system
// (Microsoft's FAT specification) and the PE header of the file. Every offset
// and length of the file goes through view, so that a malformed file is an
// error and never a panic.

var le = binary.LittleEndian

// view is n bytes of b at the offset at, or an error that names what they
// were to be.
func view(b []byte, at, n uint64, what string) ([]byte, error) {
	if at > uint64(len(b)) || n > uint64(len(b))-at {
		return nil, fmt.Errorf("%s lies outside it", what)
	}
	return b[at : at+n], nil
}

// guid is the 16 bytes that VHDX and GPT store of a GUID's text form: its
// first three groups are little-endian.
func guid(text string) [16]byte {
	b, err := hex.DecodeString(text[:8] + text[9:13] + text[14:18] + text[19:23] + text[24:])
	if err != nil || len(b) != 16 {
		panic("not a GUID: " + text)
	}
	return [16]byte{b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]}
}

// The VHDX's regions and metadata items, and GPT's type of an EFI system
// partition.
var (
	batRegion       = guid("2DC27766-F623-4200-9D64-115E9BFD4A08")
	metadataRegion  = guid("8B7CA206-4790-4B9A-B8FE-575F050F886E")
	fileParameters  = guid("CAA16737-FA36-4D43-B3B6-33F0AA44E76B")
	virtualDiskSize = guid("2FA54224-CD1B-4876-B211-5DBED83BF4B8")
	logicalSector   = guid("8141BF1D-A96F-4709-BA47-F233A8FAAB5F")
	espType         = guid("C12A7328-F81F-11D2-BA4B-00A0C93EC93B")
)

const (
	kib = 1 << 10
	mib = 1 << 20
)

// bootFile is \EFI\BOOT\BOOTX64.EFI of the EFI system partition of the disk
// that the fixed VHDX b holds (HYPERVVM-3).
func bootFile(b []byte) ([]byte, error) {
	disk, sector, err := vhdxDisk(b)
	if err != nil {
		return nil, fmt.Errorf("it is not a fixed VHDX: %w", err)
	}
	esp, err := systemPartition(disk, sector)
	if err != nil {
		return nil, fmt.Errorf("the disk it holds: %w", err)
	}
	return fatFile(esp, "EFI        ", "BOOT       ", "BOOTX64 EFI")
}

// structure is a part of a VHDX that has two copies, each with a signature
// and a CRC-32C: the first of the offsets at whose copy is whole, or for a
// header the one with the higher sequence number.
func structure(b []byte, sig string, n uint64, at ...uint64) ([]byte, error) {
	var out []byte
	for _, a := range at {
		s, err := view(b, a, n, "a "+sig)
		if err != nil || string(s[:4]) != sig {
			continue
		}
		zeroed := bytes.Clone(s)
		clear(zeroed[4:8])
		if crc32.Checksum(zeroed, crc32.MakeTable(crc32.Castagnoli)) != le.Uint32(s[4:]) {
			continue
		}
		if out == nil || sig == "head" && le.Uint64(s[8:]) > le.Uint64(out[8:]) {
			out = s
		}
	}
	if out == nil {
		return nil, fmt.Errorf("neither copy of its structure %q is whole", sig)
	}
	return out, nil
}

// vhdxDisk is the disk a fixed VHDX holds, and the size of its sectors.
func vhdxDisk(b []byte) (disk []byte, sector uint64, err error) {
	if !bytes.HasPrefix(b, []byte("vhdxfile")) {
		return nil, 0, errors.New("it does not start with vhdxfile")
	}
	head, err := structure(b, "head", 4*kib, 64*kib, 128*kib)
	if err != nil {
		return nil, 0, err
	}
	// A log would have to be written into the file before it is read, which
	// a launcher that leaves the file unchanged cannot do.
	if [16]byte(head[48:64]) != ([16]byte{}) {
		return nil, 0, errors.New("it has a log to replay")
	}
	table, err := structure(b, "regi", 64*kib, 192*kib, 256*kib)
	if err != nil {
		return nil, 0, err
	}
	region := func(id [16]byte, what string) ([]byte, error) {
		// The table has room for 2047 entries, which MS-VHDX allows.
		for i := range min(le.Uint32(table[8:]), 2047) {
			e := table[16+32*i:]
			if [16]byte(e[:16]) == id {
				return view(b, le.Uint64(e[16:]), uint64(le.Uint32(e[24:])), what)
			}
		}
		return nil, fmt.Errorf("it has no %s", what)
	}
	bat, err := region(batRegion, "block allocation table")
	if err != nil {
		return nil, 0, err
	}
	meta, err := region(metadataRegion, "metadata")
	if err != nil {
		return nil, 0, err
	}
	if len(meta) < 64*kib || string(meta[:8]) != "metadata" {
		return nil, 0, errors.New("its metadata has no table")
	}
	item := func(id [16]byte, n uint64, what string) ([]byte, error) {
		for i := range min(le.Uint16(meta[10:]), 2047) {
			e := meta[32+32*uint(i):]
			if [16]byte(e[:16]) == id {
				return view(meta, uint64(le.Uint32(e[16:])), n, what)
			}
		}
		return nil, fmt.Errorf("it has no %s", what)
	}
	parameters, err := item(fileParameters, 8, "file parameters")
	if err != nil {
		return nil, 0, err
	}
	block, flags := uint64(le.Uint32(parameters)), le.Uint32(parameters[4:])
	switch {
	case flags&2 != 0:
		return nil, 0, errors.New("it is a differencing disk")
	case flags&1 == 0:
		return nil, 0, errors.New("it is a dynamic disk")
	case block < mib || block > 256*mib || block&(block-1) != 0:
		return nil, 0, fmt.Errorf("its blocks are %d bytes", block)
	}
	s, err := item(virtualDiskSize, 8, "virtual disk size")
	if err != nil {
		return nil, 0, err
	}
	size := le.Uint64(s)
	if s, err = item(logicalSector, 4, "logical sector size"); err != nil {
		return nil, 0, err
	}
	sector = uint64(le.Uint32(s))
	if sector != 512 && sector != 4096 {
		return nil, 0, fmt.Errorf("its sectors are %d bytes", sector)
	}
	// A fixed disk has every block in the file, so a size past the file's is
	// refused before memory is taken for it.
	if size > uint64(len(b)) {
		return nil, 0, fmt.Errorf("its disk is %d bytes, and the file %d", size, len(b))
	}
	// After each chunk of payload blocks the table has one entry of a sector
	// bitmap, which a disk without a parent leaves unused.
	chunk := (sector << 23) / block
	disk = make([]byte, 0, size+block)
	for i := range (size + block - 1) / block {
		e, err := view(bat, 8*(i+i/chunk), 8, fmt.Sprintf("the table entry of its block %d", i))
		if err != nil {
			return nil, 0, err
		}
		// PAYLOAD_BLOCK_FULLY_PRESENT is the one state whose bytes are the
		// file's; the high 44 bits are the block's place, in MiB.
		switch v := le.Uint64(e); v & 7 {
		case 6:
			data, err := view(b, v>>20*mib, block, fmt.Sprintf("its block %d", i))
			if err != nil {
				return nil, 0, err
			}
			disk = append(disk, data...)
		case 0, 1, 2, 3: // Without data: read as zeros.
			disk = append(disk, make([]byte, block)...)
		default:
			return nil, 0, fmt.Errorf("its block %d has the state %d", i, v&7)
		}
	}
	return disk[:size], sector, nil
}

// systemPartition is the first EFI system partition of a disk with a GUID
// partition table, by its primary header.
func systemPartition(disk []byte, sector uint64) ([]byte, error) {
	h, err := view(disk, sector, sector, "its GUID partition table")
	if err != nil {
		return nil, err
	}
	n := le.Uint32(h[12:])
	if string(h[:8]) != "EFI PART" || n < 92 || uint64(n) > sector {
		return nil, errors.New("it has no GUID partition table")
	}
	zeroed := bytes.Clone(h[:n])
	clear(zeroed[16:20])
	if crc32.ChecksumIEEE(zeroed) != le.Uint32(h[16:]) {
		return nil, errors.New("its GUID partition table's header has a wrong checksum")
	}
	count, size := uint64(le.Uint32(h[80:])), uint64(le.Uint32(h[84:]))
	if size < 128 {
		return nil, fmt.Errorf("its partition entries are %d bytes", size)
	}
	at, err := bytesOf(le.Uint64(h[72:]), sector)
	if err != nil {
		return nil, err
	}
	table, err := view(disk, at, count*size, "its table of partitions")
	if err != nil {
		return nil, err
	}
	if crc32.ChecksumIEEE(table) != le.Uint32(h[88:]) {
		return nil, errors.New("its table of partitions has a wrong checksum")
	}
	for i := range count {
		e := table[i*size:]
		if [16]byte(e[:16]) != espType {
			continue
		}
		first, last := le.Uint64(e[32:]), le.Uint64(e[40:])
		if last < first {
			return nil, errors.New("its EFI system partition ends before it starts")
		}
		at, err := bytesOf(first, sector)
		if err != nil {
			return nil, err
		}
		n, err := bytesOf(last-first+1, sector)
		if err != nil {
			return nil, err
		}
		return view(disk, at, n, "its EFI system partition")
	}
	return nil, errors.New("it has no EFI system partition")
}

// bytesOf is a count of sectors in bytes; no real disk's is near the bound,
// under which the product fits.
func bytesOf(sectors, sector uint64) (uint64, error) {
	if sectors > 1<<48 {
		return 0, fmt.Errorf("its partition table names the sector %d", sectors)
	}
	return sectors * sector, nil
}

// fatFile is the file at path, each step an 8.3 name as a directory stores it,
// in the FAT file system fs.
func fatFile(fs []byte, path ...string) ([]byte, error) {
	fail := func(format string, a ...any) ([]byte, error) {
		return nil, fmt.Errorf("its EFI system partition: "+format, a...)
	}
	boot, err := view(fs, 0, 512, "its boot sector")
	if err != nil {
		return fail("%w", err)
	}
	sector, perCluster := uint64(le.Uint16(boot[11:])), uint64(boot[13])
	reserved, fats := uint64(le.Uint16(boot[14:])), uint64(boot[16])
	rootEntries := uint64(le.Uint16(boot[17:]))
	total, perFAT := uint64(le.Uint16(boot[19:])), uint64(le.Uint16(boot[22:]))
	if total == 0 {
		total = uint64(le.Uint32(boot[32:]))
	}
	// A FAT32 volume is one with no 16-bit size of its FATs, as firmware
	// tells it; of the others, the count of clusters tells which.
	fat32 := perFAT == 0
	if fat32 {
		perFAT = uint64(le.Uint32(boot[36:]))
	}
	if boot[510] != 0x55 || boot[511] != 0xaa || sector < 512 || sector&(sector-1) != 0 ||
		perCluster == 0 || perCluster&(perCluster-1) != 0 || reserved == 0 || fats == 0 || perFAT == 0 {
		return fail("it is not a FAT file system")
	}
	rootAt := (reserved + fats*perFAT) * sector
	dataAt := rootAt + (rootEntries*32+sector-1)/sector*sector
	if total*sector > uint64(len(fs)) || dataAt >= total*sector {
		return fail("its FAT file system does not fit it")
	}
	cluster := perCluster * sector
	clusters := (total*sector - dataAt) / cluster
	fat, err := view(fs, reserved*sector, perFAT*sector, "its FAT")
	if err != nil {
		return fail("%w", err)
	}
	// next is the cluster after c in its chain, and whether there is one.
	next := func(c uint64) (uint64, bool, error) {
		at, n := 4*c, uint64(4)
		switch {
		case fat32:
		case clusters < 4085:
			at, n = c+c/2, 2
		default:
			at, n = 2*c, 2
		}
		e, err := view(fat, at, n, "a cluster's entry in the FAT")
		if err != nil {
			return 0, false, err
		}
		var v, end uint64
		switch {
		case fat32:
			v, end = uint64(le.Uint32(e)&0x0fffffff), 0x0ffffff8
		case clusters < 4085:
			// FAT12 packs two entries into three bytes.
			v, end = uint64(le.Uint16(e))>>(c%2*4)&0xfff, 0xff8
		default:
			v, end = uint64(le.Uint16(e)), 0xfff8
		}
		return v, v < end, nil
	}
	// chain is the bytes of the clusters from c on.
	chain := func(c uint64) ([]byte, error) {
		var out []byte
		for range clusters {
			if c < 2 || c-2 >= clusters {
				return nil, fmt.Errorf("a chain of clusters names the cluster %d", c)
			}
			data, err := view(fs, dataAt+(c-2)*cluster, cluster, "a cluster")
			if err != nil {
				return nil, err
			}
			out = append(out, data...)
			n, more, err := next(c)
			if err != nil || !more {
				return out, err
			}
			c = n
		}
		return nil, errors.New("a chain of clusters has no end")
	}

	dir := []byte(nil)
	if fat32 {
		dir, err = chain(uint64(le.Uint32(boot[44:])))
	} else {
		dir, err = view(fs, rootAt, rootEntries*32, "its root directory")
	}
	if err != nil {
		return fail("%w", err)
	}
	for i, name := range path {
		e := lookup(dir, name, i < len(path)-1)
		if e == nil {
			return fail(`it has no \EFI\BOOT\BOOTX64.EFI`)
		}
		first := uint64(le.Uint16(e[20:]))<<16 | uint64(le.Uint16(e[26:]))
		if !fat32 {
			first &= 0xffff
		}
		data, err := chain(first)
		if err != nil {
			return fail("%q: %w", name, err)
		}
		if i == len(path)-1 {
			return view(data, 0, uint64(le.Uint32(e[28:])), "the end of its BOOTX64.EFI")
		}
		dir = data
	}
	return nil, nil
}

// lookup is the entry of a directory with the 8.3 name given, a directory's
// or a file's; nil when it has none. A long name's entries have the volume
// label's attribute, so they are passed over.
func lookup(dir []byte, name string, wantDir bool) []byte {
	for ; len(dir) >= 32 && dir[0] != 0; dir = dir[32:] {
		const volume, directory = 0x08, 0x10
		if dir[11]&volume == 0 && dir[11]&directory != 0 == wantDir && string(dir[:11]) == name {
			return dir[:32]
		}
	}
	return nil
}

// checkEFI is an error unless b is a PE32+ EFI application for x86-64
// (Microsoft's PE format; UEFI 2.10, 2.1.1).
func checkEFI(b []byte) error {
	const what = `its \EFI\BOOT\BOOTX64.EFI`
	if len(b) < 0x40 || string(b[:2]) != "MZ" {
		return errors.New(what + " is not a PE image")
	}
	// The signature, the COFF header, and the optional header as far as its
	// subsystem.
	h, err := view(b, uint64(le.Uint32(b[0x3c:])), 4+20+70, "the PE header")
	if err != nil || string(h[:4]) != "PE\x00\x00" {
		return errors.New(what + " is not a PE image")
	}
	if m := le.Uint16(h[4:]); m != 0x8664 {
		return fmt.Errorf("%s is for the machine %#x, not x86-64", what, m)
	}
	if m := le.Uint16(h[24:]); m != 0x20b {
		return fmt.Errorf("%s has the optional header %#x, not PE32+'s", what, m)
	}
	if s := le.Uint16(h[24+68:]); s != 10 {
		return fmt.Errorf("%s has the subsystem %d, not an EFI application's", what, s)
	}
	return nil
}
