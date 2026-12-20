package main

// ZIP reading with the checks the retired Python zipfile code applied: entry names
// decoded as UTF-8 (flag 0x800) or CP437 and cut at the first NUL, the local file
// header's signature and name compared with the central directory, overlapping
// entries refused, and encrypted or patched entries refused when opened.

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"sort"
	"strings"
	"unicode/utf8"
)

type pyZipEntry struct {
	file     *zip.File
	name     string // zipfile's ZipInfo.filename
	mode     uint32 // external_attr >> 16
	size     uint64 // file_size
	openFail error  // what zipfile's open() would raise for this entry
}

const (
	flagEncrypted       = 0x1
	flagCompressedPatch = 0x20
	flagStrongEncrypted = 0x40
	flagUTF8            = 0x800
)

var cp437High = []rune("ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u00a0")

func decodeZipName(raw string, flags uint16) (string, error) {
	if flags&flagUTF8 != 0 {
		if !utf8.ValidString(raw) {
			return "", errors.New("zip entry name is not valid UTF-8")
		}
		return raw, nil
	}
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c < 0x80 {
			b.WriteByte(c)
		} else {
			b.WriteRune(cp437High[c-0x80])
		}
	}
	return b.String(), nil
}

// openPyZip opens an archive held in memory and returns its entries in central
// directory order.
func openPyZip(data []byte) ([]pyZipEntry, error) {
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) {
		return nil, err
	}
	directory, err := walkCentralDirectory(data)
	if err != nil {
		return nil, err
	}
	if len(directory) != len(reader.File) {
		return nil, errors.New("zip central directory count mismatch")
	}
	entries := make([]pyZipEntry, len(reader.File))
	for i, f := range reader.File {
		d := directory[i]
		if d.rawName != f.Name || d.flags != f.Flags {
			return nil, errors.New("zip central directory mismatch")
		}
		original, err := decodeZipName(f.Name, f.Flags)
		if err != nil {
			return nil, err
		}
		name := original
		if nul := strings.IndexByte(name, 0); nul >= 0 {
			name = name[:nul]
		}
		entries[i] = pyZipEntry{file: f, name: name, mode: f.ExternalAttrs >> 16, size: f.UncompressedSize64}
		entries[i].openFail = d.openCheck(data, original)
	}
	return entries, nil
}

// open returns the entry's content stream, failing as zipfile's open() would.
func (e pyZipEntry) open() (io.ReadCloser, error) {
	if e.openFail != nil {
		return nil, e.openFail
	}
	rc, err := e.file.Open()
	if err != nil {
		return nil, err
	}
	return &crcReader{ReadCloser: rc, want: e.file.CRC32}, nil
}

// crcReader checks the central directory CRC-32 when the entry ends, as zipfile
// does; archive/zip skips the check when that field is zero.
type crcReader struct {
	io.ReadCloser
	want uint32
	hash uint32
}

func (r *crcReader) Read(b []byte) (int, error) {
	n, err := r.ReadCloser.Read(b)
	r.hash = crc32.Update(r.hash, crc32.IEEETable, b[:n])
	if err == io.EOF && r.hash != r.want {
		return n, zip.ErrChecksum
	}
	return n, err
}

func (e pyZipEntry) isDir() bool { return strings.HasSuffix(e.name, "/") }

type directoryEntry struct {
	rawName        string
	flags          uint16
	compressedSize uint64
	headerOffset   uint64
	endOffset      uint64
}

// openCheck repeats zipfile.ZipFile.open's checks of the local file header.
func (d directoryEntry) openCheck(data []byte, original string) error {
	if d.headerOffset > uint64(len(data)) || uint64(len(data))-d.headerOffset < 30 {
		return errors.New("truncated zip file header")
	}
	h := data[d.headerOffset:]
	if string(h[:4]) != "PK\x03\x04" {
		return errors.New("bad magic number for zip file header")
	}
	nameLength := uint64(binary.LittleEndian.Uint16(h[26:]))
	extraLength := uint64(binary.LittleEndian.Uint16(h[28:]))
	if uint64(len(h)) < 30+nameLength {
		return errors.New("truncated zip file header")
	}
	if d.flags&flagCompressedPatch != 0 {
		return errors.New("compressed patched zip data is not supported")
	}
	if d.flags&flagStrongEncrypted != 0 {
		return errors.New("strong zip encryption is not supported")
	}
	localName, err := decodeZipName(string(h[30:30+nameLength]), binary.LittleEndian.Uint16(h[6:]))
	if err != nil {
		return err
	}
	if localName != original {
		return errors.New("zip file name in directory and header differ")
	}
	if d.flags&flagEncrypted != 0 {
		return errors.New("zip entry is encrypted")
	}
	if d.headerOffset+30+nameLength+extraLength+d.compressedSize > d.endOffset {
		return errors.New("overlapped zip entries")
	}
	return nil
}

// walkCentralDirectory reads every central directory record the way zipfile does,
// including its correction for data prepended to the archive, and gives each entry
// the offset at which the next entry (or the directory) begins.
func walkCentralDirectory(data []byte) ([]directoryEntry, error) {
	const eocdSize = 22
	if len(data) < eocdSize {
		return nil, errors.New("not a zip file")
	}
	eocd := -1
	if string(data[len(data)-eocdSize:len(data)-eocdSize+4]) == "PK\x05\x06" &&
		binary.LittleEndian.Uint16(data[len(data)-2:]) == 0 {
		eocd = len(data) - eocdSize
	} else {
		start := max(len(data)-(1<<16)-eocdSize, 0)
		if i := bytes.LastIndex(data[start:], []byte("PK\x05\x06")); i >= 0 && start+i+eocdSize <= len(data) {
			eocd = start + i
		}
	}
	if eocd < 0 {
		return nil, errors.New("not a zip file")
	}
	e := data[eocd:]
	size := uint64(binary.LittleEndian.Uint32(e[12:]))
	offset := uint64(binary.LittleEndian.Uint32(e[16:]))
	location := uint64(eocd)
	if eocd >= 20 && string(data[eocd-20:eocd-16]) == "PK\x06\x07" {
		// zipfile reads the zip64 record immediately before the locator.
		if eocd < 20+56 {
			return nil, errors.New("corrupt zip64 end of central directory")
		}
		z := data[eocd-20-56:]
		if string(z[:4]) != "PK\x06\x06" {
			return nil, errors.New("corrupt zip64 end of central directory")
		}
		size = binary.LittleEndian.Uint64(z[40:])
		offset = binary.LittleEndian.Uint64(z[48:])
		location = uint64(eocd - 20 - 56)
	}
	if location < size+offset {
		return nil, errors.New("bad zip central directory offset")
	}
	concat := location - size - offset
	start := offset + concat
	if start+size > uint64(len(data)) {
		return nil, errors.New("truncated zip central directory")
	}
	cd := data[start : start+size]
	var entries []directoryEntry
	for len(cd) > 0 {
		if len(cd) < 46 || string(cd[:4]) != "PK\x01\x02" {
			return nil, errors.New("bad magic number for zip central directory")
		}
		n := int(binary.LittleEndian.Uint16(cd[28:]))
		m := int(binary.LittleEndian.Uint16(cd[30:]))
		k := int(binary.LittleEndian.Uint16(cd[32:]))
		if len(cd) < 46+n+m+k {
			return nil, errors.New("truncated zip central directory")
		}
		d := directoryEntry{
			rawName:        string(cd[46 : 46+n]),
			flags:          binary.LittleEndian.Uint16(cd[8:]),
			compressedSize: uint64(binary.LittleEndian.Uint32(cd[20:])),
			headerOffset:   uint64(binary.LittleEndian.Uint32(cd[42:])),
		}
		uncompressed := uint64(binary.LittleEndian.Uint32(cd[24:]))
		if err := applyZip64(cd[46+n:46+n+m], uncompressed, &d); err != nil {
			return nil, err
		}
		d.headerOffset += concat
		entries = append(entries, d)
		cd = cd[46+n+m+k:]
	}
	// zipfile: each entry ends where the next higher header (or the directory) starts;
	// among equal offsets the earlier entry is given the later end.
	order := make([]int, len(entries))
	for i := range order {
		order[i] = i
	}
	sortStableDesc(order, func(i int) uint64 { return entries[i].headerOffset })
	end := start
	for _, i := range order {
		entries[i].endOffset = end
		end = entries[i].headerOffset
	}
	return entries, nil
}

func applyZip64(extra []byte, uncompressed uint64, d *directoryEntry) error {
	for len(extra) >= 4 {
		id := binary.LittleEndian.Uint16(extra)
		length := int(binary.LittleEndian.Uint16(extra[2:]))
		if 4+length > len(extra) {
			return fmt.Errorf("corrupt zip extra field %04x", id)
		}
		if id == 1 {
			body := extra[4 : 4+length]
			take := func() (uint64, error) {
				if len(body) < 8 {
					return 0, errors.New("corrupt zip64 extra field")
				}
				v := binary.LittleEndian.Uint64(body)
				body = body[8:]
				return v, nil
			}
			var err error
			if uncompressed == 0xffffffff {
				if _, err = take(); err != nil {
					return err
				}
			}
			if d.compressedSize == 0xffffffff {
				if d.compressedSize, err = take(); err != nil {
					return err
				}
			}
			if d.headerOffset == 0xffffffff {
				if d.headerOffset, err = take(); err != nil {
					return err
				}
			}
		}
		extra = extra[4+length:]
	}
	return nil
}

func sortStableDesc(order []int, key func(int) uint64) {
	sort.SliceStable(order, func(a, b int) bool { return key(order[a]) > key(order[b]) })
}
