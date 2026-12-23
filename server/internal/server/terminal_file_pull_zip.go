package server

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"sort"
	"strings"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

var errTerminalFileZIP = errors.New("invalid terminal file ZIP")

const (
	terminalZIPEndSize     = 22
	terminalZIPCentralSize = 46
	terminalZIPLocalSize   = 30
	terminalZIPExtraLimit  = 32
	terminalZIPFlags       = 0x080e // UTF-8, descriptor, and deflate levels.
)

type terminalZIPSpan struct{ start, end int64 }

// verifyTerminalFileZIP checks the stored package and its frozen manifest.
// It never creates an unzip reader or decompresses data.
func verifyTerminalFileZIP(reader io.ReaderAt, size int64, manifest []store.TerminalFileEntry, maxBytes int64) error {
	if size < terminalZIPEndSize || size > maxBytes || len(manifest) == 0 || len(manifest) > terminalFileMaxSelected {
		return errTerminalFileZIP
	}
	le := binary.LittleEndian
	end := make([]byte, terminalZIPEndSize)
	if !terminalZIPRead(reader, end, size-terminalZIPEndSize) ||
		le.Uint32(end) != 0x06054b50 || le.Uint32(end[4:]) != 0 ||
		int(le.Uint16(end[8:])) != len(manifest) || int(le.Uint16(end[10:])) != len(manifest) || le.Uint16(end[20:]) != 0 {
		return errTerminalFileZIP
	}
	directorySize, directoryOffset := int64(le.Uint32(end[12:])), int64(le.Uint32(end[16:]))
	if directorySize < int64(terminalZIPCentralSize*len(manifest)) ||
		directorySize > int64((terminalZIPCentralSize+255+terminalZIPExtraLimit)*len(manifest)) ||
		directoryOffset+directorySize != size-terminalZIPEndSize {
		return errTerminalFileZIP
	}
	directory := make([]byte, int(directorySize))
	if !terminalZIPRead(reader, directory, directoryOffset) {
		return errTerminalFileZIP
	}
	archive, err := zip.NewReader(reader, size)
	if err != nil || len(archive.File) != len(manifest) {
		return errTerminalFileZIP
	}

	expected := make(map[string]int64, len(manifest))
	var bytesBeforePacking int64
	for _, entry := range manifest {
		name := strings.ToLower(entry.Name)
		if _, exists := expected[name]; exists || !validTerminalFileEntryName(entry.Name) ||
			entry.SizeBytes < 0 || entry.SizeBytes > maxBytes-bytesBeforePacking {
			return errTerminalFileZIP
		}
		expected[name] = entry.SizeBytes
		bytesBeforePacking += entry.SizeBytes
	}
	spans := make([]terminalZIPSpan, 0, len(manifest))
	for _, item := range archive.File {
		span, tail, ok := terminalZIPValidateMember(reader, directory, directoryOffset, item, expected)
		if !ok {
			return errTerminalFileZIP
		}
		directory = tail
		delete(expected, strings.ToLower(item.Name))
		spans = append(spans, span)
	}
	if len(directory) != 0 || len(expected) != 0 {
		return errTerminalFileZIP
	}
	// The controlled ZIP has only its declared records. Reject local data
	// overlap, bitstream aliases, a self-extracting preamble, or hidden tail.
	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	var cursor int64
	for _, span := range spans {
		if span.start != cursor {
			return errTerminalFileZIP
		}
		cursor = span.end
	}
	if cursor != directoryOffset {
		return errTerminalFileZIP
	}
	// File names on the wire came from the listing; a case shadow doesn't
	// get to replace that immutable display name.
	originalNames := make(map[string]bool, len(manifest))
	for _, entry := range manifest {
		originalNames[entry.Name] = true
	}
	for _, item := range archive.File {
		if !originalNames[item.Name] {
			return errTerminalFileZIP
		}
	}
	return nil
}

func terminalZIPValidateMember(reader io.ReaderAt, central []byte, limit int64, item *zip.File, expected map[string]int64) (terminalZIPSpan, []byte, bool) {
	var zero terminalZIPSpan
	le := binary.LittleEndian
	size, present := expected[strings.ToLower(item.Name)]
	if !present || item.UncompressedSize64 != uint64(size) || !item.Mode().IsRegular() || !validTerminalFileEntryName(item.Name) ||
		item.Method != zip.Store && item.Method != zip.Deflate || item.Flags & ^uint16(terminalZIPFlags) != 0 ||
		item.Method == zip.Store && (item.Flags&6 != 0 || item.CompressedSize64 != item.UncompressedSize64) ||
		len(central) < terminalZIPCentralSize || le.Uint32(central) != 0x02014b50 || le.Uint16(central[32:]) != 0 ||
		le.Uint16(central[34:]) != 0 {
		return zero, nil, false
	}
	nameLen, extraLen := int(le.Uint16(central[28:])), int(le.Uint16(central[30:]))
	recordLen := terminalZIPCentralSize + nameLen + extraLen
	if nameLen == 0 || nameLen > 255 || extraLen > terminalZIPExtraLimit || recordLen > len(central) {
		return zero, nil, false
	}
	name := central[terminalZIPCentralSize : terminalZIPCentralSize+nameLen]
	if string(name) != item.Name || !terminalZIPValidExtra(central[terminalZIPCentralSize+nameLen:recordLen]) {
		return zero, nil, false
	}
	start := int64(le.Uint32(central[42:]))
	local := make([]byte, terminalZIPLocalSize)
	if start+terminalZIPLocalSize > limit || !terminalZIPRead(reader, local, start) ||
		le.Uint32(local) != 0x04034b50 || le.Uint16(local[6:]) != item.Flags ||
		le.Uint16(local[8:]) != item.Method || int(le.Uint16(local[26:])) != nameLen {
		return zero, nil, false
	}
	extraLen = int(le.Uint16(local[28:]))
	if extraLen > terminalZIPExtraLimit || start+terminalZIPLocalSize+int64(nameLen+extraLen) > limit {
		return zero, nil, false
	}
	named := make([]byte, nameLen+extraLen)
	if !terminalZIPRead(reader, named, start+terminalZIPLocalSize) ||
		!bytes.Equal(named[:nameLen], name) || !terminalZIPValidExtra(named[nameLen:]) ||
		item.CompressedSize64 > uint64(limit) {
		return zero, nil, false
	}
	dataOffset := start + terminalZIPLocalSize + int64(len(named))
	end := dataOffset + int64(item.CompressedSize64)
	if end > limit {
		return zero, nil, false
	}
	if item.Flags&8 != 0 {
		descriptor := make([]byte, 12)
		if end+int64(len(descriptor)) > limit || !terminalZIPRead(reader, descriptor, end) {
			return zero, nil, false
		}
		if le.Uint32(descriptor) == 0x08074b50 {
			end += 4
			if end+int64(len(descriptor)) > limit || !terminalZIPRead(reader, descriptor, end) {
				return zero, nil, false
			}
		}
		if !terminalZIPMatchSizes(descriptor, item) {
			return zero, nil, false
		}
		end += int64(len(descriptor))
	} else if !terminalZIPMatchSizes(local[14:26], item) {
		return zero, nil, false
	}
	return terminalZIPSpan{start, end}, central[recordLen:], true
}

func terminalZIPValidExtra(extra []byte) bool {
	// The device emits no extended attributes. Permit only a bounded
	// timestamp record, which cannot provide an alternate name or type.
	if len(extra) == 0 {
		return true
	}
	return len(extra) >= 5 && binary.LittleEndian.Uint16(extra) == 0x5455 &&
		int(binary.LittleEndian.Uint16(extra[2:]))+4 == len(extra)
}

func terminalZIPMatchSizes(data []byte, item *zip.File) bool {
	le := binary.LittleEndian
	return le.Uint32(data) == item.CRC32 && uint64(le.Uint32(data[4:])) == item.CompressedSize64 &&
		uint64(le.Uint32(data[8:])) == item.UncompressedSize64
}

func terminalZIPRead(reader io.ReaderAt, into []byte, offset int64) bool {
	n, err := reader.ReadAt(into, offset)
	return n == len(into) && (err == nil || errors.Is(err, io.EOF))
}
