package server

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"sort"
	"strings"
	"unicode/utf8"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
)

// The same byte layout is used by the native carrier. The ASCII domain ends
// with NUL, followed by records sorted by UTF-8 key bytes. Each record has a
// u32 key length, key, u64 revision, one-byte type and u32 value length.
func terminalConfigProjectionSHA256(values []*v1.ParameterPatch) ([]byte, error) {
	invalid := errors.New("invalid terminal config projection")
	ordered := append([]*v1.ParameterPatch(nil), values...)
	for _, patch := range ordered {
		if patch == nil || patch.Key == "" || uint64(len(patch.Key)) > math.MaxUint32 ||
			!utf8.ValidString(patch.Key) || strings.ContainsRune(patch.Key, 0) ||
			patch.DefinitionRevision == 0 || len(patch.ProtoReflect().GetUnknown()) != 0 {
			return nil, invalid
		}
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Key < ordered[j].Key })
	h := sha256.New()
	h.Write([]byte("deviceops-terminal-config-projection-v1\x00"))
	var header [13]byte
	var scalar [8]byte
	for i, patch := range ordered {
		if i > 0 && ordered[i-1].Key == patch.Key {
			return nil, invalid
		}
		var tag byte
		var value []byte
		switch x := patch.Value.(type) {
		case nil:
			// Missing is an observation. RuntimeApply separately requires a value.
		case *v1.ParameterPatch_Integer:
			if x == nil {
				return nil, invalid
			}
			tag = 1
			binary.BigEndian.PutUint64(scalar[:], uint64(x.Integer))
			value = scalar[:]
		case *v1.ParameterPatch_Number:
			if x == nil || math.IsNaN(x.Number) || math.IsInf(x.Number, 0) {
				return nil, invalid
			}
			tag = 2
			bits := math.Float64bits(x.Number)
			if x.Number == 0 {
				bits = 0
			}
			binary.BigEndian.PutUint64(scalar[:], bits)
			value = scalar[:]
		case *v1.ParameterPatch_Flag:
			if x == nil {
				return nil, invalid
			}
			tag = 3
			scalar[0] = 0
			if x.Flag {
				scalar[0] = 1
			}
			value = scalar[:1]
		case *v1.ParameterPatch_Text:
			if x == nil || uint64(len(x.Text)) > math.MaxUint32 || !utf8.ValidString(x.Text) {
				return nil, invalid
			}
			tag = 4
			value = []byte(x.Text)
		default:
			return nil, invalid
		}
		var keyLength [4]byte
		binary.BigEndian.PutUint32(keyLength[:], uint32(len(patch.Key)))
		binary.BigEndian.PutUint64(header[:8], patch.DefinitionRevision)
		header[8] = tag
		binary.BigEndian.PutUint32(header[9:], uint32(len(value)))
		h.Write(keyLength[:])
		h.Write([]byte(patch.Key))
		h.Write(header[:])
		h.Write(value)
	}
	return h.Sum(nil), nil
}
