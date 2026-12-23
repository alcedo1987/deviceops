package torrent

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
)

const (
	MiB = 1024 * 1024

	PieceLenSmall  = 4 * MiB
	PieceLenMedium = 8 * MiB
	PieceLenLarge  = 16 * MiB
)

type BuildResult struct {
	Bytes    []byte
	InfoHash string
}

func PieceLength(fileSize int64) int64 {
	switch {
	case fileSize < 200*MiB:
		return PieceLenSmall
	case fileSize <= 1024*MiB:
		return PieceLenMedium
	default:
		return PieceLenLarge
	}
}

// BuildSingleFileTorrent 生成 v1 单文件 torrent。webSeedURL 必填(BEP-19 url-list 兜底);
// announceURL 可选(BEP-3 tracker 跨现场 peer 发现,ADR-20260613-01):非空则写入 meta
// "announce" 键,device 经 torrent_info 自动周期 announce;空则不注入(行为同今天纯 web seed)。
func BuildSingleFileTorrent(path string, pieceLen int64, webSeedURL, announceURL, name string) (BuildResult, error) {
	if pieceLen <= 0 {
		return BuildResult{}, fmt.Errorf("piece length must be positive")
	}
	if webSeedURL == "" {
		return BuildResult{}, fmt.Errorf("web seed URL is required")
	}
	if name == "" {
		name = filepath.Base(path)
	}

	f, err := os.Open(path)
	if err != nil {
		return BuildResult{}, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return BuildResult{}, err
	}
	if info.IsDir() {
		return BuildResult{}, fmt.Errorf("torrent source is a directory: %s", path)
	}

	pieces, err := hashPieces(f, pieceLen)
	if err != nil {
		return BuildResult{}, err
	}

	infoDict := dict{
		"length":       info.Size(),
		"name":         name,
		"piece length": pieceLen,
		"pieces":       rawString(pieces),
	}
	infoBytes := encode(infoDict)
	sum := sha1.Sum(infoBytes)
	meta := dict{
		"created by": "terminal-agent-dev",
		"info":       preencoded(infoBytes),
		"url-list":   webSeedURL,
	}
	if announceURL != "" {
		meta["announce"] = announceURL
	}
	return BuildResult{
		Bytes:    encode(meta),
		InfoHash: hex.EncodeToString(sum[:]),
	}, nil
}

func hashPieces(r io.Reader, pieceLen int64) ([]byte, error) {
	buf := make([]byte, pieceLen)
	var pieces []byte
	for {
		n, err := io.ReadFull(r, buf)
		if err == io.EOF {
			break
		}
		if err == io.ErrUnexpectedEOF {
			sum := sha1.Sum(buf[:n])
			pieces = append(pieces, sum[:]...)
			break
		}
		if err != nil {
			return nil, err
		}
		sum := sha1.Sum(buf[:n])
		pieces = append(pieces, sum[:]...)
	}
	return pieces, nil
}

type rawString []byte
type preencoded []byte
type dict map[string]any

func encode(v any) []byte {
	var b bytes.Buffer
	writeValue(&b, v)
	return b.Bytes()
}

func writeValue(b *bytes.Buffer, v any) {
	switch x := v.(type) {
	case string:
		writeBytes(b, []byte(x))
	case rawString:
		writeBytes(b, []byte(x))
	case preencoded:
		b.Write(x)
	case int:
		writeInt(b, int64(x))
	case int64:
		writeInt(b, x)
	case dict:
		b.WriteByte('d')
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			writeBytes(b, []byte(k))
			writeValue(b, x[k])
		}
		b.WriteByte('e')
	case []any:
		b.WriteByte('l')
		for _, item := range x {
			writeValue(b, item)
		}
		b.WriteByte('e')
	default:
		panic(fmt.Sprintf("unsupported bencode type %T", v))
	}
}

func writeBytes(b *bytes.Buffer, data []byte) {
	b.WriteString(strconv.Itoa(len(data)))
	b.WriteByte(':')
	b.Write(data)
}

func writeInt(b *bytes.Buffer, n int64) {
	b.WriteByte('i')
	b.WriteString(strconv.FormatInt(n, 10))
	b.WriteByte('e')
}
