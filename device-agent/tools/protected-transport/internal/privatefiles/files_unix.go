//go:build darwin || linux

package privatefiles

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
)

func Prepare(path string) error {
	p := filepath.Dir(path)
	real, e := filepath.EvalSymlinks(p)
	if e != nil || real != p {
		return errors.New("private canonical directory")
	}
	fi, e := os.Stat(p)
	if e != nil || fi.Mode().Perm()&0077 != 0 {
		return errors.New("private directory mode")
	}
	return nil
}
func Check(path string) error {
	if e := Prepare(path); e != nil {
		return e
	}
	fi, e := os.Lstat(path)
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 {
		return errors.New("private file mode")
	}
	return nil
}
func Image(path, digest string) error {
	real, e := filepath.EvalSymlinks(path)
	if e != nil || real != path {
		return errors.New("image canonical")
	}
	fi, e := os.Lstat(path)
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0022 != 0 {
		return errors.New("image mode")
	}
	b, e := os.ReadFile(path)
	h := sha256.Sum256(b)
	if e != nil || hex.EncodeToString(h[:]) != digest {
		return errors.New("image digest")
	}
	return nil
}
func SyncParent(path string) error {
	d, e := os.Open(filepath.Dir(path))
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
