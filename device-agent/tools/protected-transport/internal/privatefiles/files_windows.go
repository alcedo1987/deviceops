//go:build windows

package privatefiles

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"strings"
	"unsafe"
)

func currentSID() (*windows.SID, error) {
	token, e := windows.OpenCurrentProcessToken()
	if e != nil {
		return nil, e
	}
	defer token.Close()
	u, e := token.GetTokenUser()
	if e != nil {
		return nil, e
	}
	return u.User.Sid.Copy()
}
func canonical(path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("absolute Windows path")
	}
	real, e := filepath.EvalSymlinks(path)
	if e != nil || !strings.EqualFold(real, filepath.Clean(path)) {
		return errors.New("reparse/canonical path")
	}
	p, e := windows.UTF16PtrFromString(path)
	if e != nil {
		return e
	}
	attrs, e := windows.GetFileAttributes(p)
	if e != nil || attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("reparse file")
	}
	return nil
}
func access(path string, private bool) error {
	if e := canonical(path); e != nil {
		return e
	}
	sid, e := currentSID()
	if e != nil {
		return e
	}
	sd, e := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if e != nil {
		return e
	}
	owner, _, e := sd.Owner()
	if e != nil || !owner.Equals(sid) {
		return errors.New("private owner SID")
	}
	acl, _, e := sd.DACL()
	if e != nil || acl == nil {
		return errors.New("null DACL rejected")
	}
	ctl, _, e := sd.Control()
	if e != nil {
		return e
	}
	fi, statErr := os.Stat(path)
	if statErr != nil {
		return statErr
	}
	// Files inherit only from the independently checked protected parent.
	// A file need not repeat SE_DACL_PROTECTED when every inherited ACE is owner-only.
	if private && fi.IsDir() && ctl&windows.SE_DACL_PROTECTED == 0 {
		return errors.New("unprotected private DACL")
	}
	// Reject unknown ACEs and non-owner write/delete/ACL authority, fail closed.
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if e = windows.GetAce(acl, i, &ace); e != nil {
			return e
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return errors.New("unsupported ACL ACE")
		}
		who := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !who.Equals(sid) {
			if private || ace.Mask&(windows.FILE_WRITE_DATA|windows.FILE_APPEND_DATA|windows.FILE_WRITE_EA|windows.FILE_WRITE_ATTRIBUTES|windows.DELETE|windows.WRITE_DAC|windows.WRITE_OWNER|windows.GENERIC_WRITE|windows.GENERIC_ALL) != 0 {
				return errors.New("foreign Windows write authority")
			}
		}
	}
	return nil
}
func Prepare(path string) error {
	dir := filepath.Dir(path)
	if e := canonical(dir); e != nil {
		return e
	}
	items, e := os.ReadDir(dir)
	if e != nil {
		return e
	}
	if len(items) != 0 {
		return access(dir, true)
	}
	// Explicit trusted development provision only, empty owned directory. Never
	// rewrite a populated store's ACL or clear another actor's claims.
	sid, e := currentSID()
	if e != nil {
		return e
	}
	original, e := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if e != nil {
		return e
	}
	owner, _, e := original.Owner()
	if e != nil || !owner.Equals(sid) {
		return errors.New("foreign empty directory owner")
	}
	sd, e := windows.SecurityDescriptorFromString("O:" + sid.String() + "D:P(A;OICI;FA;;;" + sid.String() + ")")
	if e != nil {
		return e
	}
	acl, _, e := sd.DACL()
	if e != nil {
		return e
	}
	if e = windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); e != nil {
		return e
	}
	return access(dir, true)
}
func Check(path string) error {
	if e := access(filepath.Dir(path), true); e != nil {
		return e
	}
	return access(path, true)
}
func Image(path, digest string) error {
	if e := access(path, false); e != nil {
		return e
	}
	b, e := os.ReadFile(path)
	h := sha256.Sum256(b)
	if e != nil || hex.EncodeToString(h[:]) != digest {
		return errors.New("image digest")
	}
	return nil
}

// SQLite FULL is the native durable receipt authority on Windows. No unsupported
// directory FlushFileBuffers success is manufactured by this helper.
func SyncParent(path string) error { return Check(path) }
