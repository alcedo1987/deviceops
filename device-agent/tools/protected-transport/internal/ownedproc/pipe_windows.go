//go:build windows

package ownedproc

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"golang.org/x/sys/windows"
	"os"
	"runtime"
	"time"
	"unsafe"
)

// PrivatePipe creates one already-connected, owner-only, random named pipe pair.
// It is not an anonymous pipe or a discoverable/reusable Broker service. There
// is no accept loop, name publication, remote client or additional instance.
// Parent endpoint is overlapped/IOCP; child endpoint stays synchronous for stdio.
func PrivatePipe(parentWrites bool) (*os.File, *os.File, error) {
	var entropy [32]byte
	if _, e := rand.Read(entropy[:]); e != nil {
		return nil, nil, e
	}
	return privatePipe(`\\.\pipe\deviceops-owned-`+hex.EncodeToString(entropy[:]), parentWrites)
}

func privatePipe(pipeName string, parentWrites bool) (*os.File, *os.File, error) {
	name, e := windows.UTF16PtrFromString(pipeName)
	if e != nil {
		return nil, nil, e
	}
	token, e := windows.OpenCurrentProcessToken()
	if e != nil {
		return nil, nil, e
	}
	user, e := token.GetTokenUser()
	if e != nil {
		token.Close()
		return nil, nil, e
	}
	sid, e := user.User.Sid.Copy()
	token.Close()
	if e != nil {
		return nil, nil, e
	}
	sd, e := windows.SecurityDescriptorFromString("O:" + sid.String() + "D:P(A;;GA;;;" + sid.String() + ")")
	if e != nil {
		return nil, nil, e
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	mode, access := uint32(windows.PIPE_ACCESS_INBOUND), uint32(windows.GENERIC_WRITE)
	if parentWrites {
		mode = windows.PIPE_ACCESS_OUTBOUND
		access = windows.GENERIC_READ
	}
	parent, e := windows.CreateNamedPipe(name, mode|windows.FILE_FLAG_OVERLAPPED|0x00080000, windows.PIPE_TYPE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 65536, 65536, 0, &sa)
	runtime.KeepAlive(sd)
	if e != nil {
		return nil, nil, e
	}
	success := false
	child := windows.InvalidHandle
	defer func() {
		if !success {
			windows.CloseHandle(parent)
			if child != windows.InvalidHandle {
				windows.CloseHandle(child)
			}
		}
	}()
	child, e = windows.CreateFile(name, access, 0, &sa, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	runtime.KeepAlive(sd)
	if e != nil {
		return nil, nil, e
	}
	event, e := windows.CreateEvent(nil, 1, 0, nil)
	if e != nil {
		return nil, nil, e
	}
	defer windows.CloseHandle(event)
	overlap := windows.Overlapped{HEvent: event}
	e = windows.ConnectNamedPipe(parent, &overlap)
	if e == windows.ERROR_IO_PENDING {
		// Unexpected after our own client is connected: fail closed. The OVERLAPPED
		// storage remains owned until cancellation is actually completed.
		_ = windows.CancelIoEx(parent, &overlap)
		var n uint32
		_ = windows.GetOverlappedResult(parent, &overlap, &n, true)
		return nil, nil, errors.New("private pipe connect completion UNKNOWN")
	}
	if e != nil && e != windows.ERROR_PIPE_CONNECTED {
		return nil, nil, e
	}
	var clientPID, serverPID uint32
	if e = windows.GetNamedPipeClientProcessId(parent, &clientPID); e != nil {
		return nil, nil, e
	}
	if e = windows.GetNamedPipeServerProcessId(child, &serverPID); e != nil {
		return nil, nil, e
	}
	self := windows.GetCurrentProcessId()
	if clientPID != self || serverPID != self {
		return nil, nil, errors.New("private pipe peer creation identity")
	}
	// Transfer handle ownership to os.File. No Fd() call on parent after this:
	// it would disassociate a pollable Windows file from IOCP.
	pf := os.NewFile(uintptr(parent), "owned-overlapped-parent")
	cf := os.NewFile(uintptr(child), "owned-synchronous-child")
	success = true
	if pf == nil || cf == nil {
		if pf != nil {
			pf.Close()
		} else {
			windows.CloseHandle(parent)
		}
		if cf != nil {
			cf.Close()
		} else {
			windows.CloseHandle(child)
		}
		return nil, nil, errors.New("private pipe file handles")
	}
	if parentWrites {
		e = pf.SetWriteDeadline(time.Now().Add(time.Second))
		if e == nil {
			e = pf.SetWriteDeadline(time.Time{})
		}
	} else {
		e = pf.SetReadDeadline(time.Now().Add(time.Second))
		if e == nil {
			e = pf.SetReadDeadline(time.Time{})
		}
	}
	if e != nil {
		pf.Close()
		cf.Close()
		return nil, nil, e
	}
	if parentWrites {
		return cf, pf, nil
	}
	return pf, cf, nil
}
