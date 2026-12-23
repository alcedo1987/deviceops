//go:build android && cgo

package main

/*
#include <stdint.h>
#include <stdlib.h>
*/
import "C"
import (
	bridge "github.com/QF1987/device-agent/protectedtransport/androidbridge"
	"unsafe"
)

//export shimOpen
func shimOpen() C.uint64_t { return C.uint64_t(bridge.Open()) }

//export shimStatus
func shimStatus(h C.uint64_t) C.int { return C.int(bridge.Status(uint64(h))) }

//export shimSubmit
func shimSubmit(h C.uint64_t, p unsafe.Pointer, n C.int) C.int {
	if n <= 0 || n > 131072 || p == nil {
		return C.int(bridge.BindingRejected)
	}
	return C.int(bridge.Submit(uint64(h), C.GoBytes(p, n)))
}

//export shimClose
func shimClose(h C.uint64_t) C.int { return C.int(bridge.Close(uint64(h))) }
func main()                        {}

//export shimOpenEmbedded
func shimOpenEmbedded(dir, apk, pkg, signer *C.char, version C.uint64_t, uid C.int) C.uint64_t {
	if dir == nil || apk == nil || pkg == nil || signer == nil {
		return 0
	}
	d, a, p, s := C.GoString(dir), C.GoString(apk), C.GoString(pkg), C.GoString(signer)
	if len(d) > 4096 || len(a) > 4096 || len(p) > 256 || len(s) != 64 {
		return 0
	}
	return C.uint64_t(bridge.OpenEmbedded(d, a, p, uint64(version), s, int(uid)))
}
