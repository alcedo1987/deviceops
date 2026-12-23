//go:build android && cgo && rs4dev && ad5platform

package main

/*
#include <stdlib.h>
*/
import "C"
import bridge "github.com/QF1987/device-agent/protectedtransport/androidbridge"

//export shimPlatformInfo
func shimPlatformInfo() *C.char { return C.CString(bridge.PlatformTestInfo()) }
