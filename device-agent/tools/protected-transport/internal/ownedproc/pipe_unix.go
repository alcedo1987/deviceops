//go:build darwin || linux

package ownedproc

import "os"

func PrivatePipe(parentWrites bool) (*os.File, *os.File, error) { return os.Pipe() }
