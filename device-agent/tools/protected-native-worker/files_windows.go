//go:build rs4dev && windows

package main

import files "github.com/QF1987/device-agent/protectedtransport/internal/privatefiles"

func preparePrivate(p string) error    { return files.Prepare(p) }
func checkPrivate(p string) error      { return files.Check(p) }
func checkImage(p, d string) error     { return files.Image(p, d) }
func syncPrivateParent(p string) error { return files.SyncParent(p) }
