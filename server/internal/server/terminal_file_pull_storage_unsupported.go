//go:build !darwin && !linux

package server

import "os"

// The supported server hosts provide descriptor-relative filesystem calls.
// Keep this feature unavailable where those guarantees are not implemented.
func openTerminalFileDirectory(string, bool) (*os.File, []os.FileInfo, error) {
	return nil, nil, errTerminalFileStorage
}
func isPrivateTerminalFileDirectory(*os.File) bool               { return false }
func createTerminalFilePart(*os.File, string) (*os.File, error)  { return nil, errTerminalFileStorage }
func openTerminalFileObject(*os.File, string) (*os.File, error)  { return nil, errTerminalFileStorage }
func terminalFileObjectIdentity(*os.File, int64) (string, error) { return "", errTerminalFileStorage }
func linkTerminalFileObject(*os.File, string, string) error      { return errTerminalFileStorage }
func removeTerminalFileName(*os.File, string) error              { return errTerminalFileStorage }
