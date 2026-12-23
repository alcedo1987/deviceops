//go:build darwin || linux

package server

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func openTerminalFileDirectory(path string, allowMissing bool) (*os.File, []os.FileInfo, error) {
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	if !filepath.IsAbs(path) {
		return nil, nil, errTerminalFileStorage
	}
	fd, err := unix.Open("/", flags, 0)
	if err != nil {
		return nil, nil, err
	}
	current := os.NewFile(uintptr(fd), "terminal-file-directory")
	var ancestors []os.FileInfo
	for _, component := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		info, err := current.Stat()
		if err != nil {
			_ = current.Close()
			return nil, nil, err
		}
		ancestors = append(ancestors, info)
		if component == "" {
			return current, ancestors, nil // only the filesystem root
		}
		next, err := unix.Openat(int(current.Fd()), component, flags, 0)
		_ = current.Close()
		if err != nil {
			if allowMissing && errors.Is(err, unix.ENOENT) {
				return nil, ancestors, nil
			}
			return nil, nil, err
		}
		current = os.NewFile(uintptr(next), "terminal-file-directory")
	}
	info, err := current.Stat()
	if err != nil {
		_ = current.Close()
		return nil, nil, err
	}
	return current, append(ancestors, info), nil
}

func isPrivateTerminalFileDirectory(dir *os.File) bool {
	var stat unix.Stat_t
	return unix.Fstat(int(dir.Fd()), &stat) == nil && stat.Mode&(unix.S_IFMT|07777) == unix.S_IFDIR|0700 && stat.Uid == uint32(os.Geteuid())
}

func createTerminalFilePart(dir *os.File, name string) (*os.File, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "terminal-file-part")
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		_ = removeTerminalFileName(dir, name)
		return nil, err
	}
	return file, nil
}

func openTerminalFileObject(dir *os.File, name string) (*os.File, error) {
	var initial unix.Stat_t
	if err := unix.Fstatat(int(dir.Fd()), name, &initial, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, err
	}
	if initial.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, errTerminalFileStorage
	}
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "terminal-file-object"), nil
}

func terminalFileObjectIdentity(file *os.File, size int64) (string, error) {
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return "", err
	}
	if stat.Mode&(unix.S_IFMT|07777) != unix.S_IFREG|0400 || stat.Uid != uint32(os.Geteuid()) ||
		stat.Nlink != 1 || stat.Size != size {
		return "", errTerminalFileStorage
	}
	fingerprint := fmt.Sprintf("%d:%d:%d:%d:%d:%d:%d", stat.Dev, stat.Ino, stat.Size,
		stat.Mtim.Sec, stat.Mtim.Nsec, stat.Ctim.Sec, stat.Ctim.Nsec)
	return fmt.Sprintf("%x", sha256.Sum256([]byte(fingerprint))), nil
}

func linkTerminalFileObject(dir *os.File, from, to string) error {
	return unix.Linkat(int(dir.Fd()), from, int(dir.Fd()), to, 0)
}

func removeTerminalFileName(dir *os.File, name string) error {
	return unix.Unlinkat(int(dir.Fd()), name, 0)
}
