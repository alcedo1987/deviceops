//go:build darwin || linux

package releasehttp

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

// Ledger is an isolated local candidate store. A process holds an exclusive lock
// for the lifetime of an open ledger. Updates replace and sync one complete image.
type Ledger struct {
	mu        sync.Mutex
	directory string
	lock      *os.File
	authority Authority
	now       func() int64
	failed    bool
}

func Open(directory string, authority Authority, now func() int64) (*Ledger, error) {
	if authority == nil || now == nil || !filepath.IsAbs(directory) {
		return nil, ErrDenied
	}
	info, err := os.Lstat(directory)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, ErrDenied
	}
	fd, err := syscall.Open(filepath.Join(directory, "release.lock"), syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "release.lock")
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		file.Close()
		return nil, err
	}
	l := &Ledger{directory: directory, lock: file, authority: authority, now: now}
	if _, err := l.read(); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func (l *Ledger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.lock == nil {
		return nil
	}
	err := l.lock.Close()
	l.lock = nil
	return err
}

func (l *Ledger) Snapshot() (State, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.lock == nil || l.failed {
		return State{}, ErrClosed
	}
	return l.read()
}

func (l *Ledger) read() (State, error) {
	fd, err := syscall.Open(filepath.Join(l.directory, "release.json"), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if errors.Is(err, os.ErrNotExist) {
		return State{}, nil
	}
	if err != nil {
		return State{}, err
	}
	f := os.NewFile(uintptr(fd), "release.json")
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 1024*1024+1))
	if err != nil {
		return State{}, err
	}
	var s State
	if len(data) > 1024*1024 || json.Unmarshal(data, &s) != nil || s.Schema != 1 || !s.Plan.valid() ||
		s.PlanDigest != hash(s.PlanBytes) || s.Head.Version == 0 {
		return State{}, ErrClosed
	}
	plan, err := EncodePlan(s.Plan)
	if err != nil || !bytes.Equal(plan, s.PlanBytes) {
		return State{}, ErrClosed
	}
	return s, nil
}

func (l *Ledger) update(change func(*State, int64) (bool, error)) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.lock == nil || l.failed {
		return ErrClosed
	}
	s, err := l.read()
	if err != nil {
		return err
	}
	now := l.now()
	if now <= 0 || now < s.LastMS {
		return ErrHold
	}
	changed, err := change(&s, now)
	if !changed || err != nil {
		return err
	}
	s.LastMS = now
	return l.write(s)
}

func (l *Ledger) write(s State) error {
	data, err := json.Marshal(s)
	if err != nil || len(data) > 1024*1024 {
		return ErrClosed
	}
	dir, err := os.Open(l.directory)
	if err != nil {
		return err
	}
	defer dir.Close()
	f, err := os.CreateTemp(l.directory, ".release-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, writeErr := f.Write(data)
	syncErr := f.Sync()
	closeErr := f.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), filepath.Join(l.directory, "release.json")); err != nil {
		return err
	}
	if err := dir.Sync(); err != nil {
		l.failed = true
		return errors.Join(ErrClosed, err)
	}
	return nil
}
