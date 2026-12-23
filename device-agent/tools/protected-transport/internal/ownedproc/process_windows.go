//go:build windows

package ownedproc

import (
	"errors"
	"golang.org/x/sys/windows"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"time"
	"unsafe"
)

// Exact inherited connected private stdio pipes: no public named endpoint or ambient handle
// inheritance. The unnamed Job is never inheritable and never permits breakaway.
// User code cannot run until Job assignment and creation identity are verified.
type Group struct {
	mu     sync.Mutex
	cmd    *exec.Cmd
	job    windows.Handle
	forced bool
	closed bool
}
type accounting struct {
	User, Kernel, PeriodUser, PeriodKernel int64
	Faults, Total, Active, Terminated      uint32
}

func Start(cmd *exec.Cmd) (_ *Group, err error) {
	if cmd == nil || cmd.Process != nil || (len(cmd.Args) != 1 && !(len(cmd.Args) == 2 && cmd.Args[1] == "--provision")) || cmd.Dir != "" || cmd.Env != nil || cmd.Cancel != nil {
		return nil, errors.New("restricted Windows launch requires exact image and private pipes")
	}
	files := []*os.File{}
	for _, v := range []any{cmd.Stdin, cmd.Stdout, cmd.Stderr} {
		f, ok := v.(*os.File)
		if !ok {
			return nil, errors.New("private stdio pipe handles required")
		}
		files = append(files, f)
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	success := false
	defer func() {
		if !success {
			windows.CloseHandle(job)
		}
	}()
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return nil, err
	}
	attrs, err := windows.NewProcThreadAttributeList(2)
	if err != nil {
		return nil, err
	}
	defer attrs.Delete()
	// Duplicate only these three handles. Originals remain non-inheritable.
	handles := make([]windows.Handle, 3)
	defer func() {
		for _, h := range handles {
			if h != 0 {
				windows.CloseHandle(h)
			}
		}
	}()
	self := windows.CurrentProcess()
	for i, f := range files {
		if err = windows.DuplicateHandle(self, windows.Handle(f.Fd()), self, &handles[i], 0, true, windows.DUPLICATE_SAME_ACCESS); err != nil {
			return nil, err
		}
	}
	if err = attrs.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&handles[0]), uintptr(len(handles))*unsafe.Sizeof(handles[0])); err != nil {
		return nil, err
	}
	jobs := []windows.Handle{job}
	defer func() { runtime.KeepAlive(jobs); runtime.KeepAlive(handles) }()
	if err = attrs.Update(0x0002000D, unsafe.Pointer(&jobs[0]), unsafe.Sizeof(jobs[0])); err != nil {
		return nil, err
	}

	si := windows.StartupInfoEx{}
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Flags = windows.STARTF_USESTDHANDLES
	si.StdInput = handles[0]
	si.StdOutput = handles[1]
	si.StdErr = handles[2]
	si.ProcThreadAttributeList = attrs.List()
	app, err := windows.UTF16PtrFromString(cmd.Path)
	if err != nil {
		return nil, err
	}
	line, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(cmd.Args))
	if err != nil {
		return nil, err
	}
	pi := windows.ProcessInformation{}
	if err = windows.CreateProcess(app, line, nil, nil, true, windows.CREATE_SUSPENDED|windows.CREATE_UNICODE_ENVIRONMENT|windows.EXTENDED_STARTUPINFO_PRESENT, nil, nil, &si.StartupInfo, &pi); err != nil {
		return nil, err
	}
	defer windows.CloseHandle(pi.Thread)
	defer windows.CloseHandle(pi.Process)
	resumed := false
	defer func() {
		if !resumed {
			windows.TerminateProcess(pi.Process, 127)
			windows.WaitForSingleObject(pi.Process, windows.INFINITE)
		}
	}()
	// Job ownership was atomically installed by PROC_THREAD_ATTRIBUTE_JOB_LIST.
	// Kernel ownership query must succeed before ResumeThread. Nested-job policy
	// incompatibility is an error, never retried with BREAKAWAY_FROM_JOB.
	var inJob uint32
	if r, _, _ := windows.NewLazySystemDLL("kernel32.dll").NewProc("IsProcessInJob").Call(uintptr(pi.Process), uintptr(job), uintptr(unsafe.Pointer(&inJob))); r == 0 || inJob != 1 {
		return nil, errors.New("Job assignment not proven")
	}
	var ct, et, kt, ut windows.Filetime
	if err = windows.GetProcessTimes(pi.Process, &ct, &et, &kt, &ut); err != nil || ct.HighDateTime == 0 {
		return nil, errors.New("process creation identity unknown")
	}
	process, err := os.FindProcess(int(pi.ProcessId))
	if err != nil {
		return nil, err
	}
	check, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pi.ProcessId)
	if err != nil {
		process.Release()
		return nil, err
	}
	defer windows.CloseHandle(check)
	var ct2 windows.Filetime
	if err = windows.GetProcessTimes(check, &ct2, &et, &kt, &ut); err != nil || ct != ct2 {
		process.Release()
		return nil, errors.New("process identity changed")
	}
	// Resume exactly once, only the thread returned by this CreateProcess.
	if n, e := windows.ResumeThread(pi.Thread); e != nil || n != 1 {
		process.Release()
		return nil, errors.New("suspended thread state unknown")
	}
	cmd.Process = process
	resumed = true
	success = true
	runtime.KeepAlive(handles)
	return &Group{cmd: cmd, job: job}, nil
}
func (g *Group) Kill() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil
	}
	g.forced = true
	return windows.TerminateJobObject(g.job, 127)
}
func (g *Group) Wait() error {
	// Wait on the original OS process handle, not PID polling/CloseHandle.
	state, e := g.cmd.Process.Wait()
	g.cmd.ProcessState = state
	// The C++ supervisor separately Waits each known original child. Active=0 only
	// audits containment after root Wait; it never promotes an unknown descendant
	// into an actual-join receipt.
	deadline := time.Now().Add(5 * time.Second)
	for {
		var a accounting
		q := windows.QueryInformationJobObject(g.job, windows.JobObjectBasicAccountingInformation, uintptr(unsafe.Pointer(&a)), uint32(unsafe.Sizeof(a)), nil)
		if q != nil {
			e = errors.New("Job accounting UNKNOWN")
			break
		}
		if a.Active == 0 {
			break
		}
		if time.Now().After(deadline) {
			g.Kill()
			e = errors.New("Job descendants UNKNOWN/HOLD")
			break
		}
		time.Sleep(time.Millisecond * 5)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed = true
	windows.CloseHandle(g.job)
	if g.forced || e != nil || state == nil || !state.Success() {
		return errors.New("owned Windows result UNKNOWN/HOLD")
	}
	return nil
}

func StartApp(cmd *exec.Cmd) (*Group, error) { return Start(cmd) }
