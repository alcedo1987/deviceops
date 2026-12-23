#pragma once
#include <cerrno>
#include <stdexcept>
#include <string>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <fcntl.h>
#include <io.h>
#include <process.h>
#include <windows.h>
#include <tlhelp32.h>
#else
#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
extern char **environ;
#endif
namespace protected_platform {
inline void require(bool ok, const char *what) {
  if (!ok)
    throw std::runtime_error(what);
}
inline int current_pid() {
#ifdef _WIN32
  return _getpid();
#else
  return getpid();
#endif
}
inline int parent_pid() {
#ifdef _WIN32
  HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  require(snap != INVALID_HANDLE_VALUE, "parent snapshot");
  PROCESSENTRY32 pe{};
  pe.dwSize = sizeof(pe);
  int p = 0;
  if (Process32First(snap, &pe))
    do {
      if (pe.th32ProcessID == GetCurrentProcessId()) {
        p = pe.th32ParentProcessID;
        break;
      }
    } while (Process32Next(snap, &pe));
  CloseHandle(snap);
  require(p > 0, "parent UNKNOWN");
  return p;
#else
  return getppid();
#endif
}
inline int read_bytes(int fd, char *b, unsigned n) {
#ifdef _WIN32
  return _read(fd, b, n);
#else
  return read(fd, b, n);
#endif
}
inline int write_bytes(int fd, const char *b, unsigned n) {
#ifdef _WIN32
  return _write(fd, b, n);
#else
  return write(fd, b, n);
#endif
}
inline void close_fd(int fd) {
  if (fd >= 0) {
#ifdef _WIN32
    _close(fd);
#else
    close(fd);
#endif
  }
}
inline void binary_stdio() {
#ifdef _WIN32
  require(_setmode(0, _O_BINARY) != -1 && _setmode(1, _O_BINARY) != -1,
          "binary IPC");
#endif
}
// Private one-use object: no copy, no PID-based reopen or kill. Windows root is
// suspended until assigned to a non-breakaway unnamed Job with kill-on-close.
struct Child {
  int input = -1, output = -1;
  bool waited = false, started = false;
#ifdef _WIN32
  HANDLE process = nullptr, job = nullptr, image = nullptr;
  DWORD pid = 0;
#else
  pid_t pid = -1;
#endif
  Child() = default;
  Child(const Child &) = delete;
  Child &operator=(const Child &) = delete;
  void start(const std::string &path) {
    require(!started, "child replay");
    started = true;
#ifdef _WIN32
    // UTF-8 only, no ANSI code-page fallback and no shell/arguments.
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path.c_str(), -1,
                                nullptr, 0);
    require(n > 0, "path encoding");
    std::wstring wp(n, L'\0');
    require(MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path.c_str(), -1,
                                wp.data(), n) > 0,
            "path encoding");
    image = CreateFileW(wp.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                        OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    require(image != INVALID_HANDLE_VALUE, "image hold");
    BY_HANDLE_FILE_INFORMATION fi{};
    require(GetFileInformationByHandle(image, &fi) &&
                !(fi.dwFileAttributes &
                  (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)),
            "image kind");
    job = CreateJobObjectW(nullptr, nullptr);
    require(job != nullptr, "Job create");
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    require(SetInformationJobObject(job, JobObjectExtendedLimitInformation,
                                    &limits, sizeof limits),
            "Job limits");
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE ir = nullptr, iw = nullptr, orr = nullptr, ow = nullptr;
    auto closeH = [](HANDLE h) {
      if (h)
        CloseHandle(h);
    };
    if (!CreatePipe(&ir, &iw, &sa, 0) || !CreatePipe(&orr, &ow, &sa, 0)) {
      closeH(ir);
      closeH(iw);
      closeH(orr);
      closeH(ow);
      throw std::runtime_error("pipe create");
    }
    SetHandleInformation(iw, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(orr, HANDLE_FLAG_INHERIT, 0);
    SIZE_T size = 0;
    InitializeProcThreadAttributeList(nullptr, 2, 0, &size);
    std::string storage(size, '\0');
    auto attrs = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
    bool initialized = InitializeProcThreadAttributeList(attrs, 2, 0, &size);
    HANDLE inheritable[2] = {ir, ow};
    bool updated =
        initialized && UpdateProcThreadAttribute(
                           attrs, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                           inheritable, sizeof inheritable, nullptr, nullptr);
    updated = updated && UpdateProcThreadAttribute(
                             attrs, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST, &job,
                             sizeof job, nullptr, nullptr);
    STARTUPINFOEXW si{};
    si.StartupInfo.cb = sizeof si;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = ir;
    si.StartupInfo.hStdOutput = si.StartupInfo.hStdError = ow;
    si.lpAttributeList = attrs;
    PROCESS_INFORMATION pi{};
    std::wstring command = L"\"" + std::wstring(wp.c_str()) + L"\"";
    BOOL created =
        updated &&
        CreateProcessW(wp.c_str(), command.data(), nullptr, nullptr, TRUE,
                       CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT |
                           CREATE_UNICODE_ENVIRONMENT,
                       nullptr, nullptr, &si.StartupInfo, &pi);
    if (initialized) {
      DeleteProcThreadAttributeList(attrs);
    }
    closeH(ir);
    closeH(ow);
    if (!created) {
      closeH(iw);
      closeH(orr);
      throw std::runtime_error("suspended create");
    }
    process = pi.hProcess;
    pid = pi.dwProcessId;
    BOOL inJob = FALSE;
    bool assigned = IsProcessInJob(process, job, &inJob) && inJob;
    // Convert pipes before resume; all failure paths terminate and actually
    // Wait.
    if (assigned) {
      input = _open_osfhandle(reinterpret_cast<intptr_t>(iw),
                              _O_WRONLY | _O_BINARY);
      output = _open_osfhandle(reinterpret_cast<intptr_t>(orr),
                               _O_RDONLY | _O_BINARY);
    }
    if (!assigned || input < 0 || output < 0 || ResumeThread(pi.hThread) != 1) {
      TerminateProcess(process, 127);
      WaitForSingleObject(process, INFINITE);
      CloseHandle(pi.hThread);
      if (input < 0)
        closeH(iw);
      if (output < 0)
        closeH(orr);
      throw std::runtime_error("Job/resume UNKNOWN");
    }
    CloseHandle(pi.hThread);
#else
    int out[2], in[2];
    require(pipe(out) == 0, "output pipe");
    if (pipe(in)) {
      close_fd(out[0]);
      close_fd(out[1]);
      throw std::runtime_error("input pipe");
    }
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, in[0], 0);
    posix_spawn_file_actions_adddup2(&fa, out[1], 1);
    posix_spawn_file_actions_adddup2(&fa, out[1], 2);
    for (int f : {out[0], out[1], in[0], in[1]})
      posix_spawn_file_actions_addclose(&fa, f);
    char *args[] = {const_cast<char *>(path.c_str()), nullptr};
    int e = posix_spawn(&pid, path.c_str(), &fa, nullptr, args, environ);
    posix_spawn_file_actions_destroy(&fa);
    close_fd(out[1]);
    close_fd(in[0]);
    if (e) {
      close_fd(out[0]);
      close_fd(in[1]);
      throw std::runtime_error("spawn UNKNOWN");
    }
    input = in[1];
    output = out[0];
#endif
  }
  bool wait() {
    if (waited)
      return false;
#ifdef _WIN32
    require(process != nullptr, "wait identity");
    bool ok = WaitForSingleObject(process, INFINITE) == WAIT_OBJECT_0;
    DWORD status = 127;
    ok = ok && GetExitCodeProcess(process, &status);
    waited = ok;
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION counts{};
    ok = ok &&
         QueryInformationJobObject(job, JobObjectBasicAccountingInformation,
                                   &counts, sizeof counts, nullptr);
    if (!ok || counts.ActiveProcesses != 0) {
      TerminateJobObject(job,
                         127); // stop owned unknown tree before reader joins
      ok = false;              // cleanup is never promoted to actual join
    }
    // Unexpected descendants make result UNKNOWN, never a formal join proof.
    return ok && status == 0;
#else
    int s = 0;
    pid_t w;
    do {
      w = waitpid(pid, &s, 0);
    } while (w < 0 && errno == EINTR);
    waited = w == pid;
    return waited && WIFEXITED(s) && WEXITSTATUS(s) == 0;
#endif
  }
  void close_input() {
    close_fd(input);
    input = -1;
  }
  ~Child() {
    close_input();
    close_fd(output);
#ifdef _WIN32
    if (process && !waited) {
      TerminateJobObject(job, 127);
      WaitForSingleObject(process, INFINITE);
    }
    if (process)
      CloseHandle(process);
    if (job)
      CloseHandle(job);
    if (image && image != INVALID_HANDLE_VALUE)
      CloseHandle(image);
#else
    if (started && pid > 0 && !waited) {
      int s;
      while (waitpid(pid, &s, 0) < 0 && errno == EINTR) {
      }
    }
#endif
  }
};
} // namespace protected_platform
