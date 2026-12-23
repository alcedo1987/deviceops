//go:build darwin || linux || freebsd || openbsd || netbsd || dragonfly

package cmd

import (
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
)

func openDashboardProxy(socket, origin string) (net.Listener, string, error) {
	if socket == "" && origin == "" {
		return nil, "", nil
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.Path != "" || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || origin != "https://"+u.Host {
		return nil, "", errors.New("dashboard-proxy-origin 必须是 HTTPS origin")
	}
	if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket {
		return nil, "", errors.New("dashboard-proxy-socket 必须是绝对路径")
	}
	dir := filepath.Dir(socket)
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil || resolved != dir {
		return nil, "", errors.New("Dashboard 代理目录必须存在且不经过符号链接")
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 ||
		info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, "", errors.New("Dashboard 代理目录必须由服务用户拥有，权限为 0700")
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		return nil, "", err
	}
	if err := os.Chmod(socket, 0600); err != nil {
		listener.Close()
		return nil, "", err
	}
	return listener, u.Host, nil
}
