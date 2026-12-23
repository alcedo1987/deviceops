//go:build !darwin && !linux && !freebsd && !openbsd && !netbsd && !dragonfly

package cmd

import (
	"errors"
	"net"
)

func openDashboardProxy(socket, origin string) (net.Listener, string, error) {
	if socket != "" || origin != "" {
		return nil, "", errors.New("当前平台不支持 Dashboard TLS 代理 Unix socket")
	}
	return nil, "", nil
}
