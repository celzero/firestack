//go:build windows

package protect

import "syscall"

func bindFd(fd uintptr, sc syscall.Sockaddr) error {
	return syscall.Bind(syscall.Handle(fd), sc)
}
