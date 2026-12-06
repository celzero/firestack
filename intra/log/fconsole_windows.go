//go:build windows

package log

import (
	"os"
	"syscall"
)

func setNonblock(f *os.File) error {
	if f == nil {
		return nil
	}
	return syscall.SetNonblock(syscall.Handle(f.Fd()), true)
}
