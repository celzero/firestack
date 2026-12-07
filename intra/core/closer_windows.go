// Copyright (c) 2024 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//go:build windows

package core

import "syscall"

// CloseFD closes handle fd on Windows.
func CloseFD(fd int) {
	_ = syscall.Close(syscall.Handle(fd))
}
