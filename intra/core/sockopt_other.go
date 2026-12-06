// Copyright (c) 2024 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//go:build !linux

package core

func SetTimeoutSockOpt(c MinConn, timeoutms int) bool {
	return false
}

func DisableKeepAlive(c MinConn) (done bool) {
	return false
}

// SetKeepAliveConfigSockOpt sets for a TCP connection, SO_KEEPALIVE,
// TCP_KEEPIDLE, TCP_KEEPINTVL, TCP_KEEPCNT, TCP_USER_TIMEOUT.
// args is optional, and should be in the order of idle, interval, count.
func SetKeepAliveConfigSockOpt(c MinConn, args ...int) (ok bool) {
	return false
}

func ChangeBufferSizesSockOpt(who string, c MinConn, rsz, wsz int) (sock, n int, err error) {
	return -3, -1, errNotSyscallConn
}
