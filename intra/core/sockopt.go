// Copyright (c) 2024 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package core

import (
	"net"
)

// github.com/tailscale/tailscale/blob/65fe0ba7b5/cmd/derper/derper.go#L75-L78
// blog.cloudflare.com/when-tcp-sockets-refuse-to-die/
// shorter count / interval for faster drops
const (
	defaultIdle     = 600 // in seconds
	defaultCount    = 4   // unacknowledged probes
	defaultInterval = 5   // in seconds
	// usrTimeoutMillis = 1000*defaultIdle + (defaultInterval * defaultCount)
)

var (
	kacfg = net.KeepAliveConfig{
		Enable:   true,
		Idle:     defaultIdle,
		Count:    defaultCount,
		Interval: defaultInterval,
	}
)

func SetKeepAliveConfig(c MinConn) bool {
	if tc, ok := c.(*net.TCPConn); ok {
		return tc.SetKeepAliveConfig(kacfg) == nil
	}
	return false
}

var (
	MinMtu6 = 1280
	MinMtu4 = 576
)

func ChangeBufferSizes(c MinConn, rsz, wsz int) (n int, err error) {
	// min socket buffer size is at least 4kib
	if rsz < MinMtu6*4 || wsz < MinMtu6*4 {
		return -1, errBufferSmall
	}
	switch x := c.(type) {
	case *net.TCPConn:
		rerr := x.SetReadBuffer(rsz)
		werr := x.SetWriteBuffer(wsz)
		return rsz, JoinErr(rerr, werr)
	case *net.UDPConn:
		rerr := x.SetReadBuffer(rsz)
		werr := x.SetWriteBuffer(wsz)
		return rsz, JoinErr(rerr, werr)
	}
	return -2, errNotTcpNotUdp
}
