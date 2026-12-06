// Copyright (c) 2024 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//go:build !linux

package dialers

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/celzero/firestack/intra/core"
	"github.com/celzero/firestack/intra/protect"
)

const desync_cache_ttl = 30 * time.Second

// ttlcache stores the TTL for a given IP address for a limited time.
var ttlcache = core.NewSieve[netip.Addr, int](context.TODO(), "d.ttl", desync_cache_ttl)

func dialWithSplitAndDesync(d protect.RDialer, laddr, raddr net.Addr) (protect.Conn, error) {
	return nil, errors.New("dialers: split and desync unsupported on this platform")
}
