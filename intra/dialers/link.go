// Copyright (c) 2024 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package dialers

import (
	"sync"

	"github.com/celzero/firestack/intra/core"
	"github.com/celzero/firestack/intra/log"
	"github.com/celzero/firestack/intra/settings"
)

var (
	ipProto   = core.NewForeverFlow(settings.IP46)
	ipProtoMu sync.Mutex
)

func Use4() bool {
	d := true // by default, use4
	switch x := ipProto.Load(); x {
	case settings.IP6:
		return false
	case settings.IP4:
		fallthrough
	case settings.IP46:
		return true
	default:
		log.W("dialers: use4: invalid protos %s; default: %s", x, d)
		return d
	}
}

func Use6() bool {
	d := false // by default, use4 instead
	switch x := ipProto.Load(); x {
	case settings.IP4:
		return false
	case settings.IP6:
		fallthrough
	case settings.IP46:
		return true
	default:
		log.W("dialers: use6: invalid protos %s; default: %s", x, d)
		return d
	}
}

func IPChanges() *core.Flow[string] {
	return ipProto
}

// p must be one of settings.IP4, settings.IP6, or settings.IP46
func IPProtos(ippro string) (diff bool) {
	ipProtoMu.Lock()
	defer ipProtoMu.Unlock()

	doHappyEyeballs := false
	switch ippro {
	case settings.IP4, settings.IP6:
		diff = ipProto.Swap(ippro) != ippro
	case settings.IP46:
		// Enable deferred SYN-ACK (Happy Eyeballs) only in dual-stack mode so
		// failed IPv6 upstream dials return RST during SYN-SENT instead of after
		// local 3-way handshake completion, allowing apps (e.g. Cronet) to fall back to IPv4.
		doHappyEyeballs = true
		diff = ipProto.Swap(ippro) != ippro
	default:
		log.D("dialers: ips: invalid protos %s; use existing: %s", ippro, ipProto.Load())
		return
	}
	ok := settings.HappyEyeballs.Swap(doHappyEyeballs) != doHappyEyeballs
	log.I("dialers: ips: protos set to %s; diff? %t / doHappyEyeballs? %t; didChange? %t", ippro, diff, doHappyEyeballs, ok)
	return
}
