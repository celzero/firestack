// Copyright (c) 2023 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package intra

import (
	"context"
	"net"
	"net/netip"
	"time"

	"golang.org/x/sys/unix"

	"github.com/celzero/firestack/intra/dnsx"
	"github.com/celzero/firestack/intra/log"

	"github.com/celzero/firestack/intra/core"
	"github.com/celzero/firestack/intra/ipn"
	"github.com/celzero/firestack/intra/netstack"
)

type icmpHandler struct {
	*baseHandler
	staller *core.ExpMap[netip.AddrPort, string] // src(addr:port) -> stallSecs
}

var _ netstack.GICMPHandler = (*icmpHandler)(nil)

// pings allowed per source within icmpFloodTrackTTL, after
// which each ping is stalled for up to icmptarpitMaxSecs.
const (
	icmpFloodHits     = 10 // pings allowed per source per window
	icmptarpitMaxSecs = 5  // max stall per ping
	icmpFloodTrackTTL = 10 * time.Second
)

func NewICMPHandler(pctx context.Context, resolver dnsx.Resolver, prox ipn.ProxyProvider, listener Listener) netstack.GICMPHandler {
	h := &icmpHandler{
		baseHandler: newBaseHandler(pctx, "icmp", resolver, prox, listener),
		staller:     core.NewExpiringMapLifetime[netip.AddrPort, string](pctx, "icmp.staller", icmpFloodTrackTTL),
	}

	core.Gx("icmp.ps", h.processSummaries)

	log.I("icmp: new handler created")
	return h
}

func (h *icmpHandler) maybeStall(src netip.AddrPort) (secs uint32) {
	if n := h.staller.Get(src); n > icmpFloodHits {
		secs = icmptarpitMaxSecs
	}
	h.staller.SetMin(src) // track for icmpFloodTrackTTL
	return
}

// Ping implements netstack.GICMPHandler. Takes ownership of msg.
// Nb: to send icmp pings, root access is required; and so,
// send "unprivileged" icmp pings via udp reqs; which do
// work on Vanilla Android, because ping_group_range is
// set to 0 2147483647
// ref: cs.android.com/android/platform/superproject/+/master:system/core/rootdir/init.rc;drc=eef0f563fd2d16343aa1ac01eebe98126f26e352;l=297
// ref: androidxref.com/9.0.0_r3/xref/libcore/luni/src/test/java/libcore/java/net/InetAddressTest.java#265
// see: sturmflut.github.io/linux/ubuntu/2015/01/17/unprivileged-icmp-sockets-on-linux/
// ex: github.com/prometheus-community/pro-bing/blob/0bacb2d5e/ping.go#L703
func (h *icmpHandler) Ping(msg []byte, source, target netip.AddrPort) (echoed bool) {
	var px ipn.Proxy = nil
	var err error
	var tx, rx int
	var rtt time.Duration

	// flow is alg/nat-aware, do not change target or any addrs
	res, undidAlg, realips, doms := h.onFlow(source, target)

	origTarget := target
	if h.maybeReplaceDest(res, &target) {
		// Reject opposite-family Mark.IP overrides because raw `msg` carries the
		// ICMP header/type matching `origTarget`'s IP family (v4=type 8, v6=type 128).
		if target.Addr().Unmap().Is4() != origTarget.Addr().Unmap().Is4() {
			log.W("t.icmp: ignoring cross-family dest override %s => %s", origTarget, target)
			target = origTarget
		} else {
			realips = target.Addr().String()
			undidAlg = false
		}
	}
	targetIsLocalNat64 := !core.IsNil(h.resolver) && h.resolver.IsNat64(dnsx.Local464Resolver, target.Addr())

	preferred, _, _ := filterFamilyForDialing(h.resolver, realips)
	dst := h.oneRealIPPort(preferred, target, !undidAlg && !targetIsLocalNat64)
	// Raw `msg` carries the ICMP version matching `origTarget`'s IP family (v4=type 8,
	// v6=type 128). Do not send it over a ping socket of the opposite family (e.g.
	// ICMPv4 written to udp6 after X46 translation); keep `dst` family-aligned.
	// Fall back to `target` (not `origTarget`) so an accepted same-family Mark.IP
	// override is preserved; opposite-family overrides were rejected above.
	if dst.Addr().Unmap().Is4() != origTarget.Addr().Unmap().Is4() {
		dst = target
	}
	// on Android, uid is always "unknown" for icmp
	cid, uid, _, pids := h.judge(res)
	smm := icmpSummary(cid, uid)

	defer func() {
		smm.PID = pidstr(px)
		smm.RPID = ipn.ViaID(px)
		smm.Target = dst.Addr().String()
		smm.Tx = int64(tx)
		smm.Rx = int64(rx)
		smm.Rtt = rtt.Milliseconds()
		h.queueSummary(smm.done(err)) // err may be nil
	}()

	if h.status.Load() == HDLEND {
		err = log.EE4(cid, "t.icmp: handler ended (%s => %s)", source, target)
		return false // not handled
	}

	if isAnyBlockPid(pids) {
		smm.PID = ipn.Block
		if undidAlg && len(realips) <= 0 && len(doms) > 0 {
			err = errNoIPsForDomain
		} else {
			err = errIcmpFirewalled
		}
		log.I4(cid, "t.icmp: egress: firewalled %s => %s", source, target)
		// sleep for a while to avoid busy conns? will also block netstack
		// see: netstack/dispatcher.go:newReadvDispatcher
		// time.Sleep(blocktime)
		return false // denied
	}

	// delay flooders; this fn is async, so stalling doesn't block dispatchers
	if secs := h.maybeStall(source); secs > 0 {
		log.I4(cid, "t.icmp: flood: stalled %s => %s for %ds", source, target, secs)
		time.Sleep(time.Duration(secs) * time.Second)
	}

	if px, err = h.prox.ProxyTo(cid, dst, "icmp", uid, pids); err != nil || px == nil {
		err = log.EE4(cid, "t.icmp: egress: no proxy(%s); err %v", pids, err)
		return false // denied
	}

	smm.PID = pidstr(px)
	smm.RPID = ipn.ViaID(px)
	smm.Target = dst.Addr().String()

	if h.loopDetected(smm) {
		log.I4(cid, "t.icmp: loop: break %s: %s => %s via %s for %s; exiting...", cid, source, dst, pidstr(px), uid)
		px, err = h.prox.ProxyTo(cid, dst, "icmp", uid, onlyExitPid)
		smm.PID = ipn.Exit
		smm.RPID = ""
	}

	if px == nil || err != nil {
		return false // unhandled
	}

	h.loopAssoc(smm)
	defer h.loopUnassoc(smm)

	rttstart := time.Now()
	proto, anyaddr := anyaddrFor(dst)

	uc, err := px.Dialer().Probe(proto, anyaddr)
	defer core.Close(uc)
	ucnil := uc == nil || core.IsNil(uc)

	// nilaway: tx.socks5 returns nil conn even if err == nil
	if err != nil || ucnil {
		err = core.OneErr(err, unix.ENETUNREACH)
		err = log.EE4(cid, "t.icmp: egress: dial(%s); hasConn? %s(%t); err %v",
			dst, pids, !ucnil, err)
		return false // unhandled
	}

	h.conntracker.Track(cid, uid, pidstr(px), uc)
	defer h.conntracker.Untrack(cid)

	awaited := core.Await(func() {
		h.flowing(smm)
	}, onFlowTimeout)

	tx = len(msg)
	// todo: construct ICMP header? github.com/prometheus-community/pro-bing/blob/0bacb2d5e7/ping.go#L717
	reply, from, err := core.Echo(uc, msg, net.UDPAddrFromAddrPort(dst), dst.Addr().Unmap().Is4())
	rx = len(reply)
	rtt = time.Since(rttstart)
	// todo: ignore non-ICMP replies in b: github.com/prometheus-community/pro-bing/blob/0bacb2d5e7/ping.go#L630
	logev4(cid, err)("t.icmp: ingress: read(%v <= %v / %v) ping done (send: %d, recv: %d, rtt: %s); postflow? %t; err? %v",
		source, from, dst, tx, rx, core.FmtPeriod(rtt), awaited, err)

	// Propagate write/read errors instead of unconditionally reporting echoed=true.
	return err == nil
}
