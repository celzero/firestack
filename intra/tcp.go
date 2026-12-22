// Copyright (c) 2020 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.
//
// This file incorporates work covered by the following copyright and
// permission notice:
//
//     Copyright 2019 The Outline Authors
//
//     Licensed under the Apache License, Version 2.0 (the "License");
//     you may not use this file except in compliance with the License.
//     You may obtain a copy of the License at
//
//          http://www.apache.org/licenses/LICENSE-2.0
//
//     Unless required by applicable law or agreed to in writing, software
//     distributed under the License is distributed on an "AS IS" BASIS,
//     WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
//     See the License for the specific language governing permissions and
//     limitations under the License.

// Derived from go-tun2socks's "direct" handler under the Apache 2.0 license.

package intra

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/celzero/firestack/intra/core"
	"github.com/celzero/firestack/intra/dnsx"
	"github.com/celzero/firestack/intra/ipn"
	"github.com/celzero/firestack/intra/log"
	"github.com/celzero/firestack/intra/netstack"
	"github.com/celzero/firestack/intra/protect"
	"github.com/celzero/firestack/intra/settings"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

const (
	preDropCacheTTL = 5 * time.Second
	preDropCacheMax = 256
)

type preDropKey struct {
	src, dst netip.AddrPort
}

type preDropEntry struct {
	pre     preflowCache
	expires int64
}

// preDropCache holds consume-once ingress attribution results between
// ShouldDrop and Proxy so TCP fallthrough never repeats Preflow or a fresh
// /proc/net lookup.
type preDropCache struct {
	sync.Mutex
	m map[preDropKey]preDropEntry
}

func newPreDropCache() *preDropCache {
	return &preDropCache{m: make(map[preDropKey]preDropEntry)}
}

func (c *preDropCache) put(src, dst netip.AddrPort, pre preflowCache) {
	if c == nil || (!pre.done && !pre.ingressChecked) {
		return
	}
	now := time.Now().UnixNano()
	c.Lock()
	defer c.Unlock()
	if c.m == nil {
		c.m = make(map[preDropKey]preDropEntry)
	}
	if len(c.m) >= preDropCacheMax {
		for k, v := range c.m {
			if now >= v.expires {
				delete(c.m, k)
			}
		}
		if len(c.m) >= preDropCacheMax {
			for k := range c.m {
				delete(c.m, k)
				break
			}
		}
	}
	c.m[preDropKey{src: src, dst: dst}] = preDropEntry{
		pre:     pre,
		expires: now + int64(preDropCacheTTL),
	}
}

func (c *preDropCache) pop(src, dst netip.AddrPort) (preflowCache, bool) {
	if c == nil {
		return preflowCache{}, false
	}
	k := preDropKey{src: src, dst: dst}
	c.Lock()
	defer c.Unlock()
	e, ok := c.m[k]
	if !ok {
		return preflowCache{}, false
	}
	delete(c.m, k)
	if time.Now().UnixNano() >= e.expires {
		return preflowCache{}, false
	}
	return e.pre, true
}

func (c *preDropCache) delete(src, dst netip.AddrPort) {
	if c == nil {
		return
	}
	k := preDropKey{src: src, dst: dst}
	c.Lock()
	defer c.Unlock()
	delete(c.m, k)
}

func (c *preDropCache) clear() {
	if c == nil {
		return
	}
	c.Lock()
	clear(c.m)
	c.Unlock()
}

type tcpHandler struct {
	*baseHandler
	nat     *tcpNat
	preDrop *preDropCache
}

var _ netstack.GPreDropper = (*tcpHandler)(nil)

// ShouldDrop implements netstack.GPreDropper so cached flood-gate denies are
// dropped before eager endpoint setup when HappyEyeballs is false.
// Non-drop attribution results are stashed for consume-once reuse by Proxy.
func (h *tcpHandler) ShouldDrop(src, target netip.AddrPort) bool {
	drop, cached := h.shouldDropIngressWithPreflow(src, target)
	if !drop && (cached.done || cached.ingressChecked) {
		h.preDrop.put(src, target, cached)
	} else {
		h.preDrop.delete(src, target)
	}
	return drop
}

// TODO: replace with ExpMap
type tcpNat struct {
	sync.Mutex
	m map[string]map[netip.AddrPort]netip.AddrPort // proxyID => src => ext
}

func newTCPNat() *tcpNat {
	return &tcpNat{m: make(map[string]map[netip.AddrPort]netip.AddrPort)}
}

func (t *tcpNat) assoc(pid string, src, ext netip.AddrPort) {
	if t == nil || len(pid) == 0 || !sameFamily(src.Addr(), ext.Addr()) {
		return
	}
	t.Lock()
	defer t.Unlock()

	m := t.m[pid]
	if m == nil {
		m = make(map[netip.AddrPort]netip.AddrPort)
		t.m[pid] = m
	}
	m[src] = ext
}

func (t *tcpNat) lookup(pid string, src netip.AddrPort) (zz netip.AddrPort, ok bool) {
	if t == nil || len(pid) == 0 || !src.IsValid() {
		return
	}
	t.Lock()
	defer t.Unlock()

	if m := t.m[pid]; m != nil {
		if ext, ok := m[src]; ok {
			return ext, true
		}
	}
	return
}

type ioinfo struct {
	bytes int64
	err   error
}

var (
	errTcpFirewalled = errors.New("tcp: firewalled")
	errTcpSetupConn  = errors.New("tcp: could not create conn")
)

var _ netstack.GTCPConnHandler = (*tcpHandler)(nil)

type dropper interface {
	Drop()
}

// silentDrop discards an unestablished connection without sending a RST when
// supported by the underlying connection, falling back to clos otherwise.
func silentDrop(c core.MinConn) {
	if core.IsNil(c) {
		return
	}
	if d, ok := c.(dropper); ok {
		d.Drop()
		return
	}
	clos(c)
}

// NewTCPHandler returns a TCP forwarder with Intra-style behavior.
// Connections to `fakedns` are redirected to DOH.
// All other traffic is forwarded using `dialer`.
// `listener` is provided with a summary of each socket when it is closed.
func NewTCPHandler(pctx context.Context, resolver dnsx.Resolver, prox ipn.ProxyProvider, listener FlowListener) netstack.GTCPConnHandler {
	if listener == nil || core.IsNil(listener) {
		log.W("tcp: using noop listener")
		listener = nooplistener
	}

	h := &tcpHandler{
		baseHandler: newBaseHandler(pctx, dnsx.NetTypeTCP, resolver, prox, listener),
		nat:         newTCPNat(),
		preDrop:     newPreDropCache(),
	}

	core.Gx("tcp.ps", h.processSummaries)

	log.I("tcp: new handler created")
	return h
}

// Reset implements netstack.GBaseConnHandler. See baseHandler.Reset; also
// clears the NAT table so stale port mappings from the previous stack don't
// survive into a new stack after a restart.
func (h *tcpHandler) Reset() {
	h.baseHandler.Reset()
	if h.nat != nil {
		h.nat.Lock()
		clear(h.nat.m)
		h.nat.Unlock()
	}
	h.preDrop.clear()
}

func (h *tcpHandler) End() {
	h.baseHandler.End()
	h.preDrop.clear()
}

// Error implements netstack.GTCPConnHandler.
// It must be called from a goroutine.
func (h *tcpHandler) Error(gconn *netstack.GTCPConn, src, dst netip.AddrPort, err error) {
	err = log.EE("tcp: error: %s => %s; err %v", src, dst, err)
	if !src.IsValid() || !dst.IsValid() {
		return
	}
	h.preDrop.delete(src, dst)
	res, undidAlg, realips, domains := h.onFlow(src, dst)

	// Capture original pre-rewrite destination so flood-gate keys match
	// pre-onFlow() shouldDropIngress(src, origDst).
	origDst := dst
	h.maybeReplaceDest(res, &dst)

	cid, uid, fid, pids := h.judge(res)
	smm := tcpSummary(cid, uid, src.Addr(), dst.Addr())

	if isAnyBlockPid(pids) {
		smm.PID = ipn.Block

		if undidAlg && len(realips) <= 0 && len(domains) > 0 {
			err = core.JoinErr(err, errNoIPsForDomain)
		} else {
			err = core.JoinErr(errTcpFirewalled, err)
		}
		// Record block synchronously: fast-fail RST while below threshold,
		// stateless silent drop once the flood gate trips (zero goroutines).
		action, flushed := h.fg.recordBlock(uid, h.proto, src, origDst, cid, err)
		if action == floodDrop {
			silentDrop(gconn)
			h.queueCoalescedSummary(flushed)
			if log.Debug {
				log.D4(fid, "tcp: error: %s dropped from %s => %s (dom: %s / real: %s) for %s; err %v",
					cid, src, dst, domains, realips, uid, err)
			}
		} else {
			clos(gconn)
			h.queueSummary(smm.done(err))
			h.queueCoalescedSummary(flushed)
			log.I4(fid, "tcp: error: %s firewalled from %s => %s (dom: %s / real: %s) for %s; err %v",
				cid, src, dst, domains, realips, uid, err)
		}
		return
	}
	if flushed := h.fg.clearAllowed(uid, h.proto, src, origDst); flushed != nil {
		h.queueCoalescedSummary(flushed)
	}

	h.queueSummary(smm.done(err))
}

func (h *tcpHandler) ReverseProxy(gconn *netstack.GTCPConn, in net.Conn, to, from netip.AddrPort) (open bool) {
	fm := h.onInflow(to, from)
	cid, uid, _, pids := h.judge(fm)
	smm := tcpSummary(cid, uid, to.Addr(), from.Addr())

	if log.Verbose {
		log.V4(cid, "tcp: %s [%s]: reverse: %s => %s; pids: %v", cid, uid, from, to, pids)
	}

	if isAnyBlockPid(pids) {
		log.I4(cid, "tcp: %s [%s]: reverse: block %s => %s", cid, uid, from, to)
		clos(gconn, in)
		h.queueSummary(smm.done(errTcpInFirewalled))
		return true
	} // else: pid is ipn.Ingress

	// handshake; since we assume a duplex-stream from here on
	if open, err := gconn.Establish(); !open {
		err = log.EE4(cid, "tcp: %s [%s]: reverse: gconn.Est, err %v; %s => %s for %s",
			cid, uid, err, to, from, uid)
		h.queueSummary(smm.done(err))
		return false
	}

	core.Go("tcp.reverse:"+cid, func() {
		h.forward(gconn, rwext{in, tcptimeout}, smm)
	})
	return true
}

func (h *tcpHandler) handshakeIfNeededOrClose(gconn *netstack.GTCPConn, smm *FlowSummary) (bool, error) {
	const allow bool = true  // allowed
	const deny bool = !allow // blocked

	if _, err := gconn.Establish(); err != nil {
		err = log.EE4(smm.ID, "tcp: %s handshake err %v; %s => %s for %s",
			smm.ID, err, smm.Source, smm.Target, smm.UID)
		// clos(gconn)
		// h.queueSummary(smm.done(err))
		return deny, err // == !open
	}
	return allow, nil
}

func (h *tcpHandler) natAssoc(pid string, src netip.AddrPort, addr net.Addr) {
	if ext := netAddrPort(addr); ext.IsValid() {
		h.nat.assoc(pid, src, ext)
	}
}

func (h *tcpHandler) natLookup(pid string, src, target netip.AddrPort) (zz netip.AddrPort) {
	if ext, ok := h.nat.lookup(pid, src); ok && sameFamily(ext.Addr(), target.Addr()) {
		return ext
	}
	return
}

func netAddrPort(addr net.Addr) (zz netip.AddrPort) {
	if addr == nil {
		return
	}
	if v, ok := addr.(*net.TCPAddr); ok {
		return v.AddrPort()
	} else if ap, err := netip.ParseAddrPort(addr.String()); err == nil {
		return ap
	}
	return
}

func sameFamily(a, b netip.Addr) bool {
	if !a.IsValid() || !b.IsValid() {
		return false
	}
	return a.Is4() == b.Is4()
}

// Proxy implements netstack.GTCPConnHandler
// It must be called from a goroutine.
func (h *tcpHandler) Proxy(gconn *netstack.GTCPConn, src, target netip.AddrPort) (open bool) {
	const allow bool = true  // allowed
	const deny bool = !allow // blocked
	var smm *FlowSummary
	var err error

	defer core.Recover(core.Exit11, "tcp.Proxy")

	if !src.IsValid() || !target.IsValid() {
		log.E("tcp: nil addr %s => %s; close err? %v", src, target, err)
		clos(gconn) // gconn may be nil
		return deny
	}

	var cachedPre preflowCache
	if pre, ok := h.preDrop.pop(src, target); ok {
		cachedPre = pre
	} else {
		var drop bool
		drop, cachedPre = h.shouldDropIngressWithPreflow(src, target)
		if drop {
			silentDrop(gconn)
			return deny
		}
	}

	// flow/dns-override are nat-aware, as in, they can deal with
	// nat-ed ips just fine, and so, use target as-is instead of ipx4
	res, undidAlg, realips, domains := h.onFlowWithPreflow(src, target, cachedPre)

	// Capture original pre-rewrite destination so flood-gate keys match
	// pre-onFlow() shouldDropIngress(src, origTarget).
	origTarget := target
	h.maybeReplaceDest(res, &target)
	// ref udp.go:Connect fn
	targetIsLocalNat64 := h.resolver.IsNat64(dnsx.Local464Resolver, target.Addr())

	// TODO: use res.IP only if set
	filtered, excluded, fallingback := h.filterFamilyForDialingWithFailSafe(realips)
	actualTargets := makeIPPorts(h.resolver, filtered, target, !undidAlg && !targetIsLocalNat64, 0)
	cid, uid, _, pids := h.judge(res, domains, target.String())

	if len(actualTargets) <= 0 { // unlikely
		actualTargets = []netip.AddrPort{target}
	}

	// actualTargets[0] may be same as target
	smm = tcpSummary(cid, uid, src.Addr(), actualTargets[0].Addr())

	if h.status.Load() == HDLEND {
		err = log.EE4(cid, "tcp: proxy: %s end %s => %s [%v]", cid, src, target, actualTargets)
		clos(gconn)
		h.queueSummary(smm.done(err))
		return deny
	}

	if isAnyBlockPid(pids) {
		smm.PID = ipn.Block
		if undidAlg && len(realips) <= 0 && len(domains) > 0 {
			err = errNoIPsForDomain
		} else {
			err = errTcpFirewalled
		}
		// Record block synchronously: fast-fail RST while below threshold,
		// stateless silent drop once the flood gate trips (zero goroutines).
		action, flushed := h.fg.recordBlock(uid, h.proto, src, origTarget, cid, err)
		if action == floodDrop {
			silentDrop(gconn)
			h.queueCoalescedSummary(flushed)
			if log.Debug {
				log.D4(cid, "tcp: %s dropped from %s => %s (dom: %s / real: %s) for %s",
					cid, src, target, domains, realips, uid)
			}
		} else {
			clos(gconn)
			h.queueSummary(smm.done(err))
			h.queueCoalescedSummary(flushed)
			log.I4(cid, "tcp: %s firewalled from %s => %s (dom: %s / real: %s) for %s",
				cid, src, target, domains, realips, uid)
		}
		return deny
	}
	if flushed := h.fg.clearAllowed(uid, h.proto, src, origTarget); flushed != nil {
		h.queueCoalescedSummary(flushed)
	}

	is6 := target.Addr().Is6() || src.Addr().Is6()
	happyeyeballs := settings.HappyEyeballs.Load()
	delayForHappyEyeballs := happyeyeballs && is6

	if isAnyBasePid(pids) && h.isDNS(target) { // see udp.go:Connect
		synack, synackerr := h.handshakeIfNeededOrClose(gconn, smm)
		if !synack {
			// if IPv6, stall a bit more so apps doing HappyEyeballs will try IPv4
			if delayForHappyEyeballs {
				time.Sleep(400 * time.Millisecond)
			}
			clos(gconn)
			h.queueSummary(smm.done(synackerr))
			return deny
		}
		if h.dnsOverride(gconn, uid, smm) { // uid may UNKNOWN_UID_STR
			// SocketSummary not sent here; x.DNSSummary supercedes it.
			// conn closed by the overriding dns resolver code
			return allow
		} // else not a dns request
	} // if ipn.Exit then let it connect as-is (aka exit)

	if log.Verbose {
		log.V4(cid, "tcp: %s proxying %s => %s [%v] (excluded: %v) for %s; pids: %s; localnat64? %t / happyeye? %t",
			cid, src, target, actualTargets, excluded, uid, pids, targetIsLocalNat64, happyeyeballs)
	}

	cont := true
	// pick all realips to connect to
	for i, dstipp := range actualTargets {
		// dstipp may be v4 or v6 regardless of target addr
		targetstr := dstipp.Addr().String()

		var px ipn.Proxy = nil
		px, err = h.prox.ProxyTo(cid, dstipp, "tcp", uid, pids)

		// TODO: wait to break circular route after going through all actualTargets?
		if errors.Is(err, ipn.ErrCircularRoute) {
			log.E4(cid, "tcp: loop: dial: break1: #%d: %s circular route; dst(%s) for %s; exiting...", i, cid, dstipp, uid)
			// do not invoke ProxyTo (as it also pins dst to ipn.Exit)
			// we only want to break "circular loop" just this one time.
			px, err = h.prox.ProxyFor(ipn.Exit)
		}

		// last chosen (but not dialed in) proxy (which error)
		smm.Target = targetstr // addr may be invalid
		smm.PID = pidstr(px)   // px may be nil
		smm.RPID = ipn.ViaID(px)

		if err != nil || px == nil {
			err = log.WE4(cid, "tcp: dial: #%d: %s proxy(%s) to dst(%s) for %s; err %v",
				i, cid, smm.PID, dstipp, uid, err)
			continue
		}

		if h.loopDetected(smm) {
			log.I4(cid, "tcp: dial: loop: break2: #%d %s %s => %s via %s for %s; exiting...", i, cid, src, dstipp, smm.PID, uid)
			px, err = h.prox.ProxyTo(cid+"/loop", dstipp, "tcp", uid, onlyExitPid)
			smm.PID = ipn.Exit
			smm.RPID = ""
		}

		if px == nil || err != nil { // unlikely
			continue
		}

		if cont, err = h.handle(px, gconn, src, dstipp, delayForHappyEyeballs, smm); err == nil {
			return allow // smm instead queued by handle() => forward()
		} else {
			end := time.Since(smm.start)
			err = log.WE4(cid, "tcp: dial: #%d: %s failed; addr(%s) / fallback? %t / cont? %t / he? %t; for uid %s (%s); w err(%v)",
				i, cid, dstipp, fallingback, cont, happyeyeballs, uid, core.FmtPeriod(end), err)
			if !cont || end > retryTimeout {
				break // return err
			} // else: continue; try the next realip
		}
	}

	// if IPv6, stall a bit more so apps doing HappyEyeballs will try IPv4
	if delayForHappyEyeballs {
		time.Sleep(400 * time.Millisecond)
	}
	h.queueSummary(smm.done(err))
	clos(gconn) // denied
	return deny
}

// handle connects to the target via the proxy, and pipes data between the src, target; thread-safe.
func (h *tcpHandler) handle(px ipn.Proxy, gconn *netstack.GTCPConn, src, target netip.AddrPort, errOnNoRoute bool, smm *FlowSummary) (cont bool, err error) {
	cont = true
	stop := !cont
	targetstr := target.String()

	if errOnNoRoute {
		if canroute := px.Router().Contains(smm.ID, targetstr); !canroute {
			// make sure to not delay in HappyEyeballs scenario?
			return cont, log.WE4(smm.ID, "proxy(%s) has no route to %s (<= %s)", pidstr(px), targetstr, src)
		}
	}

	var bindAddr netip.AddrPort
	pid := pidstr(px)
	eim := settings.EndpointIndependentMapping.Load()
	portfwd := settings.PortForward.Load()
	canportfwd := portfwd && ipn.Remote(pid)

	if eim { // bindAddr may be invalid
		bindAddr = h.natLookup(pid, src, target)
	}
	if !bindAddr.IsValid() && canportfwd { // port forwarding overriden by eim
		bindAddr = makeAnyAddrPort(src)
	}

	var pc protect.Conn
	var dst net.Conn

	start := time.Now()

	if log.Verbose {
		log.V4(smm.ID, "tcp: %s dial %s: attempt(eim? %t / fwd? %t / canfwd? %t):  %s [%s [%s]] => %s for %s",
			smm.ID, pid, eim, portfwd, canportfwd, src, gconn.LocalAddr(), bindAddr, targetstr, smm.UID)
	}

	dialbindOK := false
	// github.com/google/gvisor/blob/5ba35f516b5c2/test/benchmarks/tcp/tcp_proxy.go#L359
	// ref: stackoverflow.com/questions/63656117
	// ref: stackoverflow.com/questions/40328025
	if bindAddr.IsValid() {
		pc, err = px.Dialer().DialBind("tcp", bindAddr.String(), targetstr)
		dialbindOK = err == nil
		logwif4(smm.ID, !dialbindOK)("tcp: %s dialbind ok? %t (%s [%s] => %s via %s); err? %v",
			smm.ID, dialbindOK, src, bindAddr, targetstr, pid, err)
	}
	if !dialbindOK {
		pc, err = px.Dialer().Dial("tcp", targetstr)
	}
	if err == nil {
		smm.Rtt = time.Since(start).Milliseconds()
		switch uc := pc.(type) {
		case *net.TCPConn: // usual
			dst = uc
		case *gonet.TCPConn: // from wgproxy
			dst = uc
		case core.DuplexConn: // using retrier (local proxies like: exit & base)
			dst = uc
		case core.TCPConn: // from confirming proxy dialers
			dst = uc
		case net.Conn: // from non-confirming proxy dialers
			// TODO: log warn?
			dst = uc
		default:
			err = errTcpSetupConn
		}
	}

	// pc.RemoteAddr may be that of the proxy, not the actual dst
	// ex: pc.RemoteAddr is 127.0.0.1 for Orbot
	smm.Target = target.Addr().String()
	smm.PID = pidstr(px)
	smm.RPID = ipn.ViaID(px)

	if err != nil || dst == nil {
		clos(pc)
		log.W4(smm.ID, "tcp: err dialing %s proxy(%s) %v [%v] => %v (bind? %t) for %s: %v",
			smm.ID, smm.PID, src, bindAddr, smm.Target, dialbindOK, smm.UID, err)
		return cont, core.OneErr(err, errTcpNoTarget)
	}

	if _, synackerr := h.handshakeIfNeededOrClose(gconn, smm); synackerr != nil {
		clos(pc)
		return stop, synackerr
	}

	h.loopAssoc(smm)

	dstlocal := dst.LocalAddr()
	core.Go("tcp.forward."+smm.ID, func() {
		defer h.loopUnassoc(smm)
		h.flowing(smm)
		h.forward(gconn, rwext{dst, tcptimeout}, smm) // src always *gonet.TCPConn
		// TODO: assoc if forward was successful
		if eim {
			h.natAssoc(smm.PID, src, dstlocal)
		}
	})

	log.I4(smm.ID, "tcp: %s dialed %s proxy(%s) %s => %v (bind? %t / bindaddr? %s) for %s; rtt? %s",
		smm.ID, smm.PID, src, targetstr, dstlocal, dialbindOK, bindAddr, smm.UID, core.FmtMillis(smm.Rtt))

	return cont, nil // handled; takes ownership of src
}
