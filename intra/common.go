// Copyright (c) 2024 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package intra

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"slices"

	"github.com/celzero/firestack/intra/core"
	"github.com/celzero/firestack/intra/dialers"
	"github.com/celzero/firestack/intra/dnsx"
	"github.com/celzero/firestack/intra/ipn"
	"github.com/celzero/firestack/intra/log"
	"github.com/celzero/firestack/intra/netstack"
	"github.com/celzero/firestack/intra/netstat"
	"github.com/celzero/firestack/intra/protect"
	"github.com/celzero/firestack/intra/settings"
)

const (
	smmchSize       = 256 // some comfortably high number
	UNKNOWN_UID     = core.UNKNOWN_UID
	UNKNOWN_UID_STR = core.UNKNOWN_UID_STR
	// ANDROID_UID         = core.ANDROID_UID
	ANDROID_UID_STR     = core.ANDROID_UID_STR
	UNSUPPORTED_NETWORK = core.UNSUPPORTED_NETWORK
)

var SELF_UID = protect.MyUid

const (
	HDLOK = iota
	HDLEND
)

const (
	retryTimeout = 15 * time.Second

	// onFlowTimeout takes in to account "testWithBackoff" on Kolin side (which is around 9s)
	onFlowTimeout    = 15 * time.Second
	onPreFlowTimeout = 5 * time.Second
	onInFlowTimeout  = 5 * time.Second
)

var (
	anyaddr4 = netip.IPv4Unspecified()
	anyaddr6 = netip.IPv6Unspecified()
)

var onlyExitPid = []string{ipn.Exit}

// immediate is the wait time before sending a summary to the listener.
var immediate = time.Duration(0)

// zeroListener is a no-op implementation of SocketListener.
type zeroListener struct{}

var _ FlowListener = (*zeroListener)(nil)

func (*zeroListener) Preflow(_, _ int32, _, _, _ string) *PreMark               { return nil }
func (*zeroListener) Flow(_, _ int32, _, _, _, _, _, _, _ string, _ bool) *Mark { return nil }
func (*zeroListener) Inflow(_, _ int32, _, _, _ string) *Mark                   { return nil }
func (*zeroListener) Flowing(*Mark)                                             {}
func (*zeroListener) Postflow(*FlowSummary)                                     {}

var nooplistener = new(zeroListener)

type baseHandler struct {
	proto string // tcp, udp, icmp
	ctx   context.Context

	resolver dnsx.Resolver     // dns resolver to forward queries to
	prox     ipn.ProxyProvider // proxy provider
	smmch    chan *FlowSummary
	listener FlowListener // listener for socket summaries

	conntracker core.ConnMapper              // connid -> [local,remote]
	fwtracker   *core.ExpMap[string, string] // uid+dst(domainOrIP) -> blockSecs

	ltmu        sync.RWMutex
	looptracker map[string]uint64 // dst -> count

	once sync.Once

	// fields below are mutable

	status atomic.Int32 // status of this handler
}

var _ netstack.GBaseConnHandler = (*baseHandler)(nil)

func newBaseHandler(pctx context.Context, proto string, r dnsx.Resolver, px ipn.ProxyProvider, l FlowListener) *baseHandler {
	h := &baseHandler{
		ctx:         pctx,
		proto:       proto,
		resolver:    r,
		prox:        px,
		smmch:       make(chan *FlowSummary, smmchSize),
		listener:    l,
		fwtracker:   core.NewExpiringMap[string, string](pctx, proto+".fwtrack"),
		conntracker: core.NewConnMap(proto + ".conntrack"),
		looptracker: make(map[string]uint64),
	}
	h.status.Store(HDLOK)
	context.AfterFunc(pctx, h.End)
	return h
}

// to is the local address, from is the remote address.
func (h *baseHandler) onInflow(to, from netip.AddrPort) (fm *Mark) {
	blockmode := settings.BlockMode.Load()
	fm = copyMark(optionsBlock)
	// BlockModeNone returns false, BlockModeSink returns true
	if blockmode == settings.BlockModeSink {
		return // blocks everything
	} // else: BlockModeNone|BlockModeFilter|BlockModeFilterProc

	uid := UNKNOWN_UID  // todo: uid only known on egress?
	nn := ntoa(h.proto) // -1 unsupported

	// inflow does not go through nat/alg/dns/proxy
	fm, ok := core.Grx(h.proto+".inflow", func(_ context.Context) (*Mark, error) {
		return h.listener.Inflow(nn, int32(uid), core.Rand64(), to.String(), from.String()), nil
	}, onInFlowTimeout)

	if !ok || fm == nil {
		fm = copyMark(optionsBlock) // fail-safe: block everything
		log.E("com: %s: inFlow: timeout %v <= %v", h.proto, to, from)
		return
	}
	// todo: assert fm.PID == ipn.Ingress or ipn.Block
	return
}

// onFlow calls listener.Flow to determine egress rules and routes; thread-safe.
func (h *baseHandler) onFlow(localaddr, target netip.AddrPort) (fm *Mark, undidAlg bool, ips, doms string) {
	blockmode := settings.BlockMode.Load()
	fm = copyMark(optionsBlock)
	// BlockModeNone returns false, BlockModeSink returns true
	if blockmode == settings.BlockModeSink {
		return // blocks
	} else if blockmode == settings.BlockModeNone {
		fm = copyMark(optionsExit)
	} // else: BlockModeFilter|BlockModeFilterProc

	// Implicit: BlockModeFilter or BlockModeFilterProc
	uid := UNKNOWN_UID
	preuid := UNKNOWN_UID_STR
	if blockmode == settings.BlockModeFilterProc {
		procEntry := netstat.FindProcNetEntry(h.proto, localaddr, target)
		if procEntry != nil {
			uid = procEntry.UserID
			preuid = strconv.Itoa(uid)
		} else {
			// TODO: ipmapper wouldn't call into LookupFor (instead call into LocalLookup)
			// when preuid (uid) is UNKNOWN_UID which is not what we want with ResolveFor
			// call made below; that is, we want ResolveFor to call into ipmapper to then
			// in to LookupFor so dnsx.Fixed would be the chosen transport?
			// uid = ANDROID_UID
			// preuid = ANDROID_UID_STR
		}
	}

	network := h.proto
	if network == "icmp" && target.Addr().Is6() {
		network = "icmp6"
	}
	var proto int32 = ntoa(network) // -1 unsupported

	src := localaddr.String()
	dst := target.String()

	var pdoms, blocklists string

	cid := core.Rand64()
	pre, _ := core.Grx(h.proto+".preflow", func(_ context.Context) (*PreMark, error) {
		return h.listener.Preflow(proto, int32(uid), cid, src, dst), nil
	}, onPreFlowTimeout)

	hasPre := pre != nil
	if hasPre && pre != nil /*nilaway*/ && len(pre.UID) > 0 {
		if c, cerr := strconv.Atoi(pre.UID); cerr == nil {
			uid = c
			// alg.go, for its per-uid cache, uses a special UID to denote
			// our own process (protect.UidSelf) and so make sure to use it.
			if pre.IsUidSelf {
				preuid = SELF_UID
			} else {
				preuid = pre.UID
			}
		} else {
			log.E4(cid, "com: %s: onFlow: %s preflow: uid %s is not a number; use %s; err? %v", h.proto, cid, pre.UID, uid, cerr)
		}
	}

	if log.Verbose {
		log.VV4(cid, "com: %s: onFlow: %s preflow: has? %t, preuid: %s for %s => %s", h.proto, cid, hasPre, preuid, src, dst)
	}

	// alg happens after nat64, and so, alg knows nat-ed ips and un-nats them;
	// that is, real ips ("ips") are already un-nated where applicable.
	undidAlg, ips, doms, pdoms, blocklists = h.undoAlg(target.Addr(), cid, preuid)
	hasOldIPs := len(ips) > 0
	if undidAlg && !hasOldIPs {
		hasNewIPs := false
		if hasPre {
			for d := range strings.SplitSeq(doms, ",") {
				nodomain := len(d) <= 0
				if nodomain {
					if log.Verbose {
						logwif4(cid, len(d) <= 0)("com: %s: onFlow: %s preflow: %v from %v => %v for %s; nodomain? %t",
							h.proto, cid, doms, src, dst, preuid, nodomain)
					}
					continue
				}
				newips, err := dialers.ResolveFor(h.resolver, d, preuid)
				hasNewIPs = err == nil && len(newips) > 0
				logwif4(cid, !hasNewIPs)("com: %s: onFlow: %s preflow: resolved alg domain %s? %t; new ips %v for %s => %s; preuid: %s",
					h.proto, cid, d, hasNewIPs, newips, src, dst, preuid)
				if hasNewIPs { // already unalg'd by ipmapper
					// _, ips, doms, pdoms, blocklists = h.undoAlg(target.Addr())
					ips = dnsx.Netip2Csv(newips)
					break
				} // else: either no known transport or preflow failed
			}
		} // else: either no known transport or preflow failed

		if !hasPre || !hasNewIPs {
			act := "block!"
			if fm != optionsBlock {
				act = "exit!"
			}
			log.E4(cid, "com: %s: onFlow: %s alg, preflow? %t, ips? %t for %s; pre: %v; %s",
				h.proto, cid, hasPre, hasNewIPs, doms, pre, act)
			// either optionsBase (BlockModeNone) or optionsBlock
			return fm, undidAlg, "", doms
		} // else: if we've got target and/or old ips, dial them
	} else {
		if !undidAlg {
			var gw dnsx.Gateway
			if h.resolver != nil {
				gw = h.resolver.Gateway()
			}
			algActive := gw != nil && gw.Translating()
			if dnsx.IsAlgIP(target.Addr(), algActive) {
				log.W4(cid, "com: %s: onFlow: %s orphan alg ip %s (algActive? %t) for %s => %s; block!",
					h.proto, cid, target.Addr(), algActive, src, dst)
				return optionsBlock, true, "", ""
			}
		}
		if log.Debug {
			log.D4(cid, "com: %s: onFlow: %s noalg? %t or hasips? %t for %s => %s; preuid %s",
				h.proto, cid, !undidAlg, hasOldIPs, src, dst, preuid)
		}
	}

	if log.Debug && (len(ips) <= 0 || len(doms) <= 0) {
		log.D4(cid, "com: %s: onFlow: %s no realips(%s) or domains(%s + %s), for src=%s dst=%s; preuid=%s; alg? %t",
			h.proto, cid, ips, doms, pdoms, localaddr, target, preuid, undidAlg)
	}

	// note the loopback status before listener.Flow.
	loopback := settings.Loopingback.Load()

	fm, ok := core.Grx(h.proto+".flow", func(_ context.Context) (*Mark, error) {
		return h.listener.Flow(proto, int32(uid), cid, src, dst, ips, doms, pdoms, blocklists, undidAlg), nil
	}, onFlowTimeout)

	if fm == nil || !ok { // zeroListener returns nil
		log.W4(cid, "com: %s: onFlow: %s empty res or on flow timeout %t; block!", h.proto, cid, ok)
		fm = copyMark(optionsBlock)
	} else {
		if len(fm.PIDCSV) <= 0 {
			fm = copyMark(fm)
			fm.PIDCSV = ipn.Exit
			if preuid == SELF_UID {
				if loopback {
					fm.PIDCSV = ipn.Base
				} else if h.prox.AutoActive() {
					fm.PIDCSV = ipn.Auto
				}
			}
			log.E4(cid, "com: %s: onFlow: %s missing proxyid for preuid %s (%s => %s) from kt (alg: %v + %v); %s!",
				h.proto, fm.CID, preuid, src, dst, ips, doms, fm.PIDCSV)
		}
		// in loopback mode, user may have setup SELF_UID to be routed out via remote proxies.
		// in other cases, routing Rethink via remote proxies is probably a bug.
		if !loopback && preuid == SELF_UID && !ipn.IsAnyLocalProxy(strings.Split(fm.PIDCSV, ",")...) {
			egress := ipn.Exit
			if h.resolver.IsDnsAddrPort(target) {
				egress = ipn.Base // see: udp.go:dnsOverride
			}
			log.W4(cid, "com: %s: onFlow: %s preflow: preuid %s (%s => %s) is rethink (loopback? %t)! override %s to %s!",
				h.proto, fm.CID, preuid, src, dst, loopback, fm.PIDCSV, egress)
			fm = copyMark(fm)
			fm.PIDCSV = egress
		}
	}

	return
}

// forward copies data between local and remote, and tracks the connection.
// local, wired to TUN via netstack, is either gonet.TCPConn or gonet.UDPConn.
// remote, wired to egress, is wrapped in rwext; but the underlying conn may
// be *net.TCPConn, *net.UDPConn, *demuxconn, or dialers.retrier|splitter etc.
// It also sends a summary to the listener when done. Always called in a goroutine.
func (h *baseHandler) forward(local, remote net.Conn, smm *FlowSummary) {
	cid := smm.ID
	uid := smm.UID
	pid := smm.PID
	via := strings.Join([]string{smm.Proto, smm.PID, smm.RPID, smm.ID}, ":")

	tup := conn2str(local, remote)

	h.conntracker.Track(cid, uid, pid, local, remote)
	defer h.conntracker.Untrack(cid)

	isrwext := false
	didSet := false
	timeoutsecs := 0
	// Enable core.Pipe (sendfile/zero-copy) optimizations on TCP only
	// when no read/write deadline is configured (timeoutsecs <= 0).
	// Do not unwrap merely because didSet is true: SetTimeout only sets
	// TCP_USER_TIMEOUT for unacknowledged writes, not idle reads, so
	// unwrapping when timeoutsecs > 0 would drop extendr()/extendw().
	if r, ok := remote.(rwext); ok {
		isrwext = true
		if timeoutsecs, didSet = r.SetTimeout(); timeoutsecs <= 0 {
			remote = r.Unwrap() // c may be *net.TCPConn or *demuxconn or *dialers.retrier|splitter
		}
	}
	log.I4(cid, "com: %s: forward: new conn %s rwext? %t (%T), optset? %t (%ds); %s for %s",
		h.proto, via, isrwext, remote, didSet, timeoutsecs, tup, uid)

	uploadch := make(chan ioinfo, 1)

	go upload(via, local, remote, uploadch)
	dbytes, derr := download(via, local, remote)

	uploaded := <-uploadch

	// remote conn could be dialed in to some proxy; and so,
	// its remote addr may not be the same as smm.Target
	smm.Rx = dbytes
	smm.Tx = uploaded.bytes

	h.queueSummary(smm.done(derr, uploaded.err))
}

// queueSummary queues a summary to be sent to the listener; thread-safe.
func (h *baseHandler) queueSummary(s *FlowSummary) {
	if s == nil {
		return
	}

	// go.dev/play/p/AXDdhcMu2w_k
	// even though channel done is always closed before ch, we still
	// see panic from the select statement writing to ch; and hence
	// the need to have this nested select statement.

	// log.VV("com: %s: queueSummary: %x %x %s", h.proto, h.smmch, h.ctx, s.ID)
	select {
	case <-h.ctx.Done():
		if log.Debug {
			log.D4(s.ID, "%s: queueSummary: end: %s", h.proto, s)
		}
	default:
		select {
		case <-h.ctx.Done():
		case h.smmch <- s:
		default:
			log.W4(s.ID, "com: %s: sendSummary: dropped: %s", h.proto, s)
		}
	}
}

// must be called from a goroutine; loops reading from ch until done is closed.
func (h *baseHandler) processSummaries() {
	defer core.Recover(core.DontExit, "c.sendSummary")

	for {
		select {
		case <-h.ctx.Done():
			return
		case s, ok := <-h.smmch:
			if !ok {
				return // channel closed by End()
			}
			if s != nil && len(s.ID) > 0 {
				h.sendSummary(s, immediate)
			}
		}
	}
}

// sendSummary sends a summary to the listener; thread-safe.
func (h *baseHandler) sendSummary(s *FlowSummary, after time.Duration) {
	if after > 0 {
		// sleep a bit to avoid scenario where kotlin-land
		// hasn't yet had the chance to persist info about
		// this conn (cid) to meaninfully process its summary
		time.Sleep(after)
	}

	if log.Verbose {
		log.VV4(s.ID, "com: %s: end? sendNotif: %s", h.proto, s)
	}
	h.listener.Postflow(s) // s.Duration may be uninitialized (zero)
}

// OpenConns implements netstack.GBaseConnHandler
func (h *baseHandler) OpenConns() string {
	return fmt.Sprintf("%d | %s", h.conntracker.Len()/2, h.conntracker.String())
}

// CloseConns implements netstack.GBaseConnHandler
func (h *baseHandler) CloseConns(cidsOrPidsOrUids []string) (closedCids []string) {
	if len(cidsOrPidsOrUids) <= 0 {
		closedCids = h.conntracker.Clear()
	} else {
		closedCids = h.conntracker.UntrackBatch(cidsOrPidsOrUids)
	}

	log.I("com: %s: conns closed %d/%d", h.proto, len(closedCids), len(cidsOrPidsOrUids))
	return closedCids
}

//share.google/aimode/0batTQzf4syXGLlQv

// aux is usually dst domains, ip, ip:port
func (h *baseHandler) flowID(uid string, aux ...string) (fid string) {
	if len(uid) <= 0 { // uid may be empty
		uid = UNKNOWN_UID_STR
	} // or: uid may be unknown
	aux = append(aux, uid)
	return strings.Join(aux, "/")
}

func (h *baseHandler) stall(flowid string) (secs uint32) {
	if n := h.fwtracker.Get(flowid); n <= 0 {
		secs = 0 // no stall
	} else if n > 30 {
		secs = 30 // max up to 30s
	} else if n < 5 {
		secs = (rand.Uint32() % 5) + 1 // up to 5s
	} else {
		secs = n
	}
	// track uid->target for n secs, or 30s if n is 0
	life30s := ((29 + secs) % 30) + 1
	newlife := time.Duration(life30s) * time.Second
	h.fwtracker.Set(flowid, newlife)
	if secs > 0 {
		w := time.Duration(secs) * time.Second
		time.Sleep(w)
	}
	return
}

func (h *baseHandler) loopAssoc(smm *FlowSummary) (y bool) {
	if smm == nil || smm.UID != SELF_UID || ipn.Exit == smm.PID || len(smm.Target) <= 0 {
		return false
	}
	h.ltmu.Lock()
	defer h.ltmu.Unlock()

	if settings.Loopingback.Load() {
		if len(h.looptracker) > 0 {
			clear(h.looptracker)
		}
		return false
	}

	k := looptrackerKey(smm)
	v, loaded := h.looptracker[k]
	if !loaded {
		h.looptracker[k] = 1
	} else {
		h.looptracker[k] = v + 1
	}
	return true
}

func (h *baseHandler) loopDetected(smm *FlowSummary) (y bool) {
	if smm == nil || smm.UID != SELF_UID || ipn.Exit == smm.PID || len(smm.Target) <= 0 {
		return false
	}
	h.ltmu.RLock()
	defer h.ltmu.RUnlock()

	if v, ok := h.looptracker[looptrackerKey(smm)]; ok {
		return v >= 1
	}
	return false
}

func (h *baseHandler) loopUnassoc(smm *FlowSummary) (y bool) {
	if smm == nil || smm.UID != SELF_UID || ipn.Exit == smm.PID || len(smm.Target) <= 0 {
		return false
	}

	h.ltmu.Lock()
	defer h.ltmu.Unlock()
	if !settings.Loopingback.Load() {
		if len(h.looptracker) > 0 {
			clear(h.looptracker)
		}
		return false
	}

	k := looptrackerKey(smm)
	v, loaded := h.looptracker[k]
	if !loaded {
		return false
	}
	if v <= 1 {
		delete(h.looptracker, k)
	} else {
		h.looptracker[k] = v - 1
	}
	return true
}

func (h *baseHandler) isDNS(addr netip.AddrPort) bool {
	return addr.IsValid() && h.resolver.IsDnsAddrPort(addr)
}

func (h *baseHandler) dnsOverride(conn net.Conn, uid string, smm *FlowSummary) bool {
	// addr with zone information removed; see: netip.ParseAddrPort which h.resolver relies on
	// addr2 := &net.TCPAddr{IP: addr.IP, Port: addr.Port}
	// conn closed by the resolver
	fid := smm.ID // flow ID that spawned this DNS query
	core.Gx(h.proto+".dns", func() {
		// SocketSummary is not meant to be used by the listener; x.DNSSummary is
		// but call into PostFlow & OnSocketClosed anyway, to avoid ambiguities
		// on which sockets / sessions are still active.
		rx, tx, errs := h.resolver.Serve(h.proto, conn, uid, fid)
		smm.Rx = rx
		smm.Tx = tx
		// smm.Rtt
		// smm.Target = DNS resolver?
		h.listener.Postflow(smm.done(errs...))
	})
	return true
}

// End implements netstack.GBaseConnHandler
func (h *baseHandler) End() {
	h.once.Do(func() {
		h.CloseConns(nil)
		h.status.Store(HDLEND)
		close(h.smmch) // close listener chan
		log.I("com: %s: handler end %x %x", h.proto, h.ctx, h.smmch)
	})
}

// Reset implements [netstack.GBaseConnHandler].
func (h *baseHandler) Reset() {
	if h == nil {
		return
	}
	// handlers may be shared across restarts (see: rtunnel.Restart)
	// Stale per-stack state (open conns, loop-detection counts)
	// from the previous stack need not carry over. Unlike End(),
	// Reset is not terminal: smmch stays open.
	h.CloseConns(nil) // close all conns tracked from the old stack
	h.ltmu.Lock()
	clear(h.looptracker) // reset loop-detection counts
	h.ltmu.Unlock()
	h.status.Store(HDLOK) // re-arm
	log.I("com: %s: handler reset", h.proto)
}

// upload copies data from remote to local, and returns the number of bytes copied and error, if any.
// aborter is implemented by conns (such as *netstack.GTCPConn) that can
// forcibly terminate with a TCP RST instead of a graceful FIN.
type aborter interface {
	Abort()
}

// isAbnormalConnErr reports whether err represents an unexpected/abnormal
// connection failure (excluding nil, io.EOF, net.ErrClosed, and context.Canceled).
// Joined or wrapped errors are inspected recursively so that a JoinErr containing
// both an expected error (e.g. io.EOF) and an unexpected failure returns true.
func isAbnormalConnErr(err error) bool {
	if err == nil {
		return false
	}
	if u, ok := err.(interface{ Unwrap() []error }); ok {
		for _, e := range u.Unwrap() {
			if isAbnormalConnErr(e) {
				return true
			}
		}
		return false
	}
	if u, ok := err.(interface{ Unwrap() error }); ok {
		if inner := u.Unwrap(); inner != nil {
			return isAbnormalConnErr(inner)
		}
	}
	return !errors.Is(err, io.EOF) &&
		!errors.Is(err, net.ErrClosed) &&
		!errors.Is(err, context.Canceled)
}

// resetOrClose aborts c with a TCP RST when err is an abnormal failure and c
// implements aborter; otherwise it closes op gracefully via core.CloseOp.
func resetOrClose(c io.Closer, op core.CloserOp, err error) {
	if isAbnormalConnErr(err) {
		if a, ok := c.(aborter); ok && a != nil && core.IsNotNil(a) {
			log.D("com: resetOrClose: aborting (RST) %T on err: %v", c, err)
			a.Abort()
			return
		}
	}
	core.CloseOp(c, op)
}

// upload copies data from local to remote, and returns the number of bytes copied and error, if any.
func upload(id string, local, remote net.Conn, ioch chan<- ioinfo) {
	defer core.Recover(core.Exit11, "c.upload."+id)
	defer core.CloseOp(local, core.CopR)
	defer core.CloseOp(remote, core.CopW)
	defer close(ioch)

	n, err := core.Pipe(remote, local)

	if log.Debug {
		log.D("com: %s upload(%d) done(%v) b/w %s",
			id, n, err, conn2str(local, remote))
	}
	ioch <- ioinfo{n, err}
}

// download copies data from remote to local, and returns the number of bytes copied and error, if any.
func download(id string, local, remote net.Conn) (n int64, err error) {
	defer func() { resetOrClose(local, core.CopW, err) }()
	defer core.CloseOp(remote, core.CopR)

	n, err = core.Pipe(local, remote)

	if log.Debug {
		log.D("com: %s download(%d) done(%v) b/w %s",
			id, n, err, conn2str(local, remote))
	}
	return
}

// oneRealIPPort returns the first valid AddrPort from realips, or origipp if none are valid.
func (h *baseHandler) oneRealIPPort(realips []netip.Addr, origipp netip.AddrPort, maybeIncludeOrig bool) netip.AddrPort {
	if first := makeIPPorts(h.resolver, realips, origipp, maybeIncludeOrig, 1); len(first) > 0 {
		return first[0]
	}
	if _, isLocal464 := undoLocal464(h.resolver, origipp.Addr()); isLocal464 {
		return netip.AddrPort{}
	}
	return origipp
}

// makeAnyAddrPort returns an unspecified AddrPort with dst's IP family and src's port,
// ensuring DialBind port-forwarding stays family-aligned across 4to6/6to4 translations.
func makeAnyAddrPort(src, dst netip.AddrPort) netip.AddrPort {
	if !src.IsValid() || !dst.IsValid() {
		return netip.AddrPort{}
	}
	if dst.Addr().Unmap().Is4() {
		return netip.AddrPortFrom(anyaddr4, src.Port())
	}
	return netip.AddrPortFrom(anyaddr6, src.Port())
}

// makeIPPorts returns a slice of valid, non-zero at most cap AddrPorts.
// The first element may be origipp AddrPort, if realips is empty or contains only unspecified IPs,
// or maybeIncludeOrig is true and origipp's IP family (or its X46 translation) is included in dialer's current config.
// It may add DNS64 prefix of the local network to IPv4 addresses while preserving raw IPv4 fallbacks.
func makeIPPorts(r dnsx.Resolver, ips []netip.Addr, origipp netip.AddrPort, maybeIncludeOrig bool, cap int) []netip.AddrPort {
	ptmode := settings.PtMode.Load()
	cantranslate := ptmode != settings.PtModeNone && !core.IsNil(r)
	// client sets force46 if the dialers report v4 but the underlying network is v6
	force46 := cantranslate && (ptmode == settings.PtModeForce || ptmode == settings.PtModeForce46)
	use4 := dialers.Use4()
	use6 := dialers.Use6()
	only6 := !use4 && use6
	want46 := cantranslate && (only6 || force46)

	origip := origipp.Addr().Unmap()
	origip, origIsLocal464 := undoLocal464(r, origip)
	origport := origipp.Port()
	orig4 := origip.Is4()
	orig6 := origip.Is6()
	var origippUnmapped netip.AddrPort
	if origip.IsValid() {
		origippUnmapped = netip.AddrPortFrom(origip, origport)
	} else if !origIsLocal464 {
		origippUnmapped = origipp
	}

	pref4, pref6 := use4, use6
	if use4 && use6 && origip.IsValid() {
		// happy-eyeballs from clients should take care of dialing both
		// families when both v4 and v6 routes are available; prefer origipp's family first.
		pref4 = orig4
		pref6 = orig6
	}

	var origipp46 netip.AddrPort
	if want46 && orig4 && ipok(origip) {
		if v6 := x46System(r, origip); ipok(v6) {
			origipp46 = netip.AddrPortFrom(v6, origport)
		}
	}

	useOrig46 := want46 && orig4 && ipok(origipp46.Addr())
	willIncludeOrig := maybeIncludeOrig && ipok(origip) && ((pref4 && orig4) || (pref6 && orig6) || useOrig46)

	var primary, secondary []netip.AddrPort
	// override alg-ip with the real-ips, keeping preferred family ahead of fail-safe/translated fallbacks
	for _, v := range ips { // may contain unspecified ips
		v, _ = undoLocal464(r, v)
		if !ipok(v) {
			continue
		}
		if v == origip && willIncludeOrig {
			// skip duplicate of origipp which will be included separately
			continue
		}
		if v.Is4() {
			if want46 {
				if v6 := x46System(r, v); ipok(v6) {
					ap6 := netip.AddrPortFrom(v6, origport)
					if force46 {
						primary = append(primary, ap6)
					} else {
						secondary = append(secondary, ap6)
					}
				}
			}
			ap4 := netip.AddrPortFrom(v, origport)
			if pref4 && !force46 {
				primary = append(primary, ap4)
			} else {
				secondary = append(secondary, ap4)
			}
		} else {
			ap6 := netip.AddrPortFrom(v, origport)
			if pref6 {
				primary = append(primary, ap6)
			} else {
				secondary = append(secondary, ap6)
			}
		}
	}

	if log.Verbose {
		log.V("com: makeIPPorts(v4? %t, v6? %t, pref4? %t, pref6? %t, 46? %t) for %v [orig46? %t %v]; tot: %d; in: %v, prim: %v, sec: %v",
			use4, use6, pref4, pref6, force46, origippUnmapped, useOrig46, origipp46, len(ips), ips, primary, secondary)
	}

	if len(primary) > 1 {
		primary = core.ShuffleInPlace(primary)
	}
	if len(secondary) > 1 {
		if want46 {
			// keep X46 IPv6 translations ahead of raw IPv4 fallbacks
			var sec6, sec4 []netip.AddrPort
			for _, ap := range secondary {
				if ap.Addr().Is6() {
					sec6 = append(sec6, ap)
				} else {
					sec4 = append(sec4, ap)
				}
			}
			if len(sec6) > 1 {
				sec6 = core.ShuffleInPlace(sec6)
			}
			if len(sec4) > 1 {
				sec4 = core.ShuffleInPlace(sec4)
			}
			secondary = append(sec6, sec4...)
		} else {
			secondary = core.ShuffleInPlace(secondary)
		}
	}

	out := make([]netip.AddrPort, 0, len(primary)+len(secondary)+2)
	seen := make(map[netip.AddrPort]struct{}, len(primary)+len(secondary)+2)
	addUnique := func(ap netip.AddrPort) {
		if !ap.IsValid() {
			return
		}
		if _, dup := seen[ap]; dup {
			return
		}
		seen[ap] = struct{}{}
		out = append(out, ap)
	}

	if willIncludeOrig {
		if useOrig46 {
			addUnique(origipp46)
		} else {
			addUnique(origippUnmapped)
		}
	}
	for _, ap := range primary {
		addUnique(ap)
	}
	if willIncludeOrig && useOrig46 {
		addUnique(origippUnmapped)
	}
	for _, ap := range secondary {
		addUnique(ap)
	}

	if len(out) > 0 {
		if cap > 0 && len(out) > cap {
			return out[:cap]
		}
		return out
	}

	if useOrig46 {
		if cap == 1 {
			return []netip.AddrPort{origipp46}
		}
		return []netip.AddrPort{origipp46, origippUnmapped}
	}
	if !origippUnmapped.IsValid() {
		return nil
	}
	return []netip.AddrPort{origippUnmapped}
}

// undoLocal464 de-NATs a tunnel-local Local464Resolver IPv6 address back to its embedded IPv4.
// Returns (v4, true) if valid, (netip.Addr{}, true) if it is a Local464 address that cannot be
// de-NATted (must never be dialed raw), or (ip, false) if it is not a Local464 address.
func undoLocal464(r dnsx.Resolver, ip netip.Addr) (netip.Addr, bool) {
	ip = ip.Unmap()
	if core.IsNil(r) || !ip.Is6() || !r.IsNat64(dnsx.Local464Resolver, ip) {
		return ip, false
	}
	v4 := r.X64(dnsx.Local464Resolver, ip).Unmap()
	if ipok(v4) && v4.Is4() {
		return v4, true
	}
	return netip.Addr{}, true
}

// x46System synthesizes an upstream NAT64 IPv6 address for ip4 via dnsx.System,
// rejecting any tunnel-local Local464Resolver prefix (64:ff9b:1:fffe::/96).
func x46System(r dnsx.Resolver, ip4 netip.Addr) netip.Addr {
	if core.IsNil(r) || !ipok(ip4) || !ip4.Is4() {
		return netip.Addr{}
	}
	v6 := r.X46(dnsx.System, ip4).Unmap()
	if !ipok(v6) || r.IsNat64(dnsx.Local464Resolver, v6) {
		return netip.Addr{}
	}
	return v6
}

func ipok(v netip.Addr) bool {
	return v.IsValid() && !v.IsUnspecified()
}

// algip may or may not be an actual alg ip.
// returned realips may be incoming algip itself or translated from algip,
// depending on whether alg is enabled (ref: undidAlg).
func (h *baseHandler) undoAlg(maybeAlg netip.Addr, cid, uid string) (undidAlg bool, realips, domains, probableDomains, blocklists string) {
	const forcePTR = true // force PTR (realip => algans) translation?
	anyTransport := dnsx.NoDNS
	r := h.resolver
	gw := r.Gateway()

	ipok := ipok(maybeAlg)
	didForce := false
	hasreal := false
	if ipok && gw != nil {
		domains, didForce = gw.PTR(maybeAlg, cid, uid, anyTransport, !forcePTR) // does NAT (algip => algans) translation
		if !didForce && len(domains) <= 0 {
			probableDomains, _ = gw.PTR(maybeAlg, cid, uid, anyTransport, forcePTR)
		}
		var ips []netip.Addr
		// ips will contain the incoming "algip" arg, in cases where alg is NOT enabled.
		ips, undidAlg = gw.X(maybeAlg, cid, uid)
		realips = dnsx.Netip2Csv(ips)
		hasreal = len(realips) > 0
		blocklists = gw.RDNSBL(maybeAlg)
	}
	// pick up corresponding domains from dialer's ipmap cache if none from gw.PTR
	if ipok && len(domains) <= 0 && len(probableDomains) <= 0 {
		if hosts := dialers.Ptr(maybeAlg); len(hosts) > 0 {
			probableDomains = strings.Join(hosts, ",")
		}
		if uid == SELF_UID {
			domains = probableDomains
			probableDomains = ""
		}
	}

	logwif4(cid, !hasreal)("com: %s: alg: undoAlg: for [%s] (gw? %t ok? %t, force? %t, withForce? %t) %s => %v (for %s + %s / block: %s)",
		h.proto, uid, gw != nil, undidAlg, didForce, forcePTR, maybeAlg, realips, domains, probableDomains, blocklists)
	return
}

// filterFamilyForDialingWithFailSafe filters out invalid IPs and IPs that are not
// of the family that the dialer is configured to use, and includes one excluded IP as a fail-safe if needed.
func (h *baseHandler) filterFamilyForDialingWithFailSafe(ipcsv string) (included []netip.Addr, excluded []netip.Addr, excludedIsIncluded bool) {
	included, excluded, excludedIsIncluded = filterFamilyForDialing(h.resolver, ipcsv)
	if !excludedIsIncluded && len(excluded) > 0 && len(included) > 0 {
		ptmode := settings.PtMode.Load()
		if ptmode == settings.PtModeForce || ptmode == settings.PtModeForce46 {
			// when PtMode forces protocol translation, include up to len(included)
			// excluded IPs so that both families are available for Happy Eyeballs
			n := min(len(included), len(excluded))
			included = append(included, excluded[:n]...)
			excluded = nil
		} else {
			// if not falling back, then include one excluded ip as a fail-safe
			included = append(included, core.ChooseOne(excluded))
		}
	}
	return included, excluded, excludedIsIncluded
}

// filterFamilyForDialing filters out invalid IPs and IPs that are not
// of the family that the dialer is configured to use.
func filterFamilyForDialing(r dnsx.Resolver, ipcsv string) (included []netip.Addr, excluded []netip.Addr, excludedIsIncluded bool) {
	if len(ipcsv) <= 0 {
		return
	}
	ips := dnsx.Csv2Netip(ipcsv)
	// assume ipv4 is available on ipv6-only network by the way of
	// any of the 4to6 mechanisms like 464Xlat, DNS64/NAT64, Teredo etc.
	use4 := dialers.Use4()
	use6 := dialers.Use6()
	has4 := false // filtered has v4?
	has6 := false // filtered has v6?
	invalids := 0
	var filtered, unfiltered []netip.Addr
	for _, ip := range ips {
		if !ip.IsValid() {
			invalids++
			continue
		}
		ip, wasLocal464 := undoLocal464(r, ip)
		if wasLocal464 && !ipok(ip) {
			invalids++
			continue
		}
		if use4 && ip.Is4() {
			filtered = append(filtered, ip)
			has4 = true
		} else if use6 && ip.Is6() {
			filtered = append(filtered, ip)
			has6 = true
		} else if ipok(ip) {
			// TODO: always include unspecified IPs as it is used by the client to make block/no-block decisions?
			// The above is not true anymore?
			unfiltered = append(unfiltered, ip)
		}
	}
	translated := false
	cantranslate := settings.PtMode.Load() != settings.PtModeNone
	if cantranslate && !core.IsNil(r) && use6 && len(filtered) <= 0 && len(unfiltered) > 0 && !has6 {
		// apply current dns64 prefix since there's no other v6 to dial
		for _, ip := range unfiltered {
			if ip.Is4() {
				if v6 := x46System(r, ip); ipok(v6) {
					filtered = append(filtered, v6)
					has6 = true
					translated = true
				}
			}
		}
	}
	// fail open: if no ipv4 then fallback to ipv6, and vice-versa.
	if len(filtered) <= 0 {
		excludedIsIncluded = true
		filtered = unfiltered
		unfiltered = nil
	}
	logwif(len(filtered) <= 0)("com: filterFamily(v4? %t / has4? %t, v6? %t / has6? %t, x? %t, fallback? %t): filtered: %d/%d; in: %v, out: %v, ignored: %v + %d",
		use4, has4, use6, has6, translated, excludedIsIncluded, len(filtered), len(ips), ips, filtered, unfiltered, invalids)
	return filtered, unfiltered, excludedIsIncluded
}

// returns conn-id, user-id, flow-id.
// all four values may be empty.
func (h *baseHandler) judge(decision *Mark, aux ...string) (cid, uid, fid string, pids []string) {
	if decision == nil {
		return
	}

	if len(decision.UID) > 0 {
		uid = decision.UID // may be SELF_UID or UNKNOWN_UID_STR
	} else {
		uid = UNKNOWN_UID_STR
	}
	cid = decision.CID
	fid = h.flowID(uid, aux...)

	if len(decision.PIDCSV) > 0 {
		for v := range strings.SplitSeq(decision.PIDCSV, ",") {
			v = strings.TrimSpace(v)
			if v == ipn.Block { // block overrides all other pids
				pids = []string{ipn.Block}
				return
			}
			if len(v) > 0 {
				pids = append(pids, v)
			}
		}
	}

	return
}

// copyMark returns a shallow copy of m so package-level sentinels
// (optionsBlock, optionsExit) and caller-owned Marks are never mutated in place.
func copyMark(m *Mark) *Mark {
	if m == nil {
		return &Mark{PIDCSV: ipn.Block}
	}
	cp := *m
	return &cp
}

// maybeReplaceDest replaces the target AddrPort with the IP in res, if res.IP is set and valid.
func (h *baseHandler) maybeReplaceDest(res *Mark, target *netip.AddrPort) bool {
	if res == nil || len(res.IP) <= 0 || target == nil {
		return false
	}
	if resip, err := netip.ParseAddr(res.IP); err == nil {
		// Unmap before ipok so IPv4-mapped unspecified (::ffff:0.0.0.0) is rejected.
		resip = resip.Unmap()
		if !ipok(resip) {
			return false
		}
		// if res.IP is set, then use it as the target
		if log.Debug {
			log.D4(res.CID, "%s: proxy: %s %s target instead of %s",
				h.proto, res.CID, resip, target)
		}
		*target = netip.AddrPortFrom(resip, target.Port())
		return true
	}
	return false
}

func (h *baseHandler) flowing(smm *FlowSummary) {
	h.listener.Flowing(smm.postMark())
}

func conn2str(a net.Conn, b net.Conn) string {
	ar := a.RemoteAddr()
	br := b.RemoteAddr()
	al := a.LocalAddr()
	bl := b.LocalAddr()
	// may empty out? go.dev/blog/unique
	// (a footnote about interning strings)
	s := core.UniqStr(fmt.Sprintf("a(%v->%v) => b(%v<-%v)", al, ar, bl, br))
	return s
}

func clos(c ...core.MinConn) {
	core.CloseConn(c...)
}

// ntoa returns the IP protocol number for the given network string.
func ntoa(n string) int32 {
	switch n {
	case "udp", "udp6", "udp4":
		return 17
	case "tcp", "tcp6", "tcp4":
		return 6
	case "icmp", "icmp4":
		return 1
	case "icmp6":
		return 58
	}
	return UNSUPPORTED_NETWORK
}

func isAnyBlockPid(pids []string) bool {
	return containsPid(pids, ipn.Block)
}

func isAnyBasePid(pids []string) bool {
	return containsPid(pids, ipn.Base)
}

func containsPid(pids []string, pid string) bool {
	return slices.Contains(pids, pid)
}

// TODO: loop tracker key must account for proto:ip:port not just proto:ip
func looptrackerKey(smm *FlowSummary) string {
	return smm.Proto + ":" + smm.Target
}

func extendc(c net.Conn, r time.Duration, w time.Duration) {
	if c != nil && core.IsNotNil(c) {
		if r == w {
			extend(c, r)
		} else {
			extendr(c, r)
			extendw(c, w)
		}
	}
}

func extend(c core.MinConn, t time.Duration) {
	if c != nil && core.IsNotNil(c) {
		if t <= 0 {
			_ = c.SetDeadline(time.Time{})
		} else {
			_ = c.SetDeadline(time.Now().Add(t))
		}
	}
}

func extendr(c core.MinConn, t time.Duration) {
	if c != nil && core.IsNotNil(c) {
		if t <= 0 {
			_ = c.SetReadDeadline(time.Time{})
		} else {
			_ = c.SetReadDeadline(time.Now().Add(t))
		}
	}
}

func extendw(c core.MinConn, t time.Duration) {
	if c != nil && core.IsNotNil(c) {
		if t <= 0 {
			_ = c.SetWriteDeadline(time.Time{})
		} else {
			_ = c.SetWriteDeadline(time.Now().Add(t))
		}
	}
}

func anyaddrFor(ipp netip.AddrPort) (proto, anyaddr string) {
	return ipn.AnyAddrForUDP(ipp)
}

func logev4(key string, err error) log.LogFn {
	if err == nil {
		return func(msg string, args ...any) { log.VV4(key, msg, args...) }
	}
	return func(msg string, args ...any) { log.E4(key, msg, args...) }
}

func logei(err error) log.LogFn {
	f := log.E
	if err == nil {
		f = log.I
	}
	return f
}

func logei4(key string, err error) log.LogFn {
	if err == nil {
		return func(msg string, args ...any) { log.I4(key, msg, args...) }
	}
	return func(msg string, args ...any) { log.E4(key, msg, args...) }
}

func logwif4(key string, cond bool) log.LogFn {
	if cond {
		return func(msg string, args ...any) { log.W4(key, msg, args...) }
	}
	return func(msg string, args ...any) { log.VV4(key, msg, args...) }
}

func logwif(cond bool) log.LogFn {
	if cond {
		return log.W
	}
	return log.VV
}

func logiif(cond bool) log.LogFn {
	if cond {
		return log.I
	}
	return log.VV
}

func pidstr(p ipn.Proxy) string {
	if p == nil {
		return ""
	}
	return p.ID()
}
