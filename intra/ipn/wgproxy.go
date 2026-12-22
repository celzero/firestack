// Copyright (c) 2023 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.
//
// This file incorporates work covered by the following copyright and
// permission notice:
//
//    SPDX-License-Identifier: MIT
//
//    Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.

// from: github.com/WireGuard/wireguard-go/blob/5819c6af/tun/netstack/tun.go

package ipn

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	x "github.com/celzero/firestack/intra/backend"
	"github.com/celzero/firestack/intra/core"
	"github.com/celzero/firestack/intra/ipn/multihost"
	"github.com/celzero/firestack/intra/ipn/wg"
	"github.com/celzero/firestack/intra/log"
	"github.com/celzero/firestack/intra/netstack"
	"github.com/celzero/firestack/intra/protect"
	"github.com/celzero/firestack/intra/settings"
	"github.com/miekg/dns"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const (
	// github.com/WireGuard/wireguard-go/blob/12269c276/device/queueconstants_android.go#L14
	// epsize is the size of the channel endpoint.
	epsize = 4096
	// eventssize is the size of the events channel.
	eventssize = 64
	// wgnic is the id of the WireGuard network interface.
	wgnic = 999
	// missing wg interface address.
	noaddr = ""

	pingThresholdMillis          = 5 * 1000 // 5s
	arbitraryWaitForViaHandshake = 3 * time.Second
	markTNTAfterMillis           = 20 * 1000 // TNT after 20s of no rcv after snd

	removeViaOnErrors = false
	resetDeviceOnTNT  = false
	// reset device if it is in TUP state (resuming...)
	resetDeviceOnTUP = false
	// referesh dns/remote (peer) endpoints multihost.MH values on TNT
	refreshMultihostOnTNT = false

	FAST = x.WGFAST

	refreshInterval    = 1 * time.Minute // refresh interval between onNotOKs
	minRefreshInterval = 5 * time.Second // hard refresh interval; roughly one re-send handshake timeout
)

var (
	// min mtu for ipv6
	minmtu6 = core.MinMtu6
	// min mtu for ipv4
	minmtu4 = core.MinMtu4
)

type wgifopts struct {
	ifaddrs, allowed []netip.Prefix
	searchdomains    []string
	willreplacepeers bool
	peers            map[string]device.NoisePublicKey
	dns              *multihost.MH
	eps              *multihost.MHMap
	mtu              int
	amnezia          *wg.Amnezia
}

type wgtun struct {
	ctx  context.Context
	done context.CancelFunc

	id    string // id
	hdl   uint64 // handle
	idhdl string // id+handle

	addrs         []netip.Prefix    // interface addresses
	stack         *stack.Stack      // stack fakes tun device for wg
	ep            *channel.Endpoint // reads and writes packets to/from stack
	ingress       chan *buffer.View // pipes ep writes to wg
	ingressMu     sync.Mutex        // serializes ingress sends with shutdown
	events        chan tun.Event    // wg specific tun (interface) events
	finalize      chan struct{}     // close signal for incoming packets
	once          sync.Once         // closer fn; exec exactly once
	preferOffload bool              // UDP GRO/GSO offloads
	since         atomic.Int64      // start time in unix millis

	px ProxyProvider

	// mutable fields

	// atomic.Pointer over different Proxy impls will work go.dev/play/p/2ovWbpkWO1f
	via    atomic.Pointer[core.WeakRef[Proxy]]
	viaUp  atomic.Bool // using via?
	direct protect.RDialer

	hasV4, hasV6 atomic.Bool // interface has ipv4/ipv6 routes?

	ignoreTUNClose atomic.Bool // set when re-using existing wgtun+wgep but with a new Device

	desiredmtu atomic.Uint32 // desired mtu
	netmtu     atomic.Uint32 // underlay network mtu

	rev core.MutexValue[netstack.GConnHandler] // reverser for local packets

	dns           atomic.Pointer[multihost.MH]    // dns resolver for this interface
	searchdomains atomic.Pointer[[]string]        // dns search domains for this interface
	remote        atomic.Pointer[multihost.MHMap] // peer (remote endpoint) addrs
	amnezia       atomic.Pointer[wg.Amnezia]      // amnezia/warp config, if any
	allowed       atomic.Pointer[[]netip.Prefix]  // allowed ips by all peers

	rt x.IpTree // route table for this interface

	uapicfg core.Volatile[string] // stores the last UAPI-formatted peer config

	refreshBa *core.Barrier[bool, string] // 1min refresh barrier

	// TODO: move status to a state-machine for all proxies
	status          atomic.Int32          // status of this interface
	statusReason    core.Volatile[string] // last state transition reason
	latestOpen      atomic.Int64          // last open time in unix millis
	latestRefresh   atomic.Int64          // last refresh time in unix millis
	latestPing      atomic.Int64          // last ping time in unix millis
	latestErr       core.Volatile[error]  // last open/dial err
	latestRxErr     core.Volatile[error]  // last rx error
	latestTxErr     core.Volatile[error]  // last tx error
	latestRead      atomic.Int64          // last read time in unix millis
	latestWrite     atomic.Int64          // last write time in unix millis
	latestGoodRead  atomic.Int64          // last successful read time (control or data) in unix millis
	latestGoodWrite atomic.Int64          // last successful write time (control or data) in unix millis
	latestGoodRx    atomic.Int64          // last successful rx (data) time in unix millis
	latestGoodTx    atomic.Int64          // last successful tx (data) time in unix millis
	latestRx        atomic.Int64          // last (successful or not) rx time in unix millis
	latestTx        atomic.Int64          // last (successful or not) tx time in unix millis
	errRx           atomic.Int64          // rx error count
	errTx           atomic.Int64          // tx error count
}

type wgconn interface {
	conn.Bind
	RemoteAddr() netip.AddrPort
	Pause() bool
	Resume() bool
	Closed() bool
}

var _ WgProxy = (*wgproxy)(nil)

type wgproxy struct {
	*wgtun                // implements Proxy and tun.Device
	*device.Device        // administers tun.Device and conn.Bind
	wgep           wgconn // implements conn.Bind via wgconn
}

type WgProxy interface {
	Proxy
	tun.Device
	update(id, txt string) (updated bool)
}

// Handle implements Proxy.
func (h *wgproxy) Handle() uint64 {
	// TODO: if wgdev is swappable / volatile, hdl needs to track that instead
	return h.hdl
}

// DialerHandle implements Proxy.
// TODO: DialerHandle should track wgconn, but it does not
func (h *wgproxy) DialerHandle() uint64 {
	via, up := h.getViaWithStatus()
	if up && via != nil {
		return via.Handle()
	}
	return h.hdl
}

// Dial implements Proxy.
func (h *wgproxy) Dial(network, address string) (c protect.Conn, err error) {
	// ProxyDial resolves address if needed; then dials into all resolved ips.
	// return dialers.ProxyDial(h.wgtun, network, address)
	return h.wgtun.Dial(network, address)
}

// DialBind implements Proxy.
func (h *wgproxy) DialBind(network, local, remote string) (c protect.Conn, err error) {
	// return dialers.ProxyDialBindh.wgtun, network, local, remote)
	return h.wgtun.DialBind(network, local, remote)
}

// Announce implements Proxy.
func (h *wgproxy) Announce(network, local string) (net.PacketConn, error) {
	return h.wgtun.Announce(network, local)
}

// Accept implements Proxy.
func (h *wgproxy) Accept(network, local string) (net.Listener, error) {
	return h.wgtun.Accept(network, local)
}

// BatchSize implements WgProxy
func (w *wgproxy) BatchSize() int {
	return w.wgtun.BatchSize()
}

// Close implements WgProxy
func (w *wgproxy) Close() error {
	// w.wgtun.Close() called by device.Close() via device.tun.Close()
	w.Device.Close()
	return nil
}

// Stop implements Proxy
func (w *wgproxy) Stop() error {
	log.I("proxy: wg: stopping(%s); status(%s)", w.tag(), pxstatus(w.status.Load()))
	return w.Close()
}

// GetAddr implements x.Proxy
func (h *wgproxy) GetAddr() string {
	dst := h.wgep.RemoteAddr()
	if !dst.IsValid() {
		return noaddr
	}
	return dst.String()
}

// onProtoChange implements Proxy
func (w *wgproxy) OnProtoChange(lp LinkProps) (string, bool) {
	oldmtu := w.netmtu.Swap(uint32(lp.mtu))
	oldrev := w.rev.Swap(lp.rev)
	setRev := settings.ExperimentalWireGuard.Load()
	w.setupReverserIfNeeded(setRev)
	log.V("proxy: wg: %s; lp changed; setReverser? %t, l3: %s, mtu %d=>%d, rev %X => %X",
		w.tag(), setRev, lp.l3, lp.mtu, oldmtu, oldrev, lp.rev)
	if err := w.Refresh(); err != nil {
		log.W("proxy: wg: %s; lp changed; err: %v", w.tag(), err)
		// TODO: return w.cfg, true
	}
	return "", false // do not re-add this refreshed wg
}

// Ping implements Proxy
// As backpressure, pings are sent once in a 5s period.
func (w *wgproxy) Ping() bool {
	status := w.status.Load()
	if err := candial2(status); err != nil {
		log.V("proxy: wg: %s ping: err %v, status(%d)", w.tag(), err, pxstatus(status))
		return false
	}

	var viaOK bool
	if via := w.getViaIfDialed(); via != nil {
		viaOK = via.Ping()
	}

	now := now()
	then := w.latestPing.Load()
	neversent := then == 0
	recent := then+pingThresholdMillis < now
	if (neversent || !recent) && w.latestPing.CompareAndSwap(then, now) {
		// keepalive are empty packets but always padded to 16 bytes
		// github.com/bepass-org/warp-plus/blob/12269c2761/wireguard/device/noise-protocol.go#L67
		// github.com/wireguard/wireguard-go/blob/12269c2761/wireguard/device/send.go#L543
		// WireGuard: Next Generation Kernel Network Tunnel, rev e2da747, section 6.5
		w.Device.SendKeepalivesToPeersWithCurrentKeypair()
		log.D("proxy: wg: %s ping: via OK? %t", w.tag(), viaOK)
		return true
	} else {
		log.VV("proxy: wg: %s ping: skipped; soon? %t / neversent? %t / concurrent %d; via OK? %t",
			w.tag(), !recent, neversent, then, viaOK)
	}
	return false
}

func waitForViaHandshake() {
	time.Sleep(arbitraryWaitForViaHandshake)
}

func waitForDeviceUp() {
	waitForViaHandshake()
}

func waitForMultihostRefresh() {
	waitForViaHandshake()
}

// onNotOK implements Proxy.
func (w *wgproxy) onNotOK() (didRefresh, allok bool) {
	s := w.status.Load()
	if err := candial2(s); err != nil { // stopped or paused
		log.E("proxy: wg: %s onNotOK: %s; status %s; why? %v", w.tag(), pxstatus(s), err)
		return
	}

	// TODO: skip on s == TUP?
	if w.tooyoung() {
		log.VV("proxy: wg: %s onNotOK: too young; status %s", w.tag(), pxstatus(s))
	}

	var didPing, hasVia, viaDidRefresh, viaOK bool

	if via := w.getViaIfDialed(); via != nil {
		hasVia = true
		viaDidRefresh, viaOK = via.onNotOK()
	}

	var err error
	if viaDidRefresh {
		waitForViaHandshake() // wait for via to be OK
		err = w.Refresh()
		didRefresh = true
		allok = err == nil
	} else {
		v, did := w.refreshBa.Do(w.who(), func() (bool, error) {
			rerr := w.Refresh()
			return rerr == nil, rerr
		})
		if v != nil {
			didRefresh = did == core.Anew
			allok = v.Val
			err = v.Err
		} else {
			err = core.ErrNoFruitOfLabour
		}
	}
	if !didRefresh { // attempt Ping if refresh skipped by the barrier
		allok = w.Ping() // ping / sendkeepalive is async
		didPing = true
	}
	loged(err)("proxy: wg: %s; onNotOK: refresh? %t+%t; ping? %t; hasVia? %t; ok? %t+%t; status? %s; err? %v",
		w.tag(), viaDidRefresh, didRefresh, didPing, hasVia, viaOK, allok, pxstatus(s), err)
	return
}

func (w *wgproxy) tooyoung() bool {
	return now()-w.latestOpen.Load() < ageThreshold.Milliseconds()
}

// Refresh implements Proxy.
func (w *wgproxy) Refresh() (err error) {
	status := w.status.Load()

	// todo: Refresh may be called by hop-related changes which may result in one Refresh calls too many.
	if err := candial2(status); err != nil {
		log.W("proxy: wg: %s refresh failed; status(%s)", w.tag(), pxstatus(status))
		return err
	}

	// TODO: skip on s == TUP?
	if w.tooyoung() {
		log.VV("proxy: wg: %s refreshing... too young; status(%s)", w.tag(), pxstatus(status))
	}

	now := now()
	lastRefresh := w.latestRefresh.Load()
	if now-lastRefresh < minRefreshInterval.Milliseconds() {
		log.VV("proxy: wg: %s refresh skipped; done recently; status(%s)", w.tag(), pxstatus(status))
		return // TODO: err?
	}

	w.latestRefresh.Store(now)
	resetDevice := (resetDeviceOnTNT && status == TNT) ||
		(resetDeviceOnTUP && status == TUP)

	w.latestPing.Store(0) // reset latest ping time

	n := w.dns.Load().Refresh()
	nn := w.remote.Load().Refresh()

	waitForMultihostRefresh()

	via := w.getVia()
	viaOK, didWait := false, false
	if via != nil {
		var viaDidRefresh bool
		if viaDidRefresh, viaOK = via.onNotOK(); viaDidRefresh {
			waitForViaHandshake()
			didWait = true
		}
	}

	err = w.resetMtu(via)
	// for now, never reset since resetDeviceOnTNT is false
	resetDevice = resetDevice && w.wgtun.ignoreTUNClose.CompareAndSwap(false, true)
	if resetDevice {
		// Close the old device before creating the new one.
		// w.Device.Down() already set bind.ipv4/ipv6 to nil, so Close() is a
		// near no-op on the bind here. Doing it in the other order would have
		// Close() re-enter Down() and close the bind that newdevice just opened.
		w.Device.Close() // tun.Close() is ignored via ignoreTUNClose
		w.events <- tun.EventUp
		w.Device = newdevice(w.wgtun, w.wgep) // TODO: core.Volatile[device.Device]
	} else {
		// err = w.Device.Down()
		// prefer sending commands over the events channel to prevent
		// racing Up/Down calls via Refresh and other funcs that could
		// be called concurrenctly by client code and/or internal code.
		w.events <- tun.EventDown
		// err = w.Device.Up()
		w.events <- tun.EventUp

		waitForDeviceUp() // arbitrary wait for device to be up before sending ipcset

		// Re-apply peer config so wireguard device uses freshly resolved endpoint IPs.
		// remote.Refresh() above may have updated IPs; Device.Up() alone does not
		// re-call ParseEndpoint, so peers would keep sending handshakes to stale IPs.
		w.redoPeers()
	}

	// not required since wgconn:NewBind() is namespace aware
	// bindok := bindWgSockets(w.ID(), w.remote.AnyAddr(), w.wgdev, w.ctl)
	logei(err)("proxy: wg: %s: refresh done; len(dns): %d, len(peer): %d; viaOK? %t, didWait? %t / reset? %t / status: %s => %s; elapsed: %s; err? %v",
		w.tag(), n, nn, viaOK, didWait, resetDevice, pxstatus(status), pxstatus(w.Status()), core.FmtUnixMillisAsPeriod(now), err)
	return
}

func (w *wgproxy) redoPeers() {
	w.wgtun.ipcset(w.Device)
}

func (h *wgtun) ipcset(d *device.Device) {
	if cfg := h.uapicfg.Load(); len(cfg) > 0 {
		cpcfg := strings.Clone(cfg)       // copies string
		_, _ = wgIfConfigOf(h.id, &cpcfg) // removes non-uapi fields
		ipcerr := d.IpcSet(cpcfg)
		logei(ipcerr)("proxy: wg: %s: ipcset: re-apply; err %v", h.tag(), ipcerr)
		return
	}
	log.E("proxy: wg: %s: ipcset: missing uapicfg", h.tag())
}

func (h *wgproxy) Dialer() protect.RDialer {
	return h
}

func preferOffload(id string) bool {
	return strings.HasPrefix(id, FAST)
}

func stripPrefixIfNeeded(id string) string {
	return strings.TrimPrefix(id, FAST)
}

// canUpdate checks if the existing tunnel can be updated in-place;
// that is, incoming interface config is compatible with the existing tunnel,
// regardless of whether peer config has changed (which can be updated in-place).
// Note: Clients must re-add DNS transport if DNS config has changed.
func (w *wgproxy) update(id, txt string) (ok bool) {
	const reused = true // can update in-place; reuse existing tunnel
	const anew = false  // cannot update in-place; create new tunnel
	status := w.status.Load()
	if status == END {
		log.W("proxy: wg: update(%s<>%s): END; status(%s)", id, w.who(), pxstatus(status))
		return anew
	}
	if status == TNT {
		log.W("proxy: wg: update(%s<>%s): TNT; status(%s) - marking session as un-updatable", id, w.who(), pxstatus(status))
		return anew
	}
	if w.wgep.Closed() {
		log.W("proxy: wg: update(%s<>%s): conn closed; status(%s)", id, w.who(), pxstatus(status))
		return anew
	}

	incomingPrefersOffload := preferOffload(id)
	if incomingPrefersOffload != w.preferOffload {
		log.W("proxy: wg: update(%s<>%s): failed; preferOffload() %t != %t", id, w.who(), incomingPrefersOffload, w.preferOffload)
		return anew
	}

	// str copy: go.dev/play/p/eO814kGGNtO
	cptxt := strings.Clone(txt)
	opts, err := wgIfConfigOf(w.id, &cptxt)
	if err != nil {
		log.W("proxy: wg: update(%s<>%s): err: %v", id, w.who(), err)
		return anew
	}

	opts.dns.Build() // resolve dns names now (async if addrs already exist) so EqualAddrs below is meaningful

	curdns := w.dns.Load()
	if !curdns.EqualAddrs(opts.dns) {
		log.W("proxy: wg: update(%s<>%s): failed; dns changed; old %v, new %v; must re-add DNS",
			id, w.who(), curdns.Addrs(), opts.dns.Addrs())
		// requires client to call intra.AddProxyDNS via OnProxyAdded
		// that's called after proxifier.add() is complete.
		return anew
	}

	if opts.willreplacepeers {
		// Must remove current remote endpoint and add new ones
		log.W("proxy: wg: update(%s<>%s): peers will be replaced", id, w.who())
	}

	if err := w.setRoutes(opts.ifaddrs); err != nil {
		log.W("proxy: wg: update(%s<>%s): failed; setRoutes: %v", id, w.who(), err)
		return anew
	}

	if log.Debug {
		if !w.amnezia.Load().Same(opts.amnezia) {
			log.D("proxy: wg: update(%s<>%s): failed; amnezia %v != %v",
				id, w.who(), opts.amnezia, w.amnezia.Load())
		}
	}

	maybeNewMtu := calcTunMtu(opts.mtu) // only for logging

	// reusing existing tunnel (interface config unchanged)
	// but peer config may have changed!
	log.I("proxy: wg: update: (%s<>%s): reuse; mtu: %d=>%d, allowed: %d=>%d; peers: %d; dns: %d=>%d; endpoint: %d=>%d (%s => %s)",
		id, w.who(), w.ep.MTU(), maybeNewMtu, w.rt.Len(), len(opts.allowed), len(opts.peers), w.dns.Load().Len(), opts.dns.Len(),
		w.remote.Load().Len() /*remote.Load may return nil*/, opts.eps.Len(), w.remote.Load().Endpoints(), opts.eps.Endpoints())

	w.allowedIPs(opts.allowed)
	w.remote.Store(opts.eps)  // requires refresh (wg.Conn:ParseEndpoint must be re-called)
	w.remote.Load().Refresh() // resolve endpoints now so ParseEndpoint below sees valid IPs
	w.dns.Store(opts.dns)     // requires refresh (client must also re-add via intra.AddDNSProxy)
	w.searchdomains.Store(&opts.searchdomains)
	w.desiredmtu.Store(uint32(opts.mtu)) // requires reset; [NOMTU, MAXMTU)
	w.amnezia.Store(opts.amnezia)
	w.resetMtu(w.getVia())

	ipcerr := w.Device.IpcSet(cptxt)
	if ipcerr != nil {
		log.W("proxy: updating wg(%s<>%s) ipcset; err %v", id, w.who(), ipcerr)
		return anew
	}
	// wgconn, if paused, must remain paused
	// w.Device is assumed to be Up? Send an EventDown first?
	w.events <- tun.EventUp // re-apply interface config to wg device
	w.uapicfg.Store(txt)    // persist the updated UAPI peer config

	return reused
}

func (w *wgtun) allowedIPs(allowed []netip.Prefix) {
	w.rt.Clear()
	for _, ipnet := range allowed {
		w.rt.Set(ipnet.String(), w.id)
	}
	w.allowed.Store(&allowed)
	// TODO: remove IPs on peer replace
	// TODO: remove IPs on peer update
}

// setSince resets the since time for this proxy (useful in re-add/update scenarios).
func (w *wgtun) setSince(unixmillis int64) {
	w.since.Store(unixmillis)
}

func wglogger(w *wgtun) *device.Logger {
	tag := WG + "#" + w.idhdl
	logger := &device.Logger{
		Verbosef: log.Of(tag, log.V2),
		Errorf:   log.Of(tag, log.E2),
	}
	return logger
}

func wgIfConfigOf(id string, txtptr *string) (opts wgifopts, err error) {
	txt := *txtptr
	pcfg := strings.Builder{}
	r := bufio.NewScanner(strings.NewReader(txt))
	opts.dns = multihost.New(id + "dns")
	opts.eps = multihost.NewMap(id + "endpoint")
	opts.peers = make(map[string]device.NoisePublicKey)
	opts.amnezia = wg.NewAmnezia(id)
	opts.mtu = MAXMTU // auto
	opts.allowed = make([]netip.Prefix, 0)

	var currentPeer *multihost.MH
	for r.Scan() {
		line := r.Text()
		if len(line) <= 0 {
			// Blank line means terminate operation.
			if (len(opts.ifaddrs) <= 0) || (opts.dns.Len() <= 0) || (opts.mtu <= 0) {
				err = errProxyConfig
			}
			return
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			err = fmt.Errorf("proxy: wg: %s failed to parse line %q", id, line)
			return
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.ToLower(strings.TrimSpace(v))

		// process interface & peer config; Address, DNS, ListenPort, MTU, Allowed IPs, Endpoint
		// github.com/WireGuard/wireguard-android/blob/713947e432/tunnel/src/main/java/com/wireguard/config/Interface.java#L232
		// github.com/WireGuard/wireguard-android/blob/713947e432/tunnel/src/main/java/com/wireguard/config/Peer.java#L176
		switch k {
		case "replace_peers":
			opts.willreplacepeers = v == "true" || v == "1"
			log.D("proxy: wg: %s ifconfig: skipping key %q", id, k)
			pcfg.WriteString(line + "\n")
		case "address": // may exist more than once
			if err = loadIPNets(id, &opts.ifaddrs, v); err != nil {
				return
			}
		case "dns": // may exist more than once: github.com/celzero/rethink-app/issues/1298
			if err = loadDNS(id, opts.dns, &opts.allowed, &opts.searchdomains, v); err != nil {
				return
			}
		case "mtu":
			maxxed := false
			if len(v) <= 0 || v == AUTOMTU || v == AUTOMTU2 {
				opts.mtu = MAXMTU
				maxxed = true
			} else if opts.mtu, err = strconv.Atoi(v); err != nil {
				return
			}
			if opts.mtu < NOMTU { // negative
				opts.mtu = MAXMTU
				maxxed = true
			}
			loged(err)("proxy: wg: %s ifconfig: mtu %s => %d; maxxed? %t",
				id, v, opts.mtu, maxxed)
		case "allowed_ip": // may exist more than once
			if err = loadIPNets(id, &opts.allowed, v); err != nil {
				log.E("proxy: wg: %s ifconfig: parse allowed ip err %q: %v", id, v, err)
				return
			}
			// peer config: carry over allowed_ips
			log.D("proxy: wg: %s ifconfig: skipping key %q", id, k)
			pcfg.WriteString(line + "\n")
		case "endpoint": // may exist more than once
			// TODO: endpoint could be v4 or v6 or a hostname
			n := loadMH(currentPeer, v) // append endpoints
			log.D("proxy: wg: %s ifconfig: endpoints(%d) %s", id, n, v)

			// peer config: carry over endpoints
			log.D("proxy: wg: %s ifconfig: skipping key %q", id, k)
			pcfg.WriteString(line + "\n")
		case "public_key":
			var exx error
			var peerkey device.NoisePublicKey
			if exx = peerkey.FromHex(v); exx == nil {
				opts.peers[v] = peerkey
			}
			// peer config: carry over public keys
			loged(exx)("proxy: wg: %s ifconfig: processing key %q=%s, err? %v", id, k, pfxsfx(v), exx)
			pcfg.WriteString(line + "\n")
			finalizeMH(opts.eps, currentPeer)
			if len(v) > 8 {
				v = v[:8]
			}
			// a public_key line points to a transition to a new peer
			// github.com/WireGuard/wireguard-go/blob/12269c2761/device/uapi.go#L295
			currentPeer = multihost.New(id + ":" + v) // next peer
		case "client_id":
			// only for warp: blog.cloudflare.com/warp-technical-challenges
			// When we begin a WireGuard session we include our clientid field
			// which is provided by our authentication server which has to be
			// communicated with to begin a WARP session.
			// Though the open source Cloudflare WARP boring-tun impl does not do so:
			// github.com/cloudflare/boringtun/blob/64a2fc7c63/boringtun/src/noise/handshake.rs#L734
			if b, err := base64.StdEncoding.DecodeString(v); err == nil && len(b) == 3 {
				// github.com/WireGuard/wireguard-go/blob/12269c2761/device/send.go#L456
				// github.com/WireGuard/wireguard-go/blob/12269c2761/device/noise-protocol.go#L56
				h1 := append([]byte{device.MessageInitiationType}, b...)
				h2 := append([]byte{device.MessageResponseType}, b...)
				h3 := append([]byte{device.MessageCookieReplyType}, b...)
				h4 := append([]byte{device.MessageTransportType}, b...)
				// overwrite the 3 reserved bytes on all packets
				// github.com/bepass-org/warp-plus/blob/19ac233cc6/wireguard/device/receive.go#L138
				opts.amnezia.H1 = binary.LittleEndian.Uint32(h1)
				opts.amnezia.H2 = binary.LittleEndian.Uint32(h2)
				opts.amnezia.H3 = binary.LittleEndian.Uint32(h3)
				opts.amnezia.H4 = binary.LittleEndian.Uint32(h4)
				log.D("proxy: wg: %s ifconfig: clientid(%d) %v", id, len(b), b)
			} else {
				log.W("proxy: wg: %s ifconfig: clientid(%v) %d == 3?; err: %v",
					id, v, len(b), err)
			}
		case "jc":
			// github.com/amnezia-vpn/amneziawg-go/blob/2e3f7d122c/device/uapi.go#L286
			jc, _ := strconv.Atoi(v)
			opts.amnezia.Jc = uint16(jc)
		case "jmin":
			jmin, _ := strconv.Atoi(v)
			opts.amnezia.Jmin = uint16(jmin)
		case "jmax":
			jmax, _ := strconv.Atoi(v)
			opts.amnezia.Jmax = uint16(jmax)
		case "s1":
			s1, _ := strconv.Atoi(v)
			opts.amnezia.S1 = uint16(s1)
		case "s2":
			s2, _ := strconv.Atoi(v)
			opts.amnezia.S2 = uint16(s2)
		case "h1":
			h1, _ := strconv.ParseUint(v, 10, 32)
			opts.amnezia.H1 = uint32(h1)
		case "h2":
			h2, _ := strconv.ParseUint(v, 10, 32)
			opts.amnezia.H2 = uint32(h2)
		case "h3":
			h3, _ := strconv.ParseUint(v, 10, 32)
			opts.amnezia.H3 = uint32(h3)
		case "h4":
			h4, _ := strconv.ParseUint(v, 10, 32)
			opts.amnezia.H4 = uint32(h4)
		default:
			log.D("proxy: wg: %s ifconfig: skipping key %q", id, k)
			pcfg.WriteString(line + "\n")
		}
	}
	finalizeMH(opts.eps, currentPeer)
	*txtptr = pcfg.String()
	if err == nil && len(opts.ifaddrs) <= 0 || opts.dns.Len() <= 0 || opts.mtu <= NOMTU {
		err = errProxyConfig
	}
	loged(err)("proxy: wg: %s; addr: %d, dns: %d, mtu: %d, eps: %d; amnezia: %s; allowed: %d; peers: %d",
		id, len(opts.ifaddrs), opts.dns.Len(), opts.mtu, opts.eps.Len(), opts.amnezia, len(opts.allowed), len(opts.peers))
	return
}

func finalizeMH(m *multihost.MHMap, currentPeer *multihost.MH) bool {
	if currentPeer == nil {
		return false
	}
	return m.Put(currentPeer)
}

func loadMH(mh *multihost.MH, v string) int {
	if mh == nil || len(v) <= 0 {
		return 0
	}
	vv := strings.Split(v, ",")
	return mh.Add(vv) // vv may be host:port, ip:port, host, or ip
}

func loadDNS(id string, mh *multihost.MH, allowed *[]netip.Prefix, searchdomains *[]string, value string) error {
	seen := make(map[string]struct{}, len(*searchdomains))
	for _, domain := range *searchdomains {
		seen[domain] = struct{}{}
	}

	for token := range strings.SplitSeq(value, ",") {
		token = strings.TrimSpace(token)
		if len(token) == 0 {
			continue
		}
		if addr, err := netip.ParseAddr(token); err == nil {
			mh.Add([]string{token})
			*allowed = append(*allowed, netip.PrefixFrom(addr, addr.BitLen()))
			continue
		} else if addrport, err := netip.ParseAddrPort(token); err == nil {
			mh.Add([]string{token})
			addr := addrport.Addr()
			*allowed = append(*allowed, netip.PrefixFrom(addr, addr.BitLen()))
			continue
		}

		domain := strings.TrimSuffix(token, ".")
		_, ok := dns.IsDomainName(domain)
		if len(domain) == 0 || !ok {
			log.W("proxy: wg: %s invalid dns server or search domain %q", id, token)
		} else if _, exists := seen[domain]; !exists {
			*searchdomains = append(*searchdomains, domain)
			seen[domain] = struct{}{}
		}
	}
	return nil
}

func loadIPNets(id string, out *[]netip.Prefix, v string) (err error) {
	var ip netip.Addr
	// may be a csv: "172.1.0.2/32, 2000:db8::2/128"
	for str := range strings.SplitSeq(v, ",") {
		var ipnet netip.Prefix
		str = strings.TrimSpace(str)
		if ip, err = netip.ParseAddr(str); err != nil {
			if ipnet, err = netip.ParsePrefix(str); err != nil {
				break
			}
			*out = append(*out, ipnet)
		} else { // add prefix to address
			if ipnet, err = ip.Prefix(ip.BitLen()); err != nil {
				break
			}
			*out = append(*out, ipnet)
		}
	}
	loged(err)("proxy: wg: %s: loaded ipnets %d (err? %v) from %s", id, len(*out), err, v)
	return
}

// ref: github.com/WireGuard/wireguard-android/blob/713947e432/tunnel/tools/libwg-go/api-android.go#L76
func NewWgProxy(pctx context.Context, id string, ctl protect.Controller, px ProxyProvider, lp LinkProps, cfg string) (*wgproxy, error) {
	ogcfg := strings.Clone(cfg)
	opts, err := wgIfConfigOf(id, &cfg)
	if err != nil {
		log.E("proxy: wg: %s failure getting opts from config %v", id, err)
		return nil, err
	}

	opts.dns.Build() // resolve dns names now (async if addrs already exist)
	opts.eps.Build() // resolve peer endpoints now so ParseEndpoint below sees valid IPs

	wgtun, err := makeWgTun(pctx, id, ogcfg, ctl, px, lp, opts)
	if err != nil {
		log.E("proxy: wg: %s failed to create tun %v", id, err)
		return nil, err
	}

	var wgep wgconn
	if wgtun.preferOffload {
		wgep = wg.NewEndpoint2(pctx, wgtun.who(), wgtun.serve, &wgtun.remote, wgtun.listener, &wgtun.amnezia)
	} else {
		wgep = wg.NewEndpoint(pctx, wgtun.who(), wgtun.serve, &wgtun.remote, wgtun.listener, &wgtun.amnezia)
	}

	wgdev := newdevice(wgtun, wgep)

	w := &wgproxy{
		wgtun, // stack
		wgdev, // device
		wgep,  // endpoint
	}

	context.AfterFunc(pctx, func() { _ = w.Close() })

	log.D("proxy: wg: new %s; addrs(%v) mtu(%d/%d) peers(%d) / v4(%t) v6(%t)",
		wgtun.tag(), opts.ifaddrs, opts.mtu, w.ep.MTU(), len(opts.peers), wgtun.IP4(), wgtun.IP6())

	return w, nil
}

func newdevice(wgtun *wgtun, wgep wgconn) *device.Device {
	wgdev := device.NewDevice(wgtun, wgep, wglogger(wgtun))

	wgtun.ipcset(wgdev) // apply initial config to device

	// github.com/WireGuard/wireguard-android/blob/713947e432/tunnel/tools/libwg-go/api-android.go#L99
	wgdev.DisableSomeRoamingForBrokenMobileSemantics()

	// not needed: tun.EventUp is already queued by makeWgTun()
	// which will be consumed by wireguard's RoutineTUNEventReader
	// started by device.NewDevice()
	// err = wgdev.Up()
	// TODO: wait for wgconn to open?
	log.I("proxy: wg: %s new device created %s", wgtun.tag(), core.LocStr(wgdev))
	return wgdev
}

func (t *wgtun) setupReverserIfNeeded(set bool) (didSet bool) {
	s := t.stack
	id := t.id
	rev := t.rev.Load()

	if rev != nil && set {
		// inbound (aka reverse outbound)
		netstack.OutboundTCP(id, s, rev.TCP())
		netstack.OutboundUDP(id, s, rev.UDP())
		log.I("proxy: wg: %s rev @ %X enabled", t.tag(), rev)
		return true
	} // do not use reverser

	logeif(set)("proxy: wg: %s remove rev; must set? %t", t.tag(), set)

	netstack.OutboundTCP(id, s, nil) // unset
	netstack.OutboundUDP(id, s, nil) // unset
	return false
}

func (w *wgtun) getVia() (v Proxy) {
	if ref := w.via.Load(); ref != nil {
		v = ref.Load()
		if v != nil && core.IsNotNil(v) {
			return v
		}
	}
	return nil
}

func (w *wgtun) getViaWithStatus() (v Proxy, up bool) {
	up = w.viaUp.Load()
	v = w.getVia()
	return
}

func (w *wgtun) getViaIfDialed() Proxy {
	if v, up := w.getViaWithStatus(); up && v != nil && core.IsNotNil(v) {
		return v
	}
	return nil
}

// who returns unique id of this proxy
func (w *wgtun) who() string {
	return w.idhdl
}

// who concats id of this proxy & status of its via
func (w *wgtun) tag() string {
	return w.who() + " (" + w.viaStatus() + ")"
}

func (w *wgtun) viaStatus() (s string) {
	v, up := w.getViaWithStatus()
	if vid := idstr(v); len(vid) > 0 {
		s += vid
		if up {
			s += "/up"
		} else {
			s += "/down"
		}
	} else {
		s += "novia/zz"
	}
	return s
}

func (t *wgtun) maybeSpoof(spoof bool) {
	log.I("proxy: wg: %s spoofing? %t", t.tag(), spoof)
	// github.com/xjasonlyu/tun2socks/blob/31468620e/core/stack.go#L80
	_ = t.stack.SetSpoofing(wgnic, spoof)
	// github.com/tailscale/tailscale/blob/c4d0237e5c/wgengine/netstack/netstack.go#L345-L350
	_ = t.stack.SetPromiscuousMode(wgnic, spoof)
}

// ref: github.com/WireGuard/wireguard-go/blob/469159ecf7/tun/netstack/tun.go#L54
func makeWgTun(pctx context.Context, id, cfg string, ctl protect.Controller, px ProxyProvider, lp LinkProps, ifopts wgifopts) (*wgtun, error) {
	ctx, done := context.WithCancel(pctx)

	allowIncoming := settings.ExperimentalWireGuard.Load()
	opts := stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol6, icmp.NewProtocol4},
		HandleLocal:        !allowIncoming,
	}

	minmtu := minmtu6 // ip6 or ip6 or ip4+ip6
	if lp.l3 == settings.IP4 {
		minmtu = minmtu4 // ip4
	}

	tunMtu := reconcileMtu(lp.mtu, ifopts.mtu, minmtu)
	if tunMtu <= NOMTU {
		done()
		return nil, errNoMtu
	}

	id2 := stripPrefixIfNeeded(id)
	s := stack.New(opts)
	ep := channel.New(epsize, uint32(tunMtu), "")
	netstack.SetNetstackOpts(s)

	t := &wgtun{
		ctx:      ctx,
		done:     done,
		id:       id2,
		addrs:    ifopts.ifaddrs,
		ep:       ep,
		stack:    s,
		events:   make(chan tun.Event, eventssize),
		ingress:  make(chan *buffer.View, epsize),
		finalize: make(chan struct{}), // always unbuffered
		direct:   protect.MakeNsRDial(id, ctx, ctl),
		px:       px,

		rt:            x.NewIpTree(), // must be set to allowedaddrs
		preferOffload: preferOffload(id),
		refreshBa:     core.NewBarrier[bool](ctx, "wg.r.bar."+id, refreshInterval),
	}
	t.rev.Store(lp.rev)
	t.since.Store(now())
	t.status.Store(TUP)
	t.uapicfg.Store(cfg)
	t.dns.Store(ifopts.dns)
	t.searchdomains.Store(&ifopts.searchdomains)
	t.remote.Store(ifopts.eps) // may be nil
	t.allowed.Store(&ifopts.allowed)
	t.amnezia.Store(ifopts.amnezia)
	t.hdl = core.Loc(t)
	t.idhdl = id2 + ":" + core.LocStr(t)
	t.latestRefresh.Store(t.since.Load())
	t.desiredmtu.Store(uint32(ifopts.mtu))
	t.netmtu.Store(uint32(lp.mtu))
	t.allowedIPs(ifopts.allowed)

	// TODO: wgnic := s.NextNICID()
	// see WriteNotify below
	ep.AddNotify(t)

	if err := s.CreateNIC(wgnic, ep); err != nil {
		done()
		ep.Close()
		s.Destroy()
		return nil, fmt.Errorf("wg: %s create nic: %v", t.who(), err)
	}

	settings.ExperimentalWireGuard.On(ctx, func(yn bool) {
		t.maybeSpoof(yn)
		t.setupReverserIfNeeded(yn)
	})

	if err := t.setRoutes(ifopts.ifaddrs); err != nil {
		done()
		s.Destroy() // also closes ep via NIC removal
		return nil, err
	}

	// commence the wireguard state machine the second Device is created
	t.events <- tun.EventUp

	if4, if6 := netstack.StackAddrs(s, wgnic)
	log.I("proxy: wg: %s tun: created; handleLocal[%t]; dns[%s]; dst[%s]; mtu[%d]; ifaddrs[%v / %v]; amnezia[%t]",
		t.tag(), !allowIncoming, ifopts.dns, ifopts.eps, tunMtu, if4, if6, ifopts.amnezia.Set())

	return t, nil
}

func (t *wgtun) setRoutes(ifaddrs []netip.Prefix) error {
	has4, has6 := false, false
	processed := make(map[netip.Prefix]bool)
	// clear existing addresses
	if addr4, err := t.stack.GetMainNICAddress(wgnic, ipv4.ProtocolNumber); err == nil {
		log.I("proxy: wg: %s replacing permanent addr4(%d) %v", t.tag(), wgnic, addr4.Address)
		t.stack.RemoveAddress(wgnic, addr4.Address)
	}
	if addr6, err := t.stack.GetMainNICAddress(wgnic, ipv6.ProtocolNumber); err == nil {
		log.I("proxy: wg: %s replacing permanent addr6(%d) %v", t.tag(), wgnic, addr6.Address)
		t.stack.RemoveAddress(wgnic, addr6.Address)
	}
	for _, ipnet := range ifaddrs {
		ip := ipnet.Addr()
		if processed[ipnet] {
			log.W("proxy: wg: %s skipping duplicate ip %v for ifaddr %v",
				t.tag(), ip, ipnet)
			continue
		}
		processed[ipnet] = true

		var protoid tcpip.NetworkProtocolNumber
		var nsaddr tcpip.Address
		if ip.Is4() {
			protoid = ipv4.ProtocolNumber
			nsaddr = tcpip.AddrFrom4(ip.As4())
			has4 = true
		} else if ip.Is6() {
			protoid = ipv6.ProtocolNumber
			nsaddr = tcpip.AddrFrom16(ip.As16())
			has6 = true
		}
		ap := tcpip.AddressWithPrefix{
			Address:   nsaddr,
			PrefixLen: ipnet.Bits(),
		}
		protoaddr := tcpip.ProtocolAddress{
			Protocol:          protoid,
			AddressWithPrefix: ap,
		}
		if err := t.stack.AddProtocolAddress(wgnic, protoaddr, stack.AddressProperties{}); err != nil {
			return fmt.Errorf("wg: %s add (v4? %t) addr(%v): %v", t.tag(), has4, ip, err)
		}

		log.I("proxy: wg: %s added (v4? %t) ifaddr(%v)", t.tag(), has4, ap)
	}

	if has4 || t.hasV4.Load() {
		t.hasV4.Store(true)
		t.stack.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: wgnic})
	} else {
		t.hasV4.Store(false)
		t.stack.RemoveRoutes(func(r tcpip.Route) bool {
			return r.Destination == header.IPv4EmptySubnet && r.NIC == wgnic
		})
	}
	if has6 || t.hasV6.Load() {
		t.hasV6.Store(true)
		t.stack.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: wgnic})
	} else {
		t.hasV6.Store(false)
		t.stack.RemoveRoutes(func(r tcpip.Route) bool {
			return r.Destination == header.IPv6EmptySubnet && r.NIC == wgnic
		})
	}
	return nil
}

// implements tun.Device

// Name implements tun.Device.
func (tun *wgtun) Name() (string, error) {
	return tun.id, nil
}

// File implements tun.Device.
func (tun *wgtun) File() *os.File {
	return nil
}

// Events implements tun.Device.
func (tun *wgtun) Events() <-chan tun.Event {
	return tun.events
}

// Read implements tun.Device.
func (tun *wgtun) Read(buf [][]byte, sizes []int, offset int) (int, error) {
	view, ok := <-tun.ingress
	if !ok {
		log.W("wg: %s tun: read closed", tun.tag())
		return 0, os.ErrClosed
	}

	n, err := view.Read(buf[0][offset:])
	view.Release()
	if err != nil {
		log.W("wg: %s tun: read(%d): %v",
			tun.tag(), n, err)
		return 0, err
	}

	if settings.Debug {
		log.VV("wg: %s tun: read(%d)", tun.tag(), n)
	}
	sizes[0] = n

	// Drain additional packets that are already queued.
	// WireGuard passes BatchSize() buffers; filling more reduces per-packet overhead.
	for i := 1; i < len(buf); i++ {
		select {
		case v, ok := <-tun.ingress:
			if !ok {
				return i, os.ErrClosed
			}
			sz, rerr := v.Read(buf[i][offset:])
			v.Release()
			if rerr != nil || sz == 0 {
				continue
			}
			sizes[i] = sz
		default:
			return i, nil
		}
	}
	return len(buf), nil
}

// Write implements tun.Device.
func (tun *wgtun) Write(bufs [][]byte, offset int) (int, error) {
	for _, buf := range bufs {
		pkt := buf[offset:]
		if len(pkt) == 0 {
			log.D("wg: %s tun: write: empty packet", tun.tag())
			continue
		}

		sz := len(pkt)
		b := buffer.MakeWithData(pkt)
		pko := stack.PacketBufferOptions{Payload: b}
		pkb := stack.NewPacketBuffer(pko)
		protoid := pkt[0] >> 4
		switch protoid {
		case 4: // IPv4
			tun.ep.InjectInbound(header.IPv4ProtocolNumber, pkb) // write to ep
		case 6: // IPv6
			tun.ep.InjectInbound(header.IPv6ProtocolNumber, pkb) // write to ep
		default:
			pkb.DecRef()
			log.W("wg: %s tun: write: unknown proto %d; discard %d",
				tun.tag(), protoid, sz)
			return 0, syscall.EAFNOSUPPORT
		}
		pkb.DecRef()
		if settings.Debug {
			log.VV("wg: %s tun: write: sz(%d); proto %d",
				tun.tag(), sz, protoid)
		}
	}

	return len(bufs), nil
}

// WriteNotify is called by channel notifier on readable events
// github.com/google/gvisor/blob/acf460d0d73/pkg/tcpip/link/channel/channel.go#L31
func (tun *wgtun) WriteNotify() {
	pkt := tun.ep.Read()
	if pkt == nil {
		return
	}

	view := pkt.ToView()
	pkt.DecRef()

	sz := view.Size()

	tun.ingressMu.Lock()
	select {
	case <-tun.finalize: // dave.cheney.net/2013/04/30/curious-channels
		tun.ingressMu.Unlock()

		view.Release()
		log.I("wg: %s tun: write: finalize; dropped pkt; sz(%d)",
			tun.tag(), sz)
		return
	default:
	}

	select {
	case tun.ingress <- view: // closed chans panic on send: groups.google.com/g/golang-nuts/c/SDIBFSkDlK4
		tun.ingressMu.Unlock()
		if settings.Debug {
			log.VV("wg: %s tun: write: notify sz(%d)",
				tun.tag(), sz)
		}
	default: // ingress is full and finalize is blocked
		tun.ingressMu.Unlock()
		view.Release()
		log.W("wg: %s tun: write: closed? %s; dropped pkt; sz(%d)",
			tun.tag(), pxstatus(tun.status.Load()), sz)
	}
}

func (tun *wgtun) Close() error {
	// wgproxy inherits h.status: go.dev/play/p/HeU5EvzAjnv
	if tun.status.Load() == END {
		log.W("wg: %s tun: already closed?", tun.tag())
		return errProxyStopped
	}
	if tun.ignoreTUNClose.CompareAndSwap(true, false) {
		log.I("wg: %s tun: ignore close this once", tun.tag())
		return nil // ignore
	}

	var err error
	tun.once.Do(func() {
		prev := tun.status.Swap(END) // TODO: move this to wgproxy.Close()?

		log.D("wg: %s tun: (prev status: %s) closing...", tun.tag(), pxstatus(prev))

		tun.done() // unblock inject and dialers
		tun.ingressMu.Lock()
		close(tun.finalize)
		tun.ingressMu.Unlock()

		tun.stack.RemoveNIC(wgnic)
		// if tun.events != nil {
		// panics; is it closed by device.Device.Close()?
		// close(tun.events) }
		// Drain queued views and close ingress while excluding WriteNotify sends.
		tun.ingressMu.Lock()
		n := 0
	drain:
		for {
			select {
			case v := <-tun.ingress:
				v.Release()
				n++
			default:
				break drain
			}
		}
		close(tun.ingress)
		tun.ingressMu.Unlock()

		tun.via.Store(nil) // via is nil
		tun.viaUp.Store(false)

		// github.com/tailscale/tailscale/blob/836f932e/wgengine/netstack/netstack.go#L223

		// stack closes the endpoint, too via nic.go#remove?
		// tun.ep.Close()
		// destroy waits for the stack to close
		tun.stack.Destroy()
		log.I("wg: %s tun: closed; released %d views", tun.tag(), n)
	})
	return err
}

// Implements Router.
// TODO: use wgtun as a receiver for Stats()
// Never returns nil.
func (w *wgproxy) Stat() (out *x.RouterStats) {
	start := time.Now()
	defer log.VV("proxy: wg: %s stats: end (duration: %s)", w.tag(), core.FmtTimeAsPeriod(start))

	out = new(x.RouterStats)

	out.Hdl = w.who()
	out.Addrs = w.ifaddrs() // may be empty
	out.Rx = -1
	out.Tx = -2
	out.LastOK = -3
	out.ErrRx = w.errRx.Load()
	out.ErrTx = w.errTx.Load()
	out.LastErr = estr(w.latestErr.Load())
	out.LastRxErr = estr(w.latestRxErr.Load())
	out.LastTxErr = estr(w.latestTxErr.Load())
	out.LastRx = w.latestRx.Load()
	out.LastTx = w.latestTx.Load()
	out.LastGoodRx = w.latestGoodRx.Load()
	out.LastGoodTx = w.latestGoodTx.Load()
	out.LastRefresh = w.latestRefresh.Load()
	out.LastOpen = w.latestOpen.Load()
	out.Since = w.since.Load()
	out.Status = pxstatus(w.status.Load()).String()
	out.StatusReason = w.statusReason.Load()

	if w.status.Load() == END {
		log.W("proxy: wg: %s stats: stopped", w.tag())
		return // zz
	}

	stat := wg.ReadStats(w.id, w.Handle(), w.Device.IpcGet)
	if stat != nil { // unlikely
		out.Rx = stat.TotalRx()
		out.Tx = stat.TotalTx()
		out.LastOK = stat.LatestRecentHandshake()
	}

	out.Extra = w.remote.Load().String() + "\n" + w.dns.Load().String() + "\nallowed:" + fmt.Sprintf("%v", *w.allowed.Load())

	if log.Verbose {
		log.VV("proxy: wg: %s stats: rx: %d, tx: %d, r: %s (rlastok: %s), w: %s (wlastok: %s), lastok: %s",
			w.tag(), out.Rx, out.Tx,
			core.FmtUnixMillisAsPeriod(out.LastRx), core.FmtUnixMillisAsPeriod(out.LastGoodRx),
			core.FmtUnixMillisAsPeriod(out.LastTx), core.FmtUnixMillisAsPeriod(out.LastGoodTx),
			core.FmtUnixMillisAsPeriod(out.LastOK))
	}
	return out
}

func (w *wgtun) ifaddrs() string {
	ifs := w.addrs
	if len(ifs) > 0 {
		s := core.Map(ifs, func(a netip.Prefix) string { return a.String() })
		return strings.Join(s, ",")
	}
	return noaddr
}

// MTU implements tun.Device.
func (tun *wgtun) MTU() (int, error) {
	return calcNetMtu(int(tun.ep.MTU())), nil
}

// BatchSize implements tun.Device.
func (tun *wgtun) BatchSize() int {
	if tun.preferOffload {
		return conn.IdealBatchSize
	}
	return 1
}

// Dial implements proxy.Dialer and protect.RDialer
func (h *wgtun) Dial(network, address string) (c net.Conn, err error) {
	// wgproxy.Dial => dialers.ProxyDial => wgtun.Dial
	if err := candial(&h.status); err != nil {
		return nil, err
	}

	log.D("wg: %s dial: start %s %s", h.tag(), network, address)

	// DialContext resolves addr if needed; then dialing into all resolved ips.
	c, err = h.DialContext(h.ctx, network, "" /*any local addr*/, address)
	defer h.listener(wg.Con, err) // status updated by h.listener

	log.I("wg: %s dial: end %s %s; err %v", h.tag(), network, address, err)
	return
}

// DialBind implements proxy.Dialer and protect.RDialer
func (h *wgtun) DialBind(network, local, remote string) (c net.Conn, err error) {
	// wgproxy.DialBind => wgtun.Dial
	if err := candial(&h.status); err != nil {
		return nil, err
	}

	log.D("wg: %s dialbind: start %s %s=>%s", h.tag(), network, local, remote)

	// DialContext resolves addr if needed; then dialing into all resolved ips.
	c, err = h.DialContext(h.ctx, network, local, remote)
	defer h.listener(wg.Con, err) // status updated by h.listener when creating conns

	log.I("wg: %s dialbind: end %s %s=>%s; err %v", h.tag(), network, local, remote, err)
	return
}

// Announce implements protect.RDialer
func (h *wgtun) Announce(network, local string) (pc net.PacketConn, err error) {
	// wgproxy.Dial => dialers.ProxyListenPacket => protect.AnnounceUDP => wgtun.Announce
	if err := candial(&h.status); err != nil {
		return nil, err
	}

	log.D("wg: %s announce: start %s %s", h.tag(), network, local)

	var addr netip.AddrPort
	if addr, err = netip.ParseAddrPort(local); err == nil {
		pc, err = h.ListenUDPAddrPort(addr)
		defer h.listener(wg.Con, err)
	} // else: expect local to always be ipaddr

	log.I("wg: %s announce: end %s %s; err %v", h.tag(), network, local, err)
	return
}

// Accept implements protect.RDialer
func (h *wgtun) Accept(network, local string) (ln net.Listener, err error) {
	// wgproxy.Dial => dialers.ProxyListen => protect.AcceptTCP => wgtun.Accept
	if err := candial(&h.status); err != nil {
		return nil, err
	}

	log.D("wg: %s accept: start %s %s", h.tag(), network, local)

	var addr netip.AddrPort
	if addr, err = netip.ParseAddrPort(local); err == nil {
		ln, err = h.ListenTCPAddrPort(addr)
		defer h.listener(wg.Con, err)
	} // else: expect local to always be ipaddr

	log.I("wg: %s accept: end %s %s; err %v", h.tag(), network, local, err)
	return
}

// Probe implements protect.RDialer
func (h *wgtun) Probe(network, local string) (pc net.PacketConn, err error) {
	// wgproxy.Dial => dialers.ProxyListen => protect.AcceptTCP => wgtun.Accept
	if err := candial(&h.status); err != nil {
		return nil, err
	}

	log.D("wg: %s probe: start %s %s", h.tag(), network, local)

	var addr netip.AddrPort
	if addr, err = netip.ParseAddrPort(local); err == nil {
		pc, err = h.ListenUDPAddrPort(addr)
		defer h.listener(wg.Con, err)
	} // else: expect local to always be ipaddr

	log.I("wg: %s probe: end %s %s; err %v", h.tag(), network, local, err)
	return
}

// ID implements x.Proxy.
func (h *wgtun) ID() string {
	return h.id
}

// Type implements x.Proxy.
func (h *wgtun) Type() string {
	return WG
}

// Router implements Proxy.
// TODO: make wgtun a Router; see Stats()
func (h *wgproxy) Router() x.Router {
	return h
}

// Reaches implements x.Router.
// TODO: make wgtun a Router; see Stats()
func (h *wgproxy) Reaches(hostportOrIPPortCsv string) bool {
	return Reaches(h, hostportOrIPPortCsv)
}

// Next implements x.Router.
func (h *wgproxy) Next(who, ippOrCidr string) (route string, err error) {
	dst, err := core.IP2Cidr2(ippOrCidr)
	if err != nil {
		return "", err
	}
	defer func() {
		log.V("wg: %s router: (%s) next for %s is %s", h.tag(), who, ippOrCidr, route)
	}()

	ip := dst.Addr()
	if ip.Is4() && !h.IP4() || ip.Is6() && !h.IP6() {
		return "", syscall.EHOSTUNREACH
	}
	if h.rt == nil {
		return "", syscall.EHOSTUNREACH
	}

	rv, err := h.rt.GetAny(ip.String())
	if err != nil {
		return "", err
	}
	r, _, ok := strings.Cut(rv, x.Kdelim)
	if !ok {
		return "", errNoSuchHost
	}
	best, err := netip.ParsePrefix(r)
	if err != nil {
		return "", err
	}
	if !best.IsValid() {
		return "", errInvalidAddr
	}
	return best.String(), nil
}

// Hop implements Proxy.
func (h *wgproxy) Hop(via *core.WeakRef[Proxy], dryrun bool) (err error) {
	var viaPx Proxy
	var viaok bool
	var old *core.WeakRef[Proxy]

	defer func() {
		if dryrun {
			return
		}

		if old != nil && Same(old.Load(), viaPx) {
			log.I("wg: %s hop: via-ref unchanged; no refresh needed", h.id)
			return
		}

		logei(err)("wg: %s hop: set via-ref; err? %v", h.id, err)

		if err == nil {
			core.Gxe("wg.hop.refresh."+h.id, h.Refresh) // reconnect
		}
	}()

	if via == nil {
		if !dryrun {
			old = h.via.Swap(nil)
			// undo MTU enforced due to any prior hops
			if rerr := h.resetMtu(nil); rerr != nil {
				log.W("wg: %s hop: mtu reset err: %v", h.id, rerr)
			}
			log.I("wg: %s hop: via removed; was %s", h.id, refhandle(old))
		}
		return nil
	}

	// resolve WeakRef for validation
	viaPx, viaok = via.Get()
	if !viaok || viaPx == nil {
		return errNoHop
	}

	// unlikely; as weakref does a validity test()
	if viaPx.Status() == END {
		return errProxyStopped
	}

	if err := viaSupportsIPFamily(h, viaPx); err != nil {
		return err
	}

	// TODO: also on udp6?
	if err := viaCanListen("udp4", viaPx); err != nil {
		return err // (wgconn) needs to open an unconnected udp socket
	}

	// hop must be able to route all of orig's peers
	if err := h.viaCanRoute(viaPx, dryrun); err != nil {
		return err // via cannot not route peers
	}

	// mtu needed to tunnel this wg
	if err := h.maybeResetMtu(viaPx, dryrun); err != nil {
		return err // could not set mtu
	}

	if !dryrun {
		old = h.via.Swap(via)
		log.I("wg: %s hop: %s => %s", h.id, refhandle(old), refhandle(via))
	}
	return nil
}

// Via implements x.Router.
func (h *wgproxy) Via() (x.Proxy, error) {
	if v, up := h.getViaWithStatus(); v == nil {
		return nil, errNoHop
	} else if !up {
		return nil, errHopNotConnected
	} else {
		return v, nil
	}
}

// Stats implements Proxy.
func (h *wgtun) Status() int32 {
	return h.status.Load()
}

// Pause implements x.Proxy.
func (h *wgproxy) Pause() (paused bool) {
	defer func() {
		if paused {
			h.wgep.Pause()
		}
	}()

	st := h.status.Load()
	if st == END {
		log.W("wg: %s listener: pause called when stopped", h.tag())
		return false
	}

	paused = h.status.CompareAndSwap(st, TPU)
	log.I("wg: %s listener: paused? %t", h.tag(), paused)

	return
}

// Resume implements x.Proxy.
func (h *wgproxy) Resume() (resumed bool) {
	st := h.status.Load()
	if st != TPU {
		log.W("wg: %s listener: resume called when not paused; status %d", h.tag(), st)
		return false
	}

	resumed = h.status.CompareAndSwap(st, TUP)
	if resumed {
		h.wgep.Resume()
	}
	core.Gxe("wg.resume.refresh."+h.id, h.Refresh) // refresh unconditionally

	log.I("wg: %s listener: resumed? %t", h.tag(), resumed)

	return
}

// DNS implements x.Proxy.
func (h *wgtun) DNS() string {
	return h.dnsResolvers()
}

func (h *wgtun) DNSSearchDomains() []string {
	if domains := h.searchdomains.Load(); domains != nil {
		return append([]string(nil), (*domains)...)
	}
	return nil
}

func (h *wgtun) dnsResolvers() string {
	var s string
	// prefer hostnames over IPs:
	// hostnames may resolve to different IPs on different networks;
	// tunnel could use hostnames to implement "refresh"
	dnsm := h.dns.Load()
	if dnsm != nil {
		names := dnsm.Names()
		for _, hostname := range names {
			s += hostname + ","
		}
		log.D("wg: %s dns hostnames (in: %d); out: %s", h.tag(), names, s)
		if len(s) > 0 { // return names, if any
			return strings.TrimRight(s, ",")
		}

		addrs := dnsm.Addrs()
		for _, dns := range addrs {
			if dns.Addr().IsUnspecified() || !dns.IsValid() {
				continue
			}
			// may be private, link local, etc
			s += dns.Addr().Unmap().String() + ","
		}

		log.D("wg: %s dns ipaddrs (in: %v); out: %s", h.tag(), addrs, s)
		if len(s) > 0 { // return ipaddrs, if any
			return strings.TrimRight(s, ",")
		}

		log.W("wg: %s dns: not found (names: %v; addrs: %s)", h.tag(), names, addrs)
	} else { // unlikely as wireguard config is considered invalid if DNS not set
		log.E("wg: %s dns: nil", h.tag())
	}
	return "" // nodns
}

// Implements x.Router.
func (h *wgtun) Self(ip string) bool {
	if len(ip) <= 0 {
		return false
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}

	// Check peer (remote) endpoint IPs
	if rm := h.remote.Load(); rm != nil {
		return rm.HasAddr(addr)
	}
	return false
}

func (h *wgtun) IP4() bool { return h.hasV4.Load() }
func (h *wgtun) IP6() bool { return h.hasV6.Load() }

// Contains implements x.Router.
func (h *wgtun) Contains(who, ippOrCidr string) bool {
	var err error
	y1, y2 := false, false
	canroute6 := h.IP6()
	canroute4 := h.IP4()

	y1, err = h.rt.HasAny(ippOrCidr)
	if y1 {
		y2 = true // assume all okay
		if cidr, err := core.IP2Cidr2(ippOrCidr); err == nil {
			is6 := cidr.Addr().Is6()
			is4 := cidr.Addr().Is4()
			y2 = (is6 && canroute6) || (is4 && canroute4)
		} // fallback onto y1 on errs.
	} // y2 is also false.

	logev(err)("wg: %s router: (%s) (4/6? %t/%t) %s; allowed? %t / contains? %t; err? %v",
		h.tag(), who, canroute4, canroute6, ippOrCidr, y1, y2, err)

	return y1 && y2
}

func (h *wgtun) serve(network, local string) (pc net.PacketConn, err error) {
	if err := canserve(&h.status); err != nil {
		return nil, err
	}

	// todo: dial into both direct & via if via cannot handle all routes?
	who := h.who()
	var v Proxy // may be nil
	hasvia, usingvia := false, false
	if viaRef := h.via.Load(); viaRef != nil {
		hasvia = true
		if v, usingvia = viaRef.Get(); v != nil && usingvia {
			if rerr := h.viaCanRoute(v, false /*dryrun*/); rerr != nil {
				usingvia = false
				err = rerr
			} else {
				// TODO: use Dial if announce fails to "port-forward" on via
				pc, err = v.Announce(network, local)
			}
		} else {
			usingvia = false
			err = errNoHop
		}
	} else { // dial direct
		pc, err = h.direct.Announce(network, local)
	}

	if !usingvia {
		// wgproxy.Refresh() is not needed since serve is called
		// at the time of wgproxy.Device.Up() anyway.
		if hasvia {
			log.W("wg: %s via(%s) failing... %v", who, idhandle(v), err)
			if removeViaOnErrors {
				_ = h.resetMtu(nil) // undo any prior MTU due to hops
				// todo: call h.Hop(nil) instead?
				h.via.Store(nil) // stale; unset
			}
		}
	}

	h.viaUp.Store(usingvia)
	defer h.listener(wg.Opn, err)

	logei(err)("wg: %s serve: %s (via? %s %t / usingVia? %t); err? %v",
		who, local, idstr(v), hasvia, usingvia, err)
	return
}

func (h *wgtun) listener(op wg.PktDir, err error) (ended bool) {
	s := h.status.Load()
	cur := s
	ended = cur == END
	paused := cur == TPU

	if op != wg.Clo {
		if op.Read() {
			h.latestRxErr.Store(err)
		} else if op.Write() {
			h.latestTxErr.Store(err)
		} else {
			h.latestErr.Store(err)
		}
	}

	if ended || paused { // stopped or paused
		h.statusReason.Store("TXX: paused or stopped")
		logeif(ended)("wg: %s listener: %s; status %s; ignoring1", h.tag(), op, pxstatus(cur))
		return
	}

	if s == TUP && (op == wg.Con || op == wg.Drp) {
		// ignore dials (con) and packet drop (drp) updates;
		// instead wait for opn/snd/rcv etc from wgconn
		h.statusReason.Store("TUP: waiting to connect")
		return
	}

	if op == wg.Con && errors.Is(err, errNoSuitableAddress) {
		// Local target-family mismatch (e.g. IPv6 dial on v4-only WG);
		// do not poison tunnel health status (TOK => TKO).
		if log.Verbose {
			log.V("wg: %s listener: %s; status %s; ignoring family mismatch: %v", h.tag(), op, pxstatus(cur), err)
		}
		return
	}

	why := ""

	defer func() {
		h.statusReason.Store(why)
		updatedlatest := cur == s // cur is same as s, so h.status is already updated to latest
		ended = s == END
		if !updatedlatest {
			updatedlatest = h.status.CompareAndSwap(cur, s)
		}
		if !updatedlatest {
			log.E("wg: %s listener: %s; status %s => %s; transition? %t, statusupdated? %t, why: %s",
				h.tag(), op, pxstatus(cur), pxstatus(s), cur != s, updatedlatest, why)
		} else if cur != s {
			log.D("wg: %s listener: %s; status %s => %s; transition? %t, why: %s",
				h.tag(), op, pxstatus(cur), pxstatus(s), true, why)
		} else if log.Verbose {
			log.VV("wg: %s listener: %s; status %s => %s; transition? %t, why: %s",
				h.tag(), op, pxstatus(cur), pxstatus(s), false, why)
		}
	}()

	if op == wg.Clo {
		why = "TNT: closed; prev: " + pxstatus(s).String()
		s = TNT
		return
	} else if op == wg.Opn {
		h.latestOpen.Store(now())
	}

	now := now()
	age := now - h.latestOpen.Load()
	if err != nil { // failing
		s = TKO
		why = "TKO: " + err.Error()
		if op == wg.Opn { // could not open conn to wg endpoint
			s = TNT
			why = "TNT: could not open conn"
		} else if op.Read() && timedout(err) {
			s = TZZ // writes and reads have succeeded in the recent past
			why = "TZZ: read timeout"
		} else if errors.Is(err, net.ErrClosed) {
			// github.com/WireGuard/wireguard-go/blob/f333402bd9cb/device/receive.go#L112
			// on net.ErrClosed, wg stops recieving routine for all peers; this among
			// other things mean that the wg.Device is effectively down and would not
			// recieve any incoming messages (nor outgoing as those use the same socket)
			// Note that, there could be multiple receive functions (not just one) and
			// the other ones (one each per ip family) may be running just fine.
			s = TKO
			why = "TKO: closed " + string(op)
		} else if errors.Is(err, wg.ErrPeerUnreachable) {
			s = TNT
			why = "TNT: peer unreachable"
		}

		if op == wg.Rcv && !timedout(err) { // read error
			h.errRx.Add(1)
			h.latestRx.Store(now)
		} else if op == wg.Snd { // write error
			h.errTx.Add(1)
			h.latestTx.Store(now)
		} // else: not a transport message

		if op.Read() {
			h.latestRead.Store(now)
		} else if op.Write() {
			h.latestWrite.Store(now)
		}
	} else { // ok
		// if s is TNT, ignore zero len reads / writes as TOK?
		s = TOK
		why = "TOK: ok"
		if op == wg.Rcv { // read ok
			h.latestGoodRx.Store(now)
			h.latestRx.Store(now)
			why = "TOK: read ok"
		} else if op == wg.Snd { // write ok
			h.latestGoodTx.Store(now)
			h.latestTx.Store(now)
			why = "TOK: write ok"
		} // else: not a transport message

		if op.Read() {
			h.latestGoodRead.Store(now)
		} else if op.Write() {
			h.latestGoodWrite.Store(now)
		} // else: open, close, drop, etc
	}

	// s may also be TOK (for successful handshakes but not for transport data)
	if age > ageThreshold.Milliseconds() && (s == TOK || s == TKO) {
		lastSuccessfulRead := h.latestGoodRead.Load()
		lastSuccessfulWrite := h.latestGoodWrite.Load()
		lastRead := h.latestRx.Load()
		lastWrite := h.latestTx.Load()

		deviationMs := (max(lastSuccessfulWrite, lastSuccessfulRead) -
			min(lastSuccessfulWrite, lastSuccessfulRead))
		readElapsedMs := lastRead - lastSuccessfulRead    // never negative
		writeElapsedMs := lastWrite - lastSuccessfulWrite // never negative

		hasNewWrites := lastWrite > age
		hasNewReads := lastRead > age

		// too much time since last good write and good reads
		readWriteDeviation := (hasNewReads || hasNewWrites) && deviationMs > 2*markTNTAfterMillis
		// too much time since last attempted read was good
		readThres := hasNewReads && readElapsedMs > markTNTAfterMillis
		// too much time since last attempted write was good
		writeThres := hasNewWrites && writeElapsedMs > markTNTAfterMillis

		// if status is !ok (TKO), no reads since last write, mark as unresponsive
		// if status is ok (TOK) but writes have not yet happened
		// then reads (Rcv) are expected to timeout; so ignore them
		if !hasNewReads && !hasNewWrites {
			why = "TZZ: idling after start/refresh"
			s = TZZ // possibly idling
		} else if readThres || writeThres || readWriteDeviation {
			why = fmt.Sprintf("TNT: r !ok? %t, w !ok? %t, rw apart? %t; overriding: %s",
				readThres, writeThres, readWriteDeviation, why)
			s = TNT
		}
	}

	if s == TNT && refreshMultihostOnTNT {
		// listener is called from wgconn and must retrun without performing blocking ops
		core.Go("wg.listener.refresh."+h.id, func() {
			m := h.dns.Load().SoftRefresh()
			if n := h.remote.Load().MaybeRefresh(); n > 0 {
				log.I("wg: %s listener: %s, state: %s; refreshed %d dns / %d peers; why: %s",
					h.tag(), op, pxstatus(s), m, n, why)
			}
			// TODO: h.redoPeers()
		})
	}
	return
}

// func Handle(), GetAddr(), Dialer(), Reaches(), Stop(),
// OnProtoChange(), Ping(), Stats(), Router() impl by wgproxy.

// now returns the current time in unix millis
func now() int64 {
	return time.Now().UnixMilli()
}

func (w *wgtun) resetMtu(via Proxy) error {
	return w.maybeResetMtu(via, false /*dryrun*/)
}

func (w *wgtun) viaCanRoute(via Proxy, dryrun bool) error {
	weCan4 := w.IP4()
	hopCan4 := via.Router().IP4()
	weCan6 := w.IP6()
	hopCan6 := via.Router().IP6()

	check4 := weCan4 && hopCan4
	check6 := weCan6 && hopCan6

	if !check4 && !check6 {
		return errHopProxyRoutes
	}

	viaRouter := via.Router()
	all := w.remote.Load().All()
	for _, p := range multihost.Flatten(all) {
		ip := p.Addr()
		if (ip.Is4() && check4) || (ip.Is6() && check6) {
			if !viaRouter.Contains(w.who(), ip.String()) {
				return log.EE("wg: %s proxy: viaCanRoute: via %s cannot route peer %s; dryrun? %t",
					w.tag(), idstr(via), p, dryrun)
			}
		}
	}

	log.D("wg: %s proxy: viaCanRoute: via %s can route all peers %v (dryrun? %t / 4? %t / 6? %t)",
		w.tag(), idstr(via), all, dryrun, check4, check6)
	return nil
}

func (w *wgtun) maybeResetMtu(via Proxy, dryrun bool) error {
	// mtu needed to tunnel this wg
	mtuNeededByUs := int(w.desiredmtu.Load())
	mtuAvailFromNet := int(w.netmtu.Load())
	mtuAvailable := mtuAvailFromNet
	hopping := false // tunnled via another proxy
	viaid := idstr(via)

	note := log.I
	if dryrun {
		note = log.D
	}

	if via != nil {
		// mtu affordable by via (routerMtu = endpointMtu + wgHeader)
		if mtuAvailFromHop, err := via.Router().MTU(); err != nil {
			return err
		} else {
			mtuAvailable = calcTunMtu(mtuAvailFromHop)
			hopping = true
			note("wg: %s proxy: hopping %s; mtu(needed: %d / net: %d); hopmtu(avail: %d / tot: %d)",
				w.tag(), viaid, mtuNeededByUs, mtuAvailFromNet, mtuAvailable, mtuAvailFromHop)
		}
	}

	has4 := w.IP4()
	has6 := w.IP6()
	minmtu := minmtu4
	if has6 {
		minmtu = minmtu6
	}

	if mtuNeededByUs > mtuAvailable {
		note("wg: %s (4? %t / 6? %t) proxy: maybe hopping %t %s; mtu(needed: %d >> avail: %d << min: %d); set to avail",
			w.tag(), has4, has6, hopping, viaid, mtuNeededByUs, mtuAvailable, minmtu)
		mtuNeededByUs = mtuAvailable
	} // else: mtu needed is well within the hop's / network's capacity

	if mtuAvailable < minmtu {
		return log.EE("wg:  %s (4? %t / 6? %t) proxy: hopping? %t %s; needs1 %d; avail(%d) < min(%d); %v",
			w.tag(), has4, has6, hopping, viaid, mtuNeededByUs, mtuAvailable, minmtu, errHopMtuInsufficient)
	}

	finalMtu := reconcileMtu(mtuAvailable, mtuNeededByUs, minmtu)
	if finalMtu <= NOMTU {
		return log.EE("wg: %s (4? %t / 6? %t) proxy: hopping? %t %s; needs2 %d or avail %d <= NOMTU(%d); %v",
			w.tag(), has4, has6, hopping, viaid, mtuNeededByUs, mtuAvailable, finalMtu, errHopMtuInsufficient)
	}

	if !dryrun {
		w.ep.SetMTU(uint32(finalMtu))
		w.events <- tun.EventMTUUpdate
	}
	note("wg: %s (4? %t / 6? %t) proxy: hopping %s; mtu(needed:%d, avail: %d => final: %d); hopping? %t, dryrun? %t",
		w.tag(), has4, has6, viaid, mtuNeededByUs, mtuAvailable, finalMtu, hopping, dryrun)
	return nil
}

// Returns wg header (80 bytes) minus min(underlay, overlay).
// Returns NOMTU if underlay is <= NOMTU.
// Returns minoverlay if overlay is <= NOMTU.
func reconcileMtu(underlay, overlay, minoverlay int) int {
	if underlay < overlay { // underlay may be NOMTU
		return max(underlay-80, NOMTU) // underlay may be way smaller than overlay
	}
	return calcTunMtu2(overlay, minoverlay) // overlay may be NOMTU, but that's okay
}

// May return NOMTU if netmtu-size(wg header) is <= NOMTU.
func calcTunMtu(netmtu int) int {
	return calcTunMtu2(netmtu, NOMTU)
}

// github.com/tailscale/tailscale/blob/92d3f64e95/net/tstun/mtu.go
func calcTunMtu2(netmtu, min int) int {
	// uint32(mtu) - 80 is the maximum payload size of a WireGuard packet.
	return max(min-80, netmtu-80) // 80 is the overhead of the WireGuard header
}

func calcNetMtu(tunmtu int) int {
	return max(minmtu6, tunmtu+80) // 80 is the overhead of the WireGuard header
}

func timedout(err error) bool {
	x, ok := err.(net.Error)
	return ok && x.Timeout()
}

func logev(err error) log.LogFn {
	if err != nil {
		return log.E
	}
	if settings.Debug {
		return log.VV
	}
	return log.N
}

func loged(err error) log.LogFn {
	if err != nil {
		return log.E
	}
	if settings.Debug {
		return log.D
	}
	return log.N
}

func estr(err error) string {
	if err != nil {
		return err.Error()
	}
	return "<no err>"
}

func pfxsfx(s string) string {
	if len(s) <= 4 {
		return s
	}
	if len(s) <= 8 {
		return s[:4]
	}
	if len(s) <= 16 {
		return s[:4] + ".." + s[len(s)-4:]
	}
	return s[:6] + ".." + s[len(s)-6:]
}
