// Copyright (c) 2024 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package netstack

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"

	"github.com/celzero/firestack/intra/core"
	"github.com/celzero/firestack/intra/log"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type revbase[T gconns] struct {
	o     string // owner
	ended atomic.Bool
}

type revip struct {
	if4      netip.Prefix
	if6      netip.Prefix
	stackip4 netip.Addr
	stackip6 netip.Addr
}

type revtcp struct {
	*revbase[*GTCPConn]
	revip
	revstack *stack.Stack
	reverser GTCPConnHandler
}

type revudp struct {
	*revbase[*GUDPConn]
	revip
	revstack *stack.Stack
	reverser GUDPConnHandler
}

type revicmp struct {
	*revbase[*GICMPConn]
	revstack *stack.Stack
	revep    stack.LinkEndpoint
	reverser GICMPHandler
}

var _ GTCPConnHandler = (*revtcp)(nil)
var _ GUDPConnHandler = (*revudp)(nil)
var _ GICMPHandler = (*revicmp)(nil)

func NewReverseGConnHandler(pctx context.Context, to *stack.Stack, of tcpip.NICID, ep SeamlessEndpoint, via GConnHandler) *gconnhandler {
	id := strconv.Itoa(ep.Stat().Fd)
	ip4, ip6 := StackAddrs(to, of)
	if4, if6 := HandlerAddrs(via)
	ifaddrs := revip{
		if4:      if4,
		if6:      if6,
		stackip4: ip4,
		stackip6: ip6,
	}
	h := &gconnhandler{
		src:  via.Src(),
		tcp:  newReverseTCP(id, to, of, ifaddrs, via.TCP()),
		udp:  newReverseUDP(id, to, of, ifaddrs, via.UDP()),
		icmp: newReverseICMP(id, to, ep, via.ICMP()),
	}
	log.I("rev: %s: newReverseGConnHandler %d @ %d on %v", id, of, core.Loc(to), ifaddrs)
	// h is not owned by us. It may be a shared instance, do not end it.
	// context.AfterFunc(pctx, h.end)
	return h
}

func newReverseTCP(id string, s *stack.Stack, nic tcpip.NICID, ifaddrs revip, h GTCPConnHandler) *revtcp {
	log.I("rev: %s: nic %d newReverseTCP %v", id, nic, ifaddrs)
	return &revtcp{
		revbase:  &revbase[*GTCPConn]{o: id},
		revip:    ifaddrs,
		revstack: s,
		reverser: h,
	}
}

func newReverseUDP(id string, s *stack.Stack, nic tcpip.NICID, ifaddrs revip, h GUDPConnHandler) *revudp {
	log.I("rev: %s: nic %d newReverseUDP %v", id, nic, ifaddrs)
	return &revudp{
		revbase:  &revbase[*GUDPConn]{o: id},
		revip:    ifaddrs,
		revstack: s,
		reverser: h,
	}
}

func newReverseICMP(id string, s *stack.Stack, ep stack.LinkEndpoint, h GICMPHandler) *revicmp {
	return &revicmp{
		revbase:  &revbase[*GICMPConn]{o: id},
		revstack: s,
		revep:    ep,
		reverser: h,
	}
}

// ReverseProxy implements [GSpecConnHandler].
func (b *revbase[T]) ReverseProxy(out T, in net.Conn, src, dst netip.AddrPort) bool {
	// TODO: stub
	log.E("rev: %s: revbase: %T ReverseProxy not implemented %v <= %v", b.o, out, src, dst)
	return false
}

// Error implements [GSpecConnHandler].
func (b *revbase[T]) Error(in T, src, dst netip.AddrPort, err error) {
	log.E("rev: %s: revbase: %T Error %v <= %v: %v", b.o, in, src, dst, err)
}

// OpenConns implements [GBaseConnHandler].
func (*revbase[T]) OpenConns() string {
	// TODO: stub
	return ""
}

// CloseConns implements [GBaseConnHandler].
func (*revbase[T]) CloseConns([]string) []string {
	// TODO: stub
	return nil
}

// End implements [GBaseConnHandler].
func (r *revbase[T]) End() {
	r.ended.Store(true)
}

// Reset implements [GBaseConnHandler].
func (b *revbase[T]) Reset() {
	// rev* handlers are per-stack (reverser) and recreated on each restart;
	// nothing to reset.
}

// TCP

func (t *revtcp) Proxy(in *GTCPConn, src, dst netip.AddrPort) bool {
	end := t.ended.Load()
	log.D("rev: %s: revtcp: Proxy %v <= %v; end? %t", t.o, src, dst, end)
	if end || in == nil {
		return false
	}
	// When HappyEyeballs defers tcpForwarder's tryConnect(), `in` arrives
	// unestablished. InboundTCP and tcpHandler.ReverseProxy only establish the
	// new TUN-side GTCPConn, never the WireGuard-side source `in`, so establish
	// `in` here (which also completes the forwarder request on both success and
	// failure) before forwarding it as a net.Conn.
	if open, err := in.Establish(); !open || err != nil {
		if err == nil {
			err = errMissingEp
		}
		log.E("rev: %s: revtcp: Proxy %v <= %v; src establish err? %v (open? %t)", t.o, src, dst, err, open)
		return false
	}
	// dst is local (just the port number assuming listening sockets)
	// to t.revstack to dial into; src is remote to t.revstack
	// ex: src 1.1.1.1:5555 / dst 10.0.1.1:1111
	err := InboundTCP(t.o, t.revstack, in, t.revipp(dst), src, t.reverser)
	if err != nil {
		core.CloseConn(in)
	}
	logeif(err)("rev: %s: revtcp: Proxy %v <= %v; err? %v", t.o, src, dst, err)
	return err == nil
}

// ip local to revstack
func (r *revtcp) revipp(ipp netip.AddrPort) netip.AddrPort {
	if ipp.Addr().Is6() {
		return netip.AddrPortFrom(r.stackip6, ipp.Port())
	}
	return netip.AddrPortFrom(r.stackip4, ipp.Port())
}

// UDP

func (u *revudp) Proxy(in *GUDPConn, src, dst netip.AddrPort) bool {
	end := u.ended.Load()
	log.D("rev: %s: revudp: Proxy %v <= %v; end? %t", u.o, src, dst, end)
	if end || in == nil {
		return false
	}
	// When HappyEyeballs defers udpForwarder's Establish(), `in` arrives
	// unestablished. InboundUDP and udpHandler.ReverseProxy only establish the
	// new TUN-side GUDPConn, never the WireGuard-side source `in`.
	if err := in.Establish(); err != nil {
		log.E("rev: %s: revudp: Proxy %v <= %v; src establish err? %v", u.o, src, dst, err)
		return false
	}
	// see: revtcp.Proxy
	err := InboundUDP(u.o, u.revstack, in, u.revipp(dst), src, u.reverser)
	if err != nil {
		core.CloseConn(in)
	}
	logeif(err)("rev: %s: revudp: Proxy %v <= %v; err? %v", u.o, src, dst, err)
	return err == nil
}

func (u *revudp) ProxyMux(in *GUDPConn, src, dst netip.AddrPort, mux DemuxerFn) bool {
	end := u.ended.Load()
	log.D("rev: %s: revudp: ProxyMux %v <= %v; end? %t", u.o, src, dst, end)
	if end || in == nil {
		return false
	}
	// Ensure deferred HappyEyeballs source conn is established before forwarding.
	if err := in.Establish(); err != nil {
		log.E("rev: %s: revudp: ProxyMux %v <= %v; src establish err? %v", u.o, src, dst, err)
		return false
	}
	// TODO: impl mux/demux
	err := InboundUDP(u.o, u.revstack, in, u.revipp(dst), src, u.reverser)
	if err != nil {
		core.CloseConn(in)
	}
	logeif(err)("rev: %s: revudp: ProxyMux %v <= %v; err? %v", u.o, src, dst, err)
	return err == nil
}

// ip local to revstack
func (r *revudp) revipp(ipp netip.AddrPort) netip.AddrPort {
	if ipp.Addr().Is6() {
		return netip.AddrPortFrom(r.stackip6, ipp.Port())
	}
	return netip.AddrPortFrom(r.stackip4, ipp.Port())
}

// ICMP

func (i *revicmp) Ping(msg []byte, src, dst netip.AddrPort) bool {
	// TODO: stub
	log.E("rev: %s: revicmp: Ping not implemented %v <= %v; err? %v", i.o, src, dst)
	return false
}

func logeif(err error) log.LogFn {
	if err != nil {
		return log.E
	}
	return log.V
}

func logei(cond bool) log.LogFn {
	if cond {
		return log.E
	}
	return log.I
}

func logwv(cond bool) log.LogFn {
	if cond {
		return log.W
	}
	return log.V
}

func StackAddrs(s *stack.Stack, nic tcpip.NICID) (netip.Addr, netip.Addr) {
	zeromainaddr := tcpip.AddressWithPrefix{}
	ip4 := netip.IPv4Unspecified()
	ip6 := netip.IPv6Unspecified()
	mainaddr4, err4 := s.GetMainNICAddress(nic, header.IPv4ProtocolNumber)
	mainaddr6, err6 := s.GetMainNICAddress(nic, header.IPv6ProtocolNumber)
	if err4 != nil || err6 != nil {
		log.E("rev: StackAddrs %v; err4: %v; err6: %v", nic, err4, err6)
	}
	// comparable? github.com/google/gvisor/blob/1e97c039b/pkg/tcpip/adapters/gonet/gonet.go#L509
	if !mainaddr4.Address.Equal(zeromainaddr.Address) {
		ip4 = netip.AddrFrom4(mainaddr4.Address.As4())
	}
	if !mainaddr6.Address.Equal(zeromainaddr.Address) {
		ip6 = netip.AddrFrom16(mainaddr6.Address.As16())
	}
	log.V("netstack: StackAddrs %v %v", ip4, ip6)
	return ip4, ip6
}

func HandlerAddrs(hdl GConnHandler) (ifaddr4 netip.Prefix, ifaddr6 netip.Prefix) {
	if hdl == nil {
		return
	}
	// TODO: add multiple addrs of same family
	for _, x := range hdl.Src() {
		if x.Addr().Is4() && !ifaddr4.IsValid() {
			ifaddr4 = x
		} else if x.Addr().Is6() && !ifaddr6.IsValid() {
			ifaddr6 = x
		}
		if ifaddr4.IsValid() && ifaddr6.IsValid() {
			break
		}
	}
	return ifaddr4, ifaddr6
}
