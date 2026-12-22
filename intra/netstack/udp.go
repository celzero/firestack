// Copyright (c) 2022 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package netstack

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/celzero/firestack/intra/core"
	"github.com/celzero/firestack/intra/log"
	"github.com/celzero/firestack/intra/settings"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"

	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

var (
	errMissingEp   = errors.New("not connected to any endpoint")
	errFilteredOut = errors.New("no eif; filtered out")
)

type DemuxerFn func(in net.Conn, to netip.AddrPort) error

type GUDPConnHandler interface {
	GSpecConnHandler[*GUDPConn]
	GMuxConnHandler[*GUDPConn]
}

var _ core.UDPConn = (*GUDPConn)(nil)

type GUDPConn struct {
	o     string // owner
	stack *stack.Stack

	// conn exposes UDP semantics atop endpoint
	c atomic.Pointer[gonet.UDPConn]
	// local addr (remote addr in netstack)
	// ex: 10.111.222.1:20716; same as endpoint.GetRemoteAddress
	src netip.AddrPort
	// remote addr (local addr in netstack)
	// ex: 10.111.222.3:53; same as endpoint.GetLocalAddress
	dst netip.AddrPort

	req *udp.ForwarderRequest // egress request as UDP

	eim bool // endpoint is muxed
	eif bool // endpoint is transparent
}

// ref: github.com/google/gvisor/blob/e89e736f1/pkg/tcpip/adapters/gonet/gonet_test.go#L373
func makeGUDPConn(who string, s *stack.Stack, r *udp.ForwarderRequest, src, dst netip.AddrPort) *GUDPConn {
	looping := settings.Loopingback.Load()
	return &GUDPConn{
		o:     who,
		stack: s,
		src:   src,
		dst:   dst,
		req:   r,
		eim:   !looping && settings.EndpointIndependentMapping.Load(),
		eif:   !looping && settings.EndpointIndependentFiltering.Load(),
	}
}

// OutboundUDP sets up a UDP forwarder h for outbound UDP packets.
// If h is nil, s uses the (built-in) default UDP forwarding logic.
func OutboundUDP(who string, s *stack.Stack, h GUDPConnHandler) {
	if fwd := udpForwarder(who, s, h); fwd != nil {
		s.SetTransportProtocolHandler(udp.ProtocolNumber, fwd.HandlePacket)
	} else { // unset
		log.I("ns: udp: %s: forwarder: nil handler; unsetting forwarder...", who)
		s.SetTransportProtocolHandler(udp.ProtocolNumber, nil)
	}
}

func InboundUDP(who string, s *stack.Stack, in net.Conn, to, from netip.AddrPort, h GUDPConnHandler) error {
	newgc := makeGUDPConn(who, s, nil /*not a forwarder req*/, to, from)
	if !settings.HappyEyeballs() { // ref comment in netstack/tcp.go
		err := newgc.Establish()

		if log.Debug {
			logeif(err)("ns: udp: %s: inbound: dial: %v; src(%v) dst(%v)",
				who, err, to, from)
		}

		// TODO: call in a go routine if settings.SingleThreaded is set
		if !retryLateConnect && err != nil {
			h.Error(newgc, to, from, err)
			return err
		}
	}
	// Propagate deferred establishment / handler failure back to callers
	// (e.g. revudp.Proxy / revudp.ProxyMux) so they do not report success.
	if !h.ReverseProxy(newgc, in, to, from) {
		return errMissingEp
	}
	return nil
}

// Perhaps udp conns shouldn't be closed as eagerly as its tcp counterpart
// Netstack's udp conn is apparently a 'connected udp' socket and it goes through a
// lot of motions, from what I can tell, to support both unconnected and connected
// udp sockets. This is untested and unconfirmed speculation from us, but unless
// intra/udp.go refrains from closing this udp conn, we'll never find out I guess.
// ref: github.com/google/gvisor/blob/be6ffa7/pkg/tcpip/stack/transport_demuxer.go#L590
// and: github.com/google/gvisor/blob/be6ffa7/pkg/tcpip/stack/transport_demuxer.go#L75
// and: github.com/google/gvisor/blob/be6ffa7/pkg/tcpip/transport/udp/endpoint.go#L903
// via: github.com/google/gvisor/blob/be6ffa7/pkg/tcpip/adapters/gonet/gonet.go#L315
// fin: github.com/google/gvisor/blob/be6ffa7/pkg/tcpip/transport/udp/endpoint.go#L220
// but: github.com/google/gvisor/blob/be6ffa7/pkg/tcpip/transport/udp/endpoint.go#L180
func udpForwarder(who string, s *stack.Stack, h GUDPConnHandler) *udp.Forwarder {
	if h == nil {
		return nil
	}

	// dedupe in-flight forwarder handlers per 4-tuple. gvisor invokes the
	// UDP forwarder handler inline, per-packet, with no in-flight tracking
	// of its own; because the handler below is offloaded to a goroutine
	// (to not wedge the netstack processors with potentially-blocking
	// dials), two packets of the same flow could otherwise race to
	// CreateEndpoint (only the first succeeds; the second errors out and
	// would kill the flow). The slot is released once the flow's endpoint
	// is registered (non-happy-eyeballs) or when the offloaded handler
	// completes (happy-eyeballs, where Establish runs inside handle()).
	var (
		mu       sync.Mutex
		inFlight = make(map[stack.TransportEndpointID]struct{})
	)

	return udp.NewForwarder(s, func(req *udp.ForwarderRequest) (handled bool) {
		if req == nil {
			log.E("ns: udp: %s: forwarder: nil request", who)
			return
		}

		// owner           app               tun                ns                h
		// repr            socket            packet             endpoint          socket
		// type            udp               fd                 gudpconn          core.minconn
		//
		// (src, dst)      :1111, :53        :1111, :53         :53, :1111        :9999, :53
		//
		// write           :1111 => :53      :1111, :53         :53 => :1111      :9999 => :53
		//                                                                 \      /
		//                                                                  \    /
		// (pipe)                                                            \  /
		//                                                                   / \
		//                                                                  /   \
		//                                                                 /     \
		// read            :1111 <= :53     :1111, :53         :53 <= :1111     :9999 <= :53
		id := req.ID()
		// src 10.111.222.1:20716; same as endpoint.GetRemoteAddress
		src := remoteAddrPort(id)
		// dst 10.111.222.3:53; same as endpoint.GetLocalAddress
		// but it may not always be the true dst (for now it is),
		// especially if the resulting udp-conn is setup to handle
		// multiple dst in the unconnected udp case.
		dst := localAddrPort(id)

		mu.Lock()
		if _, ok := inFlight[id]; ok {
			mu.Unlock()
			log.D("ns: udp: %s: forwarder: dup req for %v => %v; ignoring", who, src, dst)
			return true // handled: an earlier packet is already being processed
		}
		inFlight[id] = struct{}{}
		mu.Unlock()

		landed := func() {
			mu.Lock()
			delete(inFlight, id)
			mu.Unlock()
		}

		gc := makeGUDPConn(who, s, req, src, dst)

		demux := func(ingress net.Conn, newdst netip.AddrPort) error {
			if newdst.Compare(dst) == 0 {
				log.D("ns: udp: %s: demuxer: no-op; src(%v) same as dst(%v)",
					who, src, newdst)
				return nil
			}
			if !gc.eif {
				return errFilteredOut
			}
			return InboundUDP(who, s, ingress, src, newdst, h)
		}

		// setup to recv right away, so that netstack's internal state is consistent
		// in case there are multiple forwarders dispatching from the TUN device.
		if !settings.HappyEyeballs() {

			// Establish is a fast, local netstack op (bind + connect + register);
			// do it inline so an error (ex: no route) is reported via ICMP
			// port-unreachable (return false) as before.
			err := gc.Establish()

			if log.Debug {
				logeif(err)("ns: udp: %s: forwarder: connect: %v; src(%v) dst(%v)",
					who, err, src, dst)
			}
			if !retryLateConnect && err != nil {
				// endpoint not registered; release the dedupe slot (no
				// goroutine depends on it) and notify the handler off the
				// processor goroutine: h.Error may block on onFlow (up to
				// onFlowTimeout) and would otherwise block this processor.
				defer landed()
				core.Go("ns.udp.err."+src.String(), func() { h.Error(gc, src, dst, err) })
				return false // not handled
			}

			// endpoint registered; the dedupe slot is no longer needed (later
			// packets of this flow are delivered to the endpoint, not the
			// forwarder). Offload the (potentially blocking) handler --
			// onFlow, ProxyTo dials, muxTable.associate etc. -- off the
			// netstack processor goroutine: gvisor calls the UDP forwarder
			// handler inline (unlike TCP, which is launched via `go`), so a
			// stuck dial here would wedge packet delivery for every flow
			// hashed to this processor, stalling egress (WritePackets).
			defer landed()
			core.Go("ns.udp.fwd."+src.String(), func() {
				handle(h, gc, src, dst, demux) // gc may be connected
			})
			return true // handled
		} else {
			// happy-eyeballs: Establish runs inside handle(); hold the dedupe
			// slot until the offloaded handler completes so two packets of the
			// same flow can't race to CreateEndpoint.
			core.Go("ns.udp.fwd."+src.String(), func() {
				defer landed()
				handle(h, gc, src, dst, demux)
			})
			return true // handled
		}
	})
}

func handle(h GUDPConnHandler, gc *GUDPConn, src, dst netip.AddrPort, demux DemuxerFn) (ok bool) {
	if gc.eim {
		ok = h.ProxyMux(gc, src, dst, demux)
	} else {
		ok = h.Proxy(gc, src, dst)
	}
	return
}

func (g *GUDPConn) ok() bool {
	return g.conn() != nil
}

func (g *GUDPConn) conn() *gonet.UDPConn {
	return g.c.Load()
}

func (g *GUDPConn) StatefulTeardown() (fin bool) {
	_ = g.Establish() // establish circuit then teardown
	_ = g.Close()     // then shutdown
	return true       // always fin
}

func (g *GUDPConn) Establish() error {
	if g.ok() { // already setup
		return nil
	}

	if g.req == nil { // ingressing (a network conn inbound to tun)
		src, proto := addrport2nsaddr(g.dst) // remote addr is local addr in netstack
		dst, _ := addrport2nsaddr(g.src)     // local addr is remote addr in netstack
		// ingress socket w/ gonet.DialUDP
		if conn, err := gonet.DialUDP(g.stack, &src, &dst, proto); err != nil {
			log.E("ns: udp: %s: dial: (inbound) endpoint for %v => %v; err(%v)",
				g.o, g.src, g.dst, err)
			return err
		} else {
			g.c.Store(conn)
		}
	} else { // egressing (netstack's conn from tun outbound to network)
		if log.Verbose {
			log.V("ns: udp: %s: connect: creating endpoint for %v => %v", g.o, g.src, g.dst)
		}

		wq := new(waiter.Queue)
		if ep, err := g.req.CreateEndpoint(wq); err != nil || ep == nil {
			// ex: CONNECT endpoint for [fd66:f83a:c650::1]:15753 => [fd66:f83a:c650::3]:53; err(no route to host)
			// 'bad local addrs' on missing NIC, 'invalid state' if could not be bound/connected
			log.E("ns: udp: %s: connect: (outbound) endpoint(ok? %t) for %v => %v; err(%v)",
				g.o, ep != nil, g.src, g.dst, err)
			return e(err)
		} else {
			g.c.Store(gonet.NewUDPConn(wq, ep))
		}
	}
	return nil
}

func (g *GUDPConn) LocalAddr() (addr net.Addr) {
	if c := g.conn(); c != nil {
		addr = c.RemoteAddr()
	}
	if addr == nil { // remoteaddr may be nil, even if g.ok()
		addr = net.UDPAddrFromAddrPort(g.src)
	}
	return
}

func (g *GUDPConn) RemoteAddr() (addr net.Addr) {
	if c := g.conn(); c != nil {
		addr = c.LocalAddr()
	}
	if addr == nil { // localaddr may be nil, even if g.ok()
		addr = net.UDPAddrFromAddrPort(g.dst)
	}
	return
}

func (g *GUDPConn) Write(data []byte) (int, error) {
	if c := g.conn(); c != nil {
		// nb: write-deadlines set by intra.udp
		// addr: 10.111.222.3:17711; g.LocalAddr(g.udp.remote): 10.111.222.3:17711; g.RemoteAddr(g.udp.local): 10.111.222.1:53
		// ep(state 3 / info &{2048 17 {53 10.111.222.3 17711 10.111.222.1} 1 10.111.222.3 1} / stats &{{{1}} {{0}} {{{0}} {{0}} {{0}} {{0}}} {{{0}} {{0}} {{0}}} {{{0}} {{0}}} {{{0}} {{0}} {{0}}}})
		// 3: status:datagram-connected / {2048=>proto, 17=>transport, {53=>local-port localip 17711=>remote-port remoteip}=>endpoint-id, 1=>bind-nic-id, ip=>bind-addr, 1=>registered-nic-id}
		// g.ep may be nil: log.V("ns: writeFrom: from(%v) / ep(state %v / info %v / stats %v)", addr, g.ep.State(), g.ep.Info(), g.ep.Stats())
		return c.Write(data)
	}
	return 0, netError(g, "udp", g.o+":write", io.ErrClosedPipe)
}

func (g *GUDPConn) Read(data []byte) (int, error) {
	if c := g.conn(); c != nil {
		return c.Read(data)
	}
	return 0, netError(g, "udp", g.o+":read", io.ErrNoProgress)
}

func (g *GUDPConn) WriteTo(data []byte, addr net.Addr) (int, error) {
	if c := g.conn(); c != nil {
		return c.WriteTo(data, addr)
	}
	return 0, netError(g, "udp", g.o+":writeTo", net.ErrWriteToConnected)
}

func (g *GUDPConn) ReadFrom(data []byte) (int, net.Addr, error) {
	if c := g.conn(); c != nil {
		return c.ReadFrom(data)
	}
	return 0, nil, netError(g, "udp", g.o+":readFrom", io.ErrNoProgress)
}

func (g *GUDPConn) SetDeadline(t time.Time) error {
	if c := g.conn(); c != nil {
		return c.SetDeadline(t)
	} // else: no-op as with netstack's gonet impl
	return nil
}

func (g *GUDPConn) SetReadDeadline(t time.Time) error {
	if c := g.conn(); c != nil {
		return c.SetReadDeadline(t)
	} // else: no-op as with netstack's gonet impl
	return nil
}

func (g *GUDPConn) SetWriteDeadline(t time.Time) error {
	if c := g.conn(); c != nil {
		return c.SetWriteDeadline(t)
	} // else: no-op as with netstack's gonet impl
	return nil
}

// Close closes the connection.
func (g *GUDPConn) Close() error {
	go core.Close(g.conn())
	return nil
}
