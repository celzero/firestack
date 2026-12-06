// Copyright (c) 2023 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package protect

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"

	"github.com/celzero/firestack/intra/core"
	"github.com/celzero/firestack/intra/log"
)

var (
	anyaddr4 = netip.IPv4Unspecified()
	anyaddr6 = netip.IPv6Unspecified()
)

// type alias: go.dev/blog/alias-names / archive.vn/IZjgc

// Adapter to keep gomobile happy as it can't export net.Conn
type Conn = net.Conn

type PacketConn = net.PacketConn

type MinConn = core.MinConn

type Listener = net.Listener

type DialFn func(network, addr string) (net.Conn, error)

type RDialer interface {
	ID() string
	// Dial creates a connection to the given address. Stream and
	// packet-oriented callers must accept any net.Conn implementation.
	// Callers may not get back a *net.TCPConn or *net.UDPConn despite
	// network (as in the case of rnet/services).
	Dial(network, addr string) (Conn, error)
	// DialBind is like Dial but creates a connection to
	// the remote address bounded from the local port (not ip).
	// If local is invalid ip:port (ip must be present but not used),
	// it delegates to Dial(network, remote).
	DialBind(network, local, remote string) (Conn, error)
	// Announce announces the local address. network must be
	// packet-oriented ("udp" or "udp4" or "udp6").
	Announce(network, local string) (PacketConn, error)
	// Accept creates a listener on the local address. network
	// must be stream-oriented ("tcp" or "tcp4" or "tcp6").
	Accept(network, local string) (Listener, error)
	// Probe listens on the local address for ICMP packets sent
	// over UDP. Network must be "udp" or "udp4" or "udp6".
	Probe(network, local string) (PacketConn, error)
}

// RDial adapts dialers and listeners to RDialer.
// It always discards bind address.
type RDial struct {
	owner string // owner tag
	ctx   context.Context
	// local dialer
	dialer     *net.Dialer       // may be nil; used by exit, base, grounded
	listen     *net.ListenConfig // may be nil; used by exit, base, grounded
	listenICMP *icmplistener     // may be nil; used by exit, base, grounded
}

var _ RDialer = (*RDial)(nil)

var (
	errNoDialer  = errors.New("not a dialer")
	errNoRAddr   = errors.New("missing remote addr")
	errNoTCP     = errors.New("not a tcp dialer")
	errNoUDP     = errors.New("not a udp dialer")
	errNoUDPMux  = errors.New("not a udp announcer")
	errNoTCPMux  = errors.New("not a tcp announcer")
	errNoICMPL3  = errors.New("not an ip:icmp listener")
	errNoSysConn = errors.New("no syscall.Conn")
	errAnnounce  = errors.New("cannot announce network")
	errAccept    = errors.New("cannot accept network")
)

func (d *RDial) context() context.Context {
	if d.ctx != nil {
		return d.ctx
	}
	return context.Background()
}

// ID implements RDialer.
func (d *RDial) ID() string {
	if d.owner != "" {
		return d.owner
	}
	return core.LocStr(d) // ownerless
}

// Dial implements RDialer.
func (d *RDial) Dial(network, addr string) (net.Conn, error) {
	if d.dialer == nil {
		return nil, errNoDialer
	}
	return d.dialer.DialContext(d.context(), network, addr)
}

// bindLocalAddr resolves an unspecified local bind address (preserving only the
// requested port) whose IP family matches network, or for dual-stack "tcp"/"udp"
// matches remote (falling back to local when remote is a hostname).
func bindLocalAddr(network, local, remote string) (netip.AddrPort, bool) {
	_, port, err := net.SplitHostPort(local)
	if err != nil {
		return netip.AddrPort{}, false
	}
	uport, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return netip.AddrPort{}, false
	}

	var anyaddr netip.Addr
	switch network {
	case "tcp4", "udp4":
		anyaddr = anyaddr4
	case "tcp6", "udp6":
		anyaddr = anyaddr6
	case "tcp", "udp":
		// Prefer remote's IP family so dual-stack dials never bind [::]:port for IPv4 remotes.
		if ripp, rerr := netip.ParseAddrPort(remote); rerr == nil && ripp.IsValid() {
			if ripp.Addr().Unmap().Is4() {
				anyaddr = anyaddr4
			} else {
				anyaddr = anyaddr6
			}
		} else if lipp, lerr := netip.ParseAddrPort(local); lerr == nil && lipp.IsValid() {
			if lipp.Addr().Unmap().Is4() {
				anyaddr = anyaddr4
			} else {
				anyaddr = anyaddr6
			}
		} else {
			return netip.AddrPort{}, false
		}
	default:
		return netip.AddrPort{}, false
	}

	return netip.AddrPortFrom(anyaddr, uint16(uport)), true
}

// DialBind implements RDialer.
func (d *RDial) DialBind(network, local, remote string) (net.Conn, error) {
	if d.dialer == nil {
		return nil, errNoDialer
	}
	var onlyport netip.AddrPort
	// shallow copy: go.dev/play/p/tuadSFN3glj
	rd := *d.dialer

	if ap, ok := bindLocalAddr(network, local, remote); ok {
		// ip addr binding is left upto dialer's Control
		// which is "namespace" aware (on Android)
		onlyport = ap
	} else { // okay for local to be invalid; called by retrier.DialTCP
		log.VV("xdial: DialBind: (o: %s); %s %s=>%s; why: laddr nil",
			d.ID(), network, local, remote)
	}

	switch network {
	case "tcp", "tcp4", "tcp6":
		if onlyport.IsValid() { // valid even when port is 0
			rd.LocalAddr = net.TCPAddrFromAddrPort(onlyport)
			log.V("xdial: DialBind: (o: %s); %s %s=>%s",
				d.ID(), network, rd.LocalAddr, remote)
		}
	case "udp", "udp4", "udp6":
		if onlyport.IsValid() { // valid even when port is 0
			rd.LocalAddr = net.UDPAddrFromAddrPort(onlyport)
			log.V("xdial: DialBind: (o: %s); %s %s=>%s",
				d.ID(), network, rd.LocalAddr, remote)
		}
	default:
		log.W("xdial: DialBind: (o: %s); %s %s=>%s; err: unsupported network",
			d.ID(), network, local, remote)
	}

	// equivalent to d.Dial() if LocalAddr is not set
	return rd.DialContext(d.context(), network, remote)
}

// Accept implements RDialer interface.
func (d *RDial) Accept(network, local string) (net.Listener, error) {
	if d.listen == nil {
		return nil, errAccept
	}
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, errAccept
	}
	return d.listen.Listen(d.context(), network, local)
}

// Announce implements RDialer.
func (d *RDial) Announce(network, local string) (net.PacketConn, error) {
	if d.listen == nil {
		return nil, errAnnounce
	}
	if network != "udp" && network != "udp4" && network != "udp6" {
		log.T("xdial: (o: %s) Announce: invalid network %s", d.ID(), network)
		return nil, errAnnounce
	}
	// skip alwaysDualStack and honor client's Announce request network as-is
	// todo: check if local is a local address or empty (any)
	// diailing (proxy.Dial/net.Dial/etc) on wildcard addresses (ex: ":8080" or "" or "localhost:1025")
	// is not equivalent to listening/announcing. see: github.com/golang/go/issues/22827
	if pc, err := d.listen.ListenPacket(d.context(), network, local); err == nil {
		switch x := pc.(type) {
		case *net.UDPConn:
			return x, nil
		default:
			log.T("xdial: Announce (o: %s): addr(%s) failed; %T is not net.UDPConn",
				d.ID(), local, x)
			clos(pc)
			return nil, errNoUDPMux
		}
	} else {
		return nil, err
	}
}

// Probe implements RDialer.
func (d *RDial) Probe(network, local string) (PacketConn, error) {
	if d.listenICMP == nil {
		return nil, errAnnounce
	}
	if network == "udp" {
		if ip, err := netip.ParseAddr(local); err == nil && ip.IsValid() {
			if ip.Is4() {
				network = "udp4"
			} else {
				network = "udp6"
			}
		} else if ipp, err := netip.ParseAddrPort(local); err == nil && ipp.IsValid() {
			if ipp.Addr().Is4() {
				network = "udp4"
			} else if ipp.Addr().Is6() {
				network = "udp6"
			}
		}
	}
	if network != "udp4" && network != "udp6" {
		return nil, errAnnounce
	}
	// todo: check if local is a local address or empty (any)
	// drop port if present
	if ip, _, err := net.SplitHostPort(local); err == nil {
		local = ip
	}

	return d.listenICMP.listenICMP(d.context(), network, local)
}

func Dial(d RDialer, laddr, raddr net.Addr) (Conn, error) {
	if core.IsNil(d) {
		return nil, errNoDialer
	}
	if core.IsNil(raddr) {
		return nil, errNoRAddr
	}
	if core.IsNil(laddr) {
		return d.Dial(raddr.Network(), raddr.String())
	}
	return d.DialBind(raddr.Network(), laddr.String(), raddr.String())
}

// DialTCP creates a net.TCPConn to raddr.
// Helper method for d.Dial("tcp", laddr.String(), raddr.String())
func (d *RDial) DialTCP(network string, laddr, raddr *net.TCPAddr) (*net.TCPConn, error) {
	return DialTCP(d, network, laddr, raddr)
}

// DialTCP creates a net.TCPConn to raddr bound to laddr using dialer d; laddr may be nil.
func DialTCP(d RDialer, network string, laddr, raddr net.Addr) (*net.TCPConn, error) {
	if core.IsNil(d) {
		return nil, errNoDialer
	}
	if core.IsNil(raddr) {
		return nil, errNoRAddr
	}
	if c, err := d.DialBind(network, addr2str(laddr), addr2str(raddr)); err != nil {
		return nil, err
	} else if tc, ok := c.(*net.TCPConn); ok {
		return tc, nil
	} else {
		log.T("xdial: DialTCP: (%s) to %s => %s, %T is not %T (ok? %t); other errs: %v",
			d.ID(), laddr, raddr, c, tc, ok, err)
		// some proxies like wgproxy, socks5 do not vend *net.TCPConn
		// also errors if retrier (core.DuplexConn) is looped back here
		clos(c)
		return nil, errNoTCP
	}
}

// DialUDP creates a net.UDPConn to raddr.
// Helper method for d.Dial("udp", laddr.String(), raddr.String())
func (d *RDial) DialUDP(network string, laddr, raddr *net.UDPAddr) (*net.UDPConn, error) {
	return DialUDP(d, network, laddr, raddr)
}

// DialUDP creates a net.UDPConn to raddr bound to laddr using dialer d; laddr may be left nil.
func DialUDP(d RDialer, network string, laddr, raddr net.Addr) (*net.UDPConn, error) {
	if core.IsNil(d) {
		return nil, errNoDialer
	}
	if core.IsNil(raddr) {
		return nil, errNoRAddr
	}
	if c, err := d.DialBind(network, addr2str(laddr), addr2str(raddr)); err != nil {
		return nil, err
	} else if uc, ok := c.(*net.UDPConn); ok {
		return uc, nil
	} else {
		log.T("xdial: DialUDP: (%s) to %s => %s, %T is not %T (ok? %t); other errs: %v",
			d.ID(), laddr, raddr, c, uc, ok, err)
		// some proxies like wgproxy, socks5 do not vend *net.UDPConn
		clos(c)
		return nil, errNoUDP
	}
}

// AnnounceUDP announces the local address. network must be "udp" or "udp4" or "udp6".
// Helper method for d.Announce("udp", local)
func (d *RDial) AnnounceUDP(network, local string) (*net.UDPConn, error) {
	return AnnounceUDP(d, network, local)
}

// AnnounceUDP announces the local address. network must be "udp" or "udp4" or "udp6".
func AnnounceUDP(d RDialer, network, local string) (*net.UDPConn, error) {
	if c, err := d.Announce(network, local); err != nil {
		return nil, err
	} else if uc, ok := c.(*net.UDPConn); ok {
		return uc, nil
	} else {
		log.T("xdial: AnnounceUDP: (%s) from %s, %T is not %T (ok? %t); other errs: %v",
			d.ID(), local, c, uc, ok, err)
		clos(c)
		return nil, errNoUDPMux
	}
}

// AcceptTCP creates a listener on the local address. network must be "tcp" or "tcp4" or "tcp6".
// Helper method for d.Accept("tcp", local)
func (d *RDial) AcceptTCP(network string, local string) (*net.TCPListener, error) {
	return AcceptTCP(d, network, local)
}

// AcceptTCP creates a listener on localaddr. network must be "tcp" or "tcp4" or "tcp6".
func AcceptTCP(d RDialer, network string, localaddr string) (*net.TCPListener, error) {
	if ln, err := d.Accept(network, localaddr); err != nil {
		return nil, err
	} else if tl, ok := ln.(*net.TCPListener); ok {
		return tl, nil
	} else {
		log.T("xdial: AcceptTCP: (%s) from %s, %T is not %T (ok? %t); other errs: %v",
			d.ID(), localaddr, ln, tl, ok, err)
		clos(ln)
		return nil, errNoTCPMux
	}
}

// ProbeICMP listens on the local address for ICMP packets sent over UDP.
// network must be "udp" or "udp4" or "udp6". Helper method for d.Probe("udp", local)
func (d *RDial) ProbeICMP(network, local string) (net.PacketConn, error) {
	return d.Probe(network, local)
}

func clos(c io.Closer) {
	core.Close(c)
}

func addr2str(a net.Addr) string {
	if a == nil || core.IsNil(a) {
		return ""
	}
	return a.String()
}
