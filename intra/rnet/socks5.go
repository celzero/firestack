// Copyright (c) 2023 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package rnet

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	x "github.com/celzero/firestack/intra/backend"
	"github.com/celzero/firestack/intra/core"
	"github.com/celzero/firestack/intra/ipn"
	"github.com/celzero/firestack/intra/log"
	"github.com/celzero/firestack/intra/protect"
	"github.com/txthinking/runnergroup"
	tx "github.com/txthinking/socks5"
)

var _ tx.Handler = (*socks5)(nil)

type socks5 struct {
	*tx.Server
	sync.Mutex // protects listener fields

	id       string
	url      string
	outbound protect.RDialer
	hdl      *socks5handler
	listener ServerListener
	queue    queueFn

	smu       sync.RWMutex // protects summaries
	summaries map[*tx.UDPExchange]*ServerSummary

	done context.CancelFunc

	// mutable fields below

	localaddr   core.MutexValue[string]
	tcpListener *net.TCPListener
	udpListener *net.UDPConn
	runid       atomic.Uint64
	status      atomic.Int32 // SOK, SKO, END
}

type socks5handler struct {
	// not used; see dial, TCPHandle, and UDPHandle
	tx.DefaultHandle
	px core.MutexValue[ipn.Proxy]
}

// newSocks5Server creates a new socks5 server with the given id, url, controller, and listener.
// It should not be used if ipn/socks5 is also active.
func newSocks5Server(id, x string, ctl protect.Controller, listener ServerListener, q queueFn) (*socks5, error) {
	var host string
	var usr string
	var pwd string

	u, err := url.Parse(x)
	if err != nil {
		return nil, err
	}
	host = u.Host      // host
	if u.User != nil { // usr, pwd
		usr = u.User.Username()    // may be empty
		pwd, _ = u.User.Password() // may be empty
	}

	ctx, done := context.WithCancel(context.Background())
	dialer := protect.MakeNsRDial(id, ctx, ctl)

	// unused in our case; usage: github.com/txthinking/brook/issues/988
	remoteip := ""
	server, err := tx.NewClassicServer(host, remoteip, usr, pwd, tcptimeoutsec, udptimeoutsec)
	if err != nil {
		done()
		return nil, err
	}

	hasauth := len(usr) > 0 || len(pwd) > 0
	log.I("svcsocks5: new %s listening at %s; auth? %t", id, host, hasauth)
	s := &socks5{
		Server:    server,
		id:        id,
		url:       host,
		outbound:  dialer,
		hdl:       &socks5handler{},
		listener:  listener,
		queue:     q,
		summaries: make(map[*tx.UDPExchange]*ServerSummary),
		done:      done,
	}
	s.status.Store(SUP)
	return s, nil
}

func (h *socks5) Hop(p x.Proxy) error {
	if h.status.Load() == END {
		log.D("svcsocks5: hop: %s not running", h.ID())
		return errServerEnd
	}

	if p == nil || core.IsNil(p) {
		h.hdl.px.Store(nil) // clear
	} else if pp, ok := p.(ipn.Proxy); ok {
		h.hdl.px.Store(pp)
	} else {
		log.E("svcsocks5: hop: %s; failed: %T not ipn.Proxy", h.ID(), p)
		return errNotProxy
	}
	log.D("svcsocks5: hop: %s over proxy? %t via %s", h.ID(), p != nil, h.GetAddr())

	return nil
}

func (h *socks5) Start() error {
	if h.status.Load() != SUP {
		return errSvcRunning
	}

	h.localaddr.Store("")
	h.Lock()
	srv := h.Server
	h.Unlock()
	if err := h.listen(srv); err != nil {
		h.localaddr.Store("")
		h.status.Store(END)
		return err
	}

	runid := h.runid.Add(1)
	h.status.Store(SOK)
	go func() {
		err := srv.RunnerGroup.Wait()
		log.I("svcsocks5: %s exited; err? %v", h.ID(), err)
		if h.runid.Load() == runid {
			h.localaddr.Store("")
			h.status.Store(END)
		}
	}()
	log.I("svcsocks5: %s started %s", h.ID(), h.GetLocalAddr())
	return nil
}

func (h *socks5) listen(srv *tx.Server) error {
	tcpAddr, err := net.ResolveTCPAddr("tcp", srv.Addr)
	if err != nil {
		return err
	}
	tcpListener, err := net.ListenTCP("tcp", tcpAddr)
	if err != nil {
		return err
	}

	bound := tcpListener.Addr().(*net.TCPAddr)
	udpAddr := &net.UDPAddr{IP: bound.IP, Port: bound.Port, Zone: bound.Zone}
	udpListener, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		clos(tcpListener)
		return err
	}

	srv.Handle = h
	srv.UDPConn = udpListener
	srv.ServerAddr = udpListener.LocalAddr()
	h.Lock()
	h.tcpListener = tcpListener
	h.udpListener = udpListener
	h.Unlock()
	h.localaddr.Store(tcpListener.Addr().String())
	srv.RunnerGroup.Add(&runnergroup.Runner{
		Start: func() error {
			for {
				conn, err := tcpListener.AcceptTCP()
				if err != nil {
					return err
				}
				go h.accept(srv, conn)
			}
		},
		Stop: tcpListener.Close,
	})
	srv.RunnerGroup.Add(&runnergroup.Runner{
		Start: func() error {
			for {
				buf := make([]byte, 65507)
				n, addr, err := udpListener.ReadFromUDP(buf)
				if err != nil {
					return err
				}
				go h.receiveUDP(srv, addr, buf[:n])
			}
		},
		Stop: udpListener.Close,
	})
	return nil
}

func (h *socks5) accept(srv *tx.Server, conn *net.TCPConn) {
	defer clos(conn)
	if err := srv.Negotiate(conn); err != nil {
		log.W("svcsocks5: negotiate: %v", err)
		return
	}
	req, err := srv.GetRequest(conn)
	if err != nil {
		log.W("svcsocks5: request: %v", err)
		return
	}
	if err := srv.Handle.TCPHandle(srv, conn, req); err != nil {
		log.W("svcsocks5: tcp: %v", err)
	}
}

func (h *socks5) receiveUDP(srv *tx.Server, addr *net.UDPAddr, payload []byte) {
	pkt, err := tx.NewDatagramFromBytes(payload)
	if err != nil {
		log.W("svcsocks5: udp: parse: %v", err)
		return
	}
	if pkt.Frag != 0 {
		return
	}
	if err := srv.Handle.UDPHandle(srv, addr, pkt); err != nil {
		log.W("svcsocks5: udp: %v", err)
	}
}

func (h *socks5) Stop() error {
	return h.stop(true)
}

func (h *socks5) stop(perma bool) error {
	h.runid.Add(1)
	h.localaddr.Store("")

	h.Lock()
	srv := h.Server
	tcpListener := h.tcpListener
	udpListener := h.udpListener
	h.tcpListener = nil
	h.udpListener = nil
	h.Unlock()

	var closeErr error
	if tcpListener != nil {
		if err := tcpListener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			closeErr = core.JoinErr(closeErr, err)
		}
	}
	if udpListener != nil {
		if err := udpListener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			closeErr = core.JoinErr(closeErr, err)
		}
	}
	err := closeErr
	if perma {
		h.status.Store(END)
		h.done()
	} else {
		fresh, recreateErr := tx.NewClassicServer(srv.Addr, "", srv.UserName, srv.Password, srv.TCPTimeout, srv.UDPTimeout)
		if recreateErr != nil {
			h.status.Store(END)
			return core.JoinErr(err, recreateErr)
		}
		h.Lock()
		h.Server = fresh
		h.Unlock()
	}
	log.I("svcsocks5: %s stopped, perma? %t; err? %v", h.ID(), perma, err)
	return err
}

func (h *socks5) Refresh() error {
	err1 := h.stop(false)
	if err1 != nil {
		h.status.Store(END)
		return err1
	}
	time.Sleep(3 * time.Second) // arbitrary wait
	h.status.Store(SUP)         // state transition
	err2 := h.Start()

	log.I("svcsocks5: %s refreshed; errs? %v; %v", h.ID(), err1, err2)

	return err2
}

func (h *socks5) ID() string {
	return h.id
}

func (h *socks5) GetAddr() string {
	if px := h.hdl.px.Load(); px != nil && core.IsNotNil(px) {
		return px.GetAddr()
	}
	return h.url
}

func (h *socks5) GetLocalAddr() string {
	return h.localaddr.Load()
}

func (h *socks5) Status() int32 {
	return h.status.Load()
}

func (h *socks5) Type() string {
	if px := h.hdl.px.Load(); px != nil && core.IsNotNil(px) {
		return PXSOCKS5 // proxied
	}
	return SVCSOCKS5 // direct
}

// Implements tx.Handler
func (h *socks5) TCPHandle(server *tx.Server, ingress *net.TCPConn, req *tx.Request) error {
	if err := h.candial(); err == nil {
		return h.tcphandle(server, ingress, req)
	} else {
		return err
	}
}

// Implement tx.Handler
func (h *socks5) UDPHandle(server *tx.Server, ingress *net.UDPAddr, pkt *tx.Datagram) error {
	if err := h.candial(); err == nil {
		return h.udphandle(server, ingress, pkt)
	} else {
		return err
	}
}

func (h *socks5) dial(network, src, dst string) (cid string, conn net.Conn, err error) {
	if err = h.candial(); err != nil {
		return
	}
	tab := h.route(network, src, dst)
	if tab.Block {
		err = errBlocked
		return
	}
	if px := h.hdl.px.Load(); px != nil && core.IsNotNil(px) {
		conn, err = px.Dialer().Dial(network, dst)
	} else {
		conn, err = h.outbound.Dial(network, dst)
	}
	return tab.CID, conn, err
}

func (h *socks5) pid() (x string) {
	if px := h.hdl.px.Load(); px != nil && core.IsNotNil(px) {
		x = px.ID()
	}
	return
}

func (h *socks5) route(network, src, dst string) *x.Tab {
	return h.listener.SvcRoute(h.id, h.pid(), network, src, dst)
}

func (h *socks5) candial() error {
	if h.Status() == END {
		return errProxyEnd // this transport has ended
	}
	if px := h.hdl.px.Load(); px != nil && core.IsNotNil(px) {
		st := px.Status()
		switch st {
		case ipn.END:
			return errProxyEnd // proxy has ended
		case ipn.TPU:
			return errProxyPaused // proxy is paused
		} // fallthrough
	}
	return nil // ok
}

func (h *socks5) setDeadline(c net.Conn, secs int) error {
	if secs == 0 { // no op
		return nil
	}
	ttl := time.Duration(secs) * time.Second
	return c.SetDeadline(time.Now().Add(ttl))
}

type pipefin struct {
	ex  int64 // bytes exchanged
	err error // error, if any
}

func (h *socks5) pipe(r, w net.Conn, finch chan<- pipefin) {
	bptr := core.Alloc16()
	bf := *bptr
	bf = bf[:cap(bf)]
	defer func() {
		*bptr = bf
		core.Recycle(bptr)
	}()
	ex := int64(0)
	laddr := r.LocalAddr()
	raddr := w.RemoteAddr()
	for {
		if err := h.setDeadline(r, tcptimeoutsec); err != nil {
			finch <- pipefin{ex, err}
			break
		}
		n, err := r.Read(bf[:])
		ex += int64(n)
		if err != nil {
			log.E("svcsocks5: tcp: %s; read %s; err: %v", h.ID(), laddr, err)
			finch <- pipefin{ex, err}
			break
		}
		if _, err := w.Write(bf[0:n]); err != nil {
			log.E("svcsocks5: tcp: %s; write %s; err: %v", h.ID(), raddr, err)
			finch <- pipefin{ex, err}
			break
		}
		log.V("svcsocks5: tcp: %s; %s -> %s; %d bytes", h.ID(), laddr, raddr, n)
	}
}

// Adopted from tx.DefaultHandle with the only changes are
// 1. ipn.Proxy as the dialer
// 2. buffers are allocated from core.Alloc()
func (h *socks5) tcphandle(s *tx.Server, ingress *net.TCPConn, r *tx.Request) (err error) {
	if r.Cmd == tx.CmdConnect {
		var cid string
		var egress net.Conn
		cid, egress, err = h.Connect(r, ingress)
		ssu := serverSummary(h.Type(), h.ID(), h.pid(), cid)
		defer func() {
			ssu.done(err)
			if h.queue != nil {
				h.queue(ssu)
			}
		}()

		log.D4(cid, "svcsocks5: proxy-tcp: %s; socks5-connect %s", cid, r.Address())

		if err != nil {
			h.status.Store(SKO)
			log.E4(cid, "svcsocks5: proxy-tcp: %s; connect %s; err: %v", cid, r.Address(), err)
			return err
		}
		// c is closed by the caller
		defer clos(egress)

		finrxch := make(chan pipefin, 1)
		fintxch := make(chan pipefin, 1)
		go h.pipe(egress, ingress, finrxch) // read from egress, write to ingress
		go h.pipe(ingress, egress, fintxch) // read from ingress, write to egress
		finrx := <-finrxch
		fintx := <-fintxch

		err = core.JoinErr(finrx.err, fintx.err)

		ssu.Rx = finrx.ex
		ssu.Tx = fintx.ex

		return err
	}
	if r.Cmd == tx.CmdUDP {
		log.D("svcsocks5: proxy-tcp via udp: %s; socks5-tcp-udp %s", h.ID(), r.Address())
		caddr, err := r.UDP(ingress, s.ServerAddr)
		if err != nil {
			h.status.Store(SKO)
			return err
		}

		ch := make(chan byte)
		defer close(ch)

		s.AssociatedUDP.Set(caddr.String(), ch, -1)
		defer s.AssociatedUDP.Delete(caddr.String())

		n, err := core.Pipe(io.Discard, ingress)

		log.D("svcsocks: tcp: %s tcp that udp %s associated closed %d; err? %v", h.ID(), caddr, n, err)
		return nil
	}
	return tx.ErrUnsupportCmd
}

func (h *socks5) udphandle(s *tx.Server, addr *net.UDPAddr, pkt *tx.Datagram) (err error) {
	cid := h.ID() // init connection id to server id, for logging purposes
	src := addr.String()
	var ch chan byte

	if s.LimitUDP { // always false, for now
		any, ok := s.AssociatedUDP.Get(src)
		if !ok {
			return fmt.Errorf("udp addr %s not associated with tcp", src)
		}
		ch, ok = any.(chan byte)
		if !ok {
			return fmt.Errorf("udp addr %s not associated with tcp; ch missing", src)
		}
	}

	send := func(egress *tx.UDPExchange, data []byte) error {
		ueladdr := egress.RemoteConn.LocalAddr()
		ueraddr := egress.RemoteConn.RemoteAddr()
		uecaddr := egress.ClientAddr

		ssu := h.getSummary(egress)

		select {
		case _, ok := <-ch:
			return fmt.Errorf("udp addr %s not associated with tcp; ch ok? %t", src, ok)
		default:
			// writing to egress conn
			n, werr := egress.RemoteConn.Write(data)
			if ssu != nil {
				ssu.Tx += int64(n)
			}
			log.D4(cid, "svcsocks5: udp: %s; data sent; (err: %v / summary? %t)? client: %s server: %s remote: %s sz: %d", cid, werr, ssu != nil, uecaddr, ueladdr, ueraddr, n)
			if werr != nil {
				return werr
			}
		}
		return nil
	}

	dst := pkt.Address()
	tuple4 := src + dst
	var egress *tx.UDPExchange
	iue, ok := s.UDPExchanges.Get(tuple4)
	if ok {
		if egress, ok = iue.(*tx.UDPExchange); ok {
			return send(egress, pkt.Data)
		}
	}

	ssu := serverSummary(h.Type(), h.ID(), h.pid(), cid)
	defer func() {
		ssu.done(err)
		if h.queue != nil {
			h.queue(ssu)
		}
	}()

	log.D4(svcid(ssu), "svcsocks5: udp: %s; dst %s", cid, dst)
	cid, uc, err := h.dial("udp", src, dst)
	if err != nil {
		if uc != nil {
			clos(uc)
		}
		return err
	}

	egress = &tx.UDPExchange{
		ClientAddr: addr, // same as src
		RemoteConn: uc,
	}

	h.setSummary(egress, ssu)

	log.D4(cid, "svcsocks5: udp: %s; remote conn for client: %s server: %s remote: %s", cid, addr, egress.RemoteConn.LocalAddr(), pkt.Address())
	if err := send(egress, pkt.Data); err != nil {
		log.E4(cid, "svcsocks5: udp: %s; send pkt %d to remote: %s; err %v", cid, len(pkt.Data), egress.RemoteConn.RemoteAddr(), err)

		h.delSummary(egress)

		clos(egress.RemoteConn) // TODO: clos(egress) instead?
		return err
	}
	s.UDPExchanges.Set(src+dst, egress, -1)

	go func(ue *tx.UDPExchange, dst string) {
		bptr := core.Alloc()
		b := *bptr
		b = b[:cap(b)]
		defer func() {
			h.delSummary(ue)

			clos(ue.RemoteConn)
			s.UDPExchanges.Delete(src + dst)

			*bptr = b
			core.Recycle(bptr)
		}()

		ueladdr := ue.RemoteConn.LocalAddr()
		ueraddr := ue.RemoteConn.RemoteAddr()
		uecaddr := ue.ClientAddr
		for {
			select {
			case _, ok = <-ch:
				log.D4(cid, "svcsocks5: udp: %s; tcp to udp addr %s associated closed; ch ok? %t", cid, uecaddr, ok)
				return
			default:
				if err := h.setDeadline(ue.RemoteConn, s.UDPTimeout); err != nil {
					return
				}
				// reading from egress
				n, err := ue.RemoteConn.Read(b[:])
				if err != nil {
					log.E4(cid, "svcsocks5: udp: %s; read err: %v", cid, err)
					return
				}
				ssu.Rx += int64(n)
				log.D4(cid, "svcsocks5: udp: %s; got data; client: %s server: %s remote: %s data: %d", cid, uecaddr, ueladdr, ueraddr, n)
				a, addr, port, err := tx.ParseAddress(dst)
				if err != nil {
					log.E4(cid, "svcsocks5: udp: %s; parse-addr err? %v", cid, err)
					return
				}
				d1 := tx.NewDatagram(a, addr, port, b[:n])
				// writing to ingress
				if _, err := s.UDPConn.WriteToUDP(d1.Bytes(), ue.ClientAddr); err != nil {
					log.E4(cid, "svcsocks5: udp: %s; write err: %v", cid, err)
					return
				}
				log.V4(cid, "svcsocks5: udp: %s; data sent; client: %s server: %s remote: %s data: %#v %#v %#v %#v %#v %#d datagram address: %s", cid, uecaddr, ueladdr, ueraddr, d1.Rsv, d1.Frag, d1.Atyp, d1.DstAddr, d1.DstPort, len(d1.Data), d1.Address())
			}
		}
	}(egress, dst)
	return nil
}

func (h *socks5) Connect(r *tx.Request, w *net.TCPConn) (cid string, rc net.Conn, err error) {
	log.D("svcsocks5: tcp: %s; dial", h.ID(), r.Address())
	raddr := w.RemoteAddr()
	if raddr == nil {
		log.W4("svcsocks5: tcp: %s; err no remote addr", h.ID())
		h.status.Store(SKO)
		err = errNoAddr
		return
	}

	cid, rc, err = h.dial("tcp", raddr.String(), r.Address())
	connected := false
	defer func() {
		if !connected && rc != nil {
			clos(rc)
		}
	}()
	if err != nil {
		h.status.Store(SKO)

		log.W4(cid, "svcsocks5: tcp: %s; dial remote %s; err: %v", cid, r.Address(), err)
		dialerr := err
		var p *tx.Reply
		if r.Atyp == tx.ATYPIPv4 || r.Atyp == tx.ATYPDomain {
			p = tx.NewReply(tx.RepHostUnreachable, tx.ATYPIPv4, []byte{0x00, 0x00, 0x00, 0x00}, []byte{0x00, 0x00})
		} else {
			p = tx.NewReply(tx.RepHostUnreachable, tx.ATYPIPv6, []byte(net.IPv6zero), []byte{0x00, 0x00})
		}
		if _, err = p.WriteTo(w); err != nil {
			log.E4(cid, "svcsocks5: tcp: %s; write-to remote %s; err: %v", cid, r.Address(), err)
			return
		}
		err = dialerr
		return
	}

	laddr := rc.LocalAddr()
	if laddr == nil {
		log.W4(cid, "svcsocks5: tcp: %s; err no local addr", cid, laddr)
		h.status.Store(SKO)
		err = errNoAddr
		return
	}

	a, addr, port, perr := tx.ParseAddress(laddr.String())
	if perr != nil {
		log.W4(cid, "svcsocks5: tcp: %s; parse-addr err? %v", cid, err)
		var p *tx.Reply
		if r.Atyp == tx.ATYPIPv4 || r.Atyp == tx.ATYPDomain {
			p = tx.NewReply(tx.RepHostUnreachable, tx.ATYPIPv4, []byte{0x00, 0x00, 0x00, 0x00}, []byte{0x00, 0x00})
		} else {
			p = tx.NewReply(tx.RepHostUnreachable, tx.ATYPIPv6, []byte(net.IPv6zero), []byte{0x00, 0x00})
		}
		if _, err = p.WriteTo(w); err != nil {
			log.E4(cid, "svcsocks5: tcp: %s; write-to remote %s; err: %v", cid, r.Address(), err)
			return
		}
		err = perr
		return
	}

	p := tx.NewReply(tx.RepSuccess, a, addr, port)
	if _, err = p.WriteTo(w); err != nil {
		log.E4(cid, "svcsocks5: tcp: %s; write-to remote %s; err: %v", cid, r.Address(), err)
		return
	}
	connected = true
	return
}

func (h *socks5) getSummary(c *tx.UDPExchange) *ServerSummary {
	h.smu.RLock()
	defer h.smu.RUnlock()

	return h.summaries[c]
}

func (h *socks5) setSummary(c *tx.UDPExchange, s *ServerSummary) {
	h.smu.Lock()
	defer h.smu.Unlock()

	h.summaries[c] = s
}

func (h *socks5) delSummary(c *tx.UDPExchange) {
	h.smu.Lock()
	defer h.smu.Unlock()

	delete(h.summaries, c)
}
