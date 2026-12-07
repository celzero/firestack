// Copyright (c) 2023 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package rnet

import (
	"context"
	"crypto/subtle"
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

type udpSummary struct {
	ssu *ServerSummary
	tx  atomic.Int64
	rx  atomic.Int64
}

type udpDialKey struct {
	srv    *tx.Server
	tuple4 string
}

type udpDialCall struct {
	done chan struct{}
	err  error
}

type socks5 struct {
	*tx.Server
	sync.Mutex  // protects lifecycle state, Server, and listener fields
	refreshMu   sync.Mutex
	lastRefresh time.Time

	id       string
	url      string
	outbound protect.RDialer
	hdl      *socks5handler
	listener ServerListener
	queue    queueFn

	smu       sync.RWMutex // protects summaries
	summaries map[*tx.UDPExchange]*udpSummary

	udpmu      sync.Mutex // coordinates concurrent first-packet UDP dials and deletion
	udpDialing map[udpDialKey]*udpDialCall

	done context.CancelFunc

	// mutable fields below

	localaddr   core.MutexValue[string]
	tcpListener *net.TCPListener
	udpListener *net.UDPConn
	runid       atomic.Uint64
	via         atomic.Pointer[core.WeakRef[ipn.Proxy]]
	status      atomic.Int32 // SUP, SOK, SKO, END
}

type socks5handler struct {
	// not used; see dial, TCPHandle, and UDPHandle
	tx.DefaultHandle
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
	// RFC 1929 and tx.NewClassicServer require both username and password
	// (each 1..255 bytes) when authentication is configured; rejecting
	// partial credentials avoids silently opening an unauthenticated proxy.
	if (len(usr) > 0) != (len(pwd) > 0) || len(usr) > 255 || len(pwd) > 255 {
		return nil, errInvalidAuth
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

	hasauth := len(usr) > 0 && len(pwd) > 0
	log.I("svcsocks5: new %s listening at %s; auth? %t", id, host, hasauth)
	s := &socks5{
		Server:     server,
		id:         id,
		url:        host,
		outbound:   dialer,
		hdl:        &socks5handler{},
		listener:   listener,
		queue:      q,
		summaries:  make(map[*tx.UDPExchange]*udpSummary),
		udpDialing: make(map[udpDialKey]*udpDialCall),
		done:       done,
	}
	s.status.Store(SUP)
	return s, nil
}

func (h *socks5) Hop(ref *core.WeakRef[ipn.Proxy]) error {
	if h.status.Load() == END {
		log.D("svcsocks5: hop: %s not running", h.ID())
		return errServerEnd
	}

	if ref != nil {
		resolved, valid := ref.Get()
		if !valid || resolved == nil || core.IsNil(resolved) {
			return errNotProxy
		}
		dialer := resolved.Dialer()
		if dialer == nil || core.IsNil(dialer) {
			return errNotProxy
		}
	}
	h.via.Store(ref)
	log.D("svcsocks5: hop: %s over proxy? %t via %s", h.ID(), ref != nil, h.GetLocalAddr())

	return nil
}

func (h *socks5) Start() error {
	h.Lock()
	defer h.Unlock()

	st := h.status.Load()
	if st == END {
		return errServerEnd
	}
	if st != SUP {
		return errSvcRunning
	}

	h.localaddr.Store("")
	srv := h.Server
	if err := h.listenLocked(srv); err != nil {
		h.localaddr.Store("")
		h.status.Store(END)
		if h.done != nil {
			h.done()
		}
		return err
	}

	runid := h.runid.Add(1)
	h.status.Store(SOK)
	go func() {
		err := srv.RunnerGroup.Wait()
		log.I("svcsocks5: %s exited; err? %v", h.ID(), err)
		h.Lock()
		if h.runid.Load() == runid {
			h.localaddr.Store("")
			h.status.Store(END)
		}
		h.Unlock()
	}()
	log.I("svcsocks5: %s started %s", h.ID(), h.GetLocalAddr())
	return nil
}

func (h *socks5) listenLocked(srv *tx.Server) error {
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
	h.tcpListener = tcpListener
	h.udpListener = udpListener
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

func (h *socks5) negotiate(srv *tx.Server, conn net.Conn) error {
	rq, err := tx.NewNegotiationRequestFrom(conn)
	if err != nil {
		return err
	}
	var got bool
	for _, m := range rq.Methods {
		if m == srv.Method {
			got = true
			break
		}
	}
	if !got {
		rp := tx.NewNegotiationReply(tx.MethodUnsupportAll)
		_, _ = rp.WriteTo(conn)
		return errInvalidAuth
	}
	rp := tx.NewNegotiationReply(srv.Method)
	if _, err := rp.WriteTo(conn); err != nil {
		return err
	}
	if srv.Method == tx.MethodUsernamePassword {
		urq, err := tx.NewUserPassNegotiationRequestFrom(conn)
		if err != nil {
			return err
		}
		userOK := subtle.ConstantTimeCompare(urq.Uname, []byte(srv.UserName)) == 1
		passOK := subtle.ConstantTimeCompare(urq.Passwd, []byte(srv.Password)) == 1
		if !userOK || !passOK {
			urp := tx.NewUserPassNegotiationReply(tx.UserPassStatusFailure)
			_, _ = urp.WriteTo(conn)
			return tx.ErrUserPassAuth
		}
		urp := tx.NewUserPassNegotiationReply(tx.UserPassStatusSuccess)
		if _, err := urp.WriteTo(conn); err != nil {
			return err
		}
	}
	return nil
}

func (h *socks5) accept(srv *tx.Server, conn *net.TCPConn) {
	defer clos(conn)
	const handshakeTimeout = 10 * time.Second
	if err := conn.SetDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		log.W("svcsocks5: negotiate deadline: %v", err)
		return
	}
	if err := h.negotiate(srv, conn); err != nil {
		log.W("svcsocks5: negotiate: %v", err)
		return
	}
	req, err := srv.GetRequest(conn)
	if err != nil {
		log.W("svcsocks5: request: %v", err)
		return
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		log.W("svcsocks5: clear negotiate deadline: %v", err)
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
	h.Lock()
	if !perma {
		switch h.status.Load() {
		case END:
			h.Unlock()
			return errServerEnd
		case SOK, SKO:
		default:
			h.Unlock()
			return errSvcRunning
		}
	}
	srv := h.Server
	var fresh *tx.Server
	var recreateErr error
	if !perma {
		fresh, recreateErr = tx.NewClassicServer(srv.Addr, "", srv.UserName, srv.Password, srv.TCPTimeout, srv.UDPTimeout)
	}
	h.runid.Add(1)
	h.localaddr.Store("")

	tcpListener := h.tcpListener
	udpListener := h.udpListener
	h.tcpListener = nil
	h.udpListener = nil

	end := perma || recreateErr != nil
	if end {
		h.status.Store(END)
	} else {
		h.status.Store(SUP)
		h.Server = fresh
	}
	h.Unlock()

	h.udpmu.Lock()
	for _, item := range srv.UDPExchanges.Items() {
		if exchange, ok := item.Object.(*tx.UDPExchange); ok {
			clos(exchange.RemoteConn)
		}
	}
	srv.UDPExchanges.Flush()
	h.udpmu.Unlock()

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
	if end && h.done != nil {
		h.done()
	}
	err := core.JoinErr(closeErr, recreateErr)
	log.I("svcsocks5: %s stopped, perma? %t; err? %v", h.ID(), perma, err)
	return err
}

func (h *socks5) Refresh() error {
	h.refreshMu.Lock()
	defer h.refreshMu.Unlock()

	if since := time.Since(h.lastRefresh); !h.lastRefresh.IsZero() && since < refreshCooldownThreshold {
		return errRecentlyRefreshed
	}
	h.lastRefresh = time.Now()

	err1 := h.stop(false)
	if err1 != nil {
		if !errors.Is(err1, errServerEnd) && !errors.Is(err1, errSvcRunning) {
			h.Lock()
			h.status.Store(END)
			h.Unlock()
			if h.done != nil {
				h.done()
			}
		}
		return err1
	}

	time.Sleep(3 * time.Second) // arbitrary wait
	err2 := h.Start()

	log.I("svcsocks5: %s refreshed; errs? %v; %v", h.ID(), err1, err2)

	return err2
}

func (h *socks5) markKO() {
	h.status.CompareAndSwap(SOK, SKO)
}

func (h *socks5) markOK() {
	h.status.CompareAndSwap(SKO, SOK)
}

func (h *socks5) ID() string {
	return h.id
}

func (h *socks5) proxy() ipn.Proxy {
	if ref := h.via.Load(); ref != nil {
		return ref.Load()
	}
	return nil
}

func (h *socks5) GetAddr() string {
	if px := h.proxy(); px != nil && core.IsNotNil(px) {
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
	if h.via.Load() != nil {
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
	cid = tab.CID
	if tab.Block {
		err = errBlocked
		return
	}
	if ref := h.via.Load(); ref != nil {
		px, valid := ref.Get()
		if !valid || px == nil || core.IsNil(px) {
			return cid, nil, errNotProxy
		}
		dialer := px.Dialer()
		if dialer == nil || core.IsNil(dialer) {
			return cid, nil, errNotProxy
		}
		conn, err = dialer.Dial(network, dst)
	} else {
		conn, err = h.outbound.Dial(network, dst)
	}
	return cid, conn, err
}

func (h *socks5) pid() (x string) {
	if px := h.proxy(); px != nil && core.IsNotNil(px) {
		x = px.ID()
	}
	return
}

func (h *socks5) route(network, src, dst string) *x.Tab {
	cid := core.Rand64()
	t := h.listener.SvcRoute(h.id, h.pid(), cid, network, src, dst)
	if t == nil {
		log.VV4(cid, "svcsocks5: route: nil tab id(%s) cid(%d) p(%s) src(%s) dst(%s)", h.id, cid, h.pid(), src, dst)
		t = new(x.Tab)
		t.CID = cid
	}
	return t
}

func (h *socks5) candial() error {
	switch h.Status() {
	case END:
		return errProxyEnd
	case SUP:
		return errServerEnd
	}
	if ref := h.via.Load(); ref != nil {
		px, valid := ref.Get()
		if !valid || px == nil || core.IsNil(px) {
			return errNotProxy
		}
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

func (h *socks5) setReadDeadline(c net.Conn, secs int) error {
	if secs == 0 { // no op
		return nil
	}
	return c.SetReadDeadline(time.Now().Add(time.Duration(secs) * time.Second))
}

func (h *socks5) setWriteDeadline(c net.Conn, secs int) error {
	if secs == 0 { // no op
		return nil
	}
	return c.SetWriteDeadline(time.Now().Add(time.Duration(secs) * time.Second))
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

	var ex int64
	laddr := r.LocalAddr()
	raddr := w.RemoteAddr()
	for {
		if err := h.setReadDeadline(r, tcptimeoutsec); err != nil {
			finch <- pipefin{ex, err}
			return
		}
		n, readErr := r.Read(bf[:])
		if n > 0 {
			written, writeErr := w.Write(bf[:n])
			ex += int64(written)
			if writeErr != nil {
				log.E("svcsocks5: tcp: %s; write %s; err: %v", h.ID(), raddr, writeErr)
				finch <- pipefin{ex, writeErr}
				return
			}
			if written != n {
				finch <- pipefin{ex, io.ErrShortWrite}
				return
			}
			log.V("svcsocks5: tcp: %s; %s -> %s; %d bytes", h.ID(), laddr, raddr, n)
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				if cw, ok := w.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
				finch <- pipefin{ex: ex}
			} else {
				log.E("svcsocks5: tcp: %s; read %s; err: %v", h.ID(), laddr, readErr)
				finch <- pipefin{ex, readErr}
			}
			return
		}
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
		source := ""
		if remote := ingress.RemoteAddr(); remote != nil {
			source = remote.String()
		}
		ssu := serverSummary(h.Type(), h.ID(), h.pid(), cid, source, r.Address())
		defer func() {
			ssu.done(err)
			if h.queue != nil {
				h.queue(ssu)
			}
		}()

		log.D4(cid, "svcsocks5: proxy-tcp: %s; socks5-connect %s", cid, r.Address())

		if err != nil {
			if !errors.Is(err, errBlocked) {
				h.markKO()
			}
			log.E4(cid, "svcsocks5: proxy-tcp: %s; connect %s; err: %v", cid, r.Address(), err)
			return err
		}
		// c is closed by the caller
		defer clos(egress)

		finrxch := make(chan pipefin, 1)
		fintxch := make(chan pipefin, 1)
		go h.pipe(egress, ingress, finrxch) // read from egress, write to ingress
		go h.pipe(ingress, egress, fintxch) // read from ingress, write to egress

		var finrx, fintx pipefin
		var rxDone, txDone bool
		for !rxDone || !txDone {
			select {
			case finrx = <-finrxch:
				rxDone = true
				if finrx.err != nil {
					clos(ingress, egress)
				}
			case fintx = <-fintxch:
				txDone = true
				if fintx.err != nil {
					clos(ingress, egress)
				}
			}
		}

		err = core.JoinErr(finrx.err, fintx.err)

		ssu.Rx = finrx.ex
		ssu.Tx = fintx.ex

		return err
	}
	if r.Cmd == tx.CmdUDP {
		log.D("svcsocks5: proxy-tcp via udp: %s; socks5-tcp-udp %s", h.ID(), r.Address())
		caddr, err := r.UDP(ingress, s.ServerAddr)
		if err != nil {
			h.markKO()
			return err
		}
		h.markOK()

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

		us := h.getSummary(egress)
		logcid := cid
		if us != nil && us.ssu != nil {
			logcid = svcid(us.ssu)
		}

		select {
		case _, ok := <-ch:
			return fmt.Errorf("udp addr %s not associated with tcp; ch ok? %t", src, ok)
		default:
			if werr := h.setWriteDeadline(egress.RemoteConn, s.UDPTimeout); werr != nil {
				return werr
			}
			// writing to egress conn
			n, werr := egress.RemoteConn.Write(data)
			if us != nil {
				us.tx.Add(int64(n))
			}
			log.D4(logcid, "svcsocks5: udp: %s; data sent; (err: %v / summary? %t)? client: %s server: %s remote: %s sz: %d", logcid, werr, us != nil, uecaddr, ueladdr, ueraddr, n)
			if werr != nil {
				return werr
			}
		}
		return nil
	}

	dst := pkt.Address()
	tuple4 := src + "|" + dst
	if iue, ok := s.UDPExchanges.Get(tuple4); ok {
		if egress, ok := iue.(*tx.UDPExchange); ok {
			return send(egress, pkt.Data)
		}
	}

	key := udpDialKey{srv: s, tuple4: tuple4}
	for {
		h.udpmu.Lock()
		if iue, ok := s.UDPExchanges.Get(tuple4); ok {
			if egress, ok := iue.(*tx.UDPExchange); ok {
				h.udpmu.Unlock()
				return send(egress, pkt.Data)
			}
			s.UDPExchanges.Delete(tuple4)
		}
		if call, ok := h.udpDialing[key]; ok {
			h.udpmu.Unlock()
			<-call.done
			if call.err != nil {
				return call.err
			}
			continue
		}
		call := &udpDialCall{done: make(chan struct{})}
		if h.udpDialing == nil {
			h.udpDialing = make(map[udpDialKey]*udpDialCall)
		}
		h.udpDialing[key] = call
		runid := h.runid.Load()
		h.udpmu.Unlock()

		egress, us, dialCID, openErr := h.openUDPExchange(src, dst, addr, pkt.Data, send)

		h.udpmu.Lock()
		if openErr == nil && (h.runid.Load() != runid || h.Status() != SOK && h.Status() != SKO) {
			clos(egress.RemoteConn)
			openErr = errServerEnd
		}
		call.err = openErr
		if openErr == nil {
			s.UDPExchanges.Set(tuple4, egress, -1)
		}
		delete(h.udpDialing, key)
		close(call.done)
		h.udpmu.Unlock()

		if openErr != nil {
			return openErr
		}

		go h.readUDPExchange(s, egress, us, dialCID, tuple4, dst, ch)
		return nil
	}
}

func (h *socks5) openUDPExchange(
	src, dst string,
	addr *net.UDPAddr,
	data []byte,
	send func(*tx.UDPExchange, []byte) error,
) (*tx.UDPExchange, *udpSummary, string, error) {
	cid, uc, err := h.dial("udp", src, dst)
	ssu := serverSummary(h.Type(), h.ID(), h.pid(), cid, src, dst)
	log.D4(svcid(ssu), "svcsocks5: udp: %s; dst %s", cid, dst)
	if err != nil {
		if uc != nil {
			clos(uc)
		}
		if !errors.Is(err, errBlocked) {
			h.markKO()
		}
		ssu.done(err)
		if h.queue != nil {
			h.queue(ssu)
		}
		return nil, nil, cid, err
	}

	egress := &tx.UDPExchange{
		ClientAddr: addr, // same as src
		RemoteConn: uc,
	}
	us := &udpSummary{ssu: ssu}
	h.setSummary(egress, us)

	log.D4(cid, "svcsocks5: udp: %s; remote conn for client: %s server: %s remote: %s", cid, addr, egress.RemoteConn.LocalAddr(), dst)
	if err := send(egress, data); err != nil {
		log.E4(cid, "svcsocks5: udp: %s; send pkt %d to remote: %s; err %v", cid, len(data), egress.RemoteConn.RemoteAddr(), err)

		h.delSummary(egress)
		clos(egress.RemoteConn)
		h.markKO()
		ssu.Tx = us.tx.Load()
		ssu.done(err)
		if h.queue != nil {
			h.queue(ssu)
		}
		return nil, nil, cid, err
	}

	h.markOK()
	return egress, us, cid, nil
}

func (h *socks5) readUDPExchange(
	s *tx.Server,
	ue *tx.UDPExchange,
	us *udpSummary,
	cid, tuple4, dst string,
	ch <-chan byte,
) {
	bptr := core.AllocRegion(core.B65536)
	b := *bptr
	b = b[:cap(b)]
	var readErr error
	defer func() {
		h.delSummary(ue)

		clos(ue.RemoteConn)
		h.udpmu.Lock()
		if cur, ok := s.UDPExchanges.Get(tuple4); ok && cur == ue {
			s.UDPExchanges.Delete(tuple4)
		}
		h.udpmu.Unlock()

		if us != nil && us.ssu != nil {
			us.ssu.Tx = us.tx.Load()
			us.ssu.Rx = us.rx.Load()
			us.ssu.done(readErr)
			if h.queue != nil {
				h.queue(us.ssu)
			}
		}

		*bptr = b
		core.Recycle(bptr)
	}()

	ueladdr := ue.RemoteConn.LocalAddr()
	ueraddr := ue.RemoteConn.RemoteAddr()
	uecaddr := ue.ClientAddr
	for {
		select {
		case _, ok := <-ch:
			log.D4(cid, "svcsocks5: udp: %s; tcp to udp addr %s associated closed; ch ok? %t", cid, uecaddr, ok)
			return
		default:
			if err := h.setReadDeadline(ue.RemoteConn, s.UDPTimeout); err != nil {
				readErr = err
				return
			}
			// reading from egress
			n, err := ue.RemoteConn.Read(b[:])
			if err != nil {
				readErr = err
				log.E4(cid, "svcsocks5: udp: %s; read err: %v", cid, err)
				return
			}
			us.rx.Add(int64(n))
			log.D4(cid, "svcsocks5: udp: %s; got data; client: %s server: %s remote: %s data: %d", cid, uecaddr, ueladdr, ueraddr, n)
			a, addr, port, err := tx.ParseAddress(dst)
			if err != nil {
				readErr = err
				log.E4(cid, "svcsocks5: udp: %s; parse-addr err? %v", cid, err)
				return
			}
			if a == tx.ATYPDomain && len(addr) > 0 {
				addr = addr[1:]
			}
			d1 := tx.NewDatagram(a, addr, port, b[:n])
			// writing to ingress
			if _, err := s.UDPConn.WriteToUDP(d1.Bytes(), ue.ClientAddr); err != nil {
				readErr = err
				log.E4(cid, "svcsocks5: udp: %s; write err: %v", cid, err)
				return
			}
			log.V4(cid, "svcsocks5: udp: %s; data sent; client: %s server: %s remote: %s data: %#v %#v %#v %#v %#v %#d datagram address: %s", cid, uecaddr, ueladdr, ueraddr, d1.Rsv, d1.Frag, d1.Atyp, d1.DstAddr, d1.DstPort, len(d1.Data), d1.Address())
		}
	}
}

func (h *socks5) Connect(r *tx.Request, w *net.TCPConn) (cid string, rc net.Conn, err error) {
	log.D("svcsocks5: tcp: %s; dial %s", h.ID(), r.Address())
	raddr := w.RemoteAddr()
	if raddr == nil {
		log.W4("svcsocks5: tcp: %s; err no remote addr", h.ID())
		h.markKO()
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
		if !errors.Is(err, errBlocked) {
			h.markKO()
		}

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
		h.markKO()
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

	if a == tx.ATYPDomain && len(addr) > 0 {
		addr = addr[1:]
	}
	p := tx.NewReply(tx.RepSuccess, a, addr, port)
	if _, err = p.WriteTo(w); err != nil {
		log.E4(cid, "svcsocks5: tcp: %s; write-to remote %s; err: %v", cid, r.Address(), err)
		return
	}
	h.markOK()
	connected = true
	return
}

func (h *socks5) getSummary(c *tx.UDPExchange) *udpSummary {
	h.smu.RLock()
	defer h.smu.RUnlock()

	return h.summaries[c]
}

func (h *socks5) setSummary(c *tx.UDPExchange, s *udpSummary) {
	h.smu.Lock()
	defer h.smu.Unlock()

	if h.summaries == nil {
		h.summaries = make(map[*tx.UDPExchange]*udpSummary)
	}
	h.summaries[c] = s
}

func (h *socks5) delSummary(c *tx.UDPExchange) {
	h.smu.Lock()
	defer h.smu.Unlock()

	delete(h.summaries, c)
}
