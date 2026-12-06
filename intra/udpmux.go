// Copyright (c) 2024 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package intra

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/celzero/firestack/intra/core"
	"github.com/celzero/firestack/intra/log"
	"github.com/celzero/firestack/intra/settings"
)

// from: github.com/pion/transport/blob/03c807b/udp/conn.go

const maxtimeouterrors = 3
const maxInFlight = 512
const maxOverflow = maxInFlight / 4

type flowkind int32

var (
	ingress flowkind = 0
	egress  flowkind = 1
)

func (f flowkind) String() string {
	if f == ingress {
		return "ingress"
	}
	return "egress"
}

type sender interface {
	id() string
	sendto([]byte, net.Addr) (int, error)
	extend(time.Time)
}

type stats struct {
	start time.Time // set only once; on ctor

	dxcount atomic.Uint32
	tx      atomic.Uint32
	rx      atomic.Uint32
}

func (s *stats) String() string {
	if s == nil {
		return "<nil>"
	}
	return fmt.Sprintf("tx: %d, rx: %d, conns: %d, dur: %s", s.tx.Load(), s.rx.Load(), s.dxcount.Load(), core.FmtTimeAsPeriod(s.start))
}

type vendor func(fwd net.Conn, dst netip.AddrPort) error

// muxer muxes multiple connections grouped by remote addr over net.PacketConn
type muxer struct {
	// cid, pid, mxconn, stats are immutable (never reassigned)
	mxconn net.PacketConn
	cid    string // connection id of mxconn
	pid    string // proxy id mxconn is listening on
	uid    string // user id owner of mxconn
	stats  *stats

	until atomic.Int64 // [time.Time] as unix millis deadline extension

	dxconns  chan *demuxconn // never closed
	dxconnWG *sync.WaitGroup // wait group for demuxed conns

	vnd vendor // endpoint-independent mapping (new routes in netstack)

	doneCh chan struct{} // stop vending, reading, and routing
	once   sync.Once     // muxer.stop() once
	cb     core.Finally  // muxer.stop()/cleanup callback (in a new goroutine)

	rmu    sync.RWMutex                  // protects routes
	routes map[netip.AddrPort]*demuxconn // remote addr => demuxed conn
}

// demuxconn writes to raddr and reads from the muxer
type demuxconn struct {
	cid string // connection id (same as sender's)

	out   sender         // promiscuous sender (remuxer)
	key   netip.AddrPort // promiscuous factor (same as raddr)
	raddr net.Addr       // remote address connected to
	laddr net.Addr       // local address connected from

	inCh       chan *slice // incoming data from muxer, never closed
	overflowCh chan *slice // overflow data, never closed

	closed      chan struct{} // close signal
	readClosed  atomic.Bool   // true if read side is closed
	writeClosed atomic.Bool   // true if write side is closed
	once        sync.Once     // close once

	wt  *time.Ticker  // write deadline
	rt  *time.Ticker  // read deadline
	wto time.Duration // write timeout
	rto time.Duration // read timeout
}

// slice is a byte slice v and its recycler fin.
type slice struct {
	v   []byte
	fin core.Finally
}

var _ sender = (*muxer)(nil)
var _ core.UDPConn = (*demuxconn)(nil)
var _ core.DuplexCloser = (*demuxconn)(nil)

// newMuxer creates a muxer/demuxer for a connectionless conn.
func newMuxer(cid, pid, uid string, conn net.PacketConn, vnd vendor, f core.Finally) *muxer {
	x := &muxer{
		cid:      cid, // same as cid of the first demuxed conn
		pid:      pid,
		uid:      uid,
		mxconn:   conn,
		stats:    &stats{start: time.Now()},
		routes:   make(map[netip.AddrPort]*demuxconn),
		rmu:      sync.RWMutex{},
		dxconns:  make(chan *demuxconn),
		doneCh:   make(chan struct{}),
		dxconnWG: &sync.WaitGroup{},
		cb:       f,
		vnd:      vnd,
	}
	core.Gx("udpmux.read."+x.pid+x.cid, x.readers)
	core.Gx("udpmux.await."+x.pid+x.cid, x.awaiters)
	return x
}

// awaiters waits for a demuxed conns to close, then cleans the state up.
func (x *muxer) awaiters() {
	for {
		select {
		case c := <-x.dxconns:
			if log.Debug {
				log.D4(x.cid, "udp: mux: %s awaiter: watching %s => %s", c.cid, c.laddr, c.raddr)
			}
			x.dxconnWG.Add(1) // accept
			core.Gx("udpmux.vend.close", func() {
				<-c.closed // conn closed
				x.unroute(c)
				x.dxconnWG.Done() // unaccept
			})
		case <-x.doneCh:
			log.I4(x.cid, "udp: mux: %s awaiter: done", x.cid)
			return
		}
	}
}

// stop closes conns in the backlog, stops accepting new conns,
// closes muxconn, and waits for demuxed conns to close.
func (x *muxer) stop() {
	if log.Debug {
		log.D4(x.cid, "udp: mux: %s stop", x.cid)
	}

	x.once.Do(func() {
		close(x.doneCh)
		x.drain()               // drain all demuxconns
		err := x.mxconn.Close() // close the muxed conn

		x.dxconnWG.Wait()          // until all demuxconn closed / errored out
		core.Go("udpmux.cb", x.cb) // dissociate
		logei4(x.cid, err)("udp: mux: %s stopped; stats: %s; onclose: %v", x.cid, x.stats, err)
	})
}

func (x *muxer) drain() {
	x.rmu.Lock()
	defer x.rmu.Unlock()

	defer clear(x.routes)
	if log.Debug {
		log.D4(x.cid, "udp: mux: %s drain: closing %d demuxed conns", x.cid, len(x.routes))
	}
	for _, c := range x.routes {
		clos(c) // will unroute as well
	}
}

// readers has to tasks:
//  1. Dispatching incoming packets to the correct Conn.
//     It can therefore not be ended until all Conns are closed.
//  2. Creating a new Conn when receiving from a new remote.
func (x *muxer) readers() {
	// todo: recover must call "recycle()" if it wasn't.
	defer x.stop()

	timeouterrors := 0
	for {
		bptr := core.Alloc16()
		b := *bptr
		b = b[:cap(b)]
		// todo: if panics are recovered above, recycle() may never be called
		recycle := func() {
			*bptr = b
			core.Recycle(bptr)
		}

		// on muxer.stop(), x.doneCh is also closed and x.mxconn.ReadFrom will error out.
		n, who, err := x.mxconn.ReadFrom(b)

		x.stats.tx.Add(uint32(n)) // upload

		if timedout(err) {
			timeouterrors++
			if timeouterrors < maxtimeouterrors {
				// extend by preset (min) udp timeout
				x.extend(time.Now().Add(time.Second * udptimeout))
				if log.Debug {
					log.D4(x.cid, "udp: mux: %s read timeout(%d): %v", x.cid, timeouterrors, err)
				}
				recycle()
				continue
			}
		}
		if err != nil {
			log.I4(x.cid, "udp: mux: %s read done n(%d): %v", x.cid, n, err)
			recycle()
			return
		}

		timeouterrors = 0 // reset on successful reads

		if who == nil || n == 0 {
			log.W4(x.cid, "udp: mux: %s read done n(%d): nil remote addr; skip", x.cid, n)
			recycle()
			continue
		}

		const todoCid = "todo"
		// may be an existing route or a new route;
		// recycle() if who is invalid or x is closed.
		if dst := x.route(todoCid, addr2netip(who), ingress); dst != nil {
			select {
			case dst.inCh <- &slice{v: b[:n], fin: recycle}: // incomingCh is never closed
			case <-dst.closed:
				err = errUdpUnconnected
				recycle()
			default: // dst probably closed, but not yet unrouted
				err = errUdpIncomingDrop
				recycle()
			}
			logev4(x.cid, err)("udp: mux: %s read: n(%d) from %v <= %v; dropped? %v",
				dst.cid, n, dst.laddr, who, err)
		} else { // dst may be nil when x.doneCh is closed by muxer.stop().
			recycle()
		} // looping back is okay, as x.mxconn.ReadFrom should error out.
	}
}

func (x *muxer) findRoute(to netip.AddrPort) *demuxconn {
	x.rmu.RLock()
	defer x.rmu.RUnlock()
	return x.routes[to]
}

func (x *muxer) route(cid string, to netip.AddrPort, flo flowkind) *demuxconn {
	if !to.IsValid() {
		log.W4(x.cid, "udp: mux: %s route: %s invalid addr %s", cid, flo, to)
		return nil
	}

	if conn := x.findRoute(to); conn != nil {
		return conn
	}

	x.rmu.Lock()
	defer x.rmu.Unlock()

	conn, ok := x.routes[to]
	if conn == nil || !ok {
		// new routes created here won't really exist in netstack if
		// settings.EndpointIndependentMapping or settings.EndpointIndependentFiltering
		// is set to false.
		conn = x.newLocked(cid, to)
		select {
		case <-x.doneCh:
			clos(conn)
			log.W4(x.cid, "udp: mux: %s route: %s for %s; muxer closed", conn.cid, flo, to)
			return nil
		case x.dxconns <- conn:
			n := x.stats.dxcount.Add(1)
			x.routes[to] = conn
			// if egress, a demuxed conn is already vended/sockisifed via netstack
			// (see: udpHandler:ProxyMux) and so it need not be vended again. Even
			// if it were to be, it'd fail with "port/addr already in use"
			// ex: route: egress vend failure 1.1.1.1:53; err connect udp 10.111.222.1:42182: port is in use
			if flo == ingress {
				core.Go("udpmux.vend", func() { // a fork in the road
					if verr := x.vnd(conn, to); verr != nil {
						clos(conn)
						log.E4(x.cid, "udp: mux: %s route: %s vend failure %s; err %v", conn.cid, flo, to, verr)
					}
				})
			}
			log.I4(x.cid, "udp: mux: %s route: %s #%d new for %s; stats: %s",
				conn.cid, flo, n, to, x.stats)
		}
	}
	return conn
}

func (x *muxer) unroute(c *demuxconn) {
	// don't really expect to handle panic w/ core.Recover
	x.rmu.Lock()
	defer x.rmu.Unlock()

	log.I4(x.cid, "udp: mux: %s unrouting... %s => %s", x.cid, c.laddr, c.raddr)
	delete(x.routes, c.key)
}

func (x *muxer) id() string { return x.cid }

func (x *muxer) sendto(p []byte, addr net.Addr) (int, error) {
	// on closed(x.doneCh), x.mxconn is closed and writes will fail
	n, err := x.mxconn.WriteTo(p, addr)
	x.stats.rx.Add(uint32(n)) // download
	return n, err
}

func (x *muxer) extend(t time.Time) {
	if t.IsZero() {
		extend(x.mxconn, 0)
		x.until.Store(t.UnixMilli())
	} else if c := x.until.Load(); c == 0 || c < t.UnixMilli() {
		// extend if t is after existing deadline at x.until
		extend(x.mxconn, time.Until(t))
		x.until.Store(t.UnixMilli())
	}
}

// new creates a demuxed conn to r.
func (x *muxer) newLocked(cid string, r netip.AddrPort) *demuxconn {
	dopt := settings.GetDialerOpts() // TODO: update timeouts when opts change
	readtimeout := time.Second * time.Duration(max(udptimeout, dopt.ReadTimeoutSec))
	writetimeout := time.Second * time.Duration(max(udptimeout, dopt.WriteTimeoutSec))

	if len(cid) > 0 {
		cid = x.cid + ":" + cid
	}
	return &demuxconn{
		cid:        cid,                            // same as out.id()
		out:        x,                              // muxer
		laddr:      x.mxconn.LocalAddr(),           // listen addr
		raddr:      net.UDPAddrFromAddrPort(r),     // remote addr
		key:        r,                              // key (same as raddr)
		inCh:       make(chan *slice, maxInFlight), // read from muxer
		overflowCh: make(chan *slice, maxOverflow), // overflow from read
		closed:     make(chan struct{}),            // always unbuffered
		wt:         time.NewTicker(writetimeout),
		rt:         time.NewTicker(readtimeout),
		wto:        writetimeout,
		rto:        readtimeout,
	}
}

// Read implements core.UDPConn.Read
func (c *demuxconn) Read(p []byte) (int, error) {
	sz := len(p)
	if c.readClosed.Load() {
		return 0, log.EE4(c.cid, "udp: mux: %s demux: read: %v <= %v; closed (sz: %d)",
			c.cid, c.laddr, c.raddr, sz)
	}

	defer c.rt.Reset(c.rto)
	select {
	case <-c.rt.C:
		// TODO: close demuxconn?
		log.W4(c.cid, "udp: mux: %s demux: read: %v <= %v; timeout (sz: %d)",
			c.cid, c.laddr, c.raddr, sz)
		return 0, os.ErrDeadlineExceeded
	case <-c.closed:
		// demuxconn may already be closed
		defer core.Close(c)
		log.W4(c.cid, "udp: mux: %s demux: read: %v <= %v; closed (sz: %d)",
			c.cid, c.laddr, c.raddr, sz)
		return 0, net.ErrClosed
	case sx := <-c.overflowCh:
		return c.io(&p, sx)
	case sx := <-c.inCh:
		return c.io(&p, sx)
	}
}

// Write implements core.UDPConn.Write
func (c *demuxconn) Write(p []byte) (n int, err error) {
	sz := len(p)

	if c.writeClosed.Load() {
		return 0, log.EE4(c.cid, "udp: mux: %s demux: write: %v => %v; closed (sz: %d)",
			c.cid, c.laddr, c.raddr, sz)
	}

	defer c.wt.Reset(c.wto)
	select {
	case <-c.wt.C:
		// TODO: close demuxconn?
		log.W4(c.cid, "udp: mux: %s demux: write: %v => %v; timeout (sz: %d)",
			c.cid, c.laddr, c.raddr, sz)
		return 0, os.ErrDeadlineExceeded
	case <-c.closed:
		// demuxconn may already be closed
		defer core.Close(c)
		log.W4(c.cid, "udp: mux: %s demux: write: %v => %v; closed (sz: %d)",
			c.cid, c.laddr, c.raddr, sz)
		return 0, net.ErrClosed
	default:
		n, err = c.out.sendto(p, c.raddr)
		logev4(c.cid, err)("udp: mux: %s demux: write: %v => %v; done(sz: %d/%d); err? %v",
			c.cid, c.laddr, c.raddr, n, sz, err)
		return n, err
	}
}

// ReadFrom implements core.UDPConn.ReadFrom (unused)
func (c *demuxconn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.Read(p)
	return n, c.raddr, err
}

// WriteTo implements core.UDPConn.WriteTo (unused)
func (c *demuxconn) WriteTo(p []byte, to net.Addr) (int, error) {
	// todo: check if "to" is the same as c.raddr
	// if to != c.raddr {
	// 	return 0, net.ErrWriteToConnected
	// }
	return c.Write(p)
}

// Implements core.DuplexCloser.
func (c *demuxconn) CloseRead() (err error) {
	if c.readClosed.CompareAndSwap(false, true) {
		closeall := c.writeClosed.Load()
		if closeall {
			err = c.Close() // both sides closed
		}
		logev4(c.cid, err)("udp: mux: %s demux: %s => %s close read (and conn? %t), err: %v",
			c.cid, c.laddr, c.raddr, closeall, err)
		return
	}
	return net.ErrClosed
}

// Implements core.DuplexCloser.
func (c *demuxconn) CloseWrite() (err error) {
	if c.writeClosed.CompareAndSwap(false, true) {
		closeall := c.readClosed.Load()
		if closeall {
			err = c.Close() // both sides closed
		}
		logev4(c.cid, err)("udp: mux: %s demux: %s => %s close write (and conn? %t), err: %v",
			c.cid, c.laddr, c.raddr, closeall, err)
		return err
	}
	return net.ErrClosed
}

// Close implements core.UDPConn.Close
func (c *demuxconn) Close() error {
	if log.Debug {
		log.D4(c.cid, "udp: mux: %s demux %s => %s close, inC: %d, overC: %d",
			c.cid, c.laddr, c.raddr, len(c.inCh), len(c.overflowCh))
	}
	c.once.Do(func() {
		defer c.wt.Stop()
		defer c.rt.Stop()

		// leave c.inCh or c.overflowCh unclosed:
		//  1. readers() races the drain loop: after the loop exits via
		//     default, readers() can still non-deterministically send one
		//     last *slice (16KB fin closure) to inCh before the deferred
		//     close runs.
		//  2. close(c.overflowCh) runs first (LIFO); if io() is concurrently
		//     executing inside Read() and writes to overflowCh after the close,
		//     that is a send-on-closed-channel panic.
		//  3. after both channels are closed, Read()'s select may receive nil
		//     from them (closed-empty), causing a nil-deref panic in io().
		// Channels are GC'd with the demuxconn; Read() is already woken by
		// <-c.closed so no goroutines are left blocked on inCh/overflowCh.

		close(c.closed) // sig close
		c.readClosed.Store(true)
		c.writeClosed.Store(true)
		for {
			select {
			case sx := <-c.inCh:
				sx.fin()
			case sx := <-c.overflowCh:
				sx.fin()
			default:
				log.I4(c.cid, "udp: mux: %s demux from %s => %s closed", c.cid, c.laddr, c.raddr)
				return
			}
		}
	})
	return nil
}

// LocalAddr implements core.UDPConn.LocalAddr
func (c *demuxconn) LocalAddr() net.Addr {
	return c.laddr
}

// RemoteAddr implements core.UDPConn.RemoteAddr
func (c *demuxconn) RemoteAddr() net.Addr {
	return c.raddr
}

// SetDeadline implements core.UDPConn.SetDeadline
func (c *demuxconn) SetDeadline(t time.Time) error {
	werr := c.SetWriteDeadline(t)
	rerr := c.SetReadDeadline(t)
	return core.JoinErr(werr, rerr)
}

// SetReadDeadline implements core.UDPConn.SetReadDeadline
func (c *demuxconn) SetReadDeadline(t time.Time) error {
	if d := time.Until(t); d > 0 {
		c.rto = d
		c.rt.Reset(d)
		c.out.extend(t)
	} else {
		c.out.extend(time.Time{}) // no deadline
		c.rt.Stop()
	}
	return nil
}

// SetWriteDeadline implements core.UDPConn.SetWriteDeadline
func (c *demuxconn) SetWriteDeadline(t time.Time) error {
	if d := time.Until(t); d > 0 {
		c.wto = d
		c.wt.Reset(d)
		c.out.extend(t)
	} else {
		c.out.extend(time.Time{}) // no deadline
		c.wt.Stop()
	}
	// Write deadline of underlying connection should not be changed
	// since the connection can be shared.
	return nil
}

func (c *demuxconn) io(out *[]byte, in *slice) (int, error) {
	id := c.out.id() // same as c.cid
	// todo: handle the case where len(b) > len(p)
	n := copy(*out, in.v)
	q := len(in.v) - n
	if q > 0 {
		select {
		case <-c.closed:
			log.W4(id, "udp: mux: %s demux: read: %v <= %v drop(sz: %d)", id, c.laddr, c.raddr, q)
			in.fin()
		case c.overflowCh <- &slice{v: in.v[n:], fin: in.fin}:
			log.W4(id, "udp: mux: %s demux: read: %v <= %v overflow(sz: %d)", id, c.laddr, c.raddr, q)
		default:
			log.E4(id, "udp: mux: %s demux: read: %v <= %v dropped(sz: %d)", id, c.laddr, c.raddr, q)
			in.fin()
			return n, io.ErrShortWrite
		}
	} else {
		if log.Verbose {
			log.VV4(id, "udp: mux: %s demux: read: %v <= %v done(sz: %d)", id, c.laddr, c.raddr, n)
		}
		in.fin()
	}
	return n, nil
}

func timedout(err error) bool {
	x, ok := err.(net.Error)
	return ok && x.Timeout()
}

// muxKey partitions muxers by both tunnel-side src and egress IP family so
// dual-stack flows from the same src never collide on an incompatible socket.
type muxKey struct {
	src netip.AddrPort
	is6 bool // true for IPv6 egress socket family, false for IPv4
}

type muxTable struct {
	sync.Mutex
	gen uint64
	t   map[string]map[muxKey]*muxer // pid -> [{src, is6} -> *muxer] endpoint independent nat
}

type assocFn func(net, dst string) (net.PacketConn, error)

func newMuxTable() *muxTable {
	return &muxTable{t: make(map[string]map[muxKey]*muxer)}
}

func (e *muxTable) pid(src netip.AddrPort) string {
	e.Lock()
	defer e.Unlock()
	prefer6 := src.Addr().Is6() && !src.Addr().Is4In6()
	k1 := muxKey{src: src, is6: prefer6}
	k2 := muxKey{src: src, is6: !prefer6}
	for _, pxm := range e.t {
		if mxr := pxm[k1]; mxr != nil {
			return mxr.pid
		}
		if mxr := pxm[k2]; mxr != nil {
			return mxr.pid
		}
	}
	return ""
}

func (e *muxTable) associate(cid, pid, uid string, src, dst netip.AddrPort, mk assocFn, v vendor, portfwd bool) (_ net.Conn, err error) {
	is6 := dst.Addr().Is6() && !dst.Addr().Is4In6()
	key := muxKey{src: src, is6: is6}

	e.Lock() // lock

	pxm := e.t[pid]
	if pxm == nil {
		pxm = make(map[muxKey]*muxer)
		e.t[pid] = pxm
	}

	mxr := pxm[key]
	if mxr == nil {
		// dst may be of a different family than src (4to6, 6to4 etc)
		// and so, rely on dst to determine the family to listen on.
		proto := "udp4"
		anyaddr := anyaddr4
		if is6 {
			proto = "udp6"
			anyaddr = anyaddr6
		}
		anyaddrport := netip.AddrPortFrom(anyaddr, 0)
		if portfwd && src.Port() != 0 {
			anyaddrport = netip.AddrPortFrom(anyaddr, src.Port())
		}

		// mk may block; holding mutex then blocks all udp flows.
		e.Unlock()

		pc, derr := mk(proto, anyaddrport.String())
		if derr != nil && portfwd && anyaddrport.Port() != 0 {
			core.Close(pc)
			fallback := netip.AddrPortFrom(anyaddr, 0)
			log.W4(cid, "udp: mux: %s portfwd %s failed (%v); retrying with %s",
				cid, anyaddrport, derr, fallback)
			anyaddrport = fallback
			pc, derr = mk(proto, anyaddrport.String())
		}
		if derr != nil {
			core.Close(pc)
			return nil, derr
		}

		e.Lock()
		pxm = e.t[pid]
		if pxm == nil {
			pxm = make(map[muxKey]*muxer)
			e.t[pid] = pxm
		}
		// another goroutine may have dialed the same
		if existing := pxm[key]; existing != nil {
			mxr = existing
			core.Close(pc) // lost the race; drop our pc
			log.I4(cid, "udp: mux: %s use existing assoc for %s %s (v6? %t) via %s; fwd? %t",
				cid, pid, src, is6, anyaddrport, portfwd)
		} else {
			insertGen := e.gen
			mxr = newMuxer(cid, pid, uid, pc, v, func() {
				e.dissociate(cid, pid, key, insertGen)
			})
			pxm[key] = mxr
			log.I4(cid, "udp: mux: %s new assoc for %s %s (v6? %t) via %s; fwd? %t",
				cid, pid, src, is6, anyaddrport, portfwd)
		}
	}

	if mxr.pid != pid {
		e.Unlock()
		return nil, log.EE4(cid, "udp: mux: %s assoc proxy mismatch: %s != %s or %s != %s",
			cid, mxr.pid, pid, mxr.uid, uid)
	} else if mxr.uid != uid &&
		uid != UNKNOWN_UID_STR && mxr.uid != UNKNOWN_UID_STR {
		e.Unlock()
		return nil, log.EE4(cid, "udp: mux: %s assoc uid mismatch: %s != %s or %s != %s",
			cid, mxr.pid, pid, mxr.uid, uid)
	}

	e.Unlock() // unlock
	// do not hold e.lock on calls into mxr
	c := mxr.route(cid, dst, egress)
	if c == nil {
		return nil, log.EE4(cid, "udp: mux: %s vend: no conn for %s", cid, dst)
	}
	return c, nil
}

func (e *muxTable) dissociate(cid, pid string, key muxKey, gen uint64) {
	log.I4(cid, "udp: mux: %s (%s) dissoc for %s (v6? %t)", cid, pid, key.src, key.is6)

	e.Lock()
	defer e.Unlock()
	if e.gen != gen {
		return
	}
	if pxm := e.t[pid]; pxm != nil {
		delete(pxm, key)
		if len(pxm) == 0 {
			delete(e.t, pid)
		}
	}
}

// reset closes all muxers and clears the table. Called on tunnel restarts so
// that stale muxers (bound to the previous stack's conns) don't survive into
// the new stack. The dissociate callbacks of stopped muxers carry an older gen
// and are no-ops.
func (e *muxTable) reset() {
	if e == nil {
		return
	}
	e.Lock()
	e.gen++
	pxms := e.t
	e.t = make(map[string]map[muxKey]*muxer)
	e.Unlock()

	for _, pxm := range pxms {
		for _, mxr := range pxm {
			mxr.stop()
		}
	}
	log.I("udp: mux: reset; closed %d pids", len(pxms))
}

func addr2netip(addr net.Addr) (zz netip.AddrPort) {
	if addr == nil {
		return // zz
	}
	ipp, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		log.W("udp: mux: addr2netip: %v", err)
		return // zz
	}
	return ipp // may be invalid
}
