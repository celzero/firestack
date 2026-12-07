// Copyright (c) 2023 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package rnet

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	x "github.com/celzero/firestack/intra/backend"
	"github.com/celzero/firestack/intra/core"
	"github.com/celzero/firestack/intra/ipn"
	"github.com/celzero/firestack/intra/log"
	"github.com/celzero/firestack/intra/protect"
	tx "github.com/elazarl/goproxy"
)

type httpx struct {
	id          string
	host        string
	dialer      *net.Dialer
	refreshMu   sync.Mutex
	lastRefresh time.Time
	svc         *http.Server
	hdl         *httpxhandle
	listener    ServerListener
	queue       queueFn
	usetls      bool
	tlsConfig   *tls.Config

	// mutable fields below
	sync.Mutex // protects lifecycle state and svc
	*tx.ProxyHttpServer
	localaddr core.MutexValue[string]
	runid     atomic.Uint64
	via       atomic.Pointer[core.WeakRef[ipn.Proxy]]

	status atomic.Int32 // status of the server
}

type httpxhandle struct {
	AuthHandle
}

func newHttpServer(id, x string, ctl protect.Controller, listener ServerListener, q queueFn) (*httpx, error) {
	var host string
	var usr string
	var pwd string

	// ex: "http://u:p@host:8080"; "http://u:p@:8080"; "http://:8080"; "http://host"
	u, err := url.Parse(x)
	if err != nil {
		return nil, err
	}
	host = u.Host      // host
	if u.User != nil { // usr, pwd
		usr = u.User.Username()    // may be empty
		pwd, _ = u.User.Password() // may be empty
	}
	dialer := protect.MakeNsDialer(id, ctl)
	hdl := httpxhandle{
		AuthHandle: AuthHandle{usr: usr, pwd: pwd},
	}
	hproxy := tx.NewProxyHttpServer()
	hproxy.Logger = log.Glogger
	hproxy.Tr = &http.Transport{
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     false,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
		TLSNextProto:          make(map[string]func(string, *tls.Conn) http.RoundTripper),
	}
	// todo: dial to connect endpoint as defined by the underlying network or the OS
	hproxy.ConnectDial = nil
	hproxy.ConnectDialWithReq = nil

	svc := &http.Server{Addr: host, Handler: hproxy, ReadHeaderTimeout: 10 * time.Second}
	usetls := u.Scheme == "https"
	var tlsConfig *tls.Config
	if usetls {
		certFile := u.Query().Get("cert")
		keyFile := u.Query().Get("key")
		if (certFile == "") != (keyFile == "") {
			return nil, errInvalidTLSCert
		}
		if certFile != "" {
			certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
			if err != nil {
				return nil, core.OneErr(err, errInvalidTLSCert)
			}
			tlsConfig = &tls.Config{
				Certificates: []tls.Certificate{certificate},
				MinVersion:   tls.VersionTLS12,
				NextProtos:   []string{"http/1.1"},
			}
		} else if tlsConfig, err = newProxyTLSConfig(host); err != nil {
			return nil, core.OneErr(err, errInvalidTLSCert)
		}
	}
	hasauth := len(usr) > 0 || len(pwd) > 0
	if hasauth {
		// todo: listener with summary and route
		hproxy.OnRequest(hdl.notok()).HandleConnectFunc(hdl.denyConnect)
		hproxy.OnRequest(hdl.notok()).DoFunc(hdl.denyRequest)
	}

	log.I("svchttp: new %s listening at %s; tls? %t / auth? %t", id, host, usetls, hasauth)
	hx := &httpx{
		ProxyHttpServer: hproxy,
		id:              id,
		usetls:          usetls,
		host:            host,
		dialer:          dialer,
		hdl:             &hdl,
		svc:             svc,
		listener:        listener,
		queue:           q,
		tlsConfig:       tlsConfig,
	}
	hx.status.Store(SUP)
	hproxy.Tr.DialContext = hx.dial
	hproxy.OnRequest().HandleConnectFunc(hx.routeConnect)
	hproxy.OnRequest().DoFunc(hx.route)
	hproxy.OnResponse().DoFunc(hx.summarize)

	return hx, nil
}

type AuthHandle struct {
	usr string
	pwd string
}

func (au *AuthHandle) notok() tx.ReqConditionFunc {
	return func(req *http.Request, ctx *tx.ProxyCtx) bool {
		if len(au.usr) == 0 && len(au.pwd) == 0 {
			return false // no auth; do not handle
		}
		if req == nil && ctx != nil {
			req = ctx.Req
		}
		username, password, ok := parseProxyBasicAuth(req)
		return !ok ||
			subtle.ConstantTimeCompare([]byte(username), []byte(au.usr)) != 1 ||
			subtle.ConstantTimeCompare([]byte(password), []byte(au.pwd)) != 1
	}
}

func parseProxyBasicAuth(req *http.Request) (username, password string, ok bool) {
	if req == nil {
		return "", "", false
	}
	auth := req.Header.Get("Proxy-Authorization")
	const prefix = "Basic "
	if len(auth) < len(prefix) || !strings.EqualFold(auth[:len(prefix)], prefix) {
		return "", "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(auth[len(prefix):]))
	if err != nil {
		return "", "", false
	}
	username, password, ok = strings.Cut(string(decoded), ":")
	return
}

func (au *AuthHandle) denyConnect(host string, ctx *tx.ProxyCtx) (*tx.ConnectAction, string) {
	return &tx.ConnectAction{
		Action: tx.ConnectHijack,
		Hijack: func(_ *http.Request, client net.Conn, _ *tx.ProxyCtx) {
			defer clos(client)
			_, _ = io.WriteString(client,
				"HTTP/1.1 407 Proxy Authentication Required\r\n"+
					"Proxy-Authenticate: Basic realm=\"rethink\"\r\n"+
					"Content-Length: 0\r\n"+
					"Connection: close\r\n\r\n")
		},
	}, host
}

func (au *AuthHandle) denyRequest(req *http.Request, ctx *tx.ProxyCtx) (*http.Request, *http.Response) {
	res := tx.NewResponse(req, tx.ContentTypeText, http.StatusProxyAuthRequired, "Proxy Authentication Required")
	res.Header.Set("Proxy-Authenticate", `Basic realm="rethink"`)
	res.Close = true
	return req, res
}

// using ctx.UserData to store summary
// github.com/elazarl/goproxy/blob/2592e75ae0/examples/goproxy-httpdump/httpdump.go#L254
// and counting bytes via a wrapped read-writer
// github.com/elazarl/goproxy/blob/2592e75ae0/examples/goproxy-stats/main.go#L61
func (h *httpx) route(req *http.Request, ctx *tx.ProxyCtx) (*http.Request, *http.Response) {
	if err := h.candial(); err != nil {
		return req, tx.NewResponse(req, tx.ContentTypeText, http.StatusServiceUnavailable, err.Error())
	}
	src := req.RemoteAddr
	dst := req.Host
	port := "80"
	if req.URL != nil {
		if req.URL.Host != "" {
			dst = req.URL.Host
		}
		if strings.EqualFold(req.URL.Scheme, "https") {
			port = "443"
		}
	}
	if normalized, ok := normalizeHostPort(dst, port); ok {
		dst = normalized
	}
	sid := h.id
	pid := h.pid()
	cid := core.Rand64()
	tab := h.listener.SvcRoute(sid, pid, cid, "tcp", src, dst)
	if tab == nil {
		log.VV4(cid, "svchttp: route: nil tab id(%s) p(%s) src(%s) dst(%s)", h.id, pid, src, dst)
		tab = new(x.Tab)
		tab.CID = cid
	}
	log.D4(tab.CID, "svchttp: route: tab(%v) id(%s) p(%s) src(%s) dst(%s)", tab, h.id, pid, src, dst)
	if tab.Block {
		return req, tx.NewResponse(req, tx.ContentTypeText, http.StatusForbidden, "Forbidden")
	}
	stat := &httpSummary{ssu: serverSummary(h.Type(), sid, pid, tab.CID, src, dst), queue: h.queue}
	if req.Body != nil {
		req.Body = &countingReadCloser{ReadCloser: req.Body, count: &stat.tx}
	}
	ctx.UserData = stat
	return req, nil
}

type httpSummary struct {
	ssu   *ServerSummary
	tx    atomic.Int64
	rx    atomic.Int64
	once  sync.Once
	queue queueFn
}

func (s *httpSummary) done(errs ...error) {
	s.once.Do(func() {
		s.ssu.Tx = s.tx.Load()
		s.ssu.Rx = s.rx.Load()
		s.ssu.done(errs...)
		if s.queue != nil {
			s.queue(s.ssu)
		}
	})
}

type countingReadCloser struct {
	io.ReadCloser
	count *atomic.Int64
}

func (c *countingReadCloser) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	c.count.Add(int64(n))
	return n, err
}

type responseSummaryBody struct {
	io.ReadCloser
	stat *httpSummary

	mu   sync.Mutex
	err  error
	once sync.Once
}

func (b *responseSummaryBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.stat.rx.Add(int64(n))
	if err != nil && !errors.Is(err, io.EOF) {
		b.mu.Lock()
		if b.err == nil {
			b.err = err
		}
		b.mu.Unlock()
	}
	return n, err
}

func (b *responseSummaryBody) Close() (err error) {
	b.once.Do(func() {
		err = b.ReadCloser.Close()
		b.mu.Lock()
		readErr := b.err
		b.mu.Unlock()
		b.stat.done(readErr, err)
	})
	return err
}

func (h *httpx) summarize(res *http.Response, ctx *tx.ProxyCtx) *http.Response {
	if ctx == nil || ctx.UserData == nil {
		return res
	}
	stat, ok := ctx.UserData.(*httpSummary)
	if !ok || stat == nil {
		log.W("svchttp: summarize: invalid userdata %T", ctx.UserData)
		return res
	}
	if res == nil || res.Body == nil {
		stat.done(ctx.Error)
		return res
	}
	res.Body = &responseSummaryBody{ReadCloser: res.Body, stat: stat}
	return res
}

func normalizeHostPort(host, defaultPort string) (string, bool) {
	host = strings.TrimSpace(host)
	if host == "" {
		return "", false
	}
	if addr, port, err := net.SplitHostPort(host); err == nil {
		if addr == "" || port == "" {
			return "", false
		}
		return net.JoinHostPort(addr, port), true
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	if strings.Contains(host, ":") && net.ParseIP(host) == nil {
		return "", false
	}
	return net.JoinHostPort(host, defaultPort), true
}

func normalizeConnectHost(host string) (string, bool) {
	return normalizeHostPort(host, "80")
}

func (h *httpx) routeConnect(host string, ctx *tx.ProxyCtx) (*tx.ConnectAction, string) {
	src := ""
	var req *http.Request
	if ctx != nil && ctx.Req != nil {
		req = ctx.Req
		src = req.RemoteAddr
	} else {
		log.E("svchttp: routeConnect: missing request context")
		return tx.RejectConnect, host
	}
	if err := h.candial(); err != nil {
		log.E("svchttp: routeConnect: cannot %s dial: %v", host, err)
		ctx.Resp = tx.NewResponse(req, tx.ContentTypeText, http.StatusServiceUnavailable, err.Error())
		return tx.RejectConnect, host
	}

	target, ok := normalizeConnectHost(host)
	if !ok {
		log.W("svchttp: routeConnect: invalid host(%s) from %s", host, src)
		ctx.Resp = tx.NewResponse(req, tx.ContentTypeText, http.StatusBadRequest, "Bad Request")
		return tx.RejectConnect, host
	}

	sid := h.id
	pid := h.pid()
	cid := core.Rand64()
	tab := h.listener.SvcRoute(sid, pid, cid, "tcp", src, target)
	if tab == nil {
		log.VV4(cid, "svchttp: routeConnect: nil tab id(%s) cid(%d) p(%s) src(%s) dst(%s)", h.id, cid, pid, src, target)
		tab = new(x.Tab)
		tab.CID = cid
	}
	log.D4(tab.CID, "svchttp: routeConnect: tab(%v) id(%s) p(%s) src(%s) dst(%s)", tab, h.id, pid, src, target)
	if tab.Block {
		ctx.Resp = tx.NewResponse(req, tx.ContentTypeText, http.StatusForbidden, "Forbidden")
		return tx.RejectConnect, target
	}
	ctx.UserData = serverSummary(h.Type(), sid, pid, tab.CID, src, target)
	hijackact := &tx.ConnectAction{
		Action: tx.ConnectHijack,
		Hijack: func(r *http.Request, client net.Conn, c *tx.ProxyCtx) {
			h.hijackConnect(target, r, client, c)
		},
	}
	return hijackact, target
}

// from: https://github.com/elazarl/goproxy/blob/2592e75ae0/https.go#L126-L154
func (h *httpx) hijackConnect(host string, req *http.Request, client net.Conn, ctx *tx.ProxyCtx) {
	var ssu *ServerSummary
	if ctx != nil {
		ssu, _ = ctx.UserData.(*ServerSummary)
	}
	cid := svcid(ssu)

	if req == nil || !req.ProtoAtLeast(1, 1) {
		http502(client, errNoAddr, ssu)
		h.enqueue(ssu)
		return
	}
	target, err := h.Tr.DialContext(req.Context(), "tcp", host)
	if err != nil {
		http502(client, err, ssu)
		h.enqueue(ssu)
		return
	}
	statusLine := "HTTP/1.1 200 Connection established\r\n\r\n"
	n, err := client.Write([]byte(statusLine))
	if err != nil {
		log.W4(cid, "svchttp: hijackConnect: failed client write (%d); err %v", n, err)
		clos(client, target)
		ssu.done(err)
		h.enqueue(ssu)
		return
	}

	go func() {
		defer clos(client, target)

		var txRes, rxRes pipefin
		wg := &sync.WaitGroup{}
		wg.Add(2)

		go func() {
			defer wg.Done()
			txRes = pipeConnect(target, client, cid) // client -> target (upload/Tx)
		}()
		go func() {
			defer wg.Done()
			rxRes = pipeConnect(client, target, cid) // target -> client (download/Rx)
		}()
		wg.Wait()

		if ssu != nil {
			ssu.Tx = txRes.ex
			ssu.Rx = rxRes.ex
			ssu.done(txRes.err, rxRes.err)
		}
		h.enqueue(ssu)
	}()
}

func (h *httpx) enqueue(ssu *ServerSummary) {
	if h.queue != nil && ssu != nil {
		h.queue(ssu)
	}
}

func clos(cs ...io.Closer) {
	core.Close(cs...)
}

func http502(w io.WriteCloser, err1 error, ssu *ServerSummary) {
	_, err2 := io.WriteString(w, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
	err3 := w.Close()
	if ssu != nil {
		ssu.done(err1, err2, err3)
	}
	log.D4(svcid(ssu), "svchttp: http502: done http-connect; errs? %v", core.JoinErr(err1, err2, err3))
}

func pipeConnect(dst, src net.Conn, cid string) pipefin {
	n, err := core.Stream(dst, &idleReadConn{Conn: src})
	log.D4(cid, "svchttp: pipe: done; src(%v) -> dst(%v); n=%d; err? %v", src.RemoteAddr(), dst.RemoteAddr(), n, err)

	if err != nil {
		clos(dst, src)
	} else {
		if d, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = d.CloseWrite()
		}
		if s, ok := src.(interface{ CloseRead() error }); ok {
			_ = s.CloseRead()
		}
	}
	return pipefin{ex: n, err: err}
}

type idleReadConn struct {
	net.Conn
}

func (c *idleReadConn) Read(p []byte) (int, error) {
	if err := c.Conn.SetReadDeadline(time.Now().Add(time.Duration(tcptimeoutsec) * time.Second)); err != nil {
		return 0, err
	}
	return c.Conn.Read(p)
}

func newProxyTLSConfig(listener string) (*tls.Config, error) {
	ca := tx.GoproxyCa.Leaf
	if ca == nil {
		parsed, err := x509.ParseCertificate(tx.GoproxyCa.Certificate[0])
		if err != nil {
			return nil, err
		}
		ca = parsed
	}
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "Firestack HTTP Proxy"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(300 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	configuredHost, _, splitErr := net.SplitHostPort(listener)
	if splitErr != nil {
		configuredHost = listener
	}
	configuredHost = strings.Trim(configuredHost, "[]")
	if ip := net.ParseIP(configuredHost); ip != nil {
		template.IPAddresses = append(template.IPAddresses, ip)
	} else if configuredHost != "" {
		template.DNSNames = append(template.DNSNames, configuredHost)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, &privateKey.PublicKey, tx.GoproxyCa.PrivateKey)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	certificate := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  privateKey,
		Leaf:        leaf,
	}
	return &tls.Config{
		Certificates: []tls.Certificate{certificate},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	}, nil
}

func (h *httpx) Hop(ref *core.WeakRef[ipn.Proxy]) error {
	if h.status.Load() == END {
		log.D("svchttp: hop: %s not running", h.ID())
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

	if h.Tr != nil {
		h.Tr.CloseIdleConnections()
	}

	log.D("svchttp: hop: %s over proxy? %t via %s", h.ID(), ref != nil, h.GetAddr())

	return nil
}

func (h *httpx) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if err := h.candial(); err != nil {
		return nil, err
	}
	if ref := h.via.Load(); ref != nil {
		px, valid := ref.Get()
		if !valid || px == nil || core.IsNil(px) {
			return nil, errNotProxy
		}
		dialer := px.Dialer()
		if dialer == nil || core.IsNil(dialer) {
			return nil, errNotProxy
		}
		return dialer.Dial(network, addr)
	}
	return h.dialer.DialContext(ctx, network, addr)
}

func (h *httpx) Start() error {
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
	if h.usetls && h.tlsConfig == nil {
		h.status.Store(END)
		return errInvalidTLSCert
	}

	svc := h.svc
	ln, err := net.Listen("tcp", svc.Addr)
	if err != nil {
		h.status.Store(END)
		return err
	}

	boundAddr := ln.Addr()
	if boundAddr == nil {
		clos(ln)
		h.status.Store(END)
		return errNoAddr
	}

	serveListener := ln
	if h.usetls {
		serveListener = tls.NewListener(ln, h.tlsConfig.Clone())
	}
	runid := h.runid.Add(1)
	h.localaddr.Store(boundAddr.String())
	h.status.Store(SOK)
	go func() {
		err := svc.Serve(serveListener)
		log.I("svchttp: %s exited; err? %v", h.ID(), err)
		h.Lock()
		if h.runid.Load() == runid {
			h.localaddr.Store("")
			h.status.Store(END)
		}
		h.Unlock()
	}()
	log.I("svchttp: %s started %s", h.ID(), h.GetLocalAddr())
	return nil
}

func (h *httpx) Stop() error {
	return h.stop(true)
}

func (h *httpx) stop(perma bool) error {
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
	h.runid.Add(1)
	h.localaddr.Store("")

	svc := h.svc
	if perma {
		h.status.Store(END)
	} else {
		h.status.Store(SUP)
		h.svc = &http.Server{Addr: h.host, Handler: h.ProxyHttpServer, ReadHeaderTimeout: 10 * time.Second}
	}
	h.Unlock()

	err := svc.Close()
	if h.Tr != nil {
		h.Tr.CloseIdleConnections()
	}
	log.I("svchttp: %s stopped, perma? %t; err? %v", h.ID(), perma, err)
	return err
}

func (h *httpx) Refresh() error {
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
		}
		return err1
	}

	time.Sleep(3 * time.Second) // arbitrary wait
	err2 := h.Start()

	log.I("svchttp: %s refreshed; errs? %v; %v", h.ID(), err1, err2)

	return err2
}

func (h *httpx) proxy() ipn.Proxy {
	if ref := h.via.Load(); ref != nil {
		return ref.Load()
	}
	return nil
}

func (h *httpx) candial() error {
	switch h.Status() {
	case END:
		return errServerEnd
	case SUP:
		return errServerEnd
	}
	if ref := h.via.Load(); ref != nil {
		px, valid := ref.Get()
		if !valid || px == nil || core.IsNil(px) {
			return errNotProxy
		}
		switch px.Status() {
		case ipn.END:
			return errProxyEnd
		case ipn.TPU:
			return errProxyPaused
		}
	}
	return nil
}

func (h *httpx) pid() (x string) {
	if px := h.proxy(); px != nil && core.IsNotNil(px) {
		x = px.ID()
	}
	return
}

func (h *httpx) ID() string {
	return h.id
}

func (h *httpx) GetAddr() string {
	if px := h.proxy(); px != nil && core.IsNotNil(px) {
		return px.GetAddr()
	}
	return h.host
}

func (h *httpx) GetLocalAddr() string {
	return h.localaddr.Load()
}

func (h *httpx) Status() int32 {
	return h.status.Load()
}

func (h *httpx) Type() string {
	if h.via.Load() != nil {
		return PXHTTP // proxied
	}
	return SVCHTTP // direct
}
