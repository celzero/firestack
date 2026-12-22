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

package doh

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	x "github.com/celzero/firestack/intra/backend"
	"github.com/celzero/firestack/intra/core"
	"github.com/celzero/firestack/intra/dialers"
	"github.com/celzero/firestack/intra/dnsx"
	"github.com/celzero/firestack/intra/ipn"
	"github.com/celzero/firestack/intra/log"
	"github.com/celzero/firestack/intra/protect"
	"github.com/celzero/firestack/intra/protect/ipmap"
	"github.com/celzero/firestack/intra/settings"
	"github.com/celzero/firestack/intra/xdns"
	"github.com/cloudflare/odoh-go"
	"github.com/miekg/dns"
)

const (
	dohmimetype = "application/dns-message"

	DohPortU16 = uint16(443)

	maxEOFTries = uint8(2)

	purgethreshold = 1 * time.Minute

	echRetryPeriod   = 8 * time.Hour
	urlipRetryPeriod = 8 * time.Hour

	avoidEchForFixedRelays = true
)

var errNoClient error = errors.New("no doh client")

type odohtransport struct {
	omu              sync.RWMutex // protects odohConfig
	odohproxyurl     string       // proxy url
	odohproxyname    string       // proxy hostname
	odohproxyport    uint16       // proxy port
	odohtargetname   string       // target hostname
	odohtargetpath   string       // target path
	odohConfig       *odoh.ObliviousDoHConfig
	odohConfigExpiry time.Time
	preferWK         bool // prefer .well-known over svcb/https probe
}

// TODO: Keep a context here so that queries can be canceled.
type transport struct {
	*odohtransport // stackoverflow.com/a/28505394

	ctx  context.Context
	done context.CancelFunc
	id   string
	typ  string // dnsx.DOH / dnsx.ODOH

	url      string // endpoint URL
	origurl  string // original endpoint/target url as set
	hostname string // endpoint hostname
	port     uint16

	// ip endpoint for doh; ex: https://1.1.1.1/dns-query
	// used iff no ech for hostname / url
	urlip         string // IP endpoint URL, empty if unset/invalid
	hostnameip    string // IP from ipurl
	portip        uint16
	usingIpUrl    atomic.Bool  // true while urlip is in-use
	iplastattempt atomic.Int64 // last use of urlip; in unixmillis

	tlsconfig      *tls.Config                // preset tlsconfig for the endpoint
	echconfig      atomic.Pointer[tls.Config] // echconfig for the endpoint; may be nil
	echrejects     atomic.Uint32              // number of running ech rejections
	echlastattempt atomic.Int64               // last attempt fetching ech cfg; unix milli
	skipTLSVerify  bool                       // skips tls verification
	preferGET      bool                       // saw 405 Method Not Allowed

	pxcmu     sync.RWMutex               // protects pxclients
	pxclients map[string]*proxytransport // todo: use weak pointers for Proxy
	lastpurge atomic.Int64               // last scrubbed time for stale pxclients; unix milli

	proxies  ipn.ProxyProvider        // proxy provider, may be nil
	relay    string                   // dial doh via relay, may be empty
	relayref *core.WeakRef[ipn.Proxy] // preset ref to relay proxy, if any
	mapper   ipmap.IPMapper           // resolver for internal queries; never nil

	status atomic.Int32
	est    core.P2QuantileEstimator
}

var _ dnsx.Transport = (*transport)(nil)

// NewTransport returns a POST-only DoH transport.
// `id` identifies this transport.
// `rawurl` is the DoH template in string form.
// `ipurl` is an optional IP-literal endpoint (ex: https://1.1.1.1/dns-query)
// `addrs` is a list of IP addresses to bootstrap dialers.
// `px` is the proxy provider, may be nil (eg for id == dnsx.Default)
// `m` is the IPMapper implementation (usually the dnsx resolver) for
// internal queries, never nil.
func NewTransport(ctx context.Context, id, rawurl, ipurl string, addrs []string, px ipn.ProxyProvider, m ipmap.IPMapper) (*transport, error) {
	noodoh := ""
	return newTransport(ctx, dnsx.DOH, id, rawurl, ipurl, noodoh, addrs, px, m)
}

func NewTransport2(ctx context.Context, id, rawurl string, addrs []string, px ipn.ProxyProvider, m ipmap.IPMapper) (*transport, error) {
	noipurl := ""
	noodoh := ""
	return newTransport(ctx, dnsx.DOH, id, rawurl, noipurl, noodoh, addrs, px, m)
}

// NewTransport returns a POST-only Oblivious DoH transport.
// `id` identifies this transport.
// `endpoint` is the ODoH proxy that liaisons with the target.
// `target` is the ODoH resolver.
// `addrs` is a list of IP addresses to bootstrap endpoint dialers.
// `px` is the proxy provider, never nil.
// `m` is the IPMapper implementation (usually the dnsx resolver) for
// internal queries, never nil.
func NewOdohTransport(ctx context.Context, id, endpoint, target string, addrs []string, px ipn.ProxyProvider, m ipmap.IPMapper) (*transport, error) {
	noipurl := ""
	return newTransport(ctx, dnsx.ODOH, id, endpoint, noipurl, target, addrs, px, m)
}

func newTransport(ctx context.Context, typ, id, rawurl, ipurl, otargeturl string, addrs []string, px ipn.ProxyProvider, m ipmap.IPMapper) (*transport, error) {
	isodoh := typ == dnsx.ODOH

	var renewed, getrelayretried bool
	var relay string
	var relayref *core.WeakRef[ipn.Proxy]
	if px != nil {
	getrelay:
		if p, err := px.ProxyFor(id); p != nil {
			relay = p.ID()
			if ref, rerr := px.ProxyRef("relay.doh."+id, relay); rerr == nil {
				relayref = ref
			}
		} else if !getrelayretried && errors.Is(err, ipn.ErrGetProxyTimeout) {
			getrelayretried = true
			goto getrelay
		} else {
			log.I("doh: %s not perma proxied: %v", id, err)
		}
	}

	ctx, done := context.WithCancel(ctx)

	t := &transport{
		ctx:       ctx,
		done:      done,
		id:        id,
		typ:       typ,
		proxies:   px,       // may be nil
		relay:     relay,    // may be empty
		relayref:  relayref, // may be nil
		mapper:    m,        // never nil
		pxclients: make(map[string]*proxytransport),
		est:       core.NewP50Estimator(ctx),
	}
	t.status.Store(dnsx.Start) // 0
	if !isodoh {
		parsedurl, err := url.Parse(rawurl)
		if err != nil {
			return nil, err
		}
		// use of "http" is an indication to turn-off TLS verification
		// for, odoh rawurl represents a proxy, which can operate on http
		if parsedurl.Scheme == "http" {
			log.I("doh: disabling tls verification for %s", rawurl)
			parsedurl.Scheme = "https"
			t.skipTLSVerify = true
		}
		if parsedurl.Scheme != "https" {
			return nil, fmt.Errorf("unsupported scheme %s", parsedurl.Scheme)
		}
		// for odoh, rawurl represents a proxy, which is optional
		if len(parsedurl.Hostname()) == 0 {
			return nil, fmt.Errorf("no hostname in %s", rawurl)
		}
		t.url = parsedurl.String()
		t.origurl = rawurl
		t.hostname = parsedurl.Hostname()
		t.port = DohPortU16
		if port, _ := strconv.ParseUint(parsedurl.Port(), 10, 16); port > 0 {
			t.port = uint16(port)
		}
		// addrs are pre-determined ip addresses for url / hostname
		renewed = dnsx.RegisterAddrs(t.id, t.hostname, addrs)
		if urlip, hostip, portip, ok := parseIpUrl(ipurl); ok {
			t.urlip = urlip
			t.hostnameip = hostip
			t.portip = portip
			// seed dialers so the IP literal resolves to itself
			dnsx.RegisterAddrs(t.id, t.hostnameip, []string{t.hostnameip})
			log.I("doh: %s ip endpoint: %s", t.id, t.urlip)
		}
	} else {
		t.odohtransport = &odohtransport{}

		proxy := rawurl // may be empty
		configurl, err := url.Parse(odohconfigdns)
		if err != nil || configurl == nil || configurl.Hostname() == "" {
			return nil, core.JoinErr(errNoOdohConfigUrl, err)
		}
		targeturl, err := url.Parse(otargeturl)
		if err != nil || targeturl == nil || targeturl.Hostname() == "" {
			return nil, core.JoinErr(errNoOdohTarget, err)
		}
		proxyurl, _ := url.Parse(proxy) // ignore err as proxy may be empty

		// addrs are proxy addresses if proxy is not empty, otherwise target addresses
		if proxyurl != nil && proxyurl.Hostname() != "" {
			renewed = dnsx.RegisterAddrs(id, proxyurl.Hostname(), addrs)
			if len(proxyurl.Path) <= 1 { // should not be "" or "/"
				proxyurl.Path = odohproxypath // default: "/proxy"
			}
			t.odohproxyurl = proxyurl.String()
			t.odohproxyname = proxyurl.Hostname()
			t.odohproxyport = DohPortU16
			if port, _ := strconv.ParseUint(proxyurl.Port(), 10, 16); port > 0 {
				t.odohproxyport = uint16(port)
			}
		} else {
			renewed = dnsx.RegisterAddrs(id, targeturl.Hostname(), addrs)
		}

		t.url = configurl.String()        // odohconfigdns
		t.origurl = otargeturl            // original target url as set
		t.hostname = configurl.Hostname() // 1.1.1.1
		t.port = DohPortU16               // TODO: grab port from configUrl
		t.odohtargetname = targeturl.Hostname()
		if len(targeturl.Path) > 1 { // should not be "" or "/"
			t.odohtargetpath = targeturl.Path
		} else {
			t.odohtargetpath = odohtargetpath // default: "/dns-query"
		}
		log.I("doh: ODOH for %s -> %s", proxy, otargeturl)
	}

	// TODO: ClientAuth
	// Supply a client certificate during TLS handshakes.
	// if auth != nil {
	// 	signer := newClientAuthWrapper(auth)
	// 	t.tlsconfig = &tls.Config{
	// 		GetClientCertificate: signer.GetClientCertificate,
	// 		ServerName:           t.hostname,
	// 	}
	// }

	t.tlsconfig = &tls.Config{
		InsecureSkipVerify: t.skipTLSVerify,
		MinVersion:         tls.VersionTLS12,
		// SNI (hostname) must always be inferred from http-request
		// ServerName:         t.hostname,
		SessionTicketsDisabled: false,
		ClientSessionCache:     core.TlsSessionCache(),
	}

	// attempt to fetch ECH config, if any, in the background: the lookup
	// (dialers.ECH) may take up to its timeout, which must not block
	// transport construction (and hence Plus init). If it hasn't completed
	// by the first query, httpClientsFor still fetches it lazily.
	core.Go("doh.ech."+id, func() {
		t.getOrCreateEchConfigIfNeeded()
		// prefer ip doh endpoint (if any) if no ech.
		if t.hasIpUrl() && t.echconfig.Load() == nil {
			t.iplastattempt.Store(time.Now().UnixMilli())
			t.usingIpUrl.Store(true)
			log.I("doh: %s no ech; prefer ipurl %s", t.id, t.urlip)
		}
	})

	log.I("doh: new transport(%s): %s; ipurl? %s (use? %t); relay? %t; addrs? %v; resolved? %t, ech? %t",
		t.typ, t.url, t.urlip, t.usingIpUrl.Load(), len(relay) > 0, addrs, renewed, t.echconfig.Load() != nil)
	return t, nil
}

type proxytransport struct {
	p  ipn.Proxy
	c  *http.Client
	c3 *http.Client
}

func (t *transport) ech() []byte {
	// host http.Client connects to may change on redirects
	name := t.hostname
	if t.typ == dnsx.ODOH && len(t.odohproxyname) > 0 {
		name = t.odohproxyname
	}
	if len(name) <= 0 {
		return nil
	} else if v, err := dialers.ECH(name); err != nil {
		log.W("doh: ech(%s): %v", name, err)
		return nil
	} else {
		log.V("doh: ech(%s): sz %d", name, len(v))
		return v
	}
}

func (t *transport) echVerifyFn() func(tls.ConnectionState) error {
	if t.skipTLSVerify {
		return func(info tls.ConnectionState) error {
			log.V("doh: skip ech verify for %s via %s", t.hostname, info.ServerName)
			return nil // never reject
		}
	}
	return nil // delegate to stdlib
}

// parseIpUrl strictly validates an IP DoH endpoint URL.
// force uses https scheme.
func parseIpUrl(raw string) (u, iphost string, port uint16, ok bool) {
	if len(raw) <= 0 {
		return
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed == nil {
		return
	}
	if parsed.Scheme != "https" {
		parsed.Scheme = "https"
	}
	host := parsed.Hostname()
	if len(host) <= 0 {
		return
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return
	}
	port = DohPortU16
	if p, _ := strconv.ParseUint(parsed.Port(), 10, 16); p > 0 {
		port = uint16(p)
	}
	return parsed.String(), addr.String(), port, true
}

func (t *transport) hasIpUrl() bool {
	return t != nil && t.typ != dnsx.ODOH && len(t.urlip) > 0 && len(t.hostnameip) > 0
}

func (t *transport) useIpUrl() bool {
	if !t.hasIpUrl() {
		return false
	}
	if t.echconfig.Load() != nil {
		return false
	}
	return t.usingIpUrl.Load()
}

// maybeRecheckIpUrl re-enables the IP path at most once every [urlipRetryPeriod].
func (t *transport) maybeRecheckIpUrl() {
	if t == nil || t.typ == dnsx.ODOH || !t.hasIpUrl() {
		return
	}
	if t.usingIpUrl.Load() {
		return
	}
	if t.echconfig.Load() != nil {
		return
	}
	prev := t.iplastattempt.Load()
	now := time.Now().UnixMilli()
	if prev > 0 && now-prev < urlipRetryPeriod.Milliseconds() {
		return
	}
	if !t.iplastattempt.CompareAndSwap(prev, now) {
		return
	}
	t.usingIpUrl.Store(true)
	log.I("doh: %s re-enable ipurl %s", t.id, t.urlip)
}

func shouldUseHostname(qerr *dnsx.QueryError) bool {
	if qerr == nil {
		return false
	}
	st := qerr.Status()
	return st == dnsx.SendFailed || st == dnsx.TransportError
}

func asDialContext(who string, d protect.DialFn) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (c net.Conn, err error) {
		c, err, _ = core.Gre("doh.dialctx."+who+"."+addr, func() (net.Conn, error) {
			return d(network, addr)
		}, ctx)
		return
	}
}

func h2(who string, d protect.DialFn, c *tls.Config) *http.Transport {
	t := &http.Transport{
		DialContext:       asDialContext(who, d),
		ForceAttemptHTTP2: true,
		// some resolvers close idle DoH connections in 30s (Quad9)
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 7 * time.Second,
		// Android's DNS-over-TLS sets it to 30s
		ResponseHeaderTimeout: 20 * time.Second,
		// SNI (hostname) must always be inferred from http-request
		TLSClientConfig: c,
	}
	return t
}

func closeIdleClients(clients ...*http.Client) {
	for _, c := range clients {
		if c != nil {
			c.CloseIdleConnections()
		}
	}
}

func (t *transport) effectiveProxyID(pid string) string {
	if len(t.relay) > 0 {
		return t.relay
	}
	return pid
}

// always called from a go-routine
func (t *transport) purgeProxyClients() {
	lastpurge := t.lastpurge.Load()
	now := time.Now().UnixMilli()

	if lastpurge > 0 && now-lastpurge <= purgethreshold.Milliseconds() {
		return
	}

	if ok := t.lastpurge.CompareAndSwap(lastpurge, now); !ok {
		log.I("doh: purge proxy clients: race...")
		return
	}

	// ProxyFor might take multiple seconds to return; and so,
	// to not hold mutex for purges, the map is cloned; and
	// the delete operation is interleaved between iterations.
	// The logic does leave room for race conditions, but
	// that's okay as httpClientsFor will eventually create new
	// /clients for proxies that are wrongfully racy-purged.
	rmclient := func(id string, pt *proxytransport) (deleted bool) {
		if len(id) <= 0 || pt == nil {
			return false
		}

		var oldC, oldC3 *http.Client
		t.pxcmu.Lock()
		p := pt.p
		cur := t.pxclients[id]
		if cur == nil {
			if _, ok := t.pxclients[id]; ok {
				delete(t.pxclients, id)
				deleted = true
			}
		} else if p == nil || core.IsNil(p) {
			if cur == pt || cur.p == nil || core.IsNil(cur.p) {
				oldC, oldC3 = cur.c, cur.c3
				delete(t.pxclients, id)
				deleted = true
			}
		} else if cur.p != nil && !core.IsNil(cur.p) && cur.p.Handle() == p.Handle() {
			oldC, oldC3 = cur.c, cur.c3
			delete(t.pxclients, id)
			deleted = true
		}
		t.pxcmu.Unlock()

		closeIdleClients(oldC, oldC3)
		return deleted
	}
	all := func() map[string]*proxytransport {
		t.pxcmu.RLock()
		defer t.pxcmu.RUnlock()
		return maps.Clone(t.pxclients)
	}
	proxyOf := func(pxtr *proxytransport) ipn.Proxy {
		t.pxcmu.RLock()
		defer t.pxcmu.RUnlock()
		return pxtr.p
	}
	for id, pxtr := range all() {
		if pxtr == nil {
			t.pxcmu.Lock()
			if cur, ok := t.pxclients[id]; ok && cur == nil {
				delete(t.pxclients, id)
			}
			t.pxcmu.Unlock()
			continue
		} else if p := proxyOf(pxtr); p == nil || core.IsNil(p) {
			rmclient(id, pxtr)
		} else if core.IsNil(t.proxies) {
			continue
		} else if orig, err := t.proxies.ProxyFor(id); errors.Is(err, ipn.ErrProxyNotFound) {
			rmclient(id, pxtr)
			log.W("doh: purge proxy clients: %s %v", id, err)
			continue
		} else {
			diff := proxyOf(pxtr) != orig
			note := log.V
			if diff {
				note = log.I
				// potential data race where ProxyFor returns a new proxy
				// and px.clients also has updated to the newer one, but
				// all has older one. That's okay as the next
				// httpClientsFor call will make a new pxtransport.
				rmclient(id, pxtr)
				continue
			}
			note("doh: purge proxy clients: remove? %t %s", diff, id)
		}
	}
}

func (t *transport) getOrCreateEchConfigIfNeeded() *tls.Config {
	if avoidEchForFixedRelays && len(t.relay) > 0 && ipn.Remote(t.relay) {
		return nil
	}
	echcfg := t.echconfig.Load()
	if echcfg != nil {
		return echcfg
	}

	prev := t.echlastattempt.Load()
	now := time.Now().UnixMilli()

	if prev > 0 && now-prev < echRetryPeriod.Milliseconds() {
		return nil
	}
	if !t.echlastattempt.CompareAndSwap(prev, now) {
		return nil
	}

	if ech := t.ech(); len(ech) > 0 {
		echcfg = &tls.Config{
			InsecureSkipVerify:                  t.skipTLSVerify,
			MinVersion:                          tls.VersionTLS13, // must be 1.3
			EncryptedClientHelloConfigList:      ech,
			SessionTicketsDisabled:              false,
			ClientSessionCache:                  core.TlsSessionCache(),
			EncryptedClientHelloRejectionVerify: t.echVerifyFn(),
		}
		t.echconfig.Store(echcfg)
	}

	ok := echcfg != nil
	logeif(!ok)("doh: %s fetch ech... ok? %t", t.ID(), ok)
	return echcfg
}

func (t *transport) httpClientsFor(pid string) (c3, c *http.Client, p ipn.Proxy, err error) {
	key := t.effectiveProxyID(pid)

	t.pxcmu.RLock()
	pxtr, ok := t.pxclients[key]
	if ok && pxtr != nil {
		c = pxtr.c
		c3 = pxtr.c3
		p = pxtr.p
	}
	t.pxcmu.RUnlock()

	if p != nil && !core.IsNil(p) {
		stale := p.Status() == ipn.END
		if !stale {
			cur, perr := t.proxies.ProxyFor(key)
			// Retain the cached client on transient ProxyFor errors (e.g. errGetProxyTimeout);
			// evict only when the proxy is gone or replaced.
			stale = errors.Is(perr, ipn.ErrProxyNotFound) || (perr == nil && (cur == nil || core.IsNil(cur) || cur != p))
		}
		if stale {
			var oldC *http.Client
			var oldC3 *http.Client
			t.pxcmu.Lock()
			if curtr := t.pxclients[key]; curtr == pxtr {
				oldC, oldC3 = curtr.c, curtr.c3
				delete(t.pxclients, key)
			}
			t.pxcmu.Unlock()
			closeIdleClients(oldC, oldC3)
			c, c3, p = nil, nil, nil
		}
	}

	if p == nil || core.IsNil(p) {
		p, err = t.prepare(key)
		if err != nil || p == nil || core.IsNil(p) {
			return nil, nil, nil, core.OneErr(err, dnsx.ErrNoProxyProvider)
		}
		if resolved := p.ID(); resolved != key {
			t.pxcmu.RLock()
			if rpt := t.pxclients[resolved]; rpt != nil && rpt.c != nil && rpt.p == p {
				c = rpt.c
				c3 = rpt.c3
			}
			t.pxcmu.RUnlock()
		}
	}

	// check if retained proxies are stale & must to be purged
	defer core.Gx("doh.purgepx", t.purgeProxyClients)

	pdial := p.Dialer().Dial
	if c != nil { // use existing clients
		if c3 == nil {
			if echcfg := t.getOrCreateEchConfigIfNeeded(); echcfg != nil {
				c3 = new(http.Client)
				c3.Transport = h2(p.ID(), pdial, echcfg)
				t.updateHttpClientsFor(p, c, c3)
			}
		}
		return c3, c, p, nil
	}

	var client http.Client
	var client3 *http.Client
	client.Transport = h2(p.ID(), pdial, t.tlsconfig)
	if echcfg := t.echconfig.Load(); echcfg != nil {
		client3 = new(http.Client)
		client3.Transport = h2(p.ID(), pdial, echcfg)
	}

	// last writer wins
	t.updateHttpClientsFor(p, &client, client3)

	return client3, &client, p, nil
}

// updateHttpClientsFor only updates non-nil http clients dialing via Proxy p.
func (t *transport) updateHttpClientsFor(p ipn.Proxy, c, c3 *http.Client) {
	if p == nil || core.IsNil(p) {
		log.E("doh: %s cannot set/update, proxy nil", t.ID())
		return
	}
	if c == nil && c3 == nil {
		log.E("doh: %s cannot set/update, all clients nil", t.ID())
		return
	}

	pid := p.ID()
	var oldC, oldC3 *http.Client

	t.pxcmu.Lock()
	if pt := t.pxclients[pid]; pt != nil {
		pt.p = p
		if c != nil {
			if pt.c != nil && pt.c != c {
				oldC = pt.c
			}
			pt.c = c
		}
		if c3 != nil {
			if pt.c3 != nil && pt.c3 != c3 {
				oldC3 = pt.c3
			}
			pt.c3 = c3
		}
	} else {
		if c == nil {
			t.pxcmu.Unlock()
			log.E("doh: %s cannot set http client to nil", t.ID())
			return
		}
		t.pxclients[pid] = &proxytransport{
			p:  p,
			c:  c,
			c3: c3, // may be nil
		}
	}
	t.pxcmu.Unlock()

	closeIdleClients(oldC, oldC3)
}

// Given a raw DNS query (including the query ID), this function sends the
// query.  If the query is successful, it returns the response and a nil qerr.  Otherwise,
// it returns a SERVFAIL response and a qerr with a status value indicating the cause.
// Independent of the query's success or failure, this function also returns the
// address of the server on a best-effort basis, or nil if the address could not
// be determined.
func (t *transport) doDoh(pid string, q *dns.Msg) (response *dns.Msg, rpid, blocklists, region string, ech bool, elapsed time.Duration, qerr *dnsx.QueryError) {
	start := time.Now()
	if qerr = dnsx.WillErr(t); qerr != nil {
		return
	}

	padQuery(q)
	// zero out the query id
	id := q.Id
	q.Id = 0

	req, err := t.asDohRequest(q)
	if err != nil {
		log.D("doh: failed to create request: %v", err)
		elapsed = time.Since(start)
		qerr = dnsx.NewInternalQueryError(err)
		return
	}

	response, rpid, blocklists, region, ech, elapsed, qerr = t.send(pid, req)

	// restore dns query id
	q.Id = id
	if response != nil {
		response.Id = id
	} else { // override response with servfail
		response = xdns.Servfail(q)
	}
	return
}

func (t *transport) fetch(pid string, req *http.Request) (*http.Response, string, bool, error) {
	ustr := req.URL.String()

	uerr := func(e error) *url.Error {
		if e == nil {
			return nil
		}
		if e, ok := e.(*url.Error); ok {
			return e
		}
		return &url.Error{
			Op:  req.Method,
			URL: ustr,
			Err: e,
		}
	}

	r, rpid, echdialer, err := t.multifetch(req, pid)
	if err != nil {
		log.W("doh: fetch: %s, mayech? %t / echdialer? %t, err: %v",
			ustr, t.echconfig.Load() != nil, echdialer, err)
		return r, rpid, echdialer, uerr(err)
	}
	return r, rpid, echdialer, nil
}

func (t *transport) multifetch(req *http.Request, pid string) (res *http.Response, rpid string, echdialer bool, err error) {
	c3, c0, px, err := t.httpClientsFor(pid) // c3 may be nil on non err
	if err != nil {
		return nil, "", false, err
	}

	rpid = ipn.ViaID(px)

	if settings.Debug {
		log.VV("doh: using proxy %s+%s@%s ech? %t / other? %t",
			px.ID(), rpid, px.GetAddr(), c3 != nil, c0 != nil)
	}

	clients := []*http.Client{c3, c0}

	var cont, sent bool
	for _, c := range clients {
		if c == nil { // c may be nil (ex: if no ech)
			continue
		}
		echclient := c == c3
		cont = true
		sent = false
		for i := uint8(0); cont && i < maxEOFTries; i++ {
			cont = false
			sent = true
			if res, err = c.Do(req); err == nil {
				return res, rpid, echclient, nil // res is never nil here
			}
			if eerr := new(tls.ECHRejectionError); errors.As(err, &eerr) {
				cont = true
				ech := eerr.RetryConfigList

				echcfg := t.echconfig.Load()
				useech := echcfg != nil
				if len(ech) <= 0 && useech {
					ech = t.ech() // todo: use t.echconfig.ServerName?
					log.I("doh: fetch #%d: err %v; grab new ech? %t",
						i, eerr, len(ech) > 0)
				}
				if len(ech) > 0 && useech {
					nextcfg := echcfg.Clone()
					nextcfg.EncryptedClientHelloConfigList = bytes.Clone(ech)
					nextc := *c
					if core.IsNil(px) {
						break
					}
					pxd := px.Dialer()
					if core.IsNil(pxd) {
						break
					}
					nextc.Transport = h2(px.ID(), pxd.Dial, nextcfg)
					c = &nextc
					t.echconfig.Store(nextcfg) // update ech config
					t.echlastattempt.Store(time.Now().UnixMilli())
					t.updateHttpClientsFor(px, nil, c) // update c3
				}
				n := t.echrejects.Add(1)
				log.I("doh: fetch #%d: ech rejected; retry? %t, ech? %t; total rejects: %d",
					i, len(ech) > 0, useech, n)
			} else if uerr, ok := err.(*url.Error); ok {
				eof := uerr.Err == io.EOF
				if eof && res != nil {
					log.D("doh: fetch #%d: EOF; but res exists! %t", i)
					return res, rpid, echclient, nil
				} // continue if EOF
				cont = eof || uerr.Err == io.ErrUnexpectedEOF
			} // terminate if not EOF
			log.W("doh: fetch #%d (cont? %t) px: %s[%s]; err: %v", i, cont, pid, rpid, err)
		}
	}
	if !sent && err == nil { // should never happen
		log.E("doh: %s fetch: no client sent request %d", t.id, len(clients))
	}
	return nil, rpid, false, core.OneErr(err, errNoClient)
}

func (t *transport) prepare(pid string) (px ipn.Proxy, err error) {
	pid = t.effectiveProxyID(pid)
	hasproxy := t.proxies != nil
	useproxy := len(pid) != 0 // if pid == dnsx.NetNoProxy, then px is ipn.Block

	if useproxy {
		if hasproxy {
			px, err = t.proxies.ProxyFor(pid)
		} else {
			err = dnsx.ErrNoProxyProvider
		}
	} else {
		err = dnsx.ErrNoProxyProvider
		log.W("doh: %s prep: no proxy %s; err: %v", t.id, pid, err)
	}
	return
}

func (t *transport) do(pid string, req *http.Request) (ans []byte, rpid, blocklists, region string, withech bool, elapsed time.Duration, qerr *dnsx.QueryError) {
	var server net.Addr
	var conn net.Conn
	start := time.Now()
	// either t.hostname/t.iphostname or t.odohtargetname or t.odohproxy
	hostname := req.URL.Hostname()
	usedip := false // determined later

	// Error cleanup function.  If the query fails, this function will close the
	// underlying socket and disconfirm the server IP.  Empirically, sockets often
	// become unresponsive after a network change, causing timeouts on all requests.
	defer func() {
		elapsed = time.Since(start)

		// server addr would be of relay / proxy (ex: 127.0.0.1:9050) if used
		usedrelay := len(t.relay) > 0
		usedproxy := !dnsx.IsLocalProxy(pid) // pid == dnsx.NetNoProxy => ipn.Block
		hasserveraddr := server != nil && !usedrelay && !usedproxy && !usedip

		if !usedip {
			if hostname != t.hostname {
				log.I("doh: redirected %s => %s", t.hostname, hostname)
				t.hostname = hostname
			}
			if hasserveraddr {
				if qerr == nil {
					// record a working IP address for this server
					dialers.Confirm3(hostname, server)
					return
				} else {
					ok := dialers.Disconfirm3(hostname, server)
					log.D("doh: disconfirming %s, %s done? %t", hostname, server, ok)
				}
			}
		} else if shouldUseHostname(qerr) {
			t.iplastattempt.Store(time.Now().UnixMilli())
			t.usingIpUrl.Store(false)
			log.W("doh: %s ipurl %s failed (%v); fallback to %s", t.id, t.urlip, qerr, t.url)
		}
		if qerr != nil {
			log.I("doh: close failing doh conn %s; why? %v", hostname, qerr)
			core.CloseConn(conn)
		}
	}()

	// Add a trace to the request in order to expose the server's IP address.
	// Only GotConn performs any action; the other methods just provide debug logs.
	// GotConn runs before client.Do() returns, so there is no data race when
	// reading the variables it has set.
	trace := httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			log.V("doh: got-conn(%v)", info)
			if info.Conn == nil {
				return
			}
			conn = info.Conn
			// info.Conn is a DuplexConn, so RemoteAddr is actually a TCPAddr.
			// if the conn is proxied, then RemoteAddr is that of the proxy
			server = conn.RemoteAddr()
		},
		ConnectStart: func(network, addr string) {
			start = time.Now() // re...start
			log.VV("doh: connect-start(%s, %s)", network, addr)
		},
		TLSHandshakeDone: func(state tls.ConnectionState, err error) {
			log.VV("doh: %s tls%d (resumed? %t, done? %t, ech? %t); err? %v",
				state.ServerName, state.Version, state.DidResume, state.HandshakeComplete, state.ECHAccepted, err)
			withech = state.ECHAccepted
		},
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			log.VV("doh: wrote-req(%v)", info)
		},
	}
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &trace))

	log.VV("doh: sending query to: %s", req.Host)

	res, rpid, echdialer, err := t.fetch(pid, req)

	withech = withech || echdialer

	if err != nil || res == nil {
		qerr = dnsx.NewSendFailedQueryError(err)
		return
	}

	blocklists, region = t.rdnsHeaders(&res.Header)
	// todo: check if content-type is [doh|odoh] mime type

	ans, err = io.ReadAll(res.Body)
	if err != nil {
		qerr = dnsx.NewSendFailedQueryError(err)
		return
	}
	core.Close(res.Body)
	if settings.Debug {
		log.V("doh: closed response of sz %d; used ech? %t", len(ans), withech)
	}

	// update the hostname, which could have changed due to a redirect
	// for ex, 1.1.1.1 or cloudflare-dns.com => one.one.one.one
	hostname = res.Request.URL.Hostname()
	_, iperr := netip.ParseAddr(hostname)
	usedip = iperr == nil

	sc := res.StatusCode
	if sc != http.StatusOK { // 4xx
		if sc >= http.StatusBadRequest && sc < http.StatusInternalServerError {
			qerr = dnsx.NewClientQueryError(fmt.Errorf("http-status: %d", sc))
		} else {
			qerr = dnsx.NewTransportQueryError(fmt.Errorf("http-status: %d", sc))
		}
		if !t.preferGET { // flip on 404 or 405; then remain on GET
			t.preferGET = sc == http.StatusMethodNotAllowed || sc == http.StatusNotFound
		}
		return
	}

	return
}

func (t *transport) send(pid string, req *http.Request) (msg *dns.Msg, rpid, blocklists, region string, ech bool, elapsed time.Duration, qerr *dnsx.QueryError) {
	var ans []byte
	var err error
	ans, rpid, blocklists, region, ech, elapsed, qerr = t.do(pid, req)
	if qerr != nil {
		return
	}
	msg, err = xdns.AsMsg2(ans)
	if msg == nil {
		qerr = dnsx.NewBadResponseQueryError(fmt.Errorf("parse err: %v", err))
		return
	}
	return
}

func (t *transport) rdnsHeaders(h *http.Header) (blocklistStamp, region string) {
	if h == nil { // should not be nil
		return
	}
	blocklistStamp = h.Get(xdns.GetBlocklistStampHeaderKey())
	// X-Nile-Region:[sin]
	region = h.Get(xdns.GetRethinkDNSRegionHeaderKey1())
	if len(region) <= 0 {
		// Cf-Ray:[d1e2a3d4b5e6e7f8-SIN]
		if ck := h.Get(xdns.GetRethinkDNSRegionHeaderKey2()); len(ck) > 0 {
			_, region, _ = strings.Cut(ck, "-")
		}
	}
	// too long:
	// log.VV("doh: header %s; region %s; stamp %v", h, region, blocklistStamp)
	return
}

func (t *transport) asDohRequest(msg *dns.Msg) (req *http.Request, err error) {
	var q []byte
	q, err = msg.Pack()
	if err != nil {
		return
	}
	// do not use t.hostport() here as it is generic to both doh and odoh
	base := t.url
	if t.useIpUrl() {
		base = t.urlip
	}

	if t.preferGET {
		url := base + "?dns=" + base64.RawURLEncoding.EncodeToString(q)
		req, err = http.NewRequest(http.MethodGet, url, nil)
	} else {
		req, err = http.NewRequest(http.MethodPost, base, bytes.NewBuffer(q))
	}
	if err != nil {
		return
	}
	req.Header.Set("content-type", dohmimetype)
	req.Header.Set("accept", dohmimetype)
	if settings.SetUserAgent.Load() {
		req.Header.Set("user-agent", settings.IntraUa)
	}
	return
}

func (t *transport) ID() string {
	return t.id
}

func (t *transport) Type() string {
	return t.typ
}

func (t *transport) chooseProxy(fid string, pids ...string) string {
	host, port := t.hostport() // TODO: doh3 is udp?
	return dnsx.ChooseHealthyProxyHostPort(fid+" doh."+t.id, dnsx.NetTypeTCP, host, port, pids, t.proxies)
}

func (t *transport) hostport() (addr string, port uint16) {
	addr = t.hostname
	port = t.port
	if t.typ == dnsx.ODOH && len(t.odohproxyname) > 0 {
		addr = t.odohproxyname
		port = t.odohproxyport
	} else if t.useIpUrl() {
		addr = t.hostnameip
		port = t.portip
	}
	return
}

func (t *transport) Query(network string, q *dns.Msg, smm *x.DNSSummary) (r *dns.Msg, err error) {
	var rpid, pid, blocklists, region string
	var ech bool
	var elapsed time.Duration
	var qerr *dnsx.QueryError

	t.maybeRecheckIpUrl()

	loopingback := settings.Loopingback.Load()
	canproxy := dnsx.CanUseProxy(t.id)
	if !canproxy { // bootstrap/default may not be proxied
		if loopingback {
			pid = dnsx.NetExitProxy
		} else {
			pid = dnsx.NetBaseProxy
		}
	} else if r := t.relay; len(r) > 0 {
		pid = t.chooseProxy(smm.FID, r)
	} else {
		_, pids := xdns.Net2ProxyID(network)
		pid = t.chooseProxy(smm.FID, pids...)
	}

	if t.typ == dnsx.DOH {
		r, rpid, blocklists, region, ech, elapsed, qerr = t.doDoh(pid, q)
	} else {
		r, ech, elapsed, qerr = t.doOdoh(pid, q)
	}

	smm.Server = t.GetAddr()

	status := dnsx.Complete

	if qerr != nil {
		status = qerr.Status()
		err = qerr.Unwrap()
	}
	t.status.Store(status)

	t.est.Add(elapsed.Seconds())
	smm.Latency = elapsed.Seconds()
	smm.RData = xdns.GetInterestingRData(r)
	smm.RCode = xdns.Rcode(r)
	smm.RTtl = xdns.RTtl(r)
	smm.ECH = ech
	smm.Status = status
	smm.Region = region
	// TODO: smm.BlockedTarget
	smm.Blocklists = blocklists
	if t.typ == dnsx.ODOH && len(t.odohproxyname) > 0 {
		smm.PID = t.odohproxyname // odoh proxy
		smm.RPID = pid            // other proxy, if any
	} else {
		smm.PID = pid   // proxy, if any
		smm.RPID = rpid // hopping proxy, if any
	}
	if err != nil {
		smm.Msg = err.Error()
	}
	if settings.Debug {
		log.V4(smm.FID, "doh: (p/px/via %s/%s/%s, can? %t / ech? %t / fid: %s); a:%d/sz:%d/pad:%d, q: %s:%d, data: %s, code: %d, px: %s, dur: %s, err? %v",
			network, pid, rpid, canproxy, ech, smm.FID, xdns.Len(r), xdns.Size(r), xdns.EDNS0PadLen(r), smm.QName, smm.QType, smm.RData, smm.RCode, smm.PID, core.FmtPeriod(elapsed), err)
	}
	return r, err
}

func (t *transport) P50() int64 {
	return t.est.Get()
}

func (t *transport) GetAddr() string {
	addr, _ := t.hostport() // returns proxyname for odoh
	if t.typ == dnsx.ODOH { // override with targetname instead
		addr = t.odohtargetname
	}

	prefix0 := dnsx.CryptoPrefix(t.skipTLSVerify, t.echconfig.Load() != nil)
	// doh transports could be "dnsx.Bootstrap"
	prefix1 := dnsx.TransportPrefix(t.id)
	return prefix0 + prefix1 + addr
}

func (t *transport) Measure(mid string, n, seconds int32) *x.DNSMeasurement {
	return dnsx.Perf(t, mid, n, seconds)
}

func (t *transport) OriginalAddr() string {
	if t == nil {
		return ""
	}
	if len(t.origurl) > 0 {
		return dnsx.FirstCsvToken(t.origurl)
	}
	return dnsx.FirstCsvToken(t.url)
}

func (t *transport) GetRelay() x.Proxy {
	if t.relayref == nil {
		return nil
	}
	if p, valid := t.relayref.Get(); valid {
		return p
	}
	return nil
}

func (t *transport) Relaying() bool {
	return len(t.relay) > 0
}

func (t *transport) IPPorts() (ipps []netip.AddrPort) {
	addr, port := t.hostport()
	for _, ip := range dialers.For(addr) {
		ipps = append(ipps, netip.AddrPortFrom(ip, port))
	}
	return // may be nil
}

func (t *transport) Status() int32 {
	if px := t.GetRelay(); px != nil {
		if y, to := dnsx.OverrideStatusFrom(px); y {
			return to
		}
	}
	s := t.status.Load()
	if s == dnsx.Paused {
		// paused status is a pseudo state dependent on underlying relay
		// or requested pid, not a permanent state of this transport.
		t.status.CompareAndSwap(s, dnsx.Unpaused)
		return dnsx.Unpaused
	}
	return s
}

func (t *transport) Stop() error {
	t.status.Store(dnsx.DEnd)
	t.done()

	t.pxcmu.Lock()
	old := t.pxclients
	t.pxclients = make(map[string]*proxytransport)
	t.pxcmu.Unlock()

	for _, pt := range old {
		if pt != nil {
			closeIdleClients(pt.c, pt.c3)
		}
	}
	return nil
}

func logeif(cond bool) log.LogFn {
	if cond {
		return log.E
	}
	return log.D
}
