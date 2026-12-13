package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"

	"https-proxy/internal/congestion/bbr"
)

type httpsProxyDialer struct {
	tag          string
	address      string
	serverName   string
	udpPolicy    string
	udpMode      string
	dialTimeout  time.Duration
	blockPrivate bool

	tcpTLSConf *tls.Config
	h3TLSConf  *tls.Config
	tcpDialer  *net.Dialer

	// Shared HTTP/3 QUIC connection for multiplexing MASQUE UDP sessions to the upstream https-proxy.
	// Dialing happens outside h3Mu via singleflight (h3Dialing) so concurrent openers and Close() never block.
	baseCtx    context.Context
	baseCancel context.CancelFunc
	h3Mu       sync.Mutex
	h3QConn    *quic.Conn
	h3Client   *http3.ClientConn
	h3Dialing  *h3DialAttempt
	closed     bool
}

type h3DialAttempt struct {
	done  chan struct{}
	qconn *quic.Conn
	cc    *http3.ClientConn
	err   error
}

func newHTTPSProxyDialer(cfg UpstreamConfig) (*httpsProxyDialer, error) {
	host, _, err := net.SplitHostPort(cfg.Address)
	if err != nil {
		return nil, fmt.Errorf("invalid https-proxy address %q: %w", cfg.Address, err)
	}

	serverName := strings.TrimSpace(cfg.ServerName)
	if serverName == "" {
		serverName = host
	}

	udpPolicy := strings.ToLower(strings.TrimSpace(cfg.UDPPolicy))
	if udpPolicy == "" {
		udpPolicy = UDPPolicyProxy
	}
	if udpPolicy != UDPPolicyProxy && udpPolicy != UDPPolicyReject {
		return nil, fmt.Errorf("invalid udp_policy %q (expected 'proxy' or 'reject')", cfg.UDPPolicy)
	}

	udpMode := strings.ToLower(strings.TrimSpace(cfg.UDPMode))
	if udpMode == "" {
		udpMode = "masque-bind"
	}
	if udpMode != "masque-bind" {
		return nil, fmt.Errorf("unsupported https-proxy udp_mode %q (only 'masque-bind' is supported)", cfg.UDPMode)
	}

	timeout := time.Duration(cfg.DialTimeout) * time.Second
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	blockPrivate := true
	if cfg.BlockPrivate != nil {
		blockPrivate = *cfg.BlockPrivate
	}

	var certs []tls.Certificate
	if cfg.CertPath != "" || cfg.KeyPath != "" {
		if cfg.CertPath == "" || cfg.KeyPath == "" {
			return nil, errors.New("https-proxy upstream requires both cert_path and key_path when configuring mTLS")
		}
		pair, err := tls.LoadX509KeyPair(cfg.CertPath, cfg.KeyPath)
		if err != nil {
			return nil, fmt.Errorf("load client cert/key (%s, %s): %w", cfg.CertPath, cfg.KeyPath, err)
		}
		certs = []tls.Certificate{pair}
	}

	var rootCAs *x509.CertPool
	if cfg.CAPath != "" {
		caPEM, err := os.ReadFile(cfg.CAPath)
		if err != nil {
			return nil, fmt.Errorf("read upstream ca_path %q: %w", cfg.CAPath, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("parse upstream CA PEM %q failed", cfg.CAPath)
		}
		rootCAs = pool
	}

	if cfg.InsecureSkipVerify {
		log.Printf("[Upstream %s] Warning: insecure_skip_verify is enabled; upstream TLS certificate will not be verified", cfg.Tag)
	}
	return newHTTPSProxyDialerWithTLS(cfg.Tag, cfg.Address, serverName, udpPolicy, udpMode, timeout, blockPrivate, certs, rootCAs, cfg.InsecureSkipVerify), nil
}

func newHTTPSProxyDialerWithTLS(
	tag, address, serverName, udpPolicy, udpMode string,
	timeout time.Duration,
	blockPrivate bool,
	clientCerts []tls.Certificate,
	rootCAs *x509.CertPool,
	insecureSkipVerify bool,
) *httpsProxyDialer {
	tcpTLS := &tls.Config{
		Certificates:       clientCerts,
		RootCAs:            rootCAs,
		ServerName:         serverName,
		InsecureSkipVerify: insecureSkipVerify,
		NextProtos:         []string{"http/1.1"},
		MinVersion:         tls.VersionTLS12,
		ClientSessionCache: tls.NewLRUClientSessionCache(64),
	}
	h3TLS := &tls.Config{
		Certificates:       clientCerts,
		RootCAs:            rootCAs,
		ServerName:         serverName,
		InsecureSkipVerify: insecureSkipVerify,
		NextProtos:         []string{http3.NextProtoH3},
		MinVersion:         tls.VersionTLS13,
	}
	baseCtx, baseCancel := context.WithCancel(context.Background())
	return &httpsProxyDialer{
		tag:          tag,
		address:      address,
		serverName:   serverName,
		udpPolicy:    udpPolicy,
		udpMode:      udpMode,
		dialTimeout:  timeout,
		blockPrivate: blockPrivate,
		tcpTLSConf:   tcpTLS,
		h3TLSConf:    h3TLS,
		baseCtx:      baseCtx,
		baseCancel:   baseCancel,
		tcpDialer: &net.Dialer{
			Timeout:   timeout,
			KeepAlive: 30 * time.Second,
			DualStack: true,
		},
	}
}

func (d *httpsProxyDialer) Tag() string        { return d.tag }
func (d *httpsProxyDialer) Type() string       { return "https-proxy" }
func (d *httpsProxyDialer) UDPPolicy() string  { return d.udpPolicy }
func (d *httpsProxyDialer) RemoteDNS() bool    { return true }
func (d *httpsProxyDialer) BlockPrivate() bool { return d.blockPrivate }

func (d *httpsProxyDialer) Close() error {
	d.baseCancel()
	d.h3Mu.Lock()
	d.closed = true
	qconn := d.h3QConn
	d.h3QConn = nil
	d.h3Client = nil
	d.h3Mu.Unlock()
	if qconn != nil {
		_ = qconn.CloseWithError(0, "upstream dialer closed")
	}
	return nil
}

func (d *httpsProxyDialer) ResolveUDPAddr(ctx context.Context, host string, port int) (*net.UDPAddr, error) {
	if port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid UDP port %d", port)
	}
	if ip := net.ParseIP(host); ip != nil {
		return &net.UDPAddr{IP: ip, Port: port}, nil
	}
	return resolveUDPAddrCached(ctx, net.DefaultResolver, nil, host, port, true)
}

func (d *httpsProxyDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return d.DialContextWithHops(ctx, network, addr, 0)
}

// DialContextWithHops establishes an mTLS HTTP/1.1 CONNECT tunnel through the upstream https-proxy.
func (d *httpsProxyDialer) DialContextWithHops(ctx context.Context, network, addr string, hops int) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, d.dialTimeout)
	defer cancel()

	rawConn, err := d.tcpDialer.DialContext(dialCtx, "tcp", d.address)
	if err != nil {
		return nil, fmt.Errorf("https-proxy dial %s: %w", d.address, err)
	}
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	tlsConn := tls.Client(rawConn, d.tcpTLSConf.Clone())
	if err := tlsConn.HandshakeContext(dialCtx); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("https-proxy TLS handshake %s: %w", d.address, err)
	}

	stopCancel := context.AfterFunc(dialCtx, func() {
		_ = tlsConn.SetDeadline(time.Now())
	})
	if deadline, ok := dialCtx.Deadline(); ok {
		_ = tlsConn.SetDeadline(deadline)
	}

	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: addr},
		Host:   addr,
		Header: http.Header{
			proxyHopsHeader: []string{strconv.Itoa(hops + 1)},
		},
	}
	if err := req.Write(tlsConn); err != nil {
		stopCancel()
		_ = tlsConn.Close()
		return nil, fmt.Errorf("https-proxy write CONNECT %s: %w", addr, err)
	}

	br := bufio.NewReader(tlsConn)
	resp, err := http.ReadResponse(br, req)
	stopCancel()
	if err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("https-proxy read CONNECT response for %s: %w", addr, err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("https-proxy CONNECT %s rejected: HTTP %s", addr, resp.Status)
	}

	_ = tlsConn.SetDeadline(time.Time{})
	return &bufferedTLSConn{
		tlsConn: tlsConn,
		br:      br,
	}, nil
}

// bufferedTLSConn preserves any buffered bytes read ahead by bufio.Reader after HTTP CONNECT
// while forwarding CloseWrite to the underlying *tls.Conn.
type bufferedTLSConn struct {
	tlsConn *tls.Conn
	br      *bufio.Reader
}

func (c *bufferedTLSConn) Read(p []byte) (int, error) {
	if c.br.Buffered() > 0 {
		return c.br.Read(p)
	}
	return c.tlsConn.Read(p)
}

func (c *bufferedTLSConn) Write(p []byte) (int, error)        { return c.tlsConn.Write(p) }
func (c *bufferedTLSConn) Close() error                       { return c.tlsConn.Close() }
func (c *bufferedTLSConn) CloseWrite() error                  { return c.tlsConn.CloseWrite() }
func (c *bufferedTLSConn) LocalAddr() net.Addr                { return c.tlsConn.LocalAddr() }
func (c *bufferedTLSConn) RemoteAddr() net.Addr               { return c.tlsConn.RemoteAddr() }
func (c *bufferedTLSConn) SetDeadline(t time.Time) error      { return c.tlsConn.SetDeadline(t) }
func (c *bufferedTLSConn) SetReadDeadline(t time.Time) error  { return c.tlsConn.SetReadDeadline(t) }
func (c *bufferedTLSConn) SetWriteDeadline(t time.Time) error { return c.tlsConn.SetWriteDeadline(t) }

func (d *httpsProxyDialer) getH3ClientConn(ctx context.Context) (*http3.ClientConn, *quic.Conn, error) {
	d.h3Mu.Lock()
	if d.closed {
		d.h3Mu.Unlock()
		return nil, nil, errors.New("https-proxy dialer closed")
	}
	if d.h3QConn != nil && d.h3Client != nil && d.h3QConn.Context().Err() == nil {
		cc, qc := d.h3Client, d.h3QConn
		d.h3Mu.Unlock()
		return cc, qc, nil
	}
	// If another goroutine is already dialing, wait for it outside the lock.
	if attempt := d.h3Dialing; attempt != nil {
		d.h3Mu.Unlock()
		select {
		case <-attempt.done:
			return attempt.cc, attempt.qconn, attempt.err
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}
	}

	var stale *quic.Conn
	if d.h3QConn != nil {
		stale = d.h3QConn
		d.h3QConn = nil
		d.h3Client = nil
	}
	attempt := &h3DialAttempt{done: make(chan struct{})}
	d.h3Dialing = attempt
	d.h3Mu.Unlock()

	if stale != nil {
		_ = stale.CloseWithError(0, "reconnecting")
	}

	// Dial outside the lock using dialer-scoped detached timeout context so one cancelled caller
	// does not abort other waiters, while Close() cancels baseCtx immediately.
	go func() {
		dialCtx, cancel := context.WithTimeout(d.baseCtx, d.dialTimeout)
		defer cancel()

		quicConf := &quic.Config{
			EnableDatagrams:                true,
			InitialPacketSize:              masqueQUICInitPktSize,
			DisablePathMTUDiscovery:        true,
			MaxIdleTimeout:                 60 * time.Second,
			KeepAlivePeriod:                20 * time.Second,
			InitialStreamReceiveWindow:     4 << 20,
			MaxStreamReceiveWindow:         16 << 20,
			InitialConnectionReceiveWindow: 8 << 20,
			MaxConnectionReceiveWindow:     32 << 20,
		}

		qconn, err := quic.DialAddr(dialCtx, d.address, d.h3TLSConf.Clone(), quicConf)
		var cc *http3.ClientConn
		if err != nil {
			err = fmt.Errorf("https-proxy QUIC dial %s: %w", d.address, err)
		} else {
			bbr.UseBBR(qconn, bbr.ProfileHighLoss)
			tr := &http3.Transport{EnableDatagrams: true}
			cc = tr.NewClientConn(qconn)
			select {
			case <-cc.ReceivedSettings():
			case <-dialCtx.Done():
				_ = qconn.CloseWithError(0, "settings timeout")
				qconn = nil
				cc = nil
				err = fmt.Errorf("https-proxy HTTP/3 settings timeout: %w", dialCtx.Err())
			}
		}

		d.h3Mu.Lock()
		if d.h3Dialing == attempt {
			d.h3Dialing = nil
		}
		if err == nil {
			if d.closed {
				_ = qconn.CloseWithError(0, "upstream dialer closed")
				qconn = nil
				cc = nil
				err = errors.New("https-proxy dialer closed")
			} else {
				d.h3QConn = qconn
				d.h3Client = cc
			}
		}
		d.h3Mu.Unlock()

		attempt.qconn = qconn
		attempt.cc = cc
		attempt.err = err
		close(attempt.done)
	}()

	select {
	case <-attempt.done:
		return attempt.cc, attempt.qconn, attempt.err
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
}

func (d *httpsProxyDialer) invalidateH3Conn(qconn *quic.Conn) {
	d.h3Mu.Lock()
	defer d.h3Mu.Unlock()
	if d.h3QConn == qconn && qconn != nil {
		_ = qconn.CloseWithError(0, "stale connection")
		d.h3QConn = nil
		d.h3Client = nil
	}
}

func (d *httpsProxyDialer) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	return d.ListenPacketWithHops(ctx, 0)
}

// ListenPacketWithHops opens an upstream HTTP/3 MASQUE connect-udp-bind stream on the cascaded https-proxy.
func (d *httpsProxyDialer) ListenPacketWithHops(ctx context.Context, hops int) (net.PacketConn, error) {
	if d.udpPolicy == UDPPolicyReject {
		return nil, fmt.Errorf("https-proxy upstream %q has udp_policy=reject", d.tag)
	}

	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		cc, qconn, err := d.getH3ClientConn(ctx)
		if err != nil {
			return nil, err
		}
		pc, err := d.openBindStream(ctx, cc, qconn, hops)
		if err == nil {
			return pc, nil
		}
		lastErr = err
		// If the pooled QUIC connection died between requests, drop it and retry once.
		if qconn.Context().Err() != nil {
			d.invalidateH3Conn(qconn)
			continue
		}
		break
	}
	return nil, lastErr
}

func (d *httpsProxyDialer) openBindStream(ctx context.Context, cc *http3.ClientConn, qconn *quic.Conn, hops int) (*masqueUpstreamPacketConn, error) {
	openCtx, cancel := context.WithTimeout(ctx, d.dialTimeout)
	defer cancel()

	rstr, err := cc.OpenRequestStream(openCtx)
	if err != nil {
		return nil, fmt.Errorf("https-proxy open MASQUE stream: %w", err)
	}

	req := &http.Request{
		Method: http.MethodConnect,
		Proto:  masqueProtoConnectUDPBind,
		Host:   d.serverName,
		URL: &url.URL{
			Scheme: "https",
			Host:   d.serverName,
			Path:   "/.well-known/masque/udp/*/*/",
		},
		Header: http.Header{
			http3.CapsuleProtocolHeader: []string{"?1"},
			proxyHopsHeader:             []string{strconv.Itoa(hops + 1)},
		},
	}

	stopCancel := context.AfterFunc(openCtx, func() {
		rstr.CancelRead(0)
		rstr.CancelWrite(0)
	})
	if err := rstr.SendRequestHeader(req); err != nil {
		stopCancel()
		rstr.CancelRead(0)
		rstr.CancelWrite(0)
		return nil, fmt.Errorf("https-proxy send MASQUE bind header: %w", err)
	}

	resp, err := rstr.ReadResponse()
	stopCancel()
	if err != nil {
		rstr.CancelRead(0)
		rstr.CancelWrite(0)
		return nil, fmt.Errorf("https-proxy read MASQUE bind response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		rstr.CancelRead(0)
		rstr.CancelWrite(0)
		return nil, fmt.Errorf("https-proxy MASQUE bind rejected: HTTP %s", resp.Status)
	}

	return newMASQUEUpstreamPacketConn(rstr, cc, qconn.LocalAddr()), nil
}

// Probe tests mTLS TCP reachability and HTTP/3 MASQUE connect-udp-bind availability.
func (d *httpsProxyDialer) Probe(ctx context.Context) ProbeResult {
	res := ProbeResult{
		Tag:       d.tag,
		Type:      "https-proxy",
		UDPPolicy: d.udpPolicy,
		CheckedAt: time.Now().Format("15:04:05"),
	}

	// 1. TCP + mTLS handshake + proxy auth probe
	// Sending CONNECT with a high hop count validates full mTLS certificate acceptance and
	// account status inside Proxy.ServeHTTP (returning 508 Loop Detected) without dialing any
	// external host or touching default_site/connection stats.
	tcpStart := time.Now()
	rawConn, err := d.tcpDialer.DialContext(ctx, "tcp", d.address)
	if err != nil {
		res.TCPLatencyMs = time.Since(tcpStart).Milliseconds()
		res.TCPError = err.Error()
	} else {
		tlsConn := tls.Client(rawConn, d.tcpTLSConf.Clone())
		err = tlsConn.HandshakeContext(ctx)
		if err != nil {
			res.TCPLatencyMs = time.Since(tcpStart).Milliseconds()
			res.TCPError = err.Error()
		} else {
			stopCancel := context.AfterFunc(ctx, func() {
				_ = tlsConn.SetDeadline(time.Now())
			})
			if dl, ok := ctx.Deadline(); ok {
				_ = tlsConn.SetDeadline(dl)
			}
			probeReq := &http.Request{
				Method: http.MethodConnect,
				URL:    &url.URL{Opaque: "probe.invalid:443"},
				Host:   "probe.invalid:443",
				Header: http.Header{
					proxyHopsHeader: []string{"999999"},
				},
			}
			wErr := probeReq.Write(tlsConn)
			var resp *http.Response
			if wErr == nil {
				resp, wErr = http.ReadResponse(bufio.NewReader(tlsConn), probeReq)
			}
			stopCancel()
			res.TCPLatencyMs = time.Since(tcpStart).Milliseconds()
			if wErr != nil {
				res.TCPError = fmt.Sprintf("proxy auth check failed: %v", wErr)
			} else {
				_ = resp.Body.Close()
				cs := tlsConn.ConnectionState()
				switch resp.StatusCode {
				case http.StatusLoopDetected, http.StatusOK:
					res.TCPOK = true
					res.Detail = fmt.Sprintf("mTLS verified (%s)", tls.VersionName(cs.Version))
				case http.StatusMethodNotAllowed:
					res.TCPError = "client certificate rejected by upstream (HTTP 405)"
				case http.StatusForbidden:
					res.TCPError = "client account disabled on upstream (HTTP 403)"
				default:
					res.TCPError = fmt.Sprintf("unexpected upstream CONNECT probe response: HTTP %s", resp.Status)
				}
			}
		}
		_ = tlsConn.Close()
	}

	// 2. HTTP/3 MASQUE connect-udp-bind probe (also validates mTLS client cert on upstream!)
	if d.udpPolicy == UDPPolicyReject {
		res.UDPOK = false
		res.UDPError = "disabled by udp_policy=reject"
		return res
	}

	udpStart := time.Now()
	pc, err := d.ListenPacketWithHops(ctx, 0)
	res.UDPLatencyMs = time.Since(udpStart).Milliseconds()
	if err != nil {
		res.UDPError = err.Error()
		return res
	}
	res.UDPOK = true
	if res.Detail != "" {
		res.Detail += " · HTTP/3 MASQUE Bind ready"
	} else {
		res.Detail = "HTTP/3 MASQUE Bind ready"
	}
	_ = pc.Close()
	return res
}

type masqueRecvItem struct {
	addr    *net.UDPAddr
	payload []byte
}

// masqueUpstreamPacketConn wraps an upstream HTTP/3 MASQUE connect-udp-bind RequestStream as a DomainPacketConn.
type masqueUpstreamPacketConn struct {
	rstr           *http3.RequestStream
	cc             *http3.ClientConn
	localAddr      net.Addr
	writeMu        sync.Mutex
	ctx            context.Context
	cancel         context.CancelFunc
	recvCh         chan masqueRecvItem
	closedCh       chan struct{}
	closeOnce      sync.Once
	wg             sync.WaitGroup
	readDeadMu     sync.Mutex
	readDead       time.Time
	readDeadNotify chan struct{}
	writeDeadMu    sync.Mutex
	writeDead      time.Time
}

func newMASQUEUpstreamPacketConn(rstr *http3.RequestStream, cc *http3.ClientConn, localAddr net.Addr) *masqueUpstreamPacketConn {
	ctx, cancel := context.WithCancel(context.Background())
	c := &masqueUpstreamPacketConn{
		rstr:           rstr,
		cc:             cc,
		localAddr:      localAddr,
		ctx:            ctx,
		cancel:         cancel,
		recvCh:         make(chan masqueRecvItem, 64),
		closedCh:       make(chan struct{}),
		readDeadNotify: make(chan struct{}),
	}

	deliver := func(frame []byte) {
		_, ip, port, payload, known, err := decodeBindDatagram(frame)
		if err != nil || !known || ip == nil {
			return
		}
		cp := make([]byte, len(payload))
		copy(cp, payload)
		item := masqueRecvItem{
			addr:    &net.UDPAddr{IP: ip, Port: port},
			payload: cp,
		}
		select {
		case c.recvCh <- item:
		case <-c.ctx.Done():
		default:
			// Drop when consumer lags to avoid blocking the QUIC receive loop.
		}
	}

	// Reader 1: HTTP/3 Datagrams
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		for {
			frame, err := rstr.ReceiveDatagram(ctx)
			if err != nil {
				return
			}
			deliver(frame)
		}
	}()

	// Reader 2: RFC 9297 DATAGRAM Capsules (oversized fallback + stream close detection)
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		defer func() { _ = c.Close() }()
		parser := http3.NewCapsuleParser(rstr)
		for {
			ct, cr, err := parser.Next()
			if err != nil {
				return
			}
			if ct != masqueCapsuleDatagram {
				if cr.Remaining() > maxUnknownCapsuleDiscard {
					return
				}
				if _, err := io.CopyN(io.Discard, cr, maxUnknownCapsuleDiscard); err != nil && !errors.Is(err, io.EOF) {
					return
				}
				if cr.Remaining() > 0 {
					return
				}
				continue
			}
			rem := cr.Remaining()
			if rem <= 0 || rem > maxMASQUECapsuleBytes {
				return
			}
			bufPtr := masqueCapsuleBufPool.Get().(*[]byte)
			buf := (*bufPtr)[:rem]
			_, readErr := io.ReadFull(cr, buf)
			if readErr != nil {
				masqueCapsuleBufPool.Put(bufPtr)
				return
			}
			deliver(buf)
			masqueCapsuleBufPool.Put(bufPtr)
		}
	}()

	return c
}

func (c *masqueUpstreamPacketConn) sendFrame(frame []byte) error {
	c.writeDeadMu.Lock()
	dl := c.writeDead
	c.writeDeadMu.Unlock()
	if !dl.IsZero() && !time.Now().Before(dl) {
		return os.ErrDeadlineExceeded
	}

	writeCapsuleWithDeadline := func() error {
		return writeCapsuleFrameWithDeadline(c.rstr, &c.writeMu, masqueCapsuleDatagram, frame, dl)
	}

	peerDatagrams := false
	if c.cc != nil {
		select {
		case <-c.cc.ReceivedSettings():
			if s := c.cc.Settings(); s != nil {
				peerDatagrams = s.EnableDatagrams
			}
		default:
		}
	}
	if !peerDatagrams {
		return writeCapsuleWithDeadline()
	}
	err := c.rstr.SendDatagram(frame)
	if err == nil {
		return nil
	}
	var tooLarge *quic.DatagramTooLargeError
	if errors.As(err, &tooLarge) || strings.Contains(err.Error(), "datagram support disabled") {
		return writeCapsuleWithDeadline()
	}
	return err
}

func (c *masqueUpstreamPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case <-c.closedCh:
		return 0, net.ErrClosed
	default:
	}
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok {
		parsed, err := net.ResolveUDPAddr("udp", addr.String())
		if err != nil {
			return 0, err
		}
		udpAddr = parsed
	}
	bufPtr := masqueUDPEncodeBufPool.Get().(*[]byte)
	defer func() {
		*bufPtr = (*bufPtr)[:0]
		masqueUDPEncodeBufPool.Put(bufPtr)
	}()
	frame, err := encodeBindDatagram((*bufPtr)[:0], udpAddr, p)
	if err != nil {
		return 0, err
	}
	*bufPtr = frame
	if err := c.sendFrame(frame); err != nil {
		return 0, err
	}
	return len(p), nil
}

// WriteDomainTo encodes a Context ID 1 ATYP=0x03 domain frame so the upstream https-proxy resolves DNS remotely.
func (c *masqueUpstreamPacketConn) WriteDomainTo(p []byte, host string, port int) (int, error) {
	select {
	case <-c.closedCh:
		return 0, net.ErrClosed
	default:
	}
	if ip := net.ParseIP(host); ip != nil {
		return c.WriteTo(p, &net.UDPAddr{IP: ip, Port: port})
	}
	bufPtr := masqueUDPEncodeBufPool.Get().(*[]byte)
	defer func() {
		*bufPtr = (*bufPtr)[:0]
		masqueUDPEncodeBufPool.Put(bufPtr)
	}()
	frame, err := encodeBindDomainDatagram((*bufPtr)[:0], host, port, p)
	if err != nil {
		return 0, err
	}
	*bufPtr = frame
	if err := c.sendFrame(frame); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *masqueUpstreamPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		c.readDeadMu.Lock()
		dl := c.readDead
		notifyCh := c.readDeadNotify
		c.readDeadMu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !dl.IsZero() {
			wait := time.Until(dl)
			if wait <= 0 {
				return 0, nil, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(wait)
			timerCh = timer.C
		}

		select {
		case item := <-c.recvCh:
			if timer != nil {
				timer.Stop()
			}
			n := copy(p, item.payload)
			return n, item.addr, nil
		case <-c.closedCh:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-timerCh:
			return 0, nil, os.ErrDeadlineExceeded
		case <-notifyCh:
			if timer != nil {
				timer.Stop()
			}
			// Re-evaluate updated read deadline immediately.
		}
	}
}

func (c *masqueUpstreamPacketConn) Close() error {
	c.closeOnce.Do(func() {
		c.cancel()
		close(c.closedCh)
		c.rstr.CancelRead(0)
		c.rstr.CancelWrite(0)
		c.writeMu.Lock()
		_ = c.rstr.Close()
		c.writeMu.Unlock()
	})
	return nil
}

func (c *masqueUpstreamPacketConn) LocalAddr() net.Addr {
	if c.localAddr != nil {
		return c.localAddr
	}
	return &net.UDPAddr{}
}

func (c *masqueUpstreamPacketConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	_ = c.SetWriteDeadline(t)
	return nil
}

func (c *masqueUpstreamPacketConn) SetReadDeadline(t time.Time) error {
	c.readDeadMu.Lock()
	c.readDead = t
	oldCh := c.readDeadNotify
	c.readDeadNotify = make(chan struct{})
	c.readDeadMu.Unlock()
	if oldCh != nil {
		close(oldCh)
	}
	return nil
}

func (c *masqueUpstreamPacketConn) SetWriteDeadline(t time.Time) error {
	c.writeDeadMu.Lock()
	c.writeDead = t
	c.writeDeadMu.Unlock()
	c.writeMu.Lock()
	_ = c.rstr.SetWriteDeadline(t)
	c.writeMu.Unlock()
	return nil
}
