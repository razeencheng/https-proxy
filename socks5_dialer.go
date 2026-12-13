package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	socks5Version        byte = 0x05
	socks5AuthNone       byte = 0x00
	socks5AuthUserPass   byte = 0x02
	socks5AuthNoAccept   byte = 0xFF
	socks5UserPassVer    byte = 0x01
	socks5CmdConnect     byte = 0x01
	socks5CmdUDPAssoc    byte = 0x03
	socks5AtypIPv4       byte = 0x01
	socks5AtypDomain     byte = 0x03
	socks5AtypIPv6       byte = 0x04
	socks5ReplySucceeded byte = 0x00

	maxSOCKS5UDPPacketSize   = maxUDPPayloadSize + 300
	defaultSOCKS5PoolSize    = 8
	defaultSOCKS5PoolTTL     = 15 * time.Second
	socks5LazyWarmStandby    = 2
)

var socks5UDPBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, maxSOCKS5UDPPacketSize)
		return &buf
	},
}

type socks5IdleConn struct {
	conn      net.Conn
	createdAt time.Time
}

type socks5ProtocolError struct {
	code byte
	err  error
}

func (e *socks5ProtocolError) Error() string { return e.err.Error() }
func (e *socks5ProtocolError) Unwrap() error { return e.err }

type socks5Dialer struct {
	tag          string
	address      string
	username     string
	password     string
	udpPolicy    string
	dialTimeout  time.Duration
	blockPrivate bool
	pipeline     bool
	idlePoolSize int
	idlePoolTTL  time.Duration
	tcpDialer    *net.Dialer

	poolMu      sync.Mutex
	poolClosed  bool
	idlePool    []socks5IdleConn
	reapTimer   *time.Timer
	refillInFlt atomic.Int32
	poolCtx     context.Context
	poolCancel  context.CancelFunc
	refillWg    sync.WaitGroup
}

func newSOCKS5Dialer(cfg UpstreamConfig) (*socks5Dialer, error) {
	if _, _, err := net.SplitHostPort(cfg.Address); err != nil {
		return nil, fmt.Errorf("invalid socks5 address %q: %w", cfg.Address, err)
	}
	if len(cfg.Username) > 255 {
		return nil, errors.New("socks5 username exceeds 255 bytes")
	}
	if len(cfg.Password) > 255 {
		return nil, errors.New("socks5 password exceeds 255 bytes")
	}
	udpPolicy := strings.ToLower(strings.TrimSpace(cfg.UDPPolicy))
	if udpPolicy == "" {
		udpPolicy = UDPPolicyProxy
	}
	if udpPolicy != UDPPolicyProxy && udpPolicy != UDPPolicyReject {
		return nil, fmt.Errorf("invalid udp_policy %q (expected 'proxy' or 'reject')", cfg.UDPPolicy)
	}
	timeout := time.Duration(cfg.DialTimeout) * time.Second
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	blockPrivate := true
	if cfg.BlockPrivate != nil {
		blockPrivate = *cfg.BlockPrivate
	}
	pipeline := true
	if cfg.PipelineHandshake != nil {
		pipeline = *cfg.PipelineHandshake
	}
	poolSize := cfg.IdlePoolSize
	if poolSize == 0 {
		poolSize = defaultSOCKS5PoolSize
	} else if poolSize < 0 {
		poolSize = 0
	}
	poolTTL := time.Duration(cfg.IdlePoolTTL) * time.Second
	if poolTTL <= 0 {
		poolTTL = defaultSOCKS5PoolTTL
	}

	poolCtx, poolCancel := context.WithCancel(context.Background())

	return &socks5Dialer{
		tag:          cfg.Tag,
		address:      cfg.Address,
		username:     cfg.Username,
		password:     cfg.Password,
		udpPolicy:    udpPolicy,
		dialTimeout:  timeout,
		blockPrivate: blockPrivate,
		pipeline:     pipeline,
		idlePoolSize: poolSize,
		idlePoolTTL:  poolTTL,
		tcpDialer: &net.Dialer{
			Timeout:   timeout,
			KeepAlive: 30 * time.Second,
			DualStack: true,
		},
		poolCtx:    poolCtx,
		poolCancel: poolCancel,
	}, nil
}

func (d *socks5Dialer) Tag() string        { return d.tag }
func (d *socks5Dialer) Type() string       { return "socks5" }
func (d *socks5Dialer) UDPPolicy() string  { return d.udpPolicy }
func (d *socks5Dialer) RemoteDNS() bool    { return true }
func (d *socks5Dialer) BlockPrivate() bool { return d.blockPrivate }

func (d *socks5Dialer) Close() error {
	if d.poolCancel != nil {
		d.poolCancel()
	}
	d.poolMu.Lock()
	d.poolClosed = true
	if d.reapTimer != nil {
		d.reapTimer.Stop()
		d.reapTimer = nil
	}
	conns := d.idlePool
	d.idlePool = nil
	d.poolMu.Unlock()

	for _, ic := range conns {
		_ = ic.conn.Close()
	}
	d.refillWg.Wait()
	return nil
}

func (d *socks5Dialer) popIdleConn() net.Conn {
	if d.idlePoolSize <= 0 {
		return nil
	}
	now := time.Now()
	var expired []net.Conn
	var picked net.Conn

	d.poolMu.Lock()
	for len(d.idlePool) > 0 {
		// LIFO: pop most recently authenticated connection first.
		idx := len(d.idlePool) - 1
		ic := d.idlePool[idx]
		d.idlePool = d.idlePool[:idx]
		if now.Sub(ic.createdAt) >= d.idlePoolTTL {
			expired = append(expired, ic.conn)
			continue
		}
		picked = ic.conn
		break
	}
	if len(d.idlePool) == 0 && d.reapTimer != nil {
		d.reapTimer.Stop()
		d.reapTimer = nil
	}
	d.poolMu.Unlock()

	for _, c := range expired {
		_ = c.Close()
	}
	return picked
}

func (d *socks5Dialer) putIdleConn(conn net.Conn) {
	if d.idlePoolSize <= 0 {
		_ = conn.Close()
		return
	}
	now := time.Now()
	var evicted []net.Conn

	d.poolMu.Lock()
	if d.poolClosed {
		d.poolMu.Unlock()
		_ = conn.Close()
		return
	}
	// Evict any expired entries first.
	keep := d.idlePool[:0]
	for _, ic := range d.idlePool {
		if now.Sub(ic.createdAt) >= d.idlePoolTTL {
			evicted = append(evicted, ic.conn)
		} else {
			keep = append(keep, ic)
		}
	}
	d.idlePool = keep
	if len(d.idlePool) >= d.idlePoolSize {
		// Drop oldest idle connection to make room for fresher one.
		evicted = append(evicted, d.idlePool[0].conn)
		d.idlePool = d.idlePool[1:]
	}
	d.idlePool = append(d.idlePool, socks5IdleConn{conn: conn, createdAt: now})
	if d.reapTimer == nil {
		d.reapTimer = time.AfterFunc(d.idlePoolTTL, d.reapExpired)
	}
	d.poolMu.Unlock()

	for _, c := range evicted {
		_ = c.Close()
	}
}

func (d *socks5Dialer) reapExpired() {
	now := time.Now()
	var expired []net.Conn

	d.poolMu.Lock()
	if d.poolClosed {
		d.reapTimer = nil
		d.poolMu.Unlock()
		return
	}
	keep := d.idlePool[:0]
	var nextDelay time.Duration
	for _, ic := range d.idlePool {
		age := now.Sub(ic.createdAt)
		if age >= d.idlePoolTTL {
			expired = append(expired, ic.conn)
		} else {
			keep = append(keep, ic)
			rem := d.idlePoolTTL - age
			if nextDelay == 0 || rem < nextDelay {
				nextDelay = rem
			}
		}
	}
	d.idlePool = keep
	if len(d.idlePool) > 0 {
		if nextDelay < 250*time.Millisecond {
			nextDelay = 250 * time.Millisecond
		}
		d.reapTimer = time.AfterFunc(nextDelay, d.reapExpired)
	} else {
		d.reapTimer = nil
	}
	d.poolMu.Unlock()

	for _, c := range expired {
		_ = c.Close()
	}
}

// maybeRefill lazily warms up to socks5LazyWarmStandby pre-authenticated idle connections
// only in response to active DialContext traffic, staying completely idle when unused.
func (d *socks5Dialer) maybeRefill() {
	if d.idlePoolSize <= 0 {
		return
	}
	targetWarm := socks5LazyWarmStandby
	if targetWarm > d.idlePoolSize {
		targetWarm = d.idlePoolSize
	}

	d.poolMu.Lock()
	closed := d.poolClosed
	curIdle := len(d.idlePool)
	d.poolMu.Unlock()
	if closed {
		return
	}

	inFlight := int(d.refillInFlt.Load())
	if curIdle+inFlight >= targetWarm {
		return
	}
	if int(d.refillInFlt.Add(1))+curIdle > targetWarm {
		d.refillInFlt.Add(-1)
		return
	}

	d.refillWg.Add(1)
	go func() {
		defer d.refillWg.Done()
		defer d.refillInFlt.Add(-1)

		conn, err := d.dialAndAuth(d.poolCtx)
		if err != nil {
			return
		}
		d.putIdleConn(conn)
	}()
}

func (d *socks5Dialer) ResolveUDPAddr(ctx context.Context, host string, port int) (*net.UDPAddr, error) {
	if port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid UDP port %d", port)
	}
	if ip := net.ParseIP(host); ip != nil {
		return &net.UDPAddr{IP: ip, Port: port}, nil
	}
	return resolveUDPAddrCached(ctx, net.DefaultResolver, nil, host, port, true)
}

func (d *socks5Dialer) hasCredentials() bool {
	return d.username != "" || d.password != ""
}

func (d *socks5Dialer) appendUserPassAuth(dst []byte) []byte {
	dst = append(dst, socks5UserPassVer, byte(len(d.username)))
	dst = append(dst, d.username...)
	dst = append(dst, byte(len(d.password)))
	dst = append(dst, d.password...)
	return dst
}

// dialAndAuth establishes a TCP connection and completes SOCKS5 greeting + authentication.
// When pipelining is enabled and credentials are set, greeting + RFC 1929 auth are written in 1 RTT.
func (d *socks5Dialer) dialAndAuth(ctx context.Context) (net.Conn, error) {
	if d.pipeline && d.hasCredentials() {
		conn, fallback, err := d.dialAndAuthPipelined(ctx)
		if err == nil {
			return conn, nil
		}
		if !fallback {
			return nil, err
		}
	}
	return d.dialAndAuthSequential(ctx)
}

func (d *socks5Dialer) dialAndAuthPipelined(ctx context.Context) (net.Conn, bool, error) {
	dialCtx, cancel := context.WithTimeout(ctx, d.dialTimeout)
	defer cancel()

	conn, err := d.tcpDialer.DialContext(dialCtx, "tcp", d.address)
	if err != nil {
		return nil, false, fmt.Errorf("socks5 dial %s: %w", d.address, err)
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	stopCancel := context.AfterFunc(dialCtx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	if deadline, ok := dialCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	// Offer only user/pass (0x02) + pipeline RFC 1929 auth in one TCP write (saves 1 RTT).
	buf := make([]byte, 0, 6+len(d.username)+len(d.password))
	buf = append(buf, socks5Version, 0x01, socks5AuthUserPass)
	buf = d.appendUserPassAuth(buf)
	if _, err := conn.Write(buf); err != nil {
		stopCancel()
		_ = conn.Close()
		return nil, false, fmt.Errorf("socks5 write pipelined auth: %w", err)
	}

	var reply [4]byte
	if _, err := io.ReadFull(conn, reply[:2]); err != nil {
		stopCancel()
		_ = conn.Close()
		return nil, false, fmt.Errorf("socks5 read method selection: %w", err)
	}
	if reply[0] != socks5Version {
		stopCancel()
		_ = conn.Close()
		return nil, false, fmt.Errorf("socks5 unexpected version 0x%02x", reply[0])
	}
	if reply[1] == socks5AuthNoAccept {
		// Server may only accept NO_AUTH; fall back once to sequential negotiation.
		stopCancel()
		_ = conn.Close()
		return nil, true, errors.New("socks5 server rejected pipelined user/pass auth")
	}
	if reply[1] != socks5AuthUserPass {
		stopCancel()
		_ = conn.Close()
		return nil, false, fmt.Errorf("socks5 unsupported auth method 0x%02x", reply[1])
	}

	if _, err := io.ReadFull(conn, reply[2:4]); err != nil {
		stopCancel()
		_ = conn.Close()
		return nil, false, fmt.Errorf("socks5 read auth reply: %w", err)
	}
	if reply[2] != socks5UserPassVer {
		stopCancel()
		_ = conn.Close()
		return nil, false, fmt.Errorf("socks5 unexpected auth reply version 0x%02x", reply[2])
	}
	if reply[3] != 0x00 {
		stopCancel()
		_ = conn.Close()
		return nil, false, fmt.Errorf("socks5 authentication failed (status=0x%02x)", reply[3])
	}

	if !stopCancel() {
		_ = conn.Close()
		return nil, false, dialCtx.Err()
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, false, nil
}

func (d *socks5Dialer) dialAndAuthSequential(ctx context.Context) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, d.dialTimeout)
	defer cancel()

	conn, err := d.tcpDialer.DialContext(dialCtx, "tcp", d.address)
	if err != nil {
		return nil, fmt.Errorf("socks5 dial %s: %w", d.address, err)
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	stopCancel := context.AfterFunc(dialCtx, func() {
		_ = conn.SetDeadline(time.Now())
	})

	if deadline, ok := dialCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	// Negotiate authentication method.
	offeredUserPass := d.hasCredentials()
	var methods []byte
	if offeredUserPass {
		methods = []byte{socks5AuthUserPass, socks5AuthNone}
	} else {
		methods = []byte{socks5AuthNone}
	}
	greeting := make([]byte, 2+len(methods))
	greeting[0] = socks5Version
	greeting[1] = byte(len(methods))
	copy(greeting[2:], methods)

	if _, err := conn.Write(greeting); err != nil {
		stopCancel()
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 write greeting: %w", err)
	}

	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		stopCancel()
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 read method selection: %w", err)
	}
	if resp[0] != socks5Version {
		stopCancel()
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 unexpected version 0x%02x", resp[0])
	}

	switch resp[1] {
	case socks5AuthNone:
		// OK
	case socks5AuthUserPass:
		if !offeredUserPass {
			stopCancel()
			_ = conn.Close()
			return nil, errors.New("socks5 server selected unoffered username/password auth")
		}
		authReq := d.appendUserPassAuth(make([]byte, 0, 3+len(d.username)+len(d.password)))
		if _, err := conn.Write(authReq); err != nil {
			stopCancel()
			_ = conn.Close()
			return nil, fmt.Errorf("socks5 write auth: %w", err)
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			stopCancel()
			_ = conn.Close()
			return nil, fmt.Errorf("socks5 read auth reply: %w", err)
		}
		if authResp[0] != socks5UserPassVer {
			stopCancel()
			_ = conn.Close()
			return nil, fmt.Errorf("socks5 unexpected auth reply version 0x%02x", authResp[0])
		}
		if authResp[1] != 0x00 {
			stopCancel()
			_ = conn.Close()
			return nil, fmt.Errorf("socks5 authentication failed (status=0x%02x)", authResp[1])
		}
	case socks5AuthNoAccept:
		stopCancel()
		_ = conn.Close()
		return nil, errors.New("socks5 server rejected all offered authentication methods")
	default:
		stopCancel()
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 unsupported auth method 0x%02x", resp[1])
	}

	if !stopCancel() {
		_ = conn.Close()
		return nil, dialCtx.Err()
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func (d *socks5Dialer) sendConnectOnAuthedConn(ctx context.Context, conn net.Conn, req []byte, addr string) (net.Conn, error) {
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	if _, err := conn.Write(req); err != nil {
		stopCancel()
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 write CONNECT request: %w", err)
	}

	if _, _, err := readSOCKS5Reply(conn); err != nil {
		stopCancel()
		_ = conn.Close()
		var protoErr *socks5ProtocolError
		if errors.As(err, &protoErr) {
			return nil, fmt.Errorf("socks5 CONNECT %s: %w", addr, protoErr)
		}
		return nil, fmt.Errorf("socks5 CONNECT %s: %w", addr, err)
	}

	if !stopCancel() {
		_ = conn.Close()
		return nil, ctx.Err()
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// dialFreshConnect performs a full pipelined (greeting + auth + CONNECT in 1 TCP write)
// dial on a fresh TCP socket, falling back to sequential negotiation if the server rejects 0x02.
func (d *socks5Dialer) dialFreshConnect(ctx context.Context, req []byte, addr string) (net.Conn, error) {
	if !d.pipeline {
		conn, err := d.dialAndAuthSequential(ctx)
		if err != nil {
			return nil, err
		}
		return d.sendConnectOnAuthedConn(ctx, conn, req, addr)
	}

	conn, err := d.tcpDialer.DialContext(ctx, "tcp", d.address)
	if err != nil {
		return nil, fmt.Errorf("socks5 dial %s: %w", d.address, err)
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	useAuth := d.hasCredentials()
	buf := make([]byte, 0, 6+len(d.username)+len(d.password)+len(req))
	if useAuth {
		buf = append(buf, socks5Version, 0x01, socks5AuthUserPass)
		buf = d.appendUserPassAuth(buf)
	} else {
		buf = append(buf, socks5Version, 0x01, socks5AuthNone)
	}
	buf = append(buf, req...)

	if _, err := conn.Write(buf); err != nil {
		stopCancel()
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 write pipelined CONNECT: %w", err)
	}

	var sel [2]byte
	if _, err := io.ReadFull(conn, sel[:]); err != nil {
		stopCancel()
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 read method selection: %w", err)
	}
	if sel[0] != socks5Version {
		stopCancel()
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 unexpected version 0x%02x", sel[0])
	}
	if useAuth && sel[1] == socks5AuthNoAccept {
		// Server may accept NO_AUTH despite client having credentials; fall back once.
		stopCancel()
		_ = conn.Close()
		seqConn, seqErr := d.dialAndAuthSequential(ctx)
		if seqErr != nil {
			return nil, seqErr
		}
		return d.sendConnectOnAuthedConn(ctx, seqConn, req, addr)
	}
	expectedMethod := socks5AuthNone
	if useAuth {
		expectedMethod = socks5AuthUserPass
	}
	if sel[1] != expectedMethod {
		stopCancel()
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 unsupported auth method 0x%02x", sel[1])
	}

	if useAuth {
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			stopCancel()
			_ = conn.Close()
			return nil, fmt.Errorf("socks5 read auth reply: %w", err)
		}
		if authResp[0] != socks5UserPassVer {
			stopCancel()
			_ = conn.Close()
			return nil, fmt.Errorf("socks5 unexpected auth reply version 0x%02x", authResp[0])
		}
		if authResp[1] != 0x00 {
			stopCancel()
			_ = conn.Close()
			return nil, fmt.Errorf("socks5 authentication failed (status=0x%02x)", authResp[1])
		}
	}

	if _, _, err := readSOCKS5Reply(conn); err != nil {
		stopCancel()
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 CONNECT %s: %w", addr, err)
	}

	if !stopCancel() {
		_ = conn.Close()
		return nil, ctx.Err()
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// DialContext establishes a TCP tunnel through the SOCKS5 upstream using remote DNS (ATYP=0x03 for domains).
// It pops a pre-authenticated warm idle connection when available (1 RTT CONNECT), lazily refills standby
// warm connections during active traffic, and uses full handshake pipelining on cold dials.
func (d *socks5Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid target address %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid target port %q", portStr)
	}

	req, err := buildSOCKS5Request(socks5CmdConnect, host, port)
	if err != nil {
		return nil, err
	}

	dialCtx, cancel := context.WithTimeout(ctx, d.dialTimeout)
	defer cancel()

	// Lazily keep standby pre-authenticated connections warm while traffic is active.
	defer d.maybeRefill()

	// Fast path: reuse a pre-authenticated warm idle connection (1 RTT CONNECT).
	if pooled := d.popIdleConn(); pooled != nil {
		conn, perr := d.sendConnectOnAuthedConn(dialCtx, pooled, req, addr)
		if perr == nil {
			return conn, nil
		}
		// If the upstream rejected the target explicitly (SOCKS5 reply code != 0) or caller cancelled,
		// return directly. Otherwise the idle socket likely went stale; transparently retry once fresh.
		var protoErr *socks5ProtocolError
		if errors.As(perr, &protoErr) || dialCtx.Err() != nil {
			return nil, perr
		}
	}

	return d.dialFreshConnect(dialCtx, req, addr)
}

// ListenPacket establishes a SOCKS5 UDP ASSOCIATE session and returns a DomainPacketConn.
func (d *socks5Dialer) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	if d.udpPolicy == UDPPolicyReject {
		return nil, fmt.Errorf("socks5 upstream %q has udp_policy=reject", d.tag)
	}

	dialCtx, cancel := context.WithTimeout(ctx, d.dialTimeout)
	defer cancel()

	ctrlConn, err := d.dialAndAuth(dialCtx)
	if err != nil {
		return nil, err
	}

	stopCancel := context.AfterFunc(dialCtx, func() {
		_ = ctrlConn.SetDeadline(time.Now())
	})
	if deadline, ok := dialCtx.Deadline(); ok {
		_ = ctrlConn.SetDeadline(deadline)
	}

	// RFC 1928 UDP ASSOCIATE with 0.0.0.0:0 tells the server we may send from any local port.
	assocReq := []byte{socks5Version, socks5CmdUDPAssoc, 0x00, socks5AtypIPv4, 0, 0, 0, 0, 0, 0}
	if _, err := ctrlConn.Write(assocReq); err != nil {
		stopCancel()
		_ = ctrlConn.Close()
		return nil, fmt.Errorf("socks5 write UDP ASSOCIATE: %w", err)
	}

	bndHost, bndPort, err := readSOCKS5Reply(ctrlConn)
	if !stopCancel() {
		_ = ctrlConn.Close()
		return nil, dialCtx.Err()
	}
	if err != nil {
		_ = ctrlConn.Close()
		return nil, fmt.Errorf("socks5 UDP ASSOCIATE: %w", err)
	}
	_ = ctrlConn.SetDeadline(time.Time{})

	if bndPort <= 0 || bndPort > 65535 {
		_ = ctrlConn.Close()
		return nil, fmt.Errorf("socks5 UDP ASSOCIATE returned invalid port %d", bndPort)
	}

	var ctrlRemoteIP net.IP
	if tcpRemote, ok := ctrlConn.RemoteAddr().(*net.TCPAddr); ok && tcpRemote.IP != nil {
		ctrlRemoteIP = tcpRemote.IP
	}

	// Many commercial SOCKS5 servers return 0.0.0.0 or :: as BND.ADDR; substitute the server's IP.
	var relayIP net.IP
	if parsed := net.ParseIP(bndHost); parsed != nil {
		if parsed.IsUnspecified() {
			relayIP = ctrlRemoteIP
		} else {
			relayIP = parsed
		}
	} else if bndHost != "" {
		resolved, rerr := resolveTargetIP(dialCtx, net.DefaultResolver, bndHost, true)
		if rerr != nil {
			_ = ctrlConn.Close()
			return nil, fmt.Errorf("resolve socks5 UDP relay host %q: %w", bndHost, rerr)
		}
		relayIP = resolved
	}
	if relayIP == nil {
		relayIP = ctrlRemoteIP
	}
	if relayIP == nil {
		_ = ctrlConn.Close()
		return nil, errors.New("socks5 UDP ASSOCIATE: could not determine relay IP")
	}

	// Guard against SSRF via malicious SOCKS5 BND.ADDR (e.g. 127.0.0.1 or 169.254.169.254):
	// allow private/loopback relay IP only if it matches the control peer's own IP (e.g. local/LAN SOCKS5).
	if !relayIP.Equal(ctrlRemoteIP) && isBlockedUDPTarget(relayIP, false) {
		_ = ctrlConn.Close()
		return nil, fmt.Errorf("socks5 UDP ASSOCIATE returned blocked relay IP %s", relayIP.String())
	}

	relayAddr := &net.UDPAddr{IP: relayIP, Port: bndPort}
	udpConn, err := net.DialUDP("udp", nil, relayAddr)
	if err != nil {
		_ = ctrlConn.Close()
		return nil, fmt.Errorf("dial socks5 UDP relay %s: %w", relayAddr.String(), err)
	}
	tuneOutboundUDPSocket(udpConn)

	pc := &socks5UDPPacketConn{
		ctrlConn:  ctrlConn,
		udpConn:   udpConn,
		relayAddr: relayAddr,
	}

	// RFC 1928 §7: UDP association terminates when the TCP control connection closes.
	go func() {
		_, _ = io.Copy(io.Discard, ctrlConn)
		_ = pc.Close()
	}()

	return pc, nil
}

// Probe checks TCP handshake/auth and SOCKS5 UDP ASSOCIATE capability.
func (d *socks5Dialer) Probe(ctx context.Context) ProbeResult {
	res := ProbeResult{
		Tag:       d.tag,
		Type:      "socks5",
		UDPPolicy: d.udpPolicy,
		CheckedAt: time.Now().Format("15:04:05"),
	}

	tcpStart := time.Now()
	conn, err := d.dialAndAuth(ctx)
	res.TCPLatencyMs = time.Since(tcpStart).Milliseconds()
	if err != nil {
		res.TCPError = err.Error()
		res.UDPError = "skipped (TCP handshake failed)"
		return res
	}
	res.TCPOK = true
	_ = conn.Close()

	if d.udpPolicy == UDPPolicyReject {
		res.UDPOK = false
		res.UDPError = "disabled by udp_policy=reject"
		res.Detail = "TCP OK; UDP blocked by policy to prevent IP leak"
		return res
	}

	udpStart := time.Now()
	pc, err := d.ListenPacket(ctx)
	res.UDPLatencyMs = time.Since(udpStart).Milliseconds()
	if err != nil {
		res.UDPError = err.Error()
		res.Detail = "TCP OK; UDP ASSOCIATE unavailable (matched UDP will fail-closed)"
		return res
	}
	res.UDPOK = true
	if spc, ok := pc.(*socks5UDPPacketConn); ok && spc.relayAddr != nil {
		res.Detail = "UDP relay " + spc.relayAddr.String()
	}
	_ = pc.Close()
	return res
}

type socks5UDPPacketConn struct {
	ctrlConn  net.Conn
	udpConn   *net.UDPConn
	relayAddr *net.UDPAddr
	closeOnce sync.Once
}

func (c *socks5UDPPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok {
		parsed, err := net.ResolveUDPAddr("udp", addr.String())
		if err != nil {
			return 0, fmt.Errorf("invalid UDP destination %v: %w", addr, err)
		}
		udpAddr = parsed
	}
	if udpAddr == nil || udpAddr.IP == nil || udpAddr.Port <= 0 || udpAddr.Port > 65535 {
		return 0, fmt.Errorf("invalid UDP destination %v", addr)
	}
	return c.writeEncoded(p, "", udpAddr.IP, udpAddr.Port)
}

// WriteDomainTo sends a UDP datagram with ATYP=0x03 (domain) so the SOCKS5 server resolves DNS remotely.
func (c *socks5UDPPacketConn) WriteDomainTo(p []byte, host string, port int) (int, error) {
	if port <= 0 || port > 65535 {
		return 0, fmt.Errorf("invalid UDP port %d", port)
	}
	if ip := net.ParseIP(host); ip != nil {
		return c.writeEncoded(p, "", ip, port)
	}
	return c.writeEncoded(p, host, nil, port)
}

func (c *socks5UDPPacketConn) writeEncoded(payload []byte, host string, ip net.IP, port int) (int, error) {
	bufPtr := socks5UDPBufPool.Get().(*[]byte)
	defer socks5UDPBufPool.Put(bufPtr)

	pkt := (*bufPtr)[:0]
	// RSV(2) + FRAG(1)
	pkt = append(pkt, 0x00, 0x00, 0x00)
	var err error
	pkt, err = appendSOCKS5Addr(pkt, host, ip, port)
	if err != nil {
		return 0, err
	}
	if len(pkt)+len(payload) > cap(pkt) {
		bigger := make([]byte, len(pkt)+len(payload))
		copy(bigger, pkt)
		copy(bigger[len(pkt):], payload)
		pkt = bigger
	} else {
		pkt = append(pkt, payload...)
	}

	if _, err := c.udpConn.Write(pkt); err != nil {
		return 0, err
	}
	return len(payload), nil
}

func (c *socks5UDPPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	bufPtr := socks5UDPBufPool.Get().(*[]byte)
	defer socks5UDPBufPool.Put(bufPtr)
	raw := *bufPtr

	for {
		n, err := c.udpConn.Read(raw)
		if err != nil {
			return 0, nil, err
		}
		if n < 10 {
			continue
		}
		// RFC 1928 §7: drop fragmented UDP packets (FRAG != 0).
		if raw[0] != 0x00 || raw[1] != 0x00 || raw[2] != 0x00 {
			continue
		}
		srcIP, srcPort, headerLen, perr := parseSOCKS5UDPHeader(raw[:n])
		if perr != nil || srcIP == nil {
			continue
		}
		copied := copy(p, raw[headerLen:n])
		return copied, &net.UDPAddr{IP: srcIP, Port: srcPort}, nil
	}
}

func (c *socks5UDPPacketConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		err1 := c.udpConn.Close()
		err2 := c.ctrlConn.Close()
		if err1 != nil {
			err = err1
		} else {
			err = err2
		}
	})
	return err
}

func (c *socks5UDPPacketConn) LocalAddr() net.Addr                { return c.udpConn.LocalAddr() }
func (c *socks5UDPPacketConn) SetDeadline(t time.Time) error      { return c.udpConn.SetDeadline(t) }
func (c *socks5UDPPacketConn) SetReadDeadline(t time.Time) error  { return c.udpConn.SetReadDeadline(t) }
func (c *socks5UDPPacketConn) SetWriteDeadline(t time.Time) error { return c.udpConn.SetWriteDeadline(t) }

func buildSOCKS5Request(cmd byte, host string, port int) ([]byte, error) {
	req := make([]byte, 0, 32)
	req = append(req, socks5Version, cmd, 0x00)
	if ip := net.ParseIP(host); ip != nil {
		return appendSOCKS5Addr(req, "", ip, port)
	}
	return appendSOCKS5Addr(req, host, nil, port)
}

func appendSOCKS5Addr(dst []byte, host string, ip net.IP, port int) ([]byte, error) {
	if ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			dst = append(dst, socks5AtypIPv4)
			dst = append(dst, ip4...)
		} else if ip16 := ip.To16(); ip16 != nil {
			dst = append(dst, socks5AtypIPv6)
			dst = append(dst, ip16...)
		} else {
			return nil, fmt.Errorf("invalid IP address %v", ip)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, fmt.Errorf("invalid SOCKS5 domain length %d", len(host))
		}
		dst = append(dst, socks5AtypDomain, byte(len(host)))
		dst = append(dst, host...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(port))
	dst = append(dst, portBuf[:]...)
	return dst, nil
}

func readSOCKS5Reply(r io.Reader) (string, int, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return "", 0, err
	}
	if hdr[0] != socks5Version {
		return "", 0, fmt.Errorf("unexpected SOCKS5 reply version 0x%02x", hdr[0])
	}

	var host string
	switch hdr[3] {
	case socks5AtypIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	case socks5AtypIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	case socks5AtypDomain:
		var lenBuf [1]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return "", 0, err
		}
		dom := make([]byte, int(lenBuf[0]))
		if _, err := io.ReadFull(r, dom); err != nil {
			return "", 0, err
		}
		host = string(dom)
	default:
		return "", 0, fmt.Errorf("unsupported SOCKS5 ATYP 0x%02x", hdr[3])
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return "", 0, err
	}
	port := int(binary.BigEndian.Uint16(portBuf[:]))

	if hdr[1] != socks5ReplySucceeded {
		return host, port, &socks5ProtocolError{code: hdr[1], err: socks5ReplyError(hdr[1])}
	}
	return host, port, nil
}

func parseSOCKS5UDPHeader(pkt []byte) (net.IP, int, int, error) {
	if len(pkt) < 4 {
		return nil, 0, 0, errors.New("truncated socks5 UDP packet")
	}
	atyp := pkt[3]
	switch atyp {
	case socks5AtypIPv4:
		if len(pkt) < 4+4+2 {
			return nil, 0, 0, errors.New("truncated IPv4 socks5 UDP header")
		}
		ip := make(net.IP, net.IPv4len)
		copy(ip, pkt[4:8])
		port := int(binary.BigEndian.Uint16(pkt[8:10]))
		return ip, port, 10, nil
	case socks5AtypIPv6:
		if len(pkt) < 4+16+2 {
			return nil, 0, 0, errors.New("truncated IPv6 socks5 UDP header")
		}
		ip := make(net.IP, net.IPv6len)
		copy(ip, pkt[4:20])
		port := int(binary.BigEndian.Uint16(pkt[20:22]))
		return ip, port, 22, nil
	case socks5AtypDomain:
		if len(pkt) < 5 {
			return nil, 0, 0, errors.New("truncated domain socks5 UDP header")
		}
		dlen := int(pkt[4])
		if len(pkt) < 5+dlen+2 {
			return nil, 0, 0, errors.New("truncated domain socks5 UDP header")
		}
		domain := string(pkt[5 : 5+dlen])
		port := int(binary.BigEndian.Uint16(pkt[5+dlen : 5+dlen+2]))
		ip := net.ParseIP(domain)
		if ip == nil {
			return nil, port, 5 + dlen + 2, fmt.Errorf("unsupported domain source %q in socks5 UDP reply", domain)
		}
		return ip, port, 5 + dlen + 2, nil
	default:
		return nil, 0, 0, fmt.Errorf("unsupported socks5 UDP ATYP 0x%02x", atyp)
	}
}

func socks5ReplyError(code byte) error {
	switch code {
	case 0x01:
		return errors.New("general SOCKS server failure (0x01)")
	case 0x02:
		return errors.New("connection not allowed by ruleset (0x02)")
	case 0x03:
		return errors.New("network unreachable (0x03)")
	case 0x04:
		return errors.New("host unreachable (0x04)")
	case 0x05:
		return errors.New("connection refused (0x05)")
	case 0x06:
		return errors.New("TTL expired (0x06)")
	case 0x07:
		return errors.New("command not supported (0x07)")
	case 0x08:
		return errors.New("address type not supported (0x08)")
	default:
		return fmt.Errorf("SOCKS5 reply error 0x%02x", code)
	}
}
