package main

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	outboundUDPSocketBufSz = 1 << 20 // 1MB socket buffer per outbound UDP session
	dnsNegativeCacheTTL    = 5 * time.Second
	dnsEvictSampleLimit    = 32
)

func tuneOutboundUDPSocket(pc net.PacketConn) {
	if uc, ok := pc.(*net.UDPConn); ok {
		_ = uc.SetReadBuffer(outboundUDPSocketBufSz)
		_ = uc.SetWriteBuffer(outboundUDPSocketBufSz)
	}
}

// OutboundDialer abstracts how the proxy establishes outbound TCP and UDP connections.
type OutboundDialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
	ListenPacket(ctx context.Context) (net.PacketConn, error)
	ResolveUDPAddr(ctx context.Context, host string, port int) (*net.UDPAddr, error)
	Close() error
}

// OutboundMeta exposes routing/policy metadata for named upstream dialers.
type OutboundMeta interface {
	Tag() string
	Type() string       // "direct", "socks5", "https-proxy"
	UDPPolicy() string  // "proxy" or "reject"
	RemoteDNS() bool    // true when target domain names should be passed directly to the upstream
	BlockPrivate() bool // true when private/loopback targets should be blocked on this outbound
}

// DomainPacketConn is an optional net.PacketConn extension implemented by upstream
// UDP relays (SOCKS5 UDP ASSOCIATE and HTTP/3 MASQUE) that can forward domain targets
// without local DNS resolution on the entry proxy.
type DomainPacketConn interface {
	net.PacketConn
	WriteDomainTo(payload []byte, host string, port int) (int, error)
}

// HopAwareDialer is an optional OutboundDialer extension for cascaded proxies
// that propagate hop counts to prevent forwarding loops.
type HopAwareDialer interface {
	DialContextWithHops(ctx context.Context, network, addr string, hops int) (net.Conn, error)
	ListenPacketWithHops(ctx context.Context, hops int) (net.PacketConn, error)
}

// ProbeResult captures live TCP + UDP connectivity probe metrics for an upstream outbound.
type ProbeResult struct {
	Tag          string `json:"tag"`
	Type         string `json:"type"`
	TCPOK        bool   `json:"tcp_ok"`
	TCPLatencyMs int64  `json:"tcp_latency_ms"`
	TCPError     string `json:"tcp_error,omitempty"`
	UDPOK        bool   `json:"udp_ok"`
	UDPLatencyMs int64  `json:"udp_latency_ms"`
	UDPError     string `json:"udp_error,omitempty"`
	UDPPolicy    string `json:"udp_policy"`
	Detail       string `json:"detail,omitempty"`
	CheckedAt    string `json:"checked_at"`
}

// ProbableOutbound is implemented by upstreams that support on-demand connectivity checks.
type ProbableOutbound interface {
	Probe(ctx context.Context) ProbeResult
}

// NewOutboundDialer creates the system OutboundDialer based on configuration.
func NewOutboundDialer(cfg *Config) (OutboundDialer, error) {
	return newSystemDialer(cfg), nil
}

type systemDialer struct {
	dialer   *net.Dialer
	resolver *net.Resolver
	dnsCache *dnsCache
}

func newSystemDialer(cfg *Config) *systemDialer {
	keepAlive := 30 * time.Second
	if cfg.Server.Performance.TCPKeepAlive > 0 {
		keepAlive = time.Duration(cfg.Server.Performance.TCPKeepAlive) * time.Second
	}
	resolver := newCustomResolver(cfg.Outbound.DNSServers)
	dialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: keepAlive,
		DualStack: true,
	}
	if len(cfg.Outbound.DNSServers) > 0 {
		dialer.Resolver = resolver
	}
	return &systemDialer{
		dialer:   dialer,
		resolver: resolver,
		dnsCache: newDNSCache(60*time.Second, 2048),
	}
}

func (d *systemDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return d.dialer.DialContext(ctx, network, addr)
}

func (d *systemDialer) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(ctx, "udp", "")
	if err != nil {
		return nil, err
	}
	tuneOutboundUDPSocket(pc)
	return pc, nil
}

func (d *systemDialer) ResolveUDPAddr(ctx context.Context, host string, port int) (*net.UDPAddr, error) {
	return resolveUDPAddrCached(ctx, d.resolver, d.dnsCache, host, port, true)
}

func (d *systemDialer) Close() error {
	return nil
}

func resolveUDPAddrCached(ctx context.Context, resolver *net.Resolver, cache *dnsCache, host string, port int, allowIPv6 bool) (*net.UDPAddr, error) {
	if port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid UDP port %d", port)
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return &net.UDPAddr{IP: ip4, Port: port}, nil
		}
		if !allowIPv6 {
			return nil, fmt.Errorf("IPv6 UDP target %s is not enabled", host)
		}
		return &net.UDPAddr{IP: ip, Port: port}, nil
	}

	if cache != nil {
		if ips, ok := cache.getForFamily(host, allowIPv6); ok && len(ips) > 0 {
			for _, ip := range ips {
				if allowIPv6 || ip.To4() != nil {
					return &net.UDPAddr{IP: ip, Port: port}, nil
				}
			}
		}
		if err, negHit := cache.getNegative(host, allowIPv6); negHit {
			return nil, err
		}
		ips, err := cache.resolveSingleflight(ctx, host, allowIPv6, func(resolveCtx context.Context) ([]net.IP, error) {
			return resolveTargetIPs(resolveCtx, resolver, host, allowIPv6)
		})
		if err != nil {
			return nil, err
		}
		return &net.UDPAddr{IP: ips[0], Port: port}, nil
	}

	ips, err := resolveTargetIPs(ctx, resolver, host, allowIPv6)
	if err != nil {
		return nil, err
	}
	return &net.UDPAddr{IP: ips[0], Port: port}, nil
}

func newCustomResolver(dnsServers []string) *net.Resolver {
	if len(dnsServers) == 0 {
		return net.DefaultResolver
	}
	servers := make([]string, 0, len(dnsServers))
	for _, s := range dnsServers {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(s); err != nil {
			s = net.JoinHostPort(s, "53")
		}
		servers = append(servers, s)
	}
	if len(servers) == 0 {
		return net.DefaultResolver
	}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			var dialer net.Dialer
			var lastErr error
			for i, srv := range servers {
				attemptCtx := ctx
				var cancel context.CancelFunc
				if len(servers) > 1 && i < len(servers)-1 {
					attemptCtx, cancel = context.WithTimeout(ctx, 2*time.Second)
				}
				conn, err := dialer.DialContext(attemptCtx, network, srv)
				if cancel != nil {
					cancel()
				}
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
}

type dnsCacheEntry struct {
	ips       []net.IP
	expiresAt time.Time
}

type dnsNegEntry struct {
	err       error
	expiresAt time.Time
}

type dnsResolveCall struct {
	done chan struct{}
	ips  []net.IP
	err  error
}

type dnsCache struct {
	mu         sync.RWMutex
	entries    map[string]dnsCacheEntry
	negEntries map[string]dnsNegEntry
	ttl        time.Duration
	negTTL     time.Duration
	maxSize    int

	sfMu     sync.Mutex
	inFlight map[string]*dnsResolveCall
}

func newDNSCache(ttl time.Duration, maxSize int) *dnsCache {
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	if maxSize <= 0 {
		maxSize = 2048
	}
	return &dnsCache{
		entries:    make(map[string]dnsCacheEntry),
		negEntries: make(map[string]dnsNegEntry),
		ttl:        ttl,
		negTTL:     dnsNegativeCacheTTL,
		maxSize:    maxSize,
		inFlight:   make(map[string]*dnsResolveCall),
	}
}

func dnsFlightKey(host string, allowIPv6 bool) string {
	key := strings.ToLower(host)
	if allowIPv6 {
		return "v6:" + key
	}
	return "v4:" + key
}

func (c *dnsCache) get(host string) ([]net.IP, bool) {
	return c.getForFamily(host, false)
}

func (c *dnsCache) getForFamily(host string, allowIPv6 bool) ([]net.IP, bool) {
	if c == nil {
		return nil, false
	}
	key := dnsFlightKey(host, allowIPv6)
	now := time.Now()

	c.mu.RLock()
	entry, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok || !now.Before(entry.expiresAt) || len(entry.ips) == 0 {
		return nil, false
	}
	out := make([]net.IP, len(entry.ips))
	copy(out, entry.ips)
	return out, true
}

func (c *dnsCache) getNegative(host string, allowIPv6 bool) (error, bool) {
	if c == nil {
		return nil, false
	}
	key := dnsFlightKey(host, allowIPv6)
	now := time.Now()

	c.mu.RLock()
	entry, ok := c.negEntries[key]
	c.mu.RUnlock()
	if !ok || !now.Before(entry.expiresAt) || entry.err == nil {
		return nil, false
	}
	return entry.err, true
}

func (c *dnsCache) setNegative(host string, allowIPv6 bool, err error) {
	if c == nil || err == nil {
		return
	}
	key := dnsFlightKey(host, allowIPv6)
	now := time.Now()

	c.mu.Lock()
	defer c.mu.Unlock()

	if len(c.negEntries) >= c.maxSize {
		checked := 0
		for k, v := range c.negEntries {
			if !now.Before(v.expiresAt) {
				delete(c.negEntries, k)
			}
			checked++
			if checked >= dnsEvictSampleLimit {
				break
			}
		}
		if len(c.negEntries) >= c.maxSize {
			for k := range c.negEntries {
				delete(c.negEntries, k)
				break
			}
		}
	}
	c.negEntries[key] = dnsNegEntry{
		err:       err,
		expiresAt: now.Add(c.negTTL),
	}
}

func (c *dnsCache) set(host string, ips []net.IP) {
	c.setForFamily(host, false, ips)
}

func (c *dnsCache) setForFamily(host string, allowIPv6 bool, ips []net.IP) {
	if c == nil || len(ips) == 0 {
		return
	}
	key := dnsFlightKey(host, allowIPv6)
	copied := make([]net.IP, len(ips))
	copy(copied, ips)
	now := time.Now()

	c.mu.Lock()
	defer c.mu.Unlock()

	if _, exists := c.entries[key]; !exists && len(c.entries) >= c.maxSize {
		// Bounded O(1) sampled expiration check, followed by single arbitrary eviction if still full.
		checked := 0
		for k, v := range c.entries {
			if !now.Before(v.expiresAt) {
				delete(c.entries, k)
			}
			checked++
			if checked >= dnsEvictSampleLimit {
				break
			}
		}
		if len(c.entries) >= c.maxSize {
			for k := range c.entries {
				delete(c.entries, k)
				break
			}
		}
	}

	c.entries[key] = dnsCacheEntry{
		ips:       copied,
		expiresAt: now.Add(c.ttl),
	}
	delete(c.negEntries, key)
}

func (c *dnsCache) resolveSingleflight(ctx context.Context, host string, allowIPv6 bool, fn func(context.Context) ([]net.IP, error)) ([]net.IP, error) {
	sfKey := dnsFlightKey(host, allowIPv6)

	c.sfMu.Lock()
	if call, ok := c.inFlight[sfKey]; ok {
		c.sfMu.Unlock()
		select {
		case <-call.done:
			if call.err != nil {
				return nil, call.err
			}
			out := make([]net.IP, len(call.ips))
			copy(out, call.ips)
			return out, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	call := &dnsResolveCall{done: make(chan struct{})}
	c.inFlight[sfKey] = call
	c.sfMu.Unlock()

	// Run the shared lookup with a detached bounded timeout so one caller cancelling
	// does not abort the lookup for other waiters.
	go func() {
		resolveCtx, cancel := context.WithTimeout(context.Background(), masqueResolveTimeout)
		defer cancel()

		ips, err := fn(resolveCtx)
		if err != nil {
			c.setNegative(host, allowIPv6, err)
		} else if len(ips) > 0 {
			c.setForFamily(host, allowIPv6, ips)
		}

		call.ips = ips
		call.err = err
		close(call.done)

		c.sfMu.Lock()
		delete(c.inFlight, sfKey)
		c.sfMu.Unlock()
	}()

	select {
	case <-call.done:
		if call.err != nil {
			return nil, call.err
		}
		out := make([]net.IP, len(call.ips))
		copy(out, call.ips)
		return out, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *dnsCache) delete(host string) {
	if c == nil {
		return
	}
	key := strings.ToLower(host)
	c.mu.Lock()
	delete(c.entries, "v4:"+key)
	delete(c.entries, "v6:"+key)
	delete(c.negEntries, "v4:"+key)
	delete(c.negEntries, "v6:"+key)
	c.mu.Unlock()
}

func resolveTargetIPs(ctx context.Context, resolver *net.Resolver, host string, allowIPv6 bool) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return []net.IP{ip4}, nil
		}
		if !allowIPv6 {
			return nil, fmt.Errorf("IPv6 target %s is not enabled", host)
		}
		return []net.IP{ip}, nil
	}

	network := "ip4"
	if allowIPv6 {
		network = "ip"
	}
	ips, err := resolver.LookupIP(ctx, network, host)
	if err != nil {
		return nil, err
	}

	seen := make(map[string]struct{}, len(ips))
	out := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		if ip4 := ip.To4(); ip4 != nil {
			s := ip4.String()
			if _, exists := seen[s]; !exists {
				seen[s] = struct{}{}
				out = append(out, ip4)
			}
		}
	}
	if allowIPv6 {
		for _, ip := range ips {
			if ip.To4() == nil && len(ip) == net.IPv6len {
				s := ip.String()
				if _, exists := seen[s]; !exists {
					seen[s] = struct{}{}
					out = append(out, ip)
				}
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no usable IP address found for %s", host)
	}
	return out, nil
}

func resolveTargetIP(ctx context.Context, resolver *net.Resolver, host string, allowIPv6 bool) (net.IP, error) {
	ips, err := resolveTargetIPs(ctx, resolver, host, allowIPv6)
	if err != nil {
		return nil, err
	}
	return ips[0], nil
}
