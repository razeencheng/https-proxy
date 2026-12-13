package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/apernet/quic-go/quicvarint"

	"https-proxy/internal/congestion/bbr"
)

const (
	masqueProtoConnectUDP     = "connect-udp"      // RFC 9298 single-target CONNECT-UDP
	masqueProtoConnectUDPBind = "connect-udp-bind" // Full-Cone NAT CONNECT-UDP-BIND

	masqueContextIDSingle uint64 = 0 // RFC 9298 Context ID 0: [varint(0)][payload]
	masqueContextIDBind   uint64 = 1 // Full-Cone Context ID 1: [varint(1)][ATYP][ADDR][PORT][payload]

	masqueCapsuleDatagram http3.CapsuleType = 0x00 // RFC 9297 DATAGRAM capsule fallback

	masqueAtypIPv4   byte = 0x01
	masqueAtypDomain byte = 0x03
	masqueAtypIPv6   byte = 0x04

	maxUDPPayloadSize         = 16 * 1024 // 16KB covers DNSSEC/QUIC/WG/STUN while bounding per-session memory
	maxMASQUECapsuleBytes     = maxUDPPayloadSize + 300
	maxUnknownCapsuleDiscard  = 4096 // Abort stream if an unknown capsule exceeds 4KB to prevent DoS
	defaultUDPIdleTimeout     = 120 * time.Second
	masqueQUICSocketBufSz     = 4 * 1024 * 1024 // 4MB socket buffer for high-BDP transpacific links
	masqueQUICInitPktSize     = 1440            // Fits inside PPPoE MTU 1492 (1440 + 20 IP + 8 UDP = 1468 <= 1492)
	masqueResolveTimeout      = 10 * time.Second
	masqueCapsuleWriteTimeout = 5 * time.Second
	masqueStatsFlushInterval  = 60 * time.Second
	masqueStatsMaxBuckets     = 256
	masqueSessionMapLimit     = 256
	masqueResolveWorkers      = 2
	masqueResolveQueueCap     = 32
)

var (
	masqueCapsuleBufPool = sync.Pool{
		New: func() any {
			buf := make([]byte, maxMASQUECapsuleBytes)
			return &buf
		},
	}
	masqueCapsuleWriteBufPool = sync.Pool{
		New: func() any {
			buf := make([]byte, 0, maxMASQUECapsuleBytes+16)
			return &buf
		},
	}
	masqueUDPReadBufPool = sync.Pool{
		New: func() any {
			buf := make([]byte, maxUDPPayloadSize)
			return &buf
		},
	}
	masqueUDPEncodeBufPool = sync.Pool{
		New: func() any {
			buf := make([]byte, 0, maxUDPPayloadSize+32)
			return &buf
		},
	}

	// Non-unicast / unspecified / broadcast / multicast / reserved ranges always blocked.
	alwaysBlockedUDPPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),       // RFC 1122 "This host on this network"
		netip.MustParsePrefix("224.0.0.0/4"),     // IPv4 Multicast
		netip.MustParsePrefix("240.0.0.0/4"),     // Reserved / Future use (includes 255.255.255.255/32)
		netip.MustParsePrefix("255.255.255.255/32"), // Limited Broadcast
		netip.MustParsePrefix("::/128"),          // IPv6 Unspecified
		netip.MustParsePrefix("ff00::/8"),        // IPv6 Multicast
		netip.MustParsePrefix("100::/64"),        // RFC 6666 Discard-Only
	}

	// Private / loopback / link-local / CGNAT / benchmarking / NAT64 ranges blocked unless allow_private_udp=true.
	privateUDPPrefixes = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),     // RFC 1918
		netip.MustParsePrefix("100.64.0.0/10"),  // RFC 6598 Shared Address Space (CGNAT)
		netip.MustParsePrefix("127.0.0.0/8"),    // Loopback
		netip.MustParsePrefix("169.254.0.0/16"), // Link-Local / Cloud Metadata
		netip.MustParsePrefix("172.16.0.0/12"),  // RFC 1918
		netip.MustParsePrefix("192.0.0.0/24"),   // RFC 6890 IETF Protocol Assignments
		netip.MustParsePrefix("192.168.0.0/16"), // RFC 1918
		netip.MustParsePrefix("198.18.0.0/15"),  // RFC 2544 Benchmarking / Clash Fake-IP
		netip.MustParsePrefix("::1/128"),        // IPv6 Loopback
		netip.MustParsePrefix("fc00::/7"),       // IPv6 Unique Local
		netip.MustParsePrefix("fe80::/10"),      // IPv6 Link-Local
		netip.MustParsePrefix("64:ff9b::/96"),   // RFC 6052 Well-Known NAT64 Prefix
	}
)

// isHTTP3Enabled returns whether the HTTP/3 MASQUE server is enabled in config.
func (p *Proxy) isHTTP3Enabled() bool {
	if p.Config == nil || p.Config.Server.HTTP3.Enabled == nil {
		return true
	}
	return *p.Config.Server.HTTP3.Enabled
}

func (p *Proxy) getUDPIdleTimeout() time.Duration {
	if p.Config != nil && p.Config.Server.HTTP3.UDPIdleTimeout > 0 {
		return time.Duration(p.Config.Server.HTTP3.UDPIdleTimeout) * time.Second
	}
	return defaultUDPIdleTimeout
}

func (p *Proxy) allowPrivateUDP() bool {
	return p.Config != nil && p.Config.Server.HTTP3.AllowPrivateUDP
}

// isBlockedUDPTarget prevents SSRF to non-unicast, loopback, private, link-local,
// CGNAT, benchmarking, broadcast, or NAT64 addresses unless explicitly allowed.
func isBlockedUDPTarget(ip net.IP, allowPrivate bool) bool {
	if ip == nil {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if !addr.IsValid() {
		return true
	}

	for _, pfx := range alwaysBlockedUDPPrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	if !allowPrivate {
		for _, pfx := range privateUDPPrefixes {
			if pfx.Contains(addr) {
				return true
			}
		}
	}
	return false
}

// parseConnectUDPPath parses RFC 9298 path: /.well-known/masque/udp/{target_host}/{target_port}/
func parseConnectUDPPath(rawPath string) (string, int, error) {
	const prefix = "/.well-known/masque/udp/"
	if !strings.HasPrefix(rawPath, prefix) {
		return "", 0, fmt.Errorf("invalid connect-udp path: %q", rawPath)
	}
	rest := strings.TrimPrefix(rawPath, prefix)
	rest = strings.TrimSuffix(rest, "/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", 0, fmt.Errorf("invalid connect-udp target segments: %q", rawPath)
	}

	host, err := url.PathUnescape(parts[0])
	if err != nil || host == "" {
		return "", 0, fmt.Errorf("invalid target_host %q: %w", parts[0], err)
	}
	// Strip IPv6 brackets if percent-encoded as [2001:db8::1]
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}

	portStr, err := url.PathUnescape(parts[1])
	if err != nil {
		return "", 0, fmt.Errorf("invalid target_port %q: %w", parts[1], err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, fmt.Errorf("invalid UDP port %q", portStr)
	}
	return host, port, nil
}

// encodeSingleDatagram encodes RFC 9298 Context ID 0 datagram: [varint(0)][payload].
func encodeSingleDatagram(dst, payload []byte) []byte {
	dst = dst[:0]
	dst = quicvarint.Append(dst, masqueContextIDSingle)
	dst = append(dst, payload...)
	return dst
}

// decodeSingleDatagram decodes RFC 9298 Context ID 0 datagram.
func decodeSingleDatagram(frame []byte) ([]byte, bool, error) {
	ctxID, n, err := quicvarint.Parse(frame)
	if err != nil {
		return nil, false, fmt.Errorf("parse context id: %w", err)
	}
	if ctxID != masqueContextIDSingle {
		// Per RFC 9298, unknown context IDs are silently ignored.
		return nil, false, nil
	}
	return frame[n:], true, nil
}

// encodeBindDatagram encodes Full-Cone Context ID 1 datagram: [varint(1)][ATYP][IP][PORT][payload].
func encodeBindDatagram(dst []byte, addr *net.UDPAddr, payload []byte) ([]byte, error) {
	if addr == nil || addr.IP == nil || addr.Port <= 0 || addr.Port > 65535 {
		return nil, fmt.Errorf("invalid UDP address: %v", addr)
	}
	dst = dst[:0]
	dst = quicvarint.Append(dst, masqueContextIDBind)
	if ip4 := addr.IP.To4(); ip4 != nil {
		dst = append(dst, masqueAtypIPv4)
		dst = append(dst, ip4...)
	} else if ip16 := addr.IP.To16(); ip16 != nil {
		dst = append(dst, masqueAtypIPv6)
		dst = append(dst, ip16...)
	} else {
		return nil, fmt.Errorf("unsupported IP address: %v", addr.IP)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(addr.Port))
	dst = append(dst, portBuf[:]...)
	dst = append(dst, payload...)
	return dst, nil
}

// encodeBindDomainDatagram encodes Full-Cone Context ID 1 datagram with ATYP=0x03 (domain):
// [varint(1)][0x03][len][domain][PORT][payload].
func encodeBindDomainDatagram(dst []byte, host string, port int, payload []byte) ([]byte, error) {
	if len(host) == 0 || len(host) > 255 || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid UDP domain target %q:%d", host, port)
	}
	dst = dst[:0]
	dst = quicvarint.Append(dst, masqueContextIDBind)
	dst = append(dst, masqueAtypDomain, byte(len(host)))
	dst = append(dst, host...)
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(port))
	dst = append(dst, portBuf[:]...)
	dst = append(dst, payload...)
	return dst, nil
}

// decodeBindDatagram decodes Full-Cone Context ID 1 datagram: [varint(1)][ATYP][ADDR][PORT][payload].
func decodeBindDatagram(frame []byte) (host string, ip net.IP, port int, payload []byte, known bool, err error) {
	ctxID, n, err := quicvarint.Parse(frame)
	if err != nil {
		return "", nil, 0, nil, false, fmt.Errorf("parse context id: %w", err)
	}
	if ctxID != masqueContextIDBind {
		return "", nil, 0, nil, false, nil
	}
	rest := frame[n:]
	if len(rest) < 1 {
		return "", nil, 0, nil, true, errors.New("truncated bind datagram: missing atyp")
	}
	atyp := rest[0]
	rest = rest[1:]

	switch atyp {
	case masqueAtypIPv4:
		if len(rest) < net.IPv4len+2 {
			return "", nil, 0, nil, true, errors.New("truncated IPv4 bind datagram")
		}
		ip = make(net.IP, net.IPv4len)
		copy(ip, rest[:net.IPv4len])
		port = int(binary.BigEndian.Uint16(rest[net.IPv4len : net.IPv4len+2]))
		payload = rest[net.IPv4len+2:]
	case masqueAtypIPv6:
		if len(rest) < net.IPv6len+2 {
			return "", nil, 0, nil, true, errors.New("truncated IPv6 bind datagram")
		}
		ip = make(net.IP, net.IPv6len)
		copy(ip, rest[:net.IPv6len])
		port = int(binary.BigEndian.Uint16(rest[net.IPv6len : net.IPv6len+2]))
		payload = rest[net.IPv6len+2:]
	case masqueAtypDomain:
		if len(rest) < 1 {
			return "", nil, 0, nil, true, errors.New("truncated domain bind datagram: missing len")
		}
		dlen := int(rest[0])
		if dlen == 0 || len(rest) < 1+dlen+2 {
			return "", nil, 0, nil, true, errors.New("truncated domain bind datagram")
		}
		host = string(rest[1 : 1+dlen])
		port = int(binary.BigEndian.Uint16(rest[1+dlen : 1+dlen+2]))
		payload = rest[1+dlen+2:]
	default:
		return "", nil, 0, nil, true, fmt.Errorf("unsupported atyp 0x%02x", atyp)
	}

	if port <= 0 || port > 65535 {
		return "", nil, 0, nil, true, fmt.Errorf("invalid port %d", port)
	}
	return host, ip, port, payload, true, nil
}

type writeDeadliner interface {
	SetWriteDeadline(time.Time) error
}

type writeCanceller interface {
	CancelWrite(quic.StreamErrorCode)
}

// writeCapsuleFrame serializes an RFC 9297 capsule into a single HTTP/3 DATA frame write
// with a bounded write deadline and stream reset on error to prevent head-of-line hangs.
func writeCapsuleFrame(w io.Writer, mu *sync.Mutex, ct http3.CapsuleType, value []byte) error {
	return writeCapsuleFrameWithDeadline(w, mu, ct, value, time.Now().Add(masqueCapsuleWriteTimeout))
}

func writeCapsuleFrameWithDeadline(w io.Writer, mu *sync.Mutex, ct http3.CapsuleType, value []byte, deadline time.Time) error {
	var buf []byte
	var pooled *[]byte
	if 16+len(value) <= maxMASQUECapsuleBytes+16 {
		pooled = masqueCapsuleWriteBufPool.Get().(*[]byte)
		buf = (*pooled)[:0]
		defer func() {
			*pooled = buf[:0]
			masqueCapsuleWriteBufPool.Put(pooled)
		}()
	} else {
		buf = make([]byte, 0, 16+len(value))
	}

	buf = quicvarint.Append(buf, uint64(ct))
	buf = quicvarint.Append(buf, uint64(len(value)))
	buf = append(buf, value...)

	mu.Lock()
	defer mu.Unlock()
	if dl, ok := w.(writeDeadliner); ok {
		if deadline.IsZero() {
			deadline = time.Now().Add(masqueCapsuleWriteTimeout)
		}
		_ = dl.SetWriteDeadline(deadline)
		defer dl.SetWriteDeadline(time.Time{})
	}
	_, err := w.Write(buf)
	if err != nil {
		if cw, ok := w.(writeCanceller); ok {
			cw.CancelWrite(0)
		}
	}
	return err
}

// peerSupportsDatagrams inspects the peer's HTTP/3 SETTINGS to see if HTTP/3 Datagrams are enabled.
// Per RFC 9297 §2.1.1, it returns false until ReceivedSettings() is closed and confirms EnableDatagrams=true,
// respecting both protocol negotiation and quic-go's happens-before guarantee.
func peerSupportsDatagrams(w http.ResponseWriter) func() bool {
	s, ok := w.(http3.Settingser)
	if !ok {
		return func() bool { return false }
	}
	return func() bool {
		select {
		case <-s.ReceivedSettings():
			if settings := s.Settings(); settings != nil {
				return settings.EnableDatagrams
			}
		default:
		}
		return false
	}
}

// sendMASQUEFrame sends frame as an unreliable HTTP/3 Datagram when supported by the peer,
// automatically falling back to an RFC 9297 DATAGRAM capsule on the HTTP/3 stream when the
// packet exceeds the outer QUIC MTU or the peer does not support HTTP/3 Datagrams.
func sendMASQUEFrame(str *http3.Stream, capsuleMu *sync.Mutex, frame []byte, datagramsEnabled func() bool) error {
	if datagramsEnabled != nil && !datagramsEnabled() {
		return writeCapsuleFrame(str, capsuleMu, masqueCapsuleDatagram, frame)
	}
	err := str.SendDatagram(frame)
	if err == nil {
		return nil
	}
	var tooLarge *quic.DatagramTooLargeError
	if errors.As(err, &tooLarge) || strings.Contains(err.Error(), "datagram support disabled") {
		return writeCapsuleFrame(str, capsuleMu, masqueCapsuleDatagram, frame)
	}
	return err
}

// readMASQUECapsuleLoop parses RFC 9297 capsules with strict size bounds and lazy buffer rental
// so idle sessions hold zero capsule buffer memory and oversized capsules abort immediately.
func readMASQUECapsuleLoop(str *http3.Stream, onFrame func([]byte)) {
	parser := http3.NewCapsuleParser(str)
	for {
		ct, cr, err := parser.Next()
		if err != nil {
			return
		}
		if ct != masqueCapsuleDatagram {
			if cr.Remaining() > maxUnknownCapsuleDiscard {
				// Reject oversized unknown capsule immediately based on length header.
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
			// Oversized or empty DATAGRAM capsule: abort stream immediately.
			return
		}
		bufPtr := masqueCapsuleBufPool.Get().(*[]byte)
		buf := (*bufPtr)[:rem]
		_, readErr := io.ReadFull(cr, buf)
		if readErr != nil {
			masqueCapsuleBufPool.Put(bufPtr)
			return
		}
		onFrame(buf)
		masqueCapsuleBufPool.Put(bufPtr)
	}
}

// udpTargetBucket accumulates traffic bytes per remote target within a single UDP session.
type udpTargetBucket struct {
	domain        string
	targetIP      string
	upload        uint64
	download      uint64
	skipConnCount bool
}

const udpStatsOtherKey = "_other_|"

type udpSessionStats struct {
	mu       sync.Mutex
	buckets  map[string]*udpTargetBucket
	tracked  map[string]struct{} // Session-wide tracked regular target keys (capped at masqueStatsMaxBuckets)
	reported map[string]struct{} // Keys whose initial ConnCount=1 has already been emitted (at most masqueStatsMaxBuckets+1)
}

func newUDPSessionStats(p *Proxy) *udpSessionStats {
	if p == nil || (p.StatsCollector == nil && p.StatsManager == nil) {
		return nil
	}
	return &udpSessionStats{
		buckets:  make(map[string]*udpTargetBucket, 4),
		tracked:  make(map[string]struct{}, 4),
		reported: make(map[string]struct{}, 4),
	}
}

func (s *udpSessionStats) add(domain, targetIP string, up, down uint64) {
	s.addWithOptions(domain, targetIP, up, down, false)
}

func (s *udpSessionStats) addWithOptions(domain, targetIP string, up, down uint64, skipConnCount bool) {
	if s == nil || (up == 0 && down == 0) {
		return
	}
	if domain == "" {
		domain = targetIP
	}
	key := domain + "|" + targetIP
	s.mu.Lock()
	if _, tracked := s.tracked[key]; !tracked {
		if len(s.tracked) < masqueStatsMaxBuckets {
			s.tracked[key] = struct{}{}
		} else {
			key = udpStatsOtherKey
			domain = "_other_"
			targetIP = ""
		}
	}
	b, ok := s.buckets[key]
	if !ok {
		b = &udpTargetBucket{domain: domain, targetIP: targetIP, skipConnCount: skipConnCount}
		s.buckets[key] = b
	} else if !skipConnCount {
		b.skipConnCount = false
	}
	b.upload += up
	b.download += down
	s.mu.Unlock()
}

func (s *udpSessionStats) flush(p *Proxy, username string) {
	if s == nil || p == nil {
		return
	}
	s.mu.Lock()
	if len(s.buckets) == 0 {
		s.mu.Unlock()
		return
	}
	buckets := s.buckets
	s.buckets = make(map[string]*udpTargetBucket, 4)
	firstSeen := make(map[string]bool, len(buckets))
	for k, b := range buckets {
		if b.skipConnCount {
			continue
		}
		if _, already := s.reported[k]; !already {
			firstSeen[k] = true
			// Guaranteed bounded to <= masqueStatsMaxBuckets+1 (256 tracked + 1 _other_).
			s.reported[k] = struct{}{}
		}
	}
	s.mu.Unlock()

	var total uint64
	now := time.Now()
	for k, b := range buckets {
		total += b.upload + b.download
		if p.StatsCollector != nil {
			var connCount int
			if firstSeen[k] {
				connCount = 1
			}
			p.StatsCollector.Record(TrafficEvent{
				Username:             username,
				Domain:               b.domain,
				TargetIP:             b.targetIP,
				Upload:               b.upload,
				Download:             b.download,
				ConnCount:            connCount,
				SkipDefaultConnCount: !firstSeen[k],
				Timestamp:            now,
			})
		}
	}
	if total > 0 && p.StatsManager != nil {
		p.StatsManager.RecordTraffic(username, total)
	}
}

// startHTTP3Server starts the HTTP/3 MASQUE server on UDP (same port as TCP server).
func startHTTP3Server(cfg *Config, serverCert tls.Certificate, caCertPool *x509.CertPool, handler http.Handler) (*http3.Server, *quic.Transport, error) {
	addr := ":" + strconv.Itoa(cfg.Server.Port)
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("resolve HTTP/3 UDP addr %q: %w", addr, err)
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, nil, fmt.Errorf("listen HTTP/3 UDP %q: %w", addr, err)
	}
	_ = udpConn.SetReadBuffer(masqueQUICSocketBufSz)
	_ = udpConn.SetWriteBuffer(masqueQUICSocketBufSz)

	h3Server, tr, err := newHTTP3ServerOnConn(cfg, serverCert, caCertPool, handler, udpConn)
	if err != nil {
		_ = udpConn.Close()
		return nil, nil, err
	}
	return h3Server, tr, nil
}

// newHTTP3ServerOnConn builds an HTTP/3 MASQUE server bound to an existing net.PacketConn (also used by tests).
func newHTTP3ServerOnConn(cfg *Config, serverCert tls.Certificate, caCertPool *x509.CertPool, handler http.Handler, pc net.PacketConn) (*http3.Server, *quic.Transport, error) {
	ccMode := strings.ToLower(strings.TrimSpace(cfg.Server.HTTP3.CongestionControl))
	if ccMode == "" {
		ccMode = "bbr"
	}
	if ccMode != "bbr" && ccMode != "reno" {
		return nil, nil, fmt.Errorf("invalid http3.congestion_control %q (expected 'bbr' or 'reno')", cfg.Server.HTTP3.CongestionControl)
	}
	bbrProfile, err := bbr.ParseProfile(cfg.Server.HTTP3.BBRProfile)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid http3.bbr_profile: %w", err)
	}

	initPktSize := cfg.Server.HTTP3.InitialPacketSize
	if initPktSize == 0 {
		initPktSize = masqueQUICInitPktSize
	}
	if initPktSize < 1200 || initPktSize > 1452 {
		return nil, nil, fmt.Errorf("invalid http3.initial_packet_size %d (expected 1200..1452)", initPktSize)
	}

	disablePMTUD := true
	if cfg.Server.HTTP3.DisablePMTUD != nil {
		disablePMTUD = *cfg.Server.HTTP3.DisablePMTUD
	}

	tlsConf := http3.ConfigureTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientCAs:    caCertPool,
		ClientAuth:   tls.RequestClientCert,
		MinVersion:   tls.VersionTLS13,
	})

	maxStreams := cfg.Server.HTTP3.MaxIncomingStreams
	if maxStreams <= 0 {
		maxStreams = 1024
	}
	quicConf := &quic.Config{
		EnableDatagrams:                true,
		InitialPacketSize:              initPktSize,
		DisablePathMTUDiscovery:        disablePMTUD,
		MaxIdleTimeout:                 60 * time.Second,
		MaxIncomingStreams:             maxStreams,
		InitialStreamReceiveWindow:     4 << 20,
		MaxStreamReceiveWindow:         16 << 20,
		InitialConnectionReceiveWindow: 8 << 20,
		MaxConnectionReceiveWindow:     32 << 20,
	}

	tr := &quic.Transport{Conn: pc}
	ln, err := tr.ListenEarly(tlsConf, quicConf)
	if err != nil {
		_ = tr.Close()
		return nil, nil, fmt.Errorf("start QUIC listener: %w", err)
	}

	h3Server := &http3.Server{
		TLSConfig:       tlsConf,
		QUICConfig:      quicConf,
		Handler:         handler,
		EnableDatagrams: true,
		IdleTimeout:     5 * time.Minute,
		ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
			if ccMode == "bbr" {
				bbr.UseBBR(c, bbrProfile)
			}
			return ctx
		},
	}

	go func() {
		if err := h3Server.ServeListener(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, quic.ErrServerClosed) {
			log.Printf("HTTP/3 server exited with error: %v", err)
		}
	}()

	log.Printf("HTTP/3 MASQUE server listening on %s/udp (cc=%s, bbr_profile=%s, init_pkt=%d, disable_pmtud=%v)",
		pc.LocalAddr().String(), ccMode, bbrProfile, initPktSize, disablePMTUD)
	return h3Server, tr, nil
}

// isMASQUEUDPRequest returns true if the incoming HTTP/3 request is a MASQUE UDP Extended CONNECT.
func isMASQUEUDPRequest(r *http.Request) bool {
	return r.Method == http.MethodConnect &&
		r.ProtoMajor == 3 &&
		(r.Proto == masqueProtoConnectUDPBind || r.Proto == masqueProtoConnectUDP)
}

// handleMASQUEUDP serves both Full-Cone (connect-udp-bind) and RFC 9298 single-target (connect-udp) sessions.
func (p *Proxy) handleMASQUEUDP(w http.ResponseWriter, r *http.Request, username string) {
	streamer, ok := w.(http3.HTTPStreamer)
	if !ok {
		http.Error(w, "HTTP/3 streaming not supported", http.StatusInternalServerError)
		return
	}

	if p.OutboundDialer == nil {
		http.Error(w, "outbound dialer unavailable", http.StatusInternalServerError)
		return
	}

	if r.Proto == masqueProtoConnectUDP {
		p.handleMASQUEUDPSingle(w, r, streamer, username)
		return
	}
	p.handleMASQUEUDPBind(w, r, streamer, username)
}

type pendingDomainPkt struct {
	host        string
	port        int
	payload     []byte
	checkCIDR   bool
	fallbackTag string
}

type pendingUpstreamPkt struct {
	tag          string
	dialer       OutboundDialer
	host         string
	ip           net.IP
	port         int
	payload      []byte
	blockPrivate bool
	remoteDNS    bool
}

type udpRouteResult struct {
	tag          string
	dialer       OutboundDialer
	policy       string
	blockPrivate bool
	remoteDNS    bool
}

func (p *Proxy) routeUDPFromDecision(dec RouteDecision) udpRouteResult {
	d, ok := p.Router.GetOutbound(dec.Outbound)
	if !ok || d == nil {
		// Fail-closed if a rule points to an unavailable or removed outbound.
		return udpRouteResult{
			tag:          dec.Outbound,
			dialer:       nil,
			policy:       UDPPolicyReject,
			blockPrivate: true,
			remoteDNS:    true,
		}
	}
	res := udpRouteResult{
		tag:          dec.Outbound,
		dialer:       d,
		policy:       UDPPolicyProxy,
		blockPrivate: !p.allowPrivateUDP(),
		remoteDNS:    false,
	}
	if meta, ok := d.(OutboundMeta); ok {
		res.policy = meta.UDPPolicy()
		res.blockPrivate = meta.BlockPrivate()
		res.remoteDNS = meta.RemoteDNS()
	}
	return res
}

func (p *Proxy) routeUDP(host string, ip net.IP) udpRouteResult {
	if p.Router == nil {
		return udpRouteResult{
			tag:          DirectOutboundTag,
			dialer:       p.OutboundDialer,
			policy:       UDPPolicyProxy,
			blockPrivate: !p.allowPrivateUDP(),
			remoteDNS:    false,
		}
	}
	target := host
	if target == "" && ip != nil {
		target = ip.String()
	}
	return p.routeUDPFromDecision(p.Router.Match(target))
}

func (p *Proxy) routeUDPWithResolver(ctx context.Context, host string, ip net.IP) (udpRouteResult, net.IP) {
	if p.Router == nil {
		return p.routeUDP(host, ip), nil
	}
	target := host
	if target == "" && ip != nil {
		target = ip.String()
	}
	dec, resolvedIP := p.Router.MatchWithResolver(ctx, target, p.OutboundDialer)
	return p.routeUDPFromDecision(dec), resolvedIP
}

func openPacketConnWithHops(ctx context.Context, dialer OutboundDialer, hops int) (net.PacketConn, error) {
	if hd, ok := dialer.(HopAwareDialer); ok {
		return hd.ListenPacketWithHops(ctx, hops)
	}
	return dialer.ListenPacket(ctx)
}

const (
	masqueUpstreamOpenCooldown = 5 * time.Second
	masqueUpstreamPendingLimit = 32
)

// handleMASQUEUDPBind implements Full-Cone NAT UDP proxying over a single HTTP/3 Extended CONNECT stream.
func (p *Proxy) handleMASQUEUDPBind(w http.ResponseWriter, r *http.Request, streamer http3.HTTPStreamer, username string) {
	incomingHops, _ := parseIncomingHops(r)

	pc, err := p.OutboundDialer.ListenPacket(r.Context())
	if err != nil {
		http.Error(w, fmt.Sprintf("failed to allocate UDP socket: %v", err), http.StatusBadGateway)
		return
	}
	defer pc.Close()

	datagramsEnabled := peerSupportsDatagrams(w)
	w.Header().Set(http3.CapsuleProtocolHeader, "?1")
	w.WriteHeader(http.StatusOK)
	str := streamer.HTTPStream()
	var capsuleWriteMu sync.Mutex
	defer func() {
		capsuleWriteMu.Lock()
		_ = str.Close()
		capsuleWriteMu.Unlock()
	}()

	sessCtx, cancel := context.WithCancel(r.Context())
	defer cancel()

	// Lazily allocated per-outbound upstream PacketConns (SOCKS5 UDP ASSOCIATE or cascaded https-proxy MASQUE)
	var upMu sync.Mutex
	upstreamConns := make(map[string]net.PacketConn)
	upstreamOpening := make(map[string]bool)
	upstreamPending := make(map[string][]pendingUpstreamPkt)
	upstreamCooldown := make(map[string]time.Time)

	closeAllUpstream := func() {
		upMu.Lock()
		conns := make([]net.PacketConn, 0, len(upstreamConns))
		for k, upc := range upstreamConns {
			conns = append(conns, upc)
			delete(upstreamConns, k)
		}
		for k := range upstreamPending {
			delete(upstreamPending, k)
		}
		upMu.Unlock()
		for _, upc := range conns {
			_ = upc.Close()
		}
	}
	defer closeAllUpstream()

	stopCancel := context.AfterFunc(sessCtx, func() {
		_ = pc.Close()
		closeAllUpstream()
		str.CancelRead(0)
		str.CancelWrite(0)
	})
	defer stopCancel()

	stats := newUDPSessionStats(p)
	defer stats.flush(p, username)

	idleTimeout := p.getUDPIdleTimeout()
	allowPrivate := p.allowPrivateUDP()

	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())
	touch := func() {
		lastActive.Store(time.Now().UnixNano())
	}

	// Session-pinned domain->IP keeps QUIC/DTLS targets stable across 60s DNS cache expiry,
	// ipToDomain attributes return traffic to domains, and knownPeers prevents unsolicited
	// UDP scans from resetting the session idle timeout.
	var metaMu sync.RWMutex
	domainToIP := make(map[string]net.IP, 8)
	ipToDomain := make(map[string]string, 8)
	knownPeers := make(map[string]struct{}, 8)

	lookupPinnedIP := func(host string) (net.IP, bool) {
		key := strings.ToLower(host)
		metaMu.RLock()
		ip, ok := domainToIP[key]
		metaMu.RUnlock()
		return ip, ok
	}
	lookupDomain := func(ipStr string) string {
		metaMu.RLock()
		d := ipToDomain[ipStr]
		metaMu.RUnlock()
		return d
	}
	recordKnownPeer := func(ipStr string) {
		metaMu.RLock()
		_, exists := knownPeers[ipStr]
		metaMu.RUnlock()
		if exists {
			return
		}
		metaMu.Lock()
		if len(knownPeers) < masqueSessionMapLimit {
			knownPeers[ipStr] = struct{}{}
		}
		metaMu.Unlock()
	}
	isKnownPeer := func(ipStr string) bool {
		metaMu.RLock()
		_, exists := knownPeers[ipStr]
		metaMu.RUnlock()
		return exists
	}
	pinDomainIP := func(host string, ip net.IP) net.IP {
		key := strings.ToLower(host)
		metaMu.Lock()
		effectiveIP := ip
		if existing, exists := domainToIP[key]; exists {
			effectiveIP = existing
		} else if len(domainToIP) < masqueSessionMapLimit {
			ipCopy := make(net.IP, len(ip))
			copy(ipCopy, ip)
			domainToIP[key] = ipCopy
			effectiveIP = ipCopy
		}
		ipStr := effectiveIP.String()
		if len(ipToDomain) < masqueSessionMapLimit {
			ipToDomain[ipStr] = host
		}
		if len(knownPeers) < masqueSessionMapLimit {
			knownPeers[ipStr] = struct{}{}
		}
		metaMu.Unlock()
		return effectiveIP
	}

	var directConnRecorded atomic.Bool
	sendOutbound := func(dstAddr *net.UDPAddr, domain string, payload []byte) {
		if isBlockedUDPTarget(dstAddr.IP, allowPrivate) {
			return
		}
		touch()
		ipStr := dstAddr.IP.String()
		recordKnownPeer(ipStr)

		n, werr := pc.WriteTo(payload, dstAddr)
		if werr == nil && n > 0 {
			d := domain
			if d == "" {
				d = lookupDomain(ipStr)
			}
			stats.add(d, ipStr, uint64(n), 0)
			if p.Router != nil {
				var conns uint64
				if directConnRecorded.CompareAndSwap(false, true) {
					conns = 1
				}
				p.Router.RecordTraffic(DirectOutboundTag, uint64(n), 0, conns)
			}
		}
	}

	var wg sync.WaitGroup

	writeUpstreamPacket := func(tag string, upc net.PacketConn, host string, ip net.IP, port int, payload []byte) {
		touch()
		if host != "" && ip != nil {
			pinDomainIP(host, ip)
		}
		var (
			n    int
			werr error
		)
		if host != "" {
			if dpc, ok := upc.(DomainPacketConn); ok {
				n, werr = dpc.WriteDomainTo(payload, host, port)
			} else if ip != nil {
				n, werr = upc.WriteTo(payload, &net.UDPAddr{IP: ip, Port: port})
			}
		} else if ip != nil {
			recordKnownPeer(ip.String())
			n, werr = upc.WriteTo(payload, &net.UDPAddr{IP: ip, Port: port})
		}
		if werr == nil && n > 0 {
			ipStr := ""
			if ip != nil {
				ipStr = ip.String()
			}
			d := host
			if d == "" && ipStr != "" {
				d = lookupDomain(ipStr)
			}
			stats.add(d, ipStr, uint64(n), 0)
			if p.Router != nil {
				p.Router.RecordTraffic(tag, uint64(n), 0, 0)
			}
		}
	}

	startUpstreamReader := func(tag string, upc net.PacketConn) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rBufPtr := masqueUDPReadBufPool.Get().(*[]byte)
			defer masqueUDPReadBufPool.Put(rBufPtr)
			rBuf := *rBufPtr

			eBufPtr := masqueUDPEncodeBufPool.Get().(*[]byte)
			defer func() {
				*eBufPtr = (*eBufPtr)[:0]
				masqueUDPEncodeBufPool.Put(eBufPtr)
			}()
			eBuf := (*eBufPtr)[:0]

			for {
				n, from, rerr := upc.ReadFrom(rBuf)
				if rerr != nil {
					break
				}
				udpFrom, ok := from.(*net.UDPAddr)
				if !ok {
					if parsed, perr := net.ResolveUDPAddr("udp", from.String()); perr == nil {
						udpFrom = parsed
					} else {
						continue
					}
				}
				touch()
				frame, encErr := encodeBindDatagram(eBuf, udpFrom, rBuf[:n])
				if encErr != nil {
					continue
				}
				eBuf = frame
				if serr := sendMASQUEFrame(str, &capsuleWriteMu, frame, datagramsEnabled); serr != nil {
					cancel()
					break
				}
				fromIP := udpFrom.IP.String()
				// udpFrom.IP is the real remote target IP unwrapped from SOCKS5/MASQUE.
				// If no ipToDomain mapping exists (remote-DNS upload was counted under domain bucket),
				// avoid double-counting ConnCount while still recording download bytes and target IP.
				mappedDomain := lookupDomain(fromIP)
				stats.addWithOptions(mappedDomain, fromIP, 0, uint64(n), mappedDomain == "")
				if p.Router != nil {
					p.Router.RecordTraffic(tag, 0, uint64(n), 0)
				}
			}

			// Remove dead socket from session cache so future packets can reopen if session continues.
			upMu.Lock()
			if cur, exists := upstreamConns[tag]; exists && cur == upc {
				delete(upstreamConns, tag)
			}
			upMu.Unlock()
			_ = upc.Close()
		}()
	}

	resolveCh := make(chan pendingDomainPkt, masqueResolveQueueCap)
	upstreamOpenCh := make(chan pendingUpstreamPkt, masqueResolveQueueCap)

	dispatchUpstream := func(route udpRouteResult, host string, ip net.IP, port int, payload []byte) {
		// Fail-closed: if policy is reject or dialer missing, drop packet (forces QUIC->TCP fallback).
		if route.policy == UDPPolicyReject || route.dialer == nil {
			return
		}
		if route.blockPrivate {
			if ip != nil && isBlockedUDPTarget(ip, false) {
				return
			}
			if host != "" && isBlockedHost(host, false) {
				return
			}
		}

		var ipCopy net.IP
		if ip != nil {
			ipCopy = make(net.IP, len(ip))
			copy(ipCopy, ip)
		}

		upMu.Lock()
		upc := upstreamConns[route.tag]
		if upc != nil {
			upMu.Unlock()
			writeUpstreamPacket(route.tag, upc, host, ipCopy, port, payload)
			return
		}
		if until, ok := upstreamCooldown[route.tag]; ok && time.Now().Before(until) {
			upMu.Unlock()
			return
		}
		payloadCopy := make([]byte, len(payload))
		copy(payloadCopy, payload)
		pkt := pendingUpstreamPkt{
			tag:          route.tag,
			dialer:       route.dialer,
			host:         host,
			ip:           ipCopy,
			port:         port,
			payload:      payloadCopy,
			blockPrivate: route.blockPrivate,
			remoteDNS:    route.remoteDNS,
		}
		// If another worker is already opening this upstream, queue packet in bounded per-tag buffer.
		if upstreamOpening[route.tag] {
			if len(upstreamPending[route.tag]) < masqueUpstreamPendingLimit {
				upstreamPending[route.tag] = append(upstreamPending[route.tag], pkt)
			}
			upMu.Unlock()
			return
		}
		upMu.Unlock()

		select {
		case upstreamOpenCh <- pkt:
		default:
		}
	}

	// Bounded async DNS workers (isolated from upstream socket openers so slow upstream dials
	// never starve direct DNS resolution).
	for i := 0; i < masqueResolveWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-sessCtx.Done():
					return
				case pkt := <-resolveCh:
					var resolvedIP net.IP
					if pinned, ok := lookupPinnedIP(pkt.host); ok {
						resolvedIP = pinned
					} else {
						resolveCtx, resolveCancel := context.WithTimeout(sessCtx, masqueResolveTimeout)
						resolved, rerr := p.OutboundDialer.ResolveUDPAddr(resolveCtx, pkt.host, pkt.port)
						resolveCancel()
						if rerr != nil {
							// If default fallback is an upstream (e.g. default_outbound != direct),
							// still hand off domain to upstream when local CIDR lookup fails.
							if pkt.checkCIDR && pkt.fallbackTag != "" && pkt.fallbackTag != DirectOutboundTag && p.Router != nil {
								dispatchUpstream(p.routeUDPFromDecision(RouteDecision{Outbound: pkt.fallbackTag}), pkt.host, nil, pkt.port, pkt.payload)
							}
							continue
						}
						resolvedIP = pinDomainIP(pkt.host, resolved.IP)
					}
					// Only evaluate CIDR rules when no domain rule matched (consistent with MatchWithResolver).
					if pkt.checkCIDR && p.Router != nil {
						if ipDec, ok := p.Router.MatchIP(resolvedIP); ok {
							if ipDec.Outbound != DirectOutboundTag {
								dispatchUpstream(p.routeUDPFromDecision(ipDec), pkt.host, resolvedIP, pkt.port, pkt.payload)
								continue
							}
						} else if pkt.fallbackTag != "" && pkt.fallbackTag != DirectOutboundTag {
							dispatchUpstream(p.routeUDPFromDecision(RouteDecision{Outbound: pkt.fallbackTag}), pkt.host, resolvedIP, pkt.port, pkt.payload)
							continue
						}
					}
					if isBlockedUDPTarget(resolvedIP, allowPrivate) {
						continue
					}
					sendOutbound(&net.UDPAddr{IP: resolvedIP, Port: pkt.port}, pkt.host, pkt.payload)
				}
			}
		}()
	}

	// Dedicated bounded upstream UDP opener workers (isolated from resolveCh).
	if p.Router != nil && p.Router.HasUpstreams() {
		for i := 0; i < masqueResolveWorkers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-sessCtx.Done():
						return
					case upkt := <-upstreamOpenCh:
						upMu.Lock()
						existing := upstreamConns[upkt.tag]
						if existing != nil {
							upMu.Unlock()
							writeUpstreamPacket(upkt.tag, existing, upkt.host, upkt.ip, upkt.port, upkt.payload)
							continue
						}
						if until, cooling := upstreamCooldown[upkt.tag]; cooling && time.Now().Before(until) {
							upMu.Unlock()
							continue
						}
						if upstreamOpening[upkt.tag] {
							if len(upstreamPending[upkt.tag]) < masqueUpstreamPendingLimit {
								upstreamPending[upkt.tag] = append(upstreamPending[upkt.tag], upkt)
							}
							upMu.Unlock()
							continue
						}
						upstreamOpening[upkt.tag] = true
						upMu.Unlock()

						openCtx, openCancel := context.WithTimeout(sessCtx, masqueResolveTimeout)
						upc, oerr := openPacketConnWithHops(openCtx, upkt.dialer, incomingHops)
						openCancel()

						upMu.Lock()
						delete(upstreamOpening, upkt.tag)
						queued := upstreamPending[upkt.tag]
						delete(upstreamPending, upkt.tag)
						if oerr != nil || sessCtx.Err() != nil {
							if oerr != nil {
								upstreamCooldown[upkt.tag] = time.Now().Add(masqueUpstreamOpenCooldown)
							}
							upMu.Unlock()
							if upc != nil {
								_ = upc.Close()
							}
							continue
						}
						upstreamConns[upkt.tag] = upc
						delete(upstreamCooldown, upkt.tag)
						upMu.Unlock()

						if p.Router != nil {
							p.Router.RecordTraffic(upkt.tag, 0, 0, 1)
						}
						startUpstreamReader(upkt.tag, upc)
						writeUpstreamPacket(upkt.tag, upc, upkt.host, upkt.ip, upkt.port, upkt.payload)
						for _, qp := range queued {
							writeUpstreamPacket(qp.tag, upc, qp.host, qp.ip, qp.port, qp.payload)
						}
					}
				}
			}()
		}
	}

	// Per-session route decision cache keyed by target string, automatically invalidated
	// whenever Router.Revision() changes (hot rule reload). Avoids repeating full rule scans per UDP packet.
	var (
		routeCacheMu  sync.RWMutex
		routeCacheRev uint64
		routeCache    = make(map[string]RouteDecision, 32)
	)
	matchCachedRoute := func(target string) RouteDecision {
		rev := p.Router.Revision()
		routeCacheMu.RLock()
		if routeCacheRev == rev {
			if dec, ok := routeCache[target]; ok {
				routeCacheMu.RUnlock()
				return dec
			}
		}
		routeCacheMu.RUnlock()

		dec := p.Router.Match(target)
		routeCacheMu.Lock()
		if routeCacheRev != rev || len(routeCache) >= 256 {
			routeCache = make(map[string]RouteDecision, 32)
			routeCacheRev = rev
		}
		routeCache[target] = dec
		routeCacheMu.Unlock()
		return dec
	}

	forwardClientFrame := func(frame []byte) {
		host, ip, port, payload, known, err := decodeBindDatagram(frame)
		if err != nil || !known {
			return
		}

		// Unified routing matching MatchWithResolver priority:
		// 1) Explicit domain/IP rule match is final (never overridden by CIDR).
		// 2) If unmatched domain AND resolve_ip_for_cidr + CIDR rules exist, resolve to check CIDR
		//    before falling back to default_outbound (whether direct or an upstream).
		// 3) Otherwise route immediately to default_outbound.
		needCIDRResolve := false
		fallbackTag := DirectOutboundTag
		if p.Router != nil {
			target := host
			if target == "" && ip != nil {
				target = ip.String()
			}
			dec := matchCachedRoute(target)
			// If client sent an IP literal that didn't hit a CIDR rule, check whether this
			// session previously mapped that IP to a domain and apply domain rules.
			if !dec.Matched && host == "" && ip != nil {
				if mappedDomain := lookupDomain(ip.String()); mappedDomain != "" {
					if domDec := matchCachedRoute(mappedDomain); domDec.Matched {
						dec = domDec
					}
				}
			}
			fallbackTag = dec.Outbound

			if dec.Matched {
				if dec.Outbound != DirectOutboundTag {
					dispatchUpstream(p.routeUDPFromDecision(dec), host, ip, port, payload)
					return
				}
				// Explicitly matched direct rule: fall through to direct path without CIDR override.
			} else if host != "" && ip == nil && p.Router.ResolveIPForCIDR() && p.Router.HasCIDRRules() {
				needCIDRResolve = true
			} else if dec.Outbound != DirectOutboundTag {
				dispatchUpstream(p.routeUDPFromDecision(dec), host, ip, port, payload)
				return
			}
		}

		if ip != nil {
			sendOutbound(&net.UDPAddr{IP: ip, Port: port}, "", payload)
			return
		}

		// Session-pinned domain fast path (0ms inline, immune to 60s DNS cache IP rotation)
		if pinned, ok := lookupPinnedIP(host); ok {
			if needCIDRResolve && p.Router != nil {
				if ipDec, matched := p.Router.MatchIP(pinned); matched {
					if ipDec.Outbound != DirectOutboundTag {
						dispatchUpstream(p.routeUDPFromDecision(ipDec), host, pinned, port, payload)
						return
					}
				} else if fallbackTag != DirectOutboundTag {
					dispatchUpstream(p.routeUDPFromDecision(RouteDecision{Outbound: fallbackTag}), host, pinned, port, payload)
					return
				}
			}
			sendOutbound(&net.UDPAddr{IP: pinned, Port: port}, host, payload)
			return
		}

		// Cold domain miss: copy payload and enqueue asynchronously without blocking ReceiveDatagram
		payloadCopy := make([]byte, len(payload))
		copy(payloadCopy, payload)
		select {
		case resolveCh <- pendingDomainPkt{
			host:        host,
			port:        port,
			payload:     payloadCopy,
			checkCIDR:   needCIDRResolve,
			fallbackTag: fallbackTag,
		}:
		default:
			// Drop when async DNS queue is full to protect live flows.
		}
	}

	// Idle watchdog + periodic 60s incremental stats flush.
	wg.Add(1)
	go func() {
		defer wg.Done()
		checkInterval := idleTimeout / 4
		if checkInterval < time.Second {
			checkInterval = time.Second
		}
		idleTicker := time.NewTicker(checkInterval)
		defer idleTicker.Stop()

		var flushTicker *time.Ticker
		var flushCh <-chan time.Time
		if stats != nil {
			flushTicker = time.NewTicker(masqueStatsFlushInterval)
			defer flushTicker.Stop()
			flushCh = flushTicker.C
		}

		for {
			select {
			case <-sessCtx.Done():
				return
			case <-flushCh:
				stats.flush(p, username)
			case <-idleTicker.C:
				if time.Since(time.Unix(0, lastActive.Load())) >= idleTimeout {
					cancel()
					_ = pc.Close()
					str.CancelRead(0)
					str.CancelWrite(0)
					return
				}
			}
		}
	}()

	// Goroutine 1: Client HTTP/3 Datagrams -> Outbound Full-Cone UDP socket.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			frame, err := str.ReceiveDatagram(sessCtx)
			if err != nil {
				return
			}
			forwardClientFrame(frame)
		}
	}()

	// Goroutine 2: Client HTTP/3 Stream Capsules (oversized fallback + stream close detection).
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer func() {
			cancel()
			_ = pc.Close()
		}()
		readMASQUECapsuleLoop(str, forwardClientFrame)
	}()

	// Main loop (Goroutine 3): Outbound Full-Cone UDP socket -> Client HTTP/3 Datagrams / Capsules.
	readBufPtr := masqueUDPReadBufPool.Get().(*[]byte)
	defer masqueUDPReadBufPool.Put(readBufPtr)
	readBuf := *readBufPtr

	encodeBufPtr := masqueUDPEncodeBufPool.Get().(*[]byte)
	defer func() {
		*encodeBufPtr = (*encodeBufPtr)[:0]
		masqueUDPEncodeBufPool.Put(encodeBufPtr)
	}()
	encodeBuf := (*encodeBufPtr)[:0]

	for {
		n, from, err := pc.ReadFrom(readBuf)
		if err != nil {
			break
		}

		udpFrom, ok := from.(*net.UDPAddr)
		if !ok {
			if parsed, perr := net.ResolveUDPAddr("udp", from.String()); perr == nil {
				udpFrom = parsed
			} else {
				continue
			}
		}

		fromIP := udpFrom.IP.String()
		// Always forward unsolicited replies (Full-Cone EIF), but only refresh idle timer
		// for peers this session has previously sent packets to.
		if isKnownPeer(fromIP) {
			touch()
		}

		frame, err := encodeBindDatagram(encodeBuf, udpFrom, readBuf[:n])
		if err != nil {
			continue
		}
		encodeBuf = frame

		if err := sendMASQUEFrame(str, &capsuleWriteMu, frame, datagramsEnabled); err != nil {
			break
		}

		stats.add(lookupDomain(fromIP), fromIP, 0, uint64(n))
		if p.Router != nil {
			p.Router.RecordTraffic(DirectOutboundTag, 0, uint64(n), 0)
		}
	}

	cancel()
	_ = pc.Close()
	closeAllUpstream()
	str.CancelRead(0)
	str.CancelWrite(0)
	wg.Wait()
}

// handleMASQUEUDPSingle implements standard RFC 9298 single-target CONNECT-UDP.
func (p *Proxy) handleMASQUEUDPSingle(w http.ResponseWriter, r *http.Request, streamer http3.HTTPStreamer, username string) {
	targetHost, targetPort, err := parseConnectUDPPath(r.URL.EscapedPath())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	incomingHops, _ := parseIncomingHops(r)
	routeCtx, routeCancel := context.WithTimeout(r.Context(), masqueResolveTimeout)
	route, preResolvedIP := p.routeUDPWithResolver(routeCtx, targetHost, net.ParseIP(targetHost))
	routeCancel()
	if route.tag != DirectOutboundTag {
		if route.policy == UDPPolicyReject || route.dialer == nil {
			http.Error(w, "UDP disabled for matched upstream", http.StatusBadGateway)
			return
		}
		if route.blockPrivate {
			if isBlockedHost(targetHost, false) || (preResolvedIP != nil && isBlockedUDPTarget(preResolvedIP, false)) {
				http.Error(w, "target UDP address not allowed on upstream", http.StatusForbidden)
				return
			}
		}
	}

	var targetAddr *net.UDPAddr
	useRemoteDomain := route.tag != DirectOutboundTag && route.remoteDNS && net.ParseIP(targetHost) == nil
	if !useRemoteDomain {
		if preResolvedIP != nil {
			targetAddr = &net.UDPAddr{IP: preResolvedIP, Port: targetPort}
		} else {
			resolveCtx, resolveCancel := context.WithTimeout(r.Context(), masqueResolveTimeout)
			targetAddr, err = route.dialer.ResolveUDPAddr(resolveCtx, targetHost, targetPort)
			resolveCancel()
			if err != nil {
				http.Error(w, fmt.Sprintf("failed to resolve UDP target %s:%d: %v", targetHost, targetPort, err), http.StatusBadGateway)
				return
			}
		}
		allowPriv := !route.blockPrivate
		if route.tag == DirectOutboundTag {
			allowPriv = p.allowPrivateUDP()
		}
		if isBlockedUDPTarget(targetAddr.IP, allowPriv) {
			http.Error(w, "target UDP address not allowed", http.StatusForbidden)
			return
		}
	}

	pc, err := openPacketConnWithHops(r.Context(), route.dialer, incomingHops)
	if err != nil {
		log.Printf("[MASQUE] Failed to allocate UDP socket via %s for %s:%d: %v", route.tag, targetHost, targetPort, err)
		http.Error(w, "failed to allocate UDP socket", http.StatusBadGateway)
		return
	}
	defer pc.Close()

	if p.Router != nil {
		p.Router.RecordTraffic(route.tag, 0, 0, 1)
	}

	// If upstream PacketConn doesn't implement DomainPacketConn, fall back to resolving targetAddr now.
	dpc, hasDomainWriter := pc.(DomainPacketConn)
	if useRemoteDomain && !hasDomainWriter {
		resolveCtx, resolveCancel := context.WithTimeout(r.Context(), masqueResolveTimeout)
		targetAddr, err = route.dialer.ResolveUDPAddr(resolveCtx, targetHost, targetPort)
		resolveCancel()
		if err != nil {
			http.Error(w, fmt.Sprintf("failed to resolve UDP target %s:%d: %v", targetHost, targetPort, err), http.StatusBadGateway)
			return
		}
		useRemoteDomain = false
	}

	datagramsEnabled := peerSupportsDatagrams(w)
	w.Header().Set(http3.CapsuleProtocolHeader, "?1")
	w.WriteHeader(http.StatusOK)
	str := streamer.HTTPStream()
	var capsuleWriteMu sync.Mutex
	defer func() {
		capsuleWriteMu.Lock()
		_ = str.Close()
		capsuleWriteMu.Unlock()
	}()

	sessCtx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stopCancel := context.AfterFunc(sessCtx, func() {
		_ = pc.Close()
		str.CancelRead(0)
		str.CancelWrite(0)
	})
	defer stopCancel()

	stats := newUDPSessionStats(p)
	defer stats.flush(p, username)

	idleTimeout := p.getUDPIdleTimeout()
	targetIPStr := ""
	if targetAddr != nil && route.tag == DirectOutboundTag {
		targetIPStr = targetAddr.IP.String()
	} else if ip := net.ParseIP(targetHost); ip != nil {
		targetIPStr = ip.String()
	}

	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())
	touch := func() {
		lastActive.Store(time.Now().UnixNano())
	}

	forwardClientFrame := func(frame []byte) {
		payload, known, err := decodeSingleDatagram(frame)
		if err != nil || !known {
			return
		}
		touch()
		var (
			n    int
			werr error
		)
		if useRemoteDomain {
			n, werr = dpc.WriteDomainTo(payload, targetHost, targetPort)
		} else {
			n, werr = pc.WriteTo(payload, targetAddr)
		}
		if werr == nil && n > 0 {
			stats.add(targetHost, targetIPStr, uint64(n), 0)
			if p.Router != nil {
				p.Router.RecordTraffic(route.tag, uint64(n), 0, 0)
			}
		}
	}

	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		checkInterval := idleTimeout / 4
		if checkInterval < time.Second {
			checkInterval = time.Second
		}
		idleTicker := time.NewTicker(checkInterval)
		defer idleTicker.Stop()

		var flushTicker *time.Ticker
		var flushCh <-chan time.Time
		if stats != nil {
			flushTicker = time.NewTicker(masqueStatsFlushInterval)
			defer flushTicker.Stop()
			flushCh = flushTicker.C
		}

		for {
			select {
			case <-sessCtx.Done():
				return
			case <-flushCh:
				stats.flush(p, username)
			case <-idleTicker.C:
				if time.Since(time.Unix(0, lastActive.Load())) >= idleTimeout {
					cancel()
					_ = pc.Close()
					str.CancelRead(0)
					str.CancelWrite(0)
					return
				}
			}
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			frame, err := str.ReceiveDatagram(sessCtx)
			if err != nil {
				return
			}
			forwardClientFrame(frame)
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer func() {
			cancel()
			_ = pc.Close()
		}()
		readMASQUECapsuleLoop(str, forwardClientFrame)
	}()

	readBufPtr := masqueUDPReadBufPool.Get().(*[]byte)
	defer masqueUDPReadBufPool.Put(readBufPtr)
	readBuf := *readBufPtr

	encodeBufPtr := masqueUDPEncodeBufPool.Get().(*[]byte)
	defer func() {
		*encodeBufPtr = (*encodeBufPtr)[:0]
		masqueUDPEncodeBufPool.Put(encodeBufPtr)
	}()
	encodeBuf := (*encodeBufPtr)[:0]

	for {
		n, from, err := pc.ReadFrom(readBuf)
		if err != nil {
			break
		}
		udpFrom, ok := from.(*net.UDPAddr)
		if !ok {
			continue
		}
		if useRemoteDomain {
			if udpFrom.Port != targetPort {
				continue
			}
		} else if !udpFrom.IP.Equal(targetAddr.IP) || udpFrom.Port != targetAddr.Port {
			continue
		}
		touch()

		frame := encodeSingleDatagram(encodeBuf, readBuf[:n])
		encodeBuf = frame

		if err := sendMASQUEFrame(str, &capsuleWriteMu, frame, datagramsEnabled); err != nil {
			break
		}
		stats.add(targetHost, targetIPStr, 0, uint64(n))
		if p.Router != nil {
			p.Router.RecordTraffic(route.tag, 0, uint64(n), 0)
		}
	}

	cancel()
	_ = pc.Close()
	str.CancelRead(0)
	str.CancelWrite(0)
	wg.Wait()
}
