package main

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
)

// 定义缓冲区与隧道收尾常量，兼顾吞吐性能与长时运行的内存稳定性
const (
	// 默认缓冲区大小为64KB（网络I/O最佳实践）
	DefaultBufferSize = 64 * 1024
	// 单方向转发缓冲区上限（128KB；TLS记录最大明文仅16KB，过大的buffer_size会导致高并发下数百MB堆分配与GC停顿丢包）
	MaxCopyBufferSize = 128 * 1024
	// 单方向流结束后的半关闭宽限时间，超时立即强制双向关闭防止僵尸连接与Goroutine泄漏
	defaultHalfCloseTimeout = 15 * time.Second

	logLevelError = 0
	logLevelWarn  = 1
	logLevelInfo  = 2
	logLevelDebug = 3

	certCacheMaxEntries  = 1024
	certCacheValidTTL    = 5 * time.Minute
	certCacheInvalidTTL  = 30 * time.Second
)

var (
	copyBufPool32K = sync.Pool{
		New: func() any {
			buf := make([]byte, 32*1024)
			return &buf
		},
	}
	copyBufPool64K = sync.Pool{
		New: func() any {
			buf := make([]byte, 64*1024)
			return &buf
		},
	}
	copyBufPool128K = sync.Pool{
		New: func() any {
			buf := make([]byte, MaxCopyBufferSize)
			return &buf
		},
	}
)

func selectCopyBufPool(bufSize int) *sync.Pool {
	switch {
	case bufSize <= 32*1024:
		return &copyBufPool32K
	case bufSize <= 64*1024:
		return &copyBufPool64K
	default:
		return &copyBufPool128K
	}
}

type certVerifyEntry struct {
	valid     bool
	expiresAt time.Time
}

// Proxy represents the HTTPS proxy server
type Proxy struct {
	Config         *Config
	CACertPool     *x509.CertPool  // Certificate Authority certificate pool
	StatsManager   *StatsManager   // Legacy statistics manager
	StatsCollector *StatsCollector // New async stats collector
	StatsDB        *StatsDB        // SQLite stats database
	GeoIP          *GeoIPService   // GeoIP lookup service
	OutboundDialer OutboundDialer  // Outbound TCP/UDP direct dialer
	Router         *RouteManager   // Multi-outbound routing manager (direct + socks5 + https-proxy)

	certCacheMu sync.RWMutex
	certCache   map[[sha256.Size]byte]certVerifyEntry
	activeConns atomic.Int64
}

// GzipResponseWriter 提供按需gzip压缩支持，避免对已压缩或无响应体的响应重复压缩
type GzipResponseWriter struct {
	http.ResponseWriter
	gz          *gzip.Writer
	wroteHeader bool
	shouldGzip  bool
	isHead      bool
}

func headerContainsToken(h http.Header, key, token string) bool {
	for _, v := range h.Values(key) {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

func statusAllowsBody(statusCode int) bool {
	return statusCode >= http.StatusOK &&
		statusCode != http.StatusNoContent &&
		statusCode != http.StatusNotModified
}

// WriteHeader 在首次写入响应头时决定是否启用gzip压缩
func (w *GzipResponseWriter) WriteHeader(statusCode int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true

	if !w.isHead &&
		statusAllowsBody(statusCode) &&
		w.Header().Get("Content-Encoding") == "" &&
		w.Header().Get("Upgrade") == "" {
		w.shouldGzip = true
		w.Header().Del("Content-Length")
		w.Header().Set("Content-Encoding", "gzip")
		if !headerContainsToken(w.Header(), "Vary", "Accept-Encoding") {
			w.Header().Add("Vary", "Accept-Encoding")
		}
		w.gz = gzip.NewWriter(w.ResponseWriter)
	}

	w.ResponseWriter.WriteHeader(statusCode)
}

// Write 使用gzip压缩写入数据（若未压缩则直接透传）
func (w *GzipResponseWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.shouldGzip {
		return w.gz.Write(b)
	}
	return w.ResponseWriter.Write(b)
}

// Flush 刷新gzip缓冲区和底层ResponseWriter
func (w *GzipResponseWriter) Flush() {
	if w.shouldGzip && w.gz != nil {
		_ = w.gz.Flush()
	}
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Hijack 透传底层http.Hijacker能力
func (w *GzipResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := w.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, fmt.Errorf("hijacking not supported")
}

// Unwrap 返回底层http.ResponseWriter供http.ResponseController使用
func (w *GzipResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// Close 关闭gzip写入器
func (w *GzipResponseWriter) Close() error {
	if w.gz != nil {
		return w.gz.Close()
	}
	return nil
}

// NewGzipResponseWriter 创建一个新的按需gzip响应写入器
func NewGzipResponseWriter(w http.ResponseWriter) *GzipResponseWriter {
	return &GzipResponseWriter{
		ResponseWriter: w,
	}
}

func wrapCompressionHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect || !headerContainsToken(r.Header, "Accept-Encoding", "gzip") {
			next.ServeHTTP(w, r)
			return
		}
		gzw := NewGzipResponseWriter(w)
		gzw.isHead = r.Method == http.MethodHead
		defer gzw.Close()
		next.ServeHTTP(gzw, r)
	})
}

func main() {
	// Load configuration
	cfg, err := LoadConfig()
	if err != nil {
		log.Fatalf("failed to load configuration: %v", err)
	}

	// Load server's certificate and private key
	serverCert, err := tls.LoadX509KeyPair(cfg.Server.Certificates.CertPath, cfg.Server.Certificates.KeyPath)
	if err != nil {
		log.Fatalf("failed to load server certificate and key: %v", err)
	}

	// Load CA certificate
	caCert, err := os.ReadFile(cfg.Server.Certificates.CAPath)
	if err != nil {
		log.Fatalf("failed to load CA certificate: %v", err)
	}

	// Create a CA certificate pool and add the CA certificate
	caCertPool := x509.NewCertPool()
	if !caCertPool.AppendCertsFromPEM(caCert) {
		log.Fatalf("failed to parse CA certificate")
	}

	// Create statistics manager (legacy, kept for compatibility)
	statsManager := NewStatsManager(cfg)

	// Initialize new SQLite-based stats
	var statsDB *StatsDB
	var statsCollector *StatsCollector
	var geoIP *GeoIPService

	if cfg.Stats.Enabled {
		var err2 error
		statsDB, err2 = NewStatsDB(cfg.Stats.DBPath)
		if err2 != nil {
			log.Fatalf("failed to init stats database: %v", err2)
		}
		log.Printf("Stats database opened: %s", cfg.Stats.DBPath)

		// Initialize GeoIP
		if cfg.GeoIP.Enabled {
			geoIP = NewGeoIPService(cfg.GeoIP.DBPath)
		}

		// Create async collector
		statsCollector = NewStatsCollector(statsDB, geoIP, cfg.Stats.FlushInterval)

		// Migrate from legacy JSON once if SQLite has no users yet (prevents restart double-counting)
		if cfg.Stats.FilePath != "" && !statsDB.HasAnyUsers() {
			if legacyStats := statsManager.GetUserStats(); len(legacyStats) > 0 {
				if err := statsDB.MigrateFromJSON(legacyStats); err != nil {
					log.Printf("Warning: JSON migration failed: %v", err)
				} else {
					log.Printf("Migrated %d users from legacy JSON stats", len(legacyStats))
				}
			}
		}

		// Start periodic cleanup (run once on startup, then every 6 hours)
		go func() {
			statsDB.CleanupOldData(
				cfg.Stats.Retention.MinuteStatsDays,
				cfg.Stats.Retention.HourlyStatsDays,
				cfg.Stats.Retention.DailyStatsDays,
			)
			ticker := time.NewTicker(6 * time.Hour)
			defer ticker.Stop()
			for range ticker.C {
				statsDB.CleanupOldData(
					cfg.Stats.Retention.MinuteStatsDays,
					cfg.Stats.Retention.HourlyStatsDays,
					cfg.Stats.Retention.DailyStatsDays,
				)
			}
		}()
	}

	// Initialize outbound dialer
	outboundDialer, err := NewOutboundDialer(cfg)
	if err != nil {
		log.Fatalf("failed to initialize outbound dialer: %v", err)
	}

	// Initialize multi-outbound routing manager (direct + configured SOCKS5 / https-proxy upstreams)
	routeManager, err := NewRouteManager(cfg, outboundDialer, statsDB)
	if err != nil {
		log.Fatalf("failed to initialize route manager: %v", err)
	}
	if len(cfg.Upstreams) > 0 {
		log.Printf("Routing manager ready: %d upstream(s) configured (default=%s, max_hops=%d)",
			len(cfg.Upstreams), cfg.Routing.DefaultOutbound, routeManager.MaxHops())
	}

	// Create admin panel server
	adminServer, err := NewAdminServer(cfg, statsManager, statsDB)
	if err != nil {
		log.Printf("Warning: Failed to create admin server: %v", err)
	} else if adminServer != nil {
		adminServer.AttachRouter(routeManager)
	}

	// Create a proxy with the configuration
	prx := &Proxy{
		Config:         cfg,
		CACertPool:     caCertPool,
		StatsManager:   statsManager,
		StatsCollector: statsCollector,
		StatsDB:        statsDB,
		GeoIP:          geoIP,
		OutboundDialer: outboundDialer,
		Router:         routeManager,
	}

	// Create an HTTPS server with the TLS config.
	// Allow HTTP/2 CONNECT multiplexing alongside HTTP/1.1 (Shadowrocket compatible) unless disabled in config.
	nextProtos := []string{"http/1.1"}
	if cfg.Server.EnableHTTP2 == nil || *cfg.Server.EnableHTTP2 {
		nextProtos = []string{"h2", "http/1.1"}
	}
	server := &http.Server{
		Addr: ":" + strconv.Itoa(cfg.Server.Port),
		TLSConfig: &tls.Config{
			Certificates:          []tls.Certificate{serverCert},
			ClientCAs:             caCertPool,
			ClientAuth:            tls.RequestClientCert, // Request but do not require client certificates
			NextProtos:            nextProtos,
			VerifyPeerCertificate: nil, // We verify certificates ourselves in ServeHTTP
		},
		Handler: prx,
		// NOTE: ReadTimeout and WriteTimeout MUST remain 0 so long-lived HTTP/2 CONNECT
		// streams are not terminated after 60s; ReadHeaderTimeout & IdleTimeout still protect against slowloris.
		ReadTimeout:       0,
		WriteTimeout:      0,
		IdleTimeout:       120 * time.Second,
		ReadHeaderTimeout: 10 * time.Second,
		MaxHeaderBytes:    1 << 20, // 1 MB
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams:          512,
			MaxReadFrameSize:              64 * 1024,
			MaxReceiveBufferPerConnection: 2 << 20,
			MaxReceiveBufferPerStream:     1 << 20,
			SendPingTimeout:               30 * time.Second,
			PingTimeout:                   15 * time.Second,
		},
	}

	// 如果配置中启用了压缩，则添加压缩中间件
	if cfg.Server.Performance.EnableCompression {
		server.Handler = wrapCompressionHandler(prx)
	}

	// Start HTTP/3 MASQUE server on UDP (same port as HTTPS TCP server)
	var h3Server *http3.Server
	var h3Transport *quic.Transport
	if prx.isHTTP3Enabled() {
		var h3Err error
		h3Server, h3Transport, h3Err = startHTTP3Server(cfg, serverCert, caCertPool, server.Handler)
		if h3Err != nil {
			log.Printf("Warning: Failed to start HTTP/3 MASQUE server: %v", h3Err)
		}
	}

	// Start the admin panel server (if configured)
	if adminServer != nil {
		adminServer.Start()
	}

	// Set up graceful shutdown
	shutdownDone := setupGracefulShutdown(server, h3Server, h3Transport, statsManager, adminServer, statsCollector, statsDB, geoIP, outboundDialer, routeManager)

	// Start the HTTPS server
	log.Printf("Starting HTTPS server on port %d...\n", cfg.Server.Port)
	err = server.ListenAndServeTLS("", "")
	if err != nil && err != http.ErrServerClosed {
		log.Fatalf("failed to start HTTPS server: %v", err)
	}
	<-shutdownDone
}

// setupGracefulShutdown sets up graceful shutdown to ensure statistics are saved
func setupGracefulShutdown(server *http.Server, h3Server *http3.Server, h3Transport *quic.Transport, statsManager *StatsManager, adminServer *AdminServer, statsCollector *StatsCollector, statsDB *StatsDB, geoIP *GeoIPService, outboundDialer OutboundDialer, routeManager *RouteManager) <-chan struct{} {
	c := make(chan os.Signal, 2)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
	done := make(chan struct{})

	go func() {
		defer close(done)
		<-c
		log.Println("Shutting down server... (press Ctrl+C again to force exit)")

		// Allow a second signal to force immediate termination if shutdown stalls.
		go func() {
			<-c
			log.Println("Second interrupt received, forcing immediate exit")
			os.Exit(1)
		}()

		// Close HTTP/3 MASQUE server
		if h3Server != nil {
			if err := h3Server.Close(); err != nil {
				log.Printf("Error closing HTTP/3 server: %v", err)
			}
		}
		if h3Transport != nil {
			if err := h3Transport.Close(); err != nil {
				log.Printf("Error closing QUIC transport: %v", err)
			}
			if h3Transport.Conn != nil {
				if err := h3Transport.Conn.Close(); err != nil {
					log.Printf("Error closing QUIC UDP socket: %v", err)
				}
			}
		}

		// Close HTTP server
		if err := server.Close(); err != nil {
			log.Printf("Error closing server: %v", err)
		}

		// Close route manager (flushes pending outbound stats and closes upstream pools)
		if routeManager != nil {
			if err := routeManager.Close(); err != nil {
				log.Printf("Error closing route manager: %v", err)
			}
		}

		// Close outbound dialer
		if outboundDialer != nil {
			if err := outboundDialer.Close(); err != nil {
				log.Printf("Error closing outbound dialer: %v", err)
			}
		}

		// Stop admin panel server
		if adminServer != nil {
			adminServer.Stop()
		}

		// Stop new stats collector (flushes remaining data)
		if statsCollector != nil {
			statsCollector.Stop()
		}

		// Close stats database
		if statsDB != nil {
			statsDB.Close()
		}

		// Close GeoIP
		if geoIP != nil {
			geoIP.Close()
		}

		// Stop legacy statistics manager and save data
		statsManager.Stop()

		log.Println("Server shutdown complete")
	}()

	return done
}

func (p *Proxy) logLevel() int {
	if p == nil || p.Config == nil {
		return logLevelWarn
	}
	switch strings.ToLower(strings.TrimSpace(p.Config.Server.LogLevel)) {
	case "error":
		return logLevelError
	case "info":
		return logLevelInfo
	case "debug":
		return logLevelDebug
	default:
		return logLevelWarn
	}
}

func (p *Proxy) acquireConnSlot() bool {
	if p == nil || p.Config == nil || p.Config.Server.Performance.MaxConcurrentConns <= 0 {
		return true
	}
	maxConns := int64(p.Config.Server.Performance.MaxConcurrentConns)
	if p.activeConns.Add(1) > maxConns {
		p.activeConns.Add(-1)
		return false
	}
	return true
}

func (p *Proxy) releaseConnSlot() {
	if p == nil || p.Config == nil || p.Config.Server.Performance.MaxConcurrentConns <= 0 {
		return
	}
	p.activeConns.Add(-1)
}

// verifyClientCert verifies if the client certificate is issued by a trusted CA,
// caching verification outcomes by SHA-256 certificate fingerprint to avoid redundant X.509 work.
func (p *Proxy) verifyClientCert(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	now := time.Now()
	fp := sha256.Sum256(cert.Raw)

	p.certCacheMu.RLock()
	if p.certCache != nil {
		if entry, ok := p.certCache[fp]; ok && now.Before(entry.expiresAt) {
			p.certCacheMu.RUnlock()
			return entry.valid
		}
	}
	p.certCacheMu.RUnlock()

	opts := x509.VerifyOptions{
		Roots:     p.CACertPool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}

	_, err := cert.Verify(opts)
	valid := err == nil
	if !valid && p.logLevel() >= logLevelWarn {
		log.Printf("Certificate verification failed: %v", err)
	}

	exp := now.Add(certCacheInvalidTTL)
	if valid {
		exp = now.Add(certCacheValidTTL)
		if !cert.NotAfter.IsZero() && cert.NotAfter.Before(exp) {
			exp = cert.NotAfter
		}
	}

	p.certCacheMu.Lock()
	if p.certCache == nil {
		p.certCache = make(map[[sha256.Size]byte]certVerifyEntry, 16)
	}
	if len(p.certCache) >= certCacheMaxEntries {
		for k, v := range p.certCache {
			if !now.Before(v.expiresAt) {
				delete(p.certCache, k)
			}
		}
		if len(p.certCache) >= certCacheMaxEntries {
			for k := range p.certCache {
				delete(p.certCache, k)
				break
			}
		}
	}
	p.certCache[fp] = certVerifyEntry{valid: valid, expiresAt: exp}
	p.certCacheMu.Unlock()

	return valid
}

// getUsernameFromCert extracts the username from the certificate
func getUsernameFromCert(cert *x509.Certificate) string {
	// Use the certificate's Common Name as the user identifier
	return cert.Subject.CommonName
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Check if the client provided a certificate
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		if p.logLevel() >= logLevelInfo {
			log.Printf("Unauthorized request (no certificate): %s %s %s", r.Method, r.RequestURI, r.RemoteAddr)
		}

		if r.Method == http.MethodConnect {
			http.Error(w, "Client certificate required", http.StatusMethodNotAllowed)
			return
		}

		p.proxyUnauthorizedRequest(w, r)
		return
	}

	// Get client certificate
	clientCert := r.TLS.PeerCertificates[0]

	// Get username
	username := getUsernameFromCert(clientCert)

	// Verify client certificate
	isValid := p.verifyClientCert(clientCert)

	// Check if user is disabled (check new DB first, then legacy)
	if isValid {
		disabled := false
		if p.StatsDB != nil {
			disabled = p.StatsDB.IsUserDisabled(username)
		} else if p.StatsManager != nil {
			disabled = p.StatsManager.IsUserDisabled(username)
		}
		if disabled {
			log.Printf("Disabled user rejected: %s, CN: %s", r.RemoteAddr, username)
			http.Error(w, "Access denied: Your account has been disabled", http.StatusForbidden)
			return
		}
	}

	if r.Method == http.MethodConnect {
		if isValid {
			// Guard against cascaded https-proxy forwarding loops
			hops, hopErr := parseIncomingHops(r)
			if hopErr != nil {
				http.Error(w, "invalid proxy hop header", http.StatusBadRequest)
				return
			}
			if hops >= p.maxCascadeHops() {
				log.Printf("Forwarding loop detected (hops=%d >= max=%d) from %s CN=%s target=%s",
					hops, p.maxCascadeHops(), r.RemoteAddr, username, r.RequestURI)
				http.Error(w, "proxy forwarding loop detected", http.StatusLoopDetected)
				return
			}

			// Enforce max_concurrent_conns limit when configured
			if !p.acquireConnSlot() {
				if p.logLevel() >= logLevelWarn {
					log.Printf("Max concurrent connections reached (%d), rejecting %s CN=%s",
						p.Config.Server.Performance.MaxConcurrentConns, r.RemoteAddr, username)
				}
				http.Error(w, "too many concurrent connections", http.StatusServiceUnavailable)
				return
			}
			defer p.releaseConnSlot()

			// Record connection only on legacy manager when SQLite StatsDB is not active
			if p.StatsDB == nil && p.StatsManager != nil {
				p.StatsManager.RecordConnection(username)
			}

			if p.logLevel() >= logLevelInfo {
				log.Printf("Authorized %s %s from %s CN=%s (proto=%s)", r.Method, r.RequestURI, r.RemoteAddr, username, r.Proto)
			}

			if isMASQUEUDPRequest(r) {
				p.handleMASQUEUDP(w, r, username)
				return
			}

			// Handle TCP CONNECT and track traffic
			p.handleConnectWithStats(w, r, username)
			return
		} else {
			if p.logLevel() >= logLevelWarn {
				log.Printf("Unauthorized client: %s, CN: %s", r.RemoteAddr, clientCert.Subject.CommonName)
			}
			http.Error(w, "Invalid client certificate", http.StatusMethodNotAllowed)
			return
		}
	}

	// Record request asynchronously (no SQLite I/O on proxy hot path)
	if isValid {
		if p.StatsDB == nil && p.StatsManager != nil {
			p.StatsManager.RecordRequest(username)
		}
		if p.StatsCollector != nil {
			p.StatsCollector.RecordRequest(username)
		} else if p.StatsDB != nil {
			p.StatsDB.IncrementRequestCount(username)
		}
	}

	if p.logLevel() >= logLevelInfo {
		log.Printf("Unauthorized request: %s %s %s", r.Method, r.RequestURI, r.RemoteAddr)
	}
	p.proxyUnauthorizedRequest(w, r)
}

func (p *Proxy) proxyUnauthorizedRequest(w http.ResponseWriter, r *http.Request) {
	target, err := url.Parse(p.Config.Proxy.DefaultSite)
	if err != nil || target.Scheme == "" || target.Host == "" {
		http.Error(w, "Page not found", http.StatusNotFound)
		log.Printf("Invalid default_site %q: %v", p.Config.Proxy.DefaultSite, err)
		return
	}

	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = target.Host
		},
		ErrorHandler: func(rw http.ResponseWriter, req *http.Request, err error) {
			log.Printf("proxyUnauthorizedRequest error: %v", err)
			http.Error(rw, "Page not found", http.StatusNotFound)
		},
	}
	rp.ServeHTTP(w, r)
}

// 获取配置的缓冲区大小（封顶 MaxCopyBufferSize，避免配置过大导致高并发下内存暴涨）
func (p *Proxy) getBufferSize() int {
	if p.Config != nil && p.Config.Server.Performance.BufferSize > 0 {
		if p.Config.Server.Performance.BufferSize > MaxCopyBufferSize {
			return MaxCopyBufferSize
		}
		return p.Config.Server.Performance.BufferSize
	}
	return DefaultBufferSize
}

// 获取TCP Keep Alive时间
func (p *Proxy) getTCPKeepAlive() time.Duration {
	if p.Config.Server.Performance.TCPKeepAlive > 0 {
		return time.Duration(p.Config.Server.Performance.TCPKeepAlive) * time.Second
	}
	return 30 * time.Second
}

// 获取是否禁用Nagle算法
func (p *Proxy) getNoDelay() bool {
	return p.Config.Server.Performance.NoDelay
}

type closeWriter interface {
	CloseWrite() error
}

// extractTCPConn 提取底层 *net.TCPConn（兼容直接 TCP 连接与 *tls.Conn 包装连接）
func extractTCPConn(c net.Conn) *net.TCPConn {
	if tc, ok := c.(*net.TCPConn); ok {
		return tc
	}
	if tlsConn, ok := c.(*tls.Conn); ok {
		if tc, ok := tlsConn.NetConn().(*net.TCPConn); ok {
			return tc
		}
	}
	return nil
}

// closeWriteConn 尝试优雅半关闭连接写端（若为 *tls.Conn 则先发 close_notify 再发底层 TCP FIN）
func closeWriteConn(c net.Conn) bool {
	didHalfClose := false
	if cw, ok := c.(closeWriter); ok {
		if cw.CloseWrite() == nil {
			didHalfClose = true
		}
	}
	if tlsConn, ok := c.(*tls.Conn); ok {
		if tc, ok := tlsConn.NetConn().(*net.TCPConn); ok {
			if tc.CloseWrite() == nil {
				didHalfClose = true
			}
		}
	}
	return didHalfClose
}

func (p *Proxy) applyTCPConnTuning(c net.Conn) {
	tcpConn := extractTCPConn(c)
	if tcpConn == nil {
		return
	}
	_ = tcpConn.SetNoDelay(p.getNoDelay())
	_ = tcpConn.SetKeepAlive(true)
	_ = tcpConn.SetKeepAlivePeriod(p.getTCPKeepAlive())
	// 注意：不调用 SetReadBuffer / SetWriteBuffer，避免 Linux 内核关闭 TCP 动态缓冲自动调优
	// （setsockopt SO_RCVBUF/SO_SNDBUF 会设置 SOCK_RCVBUF_LOCK/SOCK_SNDBUF_LOCK，
	// 导致高延迟跨洋链路的发送窗口被锁死而无法随 tcp_rmem/tcp_wmem 扩展）。
}

// relayTunnel 双向转发客户端与目标端流量，复用池化缓冲区并消除单向断开时的死锁与连接泄漏
func relayTunnel(clientConn net.Conn, clientInitReader io.Reader, serverConn net.Conn, bufSize int, halfCloseTimeout time.Duration) (uint64, uint64) {
	if bufSize <= 0 {
		bufSize = DefaultBufferSize
	} else if bufSize > MaxCopyBufferSize {
		bufSize = MaxCopyBufferSize
	}
	if halfCloseTimeout <= 0 {
		halfCloseTimeout = defaultHalfCloseTimeout
	}

	var clientSrc io.Reader = clientConn
	if clientInitReader != nil {
		clientSrc = io.MultiReader(clientInitReader, clientConn)
	}

	clientReader := NewCountingReader(clientSrc)
	serverReader := NewCountingReader(serverConn)

	bufPool := selectCopyBufPool(bufSize)
	upBufPtr := bufPool.Get().(*[]byte)
	downBufPtr := bufPool.Get().(*[]byte)
	defer bufPool.Put(upBufPtr)
	defer bufPool.Put(downBufPtr)

	uploadBuf := (*upBufPtr)[:bufSize]
	downloadBuf := (*downBufPtr)[:bufSize]

	done := make(chan struct{})
	go func() {
		_, err := io.CopyBuffer(serverConn, clientReader, uploadBuf)
		if err != nil {
			_ = serverConn.Close()
			_ = clientConn.Close()
		} else {
			if !closeWriteConn(serverConn) {
				_ = serverConn.Close()
			} else {
				_ = serverConn.SetReadDeadline(time.Now().Add(halfCloseTimeout))
			}
		}
		close(done)
	}()

	_, downErr := io.CopyBuffer(clientConn, serverReader, downloadBuf)
	if downErr != nil {
		_ = clientConn.Close()
		_ = serverConn.Close()
	} else {
		if !closeWriteConn(clientConn) {
			_ = clientConn.Close()
		} else {
			_ = clientConn.SetReadDeadline(time.Now().Add(halfCloseTimeout))
		}
	}

	<-done
	_ = clientConn.Close()
	_ = serverConn.Close()

	return clientReader.BytesRead(), serverReader.BytesRead()
}

func parseIncomingHops(r *http.Request) (int, error) {
	if r == nil {
		return 0, nil
	}
	raw := strings.TrimSpace(r.Header.Get(proxyHopsHeader))
	if raw == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid %s value %q", proxyHopsHeader, raw)
	}
	return n, nil
}

func (p *Proxy) maxCascadeHops() int {
	if p.Router != nil {
		return p.Router.MaxHops()
	}
	if p.Config != nil && p.Config.Routing.MaxHops > 0 {
		return p.Config.Routing.MaxHops
	}
	return 3
}

func (p *Proxy) resolveTCPOutbound(ctx context.Context, host string) (tag string, dialer OutboundDialer, resolvedIP net.IP, blockPrivate bool, err error) {
	if p.Router == nil {
		return DirectOutboundTag, p.OutboundDialer, nil, false, nil
	}
	dec, ip := p.Router.MatchWithResolver(ctx, host, p.OutboundDialer)

	d, ok := p.Router.GetOutbound(dec.Outbound)
	if !ok || d == nil {
		return dec.Outbound, nil, ip, true, fmt.Errorf("outbound %q is not available", dec.Outbound)
	}
	if meta, ok := d.(OutboundMeta); ok {
		blockPrivate = meta.BlockPrivate()
	}
	return dec.Outbound, d, ip, blockPrivate, nil
}

func (p *Proxy) isHTTP3TCPConnectEnabled() bool {
	if p == nil || p.Config == nil || p.Config.Server.HTTP3.EnableTCPConnect == nil {
		return true
	}
	return *p.Config.Server.HTTP3.EnableTCPConnect
}

// h3ServerStreamConn adapts a server-side *http3.Stream (obtained via http3.HTTPStreamer)
// to net.Conn + closeWriter so RFC 9114 HTTP/3 TCP CONNECT reuses relayTunnel cleanly.
type h3ServerStreamConn struct {
	stream     *http3.Stream
	remoteAddr net.Addr
	closeOnce  sync.Once
}

type stringAddr string

func (a stringAddr) Network() string { return "quic" }
func (a stringAddr) String() string  { return string(a) }

func newH3ServerStreamConn(stream *http3.Stream, remote string) *h3ServerStreamConn {
	return &h3ServerStreamConn{
		stream:     stream,
		remoteAddr: stringAddr(remote),
	}
}

func (c *h3ServerStreamConn) Read(p []byte) (int, error)  { return c.stream.Read(p) }
func (c *h3ServerStreamConn) Write(p []byte) (int, error) { return c.stream.Write(p) }
func (c *h3ServerStreamConn) CloseWrite() error           { return c.stream.Close() }
func (c *h3ServerStreamConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.stream.CancelRead(0)
		err = c.stream.Close()
	})
	return err
}
func (c *h3ServerStreamConn) LocalAddr() net.Addr                { return stringAddr("h3-server") }
func (c *h3ServerStreamConn) RemoteAddr() net.Addr               { return c.remoteAddr }
func (c *h3ServerStreamConn) SetDeadline(t time.Time) error      { return c.stream.SetDeadline(t) }
func (c *h3ServerStreamConn) SetReadDeadline(t time.Time) error  { return c.stream.SetReadDeadline(t) }
func (c *h3ServerStreamConn) SetWriteDeadline(t time.Time) error { return c.stream.SetWriteDeadline(t) }

// relayHTTP2Tunnel bidirectionally streams an HTTP/2 CONNECT request body and ResponseWriter
// with immediate Flush() per read chunk and clean teardown on either side closing.
func relayHTTP2Tunnel(clientBody io.ReadCloser, w http.ResponseWriter, flusher http.Flusher, serverConn net.Conn, bufSize int, halfCloseTimeout time.Duration) (uint64, uint64) {
	if bufSize <= 0 {
		bufSize = DefaultBufferSize
	} else if bufSize > MaxCopyBufferSize {
		bufSize = MaxCopyBufferSize
	}
	if halfCloseTimeout <= 0 {
		halfCloseTimeout = defaultHalfCloseTimeout
	}

	bufPool := selectCopyBufPool(bufSize)
	upBufPtr := bufPool.Get().(*[]byte)
	downBufPtr := bufPool.Get().(*[]byte)
	defer bufPool.Put(upBufPtr)
	defer bufPool.Put(downBufPtr)

	uploadBuf := (*upBufPtr)[:bufSize]
	downloadBuf := (*downBufPtr)[:bufSize]

	clientReader := NewCountingReader(clientBody)
	upDone := make(chan struct{})
	go func() {
		defer close(upDone)
		_, err := io.CopyBuffer(serverConn, clientReader, uploadBuf)
		if err != nil {
			_ = serverConn.Close()
		} else {
			if !closeWriteConn(serverConn) {
				_ = serverConn.Close()
			} else {
				_ = serverConn.SetReadDeadline(time.Now().Add(halfCloseTimeout))
			}
		}
	}()

	var downloadBytes uint64
	for {
		n, rerr := serverConn.Read(downloadBuf)
		if n > 0 {
			wn, werr := w.Write(downloadBuf[:n])
			downloadBytes += uint64(wn)
			flusher.Flush()
			if werr != nil {
				break
			}
		}
		if rerr != nil {
			break
		}
	}

	// Unblock upstream reader/writer and ensure clean goroutine exit before returning END_STREAM.
	_ = serverConn.Close()
	_ = clientBody.Close()
	<-upDone

	return clientReader.BytesRead(), downloadBytes
}

// handleConnectWithStats handles HTTP/1.1, HTTP/2, and HTTP/3 TCP CONNECT requests and tracks traffic statistics.
func (p *Proxy) handleConnectWithStats(w http.ResponseWriter, r *http.Request, username string) {
	var (
		hijacker http.Hijacker
		flusher  http.Flusher
		streamer http3.HTTPStreamer
		ok       bool
	)

	// Validate streaming/hijacking capability before dialing outbound to avoid wasted TCP dials.
	switch r.ProtoMajor {
	case 3:
		if !p.isHTTP3TCPConnectEnabled() {
			http.Error(w, "HTTP/3 TCP CONNECT disabled", http.StatusNotImplemented)
			return
		}
		streamer, ok = w.(http3.HTTPStreamer)
		if !ok {
			http.Error(w, "HTTP/3 streaming not supported", http.StatusInternalServerError)
			return
		}
		flusher, _ = w.(http.Flusher)
	case 2:
		flusher, ok = w.(http.Flusher)
		if !ok {
			http.Error(w, "HTTP/2 streaming not supported", http.StatusInternalServerError)
			return
		}
	default:
		hijacker, ok = w.(http.Hijacker)
		if !ok {
			http.Error(w, "hijacking not supported", http.StatusInternalServerError)
			return
		}
	}

	// Extract the host and port from the request URI (H2/H3 CONNECT puts host:port in r.Host / r.URL.Host).
	host := r.URL.Hostname()
	port := r.URL.Port()
	if host == "" && r.Host != "" {
		if h, pt, splitErr := net.SplitHostPort(r.Host); splitErr == nil {
			host, port = h, pt
		} else {
			host = r.Host
		}
	}
	if port == "" {
		port = "443"
	}

	incomingHops, _ := parseIncomingHops(r)

	// 通过路由管理器决定出站拨号器（direct / SOCKS5 家宽 / 二级 https-proxy）
	dialCtx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	outboundTag, dialer, resolvedIP, blockPrivate, routeErr := p.resolveTCPOutbound(dialCtx, host)
	if routeErr != nil || dialer == nil {
		log.Printf("[TCP] Route resolution failed for %s (outbound=%s): %v", host, outboundTag, routeErr)
		http.Error(w, "upstream route unavailable", http.StatusBadGateway)
		return
	}

	// Guard against SSRF into private/LAN networks on residential or cascaded upstreams
	// (blocks canonical IPs, non-canonical numeric IPv4, localhost, .local/.internal, and single-label hosts).
	if outboundTag != DirectOutboundTag && blockPrivate {
		if isBlockedHost(host, false) || (resolvedIP != nil && isBlockedUDPTarget(resolvedIP, false)) {
			http.Error(w, "private target address is blocked on upstream outbound", http.StatusForbidden)
			return
		}
	}

	// If CIDR routing resolved the domain and chose direct, dial that exact IP to avoid DNS drift.
	dialHost := host
	if outboundTag == DirectOutboundTag && resolvedIP != nil {
		dialHost = resolvedIP.String()
	}
	targetAddr := net.JoinHostPort(dialHost, port)
	var (
		conn net.Conn
		err  error
	)
	if hd, ok := dialer.(HopAwareDialer); ok {
		conn, err = hd.DialContextWithHops(dialCtx, "tcp", targetAddr, incomingHops)
	} else {
		conn, err = dialer.DialContext(dialCtx, "tcp", targetAddr)
	}
	if err != nil {
		// Fail-closed: never silently fall back to direct datacenter IP when a matched upstream fails.
		log.Printf("[TCP] Outbound dial failed for %s via %s: %v", host, outboundTag, err)
		http.Error(w, "failed to connect to target host", http.StatusBadGateway)
		return
	}
	defer conn.Close()

	// Extract the remote IP for GeoIP lookup (avoid attributing upstream proxy IP as target GeoIP).
	targetIP := ""
	if outboundTag == DirectOutboundTag {
		if tcpAddr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
			targetIP = tcpAddr.IP.String()
		} else if addr := conn.RemoteAddr(); addr != nil {
			if h, _, splitErr := net.SplitHostPort(addr.String()); splitErr == nil {
				targetIP = h
			}
		}
	} else if ip := net.ParseIP(host); ip != nil {
		targetIP = ip.String()
	}

	// Apply outbound TCP socket tuning
	p.applyTCPConnTuning(conn)

	var uploadBytes, downloadBytes uint64

	switch r.ProtoMajor {
	case 3:
		// RFC 9114 §4.4: send 200 OK headers and take over the HTTP/3 DATA stream.
		w.WriteHeader(http.StatusOK)
		if flusher != nil {
			flusher.Flush()
		}
		h3Conn := newH3ServerStreamConn(streamer.HTTPStream(), r.RemoteAddr)
		defer h3Conn.Close()
		uploadBytes, downloadBytes = relayTunnel(h3Conn, nil, conn, p.getBufferSize(), defaultHalfCloseTimeout)

	case 2:
		// RFC 7540 §8.3: send 200 OK with immediate Flush and stream bidirectionally over H2.
		w.WriteHeader(http.StatusOK)
		flusher.Flush()
		uploadBytes, downloadBytes = relayHTTP2Tunnel(r.Body, w, flusher, conn, p.getBufferSize(), defaultHalfCloseTimeout)

	default:
		// HTTP/1.1: Hijack客户端连接并返回200隧道建立响应（100% 保持 Shadowrocket 兼容）
		clientConn, clientBuf, err := hijacker.Hijack()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer clientConn.Close()

		// Send connection established message
		if _, err := clientConn.Write([]byte("HTTP/1.0 200 Connection established\r\n\r\n")); err != nil {
			return
		}

		// 解包 *tls.Conn 应用底层客户端 TCP KeepAlive 与 NoDelay 优化
		p.applyTCPConnTuning(clientConn)

		var bufferedClientData io.Reader
		if clientBuf != nil && clientBuf.Reader.Buffered() > 0 {
			bufferedClientData = io.LimitReader(clientBuf.Reader, int64(clientBuf.Reader.Buffered()))
		}

		uploadBytes, downloadBytes = relayTunnel(clientConn, bufferedClientData, conn, p.getBufferSize(), defaultHalfCloseTimeout)
	}

	// Track per-outbound traffic counters (direct vs residential / cascaded)
	if p.Router != nil {
		p.Router.RecordTraffic(outboundTag, uploadBytes, downloadBytes, 1)
	}

	// Record traffic to legacy StatsManager only when SQLite StatsDB is not active
	if p.StatsDB == nil && p.StatsManager != nil {
		p.StatsManager.RecordTraffic(username, uploadBytes+downloadBytes)
	}

	// Emit TrafficEvent to the new async collector
	if p.StatsCollector != nil {
		p.StatsCollector.Record(TrafficEvent{
			Username:  username,
			Domain:    host,
			TargetIP:  targetIP,
			Upload:    uploadBytes,
			Download:  downloadBytes,
			Timestamp: time.Now(),
		})
	}
}
