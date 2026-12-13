package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go/http3"
)

// mockSOCKS5Server is a lightweight RFC 1928 + RFC 1929 SOCKS5 test server supporting
// username/password auth, TCP CONNECT (including domain targets), and UDP ASSOCIATE.
type mockSOCKS5Server struct {
	ln           net.Listener
	user         string
	pass         string
	allowUDP     bool
	returnZeroIP bool // return 0.0.0.0 in UDP ASSOCIATE BND.ADDR to test IP substitution
	domainDial   func(host string, port int) (string, error)
	udpResolve   func(host string, port int) (*net.UDPAddr, error)

	mu              sync.Mutex
	seenTCPTargets  []string
	seenUDPTargets  []string
	udpRelays       []*net.UDPConn
	closed          bool
}

func startMockSOCKS5Server(t *testing.T, user, pass string, allowUDP bool) *mockSOCKS5Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock socks5: %v", err)
	}
	s := &mockSOCKS5Server{
		ln:           ln,
		user:         user,
		pass:         pass,
		allowUDP:     allowUDP,
		returnZeroIP: true,
	}
	go s.serve()
	t.Cleanup(func() { s.Close() })
	return s
}

func (s *mockSOCKS5Server) Addr() string { return s.ln.Addr().String() }

func (s *mockSOCKS5Server) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	relays := s.udpRelays
	s.udpRelays = nil
	s.mu.Unlock()
	_ = s.ln.Close()
	for _, r := range relays {
		_ = r.Close()
	}
}

func (s *mockSOCKS5Server) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handleConn(c)
	}
}

func (s *mockSOCKS5Server) handleConn(c net.Conn) {
	defer c.Close()
	var verN [2]byte
	if _, err := io.ReadFull(c, verN[:]); err != nil || verN[0] != 0x05 {
		return
	}
	methods := make([]byte, int(verN[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}

	if s.user != "" || s.pass != "" {
		hasUP := false
		for _, m := range methods {
			if m == 0x02 {
				hasUP = true
				break
			}
		}
		if !hasUP {
			_, _ = c.Write([]byte{0x05, 0xFF})
			return
		}
		_, _ = c.Write([]byte{0x05, 0x02})

		var authHdr [2]byte
		if _, err := io.ReadFull(c, authHdr[:]); err != nil {
			return
		}
		uBuf := make([]byte, int(authHdr[1]))
		if _, err := io.ReadFull(c, uBuf); err != nil {
			return
		}
		var pLen [1]byte
		if _, err := io.ReadFull(c, pLen[:]); err != nil {
			return
		}
		pBuf := make([]byte, int(pLen[0]))
		if _, err := io.ReadFull(c, pBuf); err != nil {
			return
		}
		if string(uBuf) != s.user || string(pBuf) != s.pass {
			_, _ = c.Write([]byte{0x01, 0x01})
			return
		}
		_, _ = c.Write([]byte{0x01, 0x00})
	} else {
		_, _ = c.Write([]byte{0x05, 0x00})
	}

	// Read request header
	var reqHdr [4]byte
	if _, err := io.ReadFull(c, reqHdr[:]); err != nil || reqHdr[0] != 0x05 {
		return
	}
	cmd := reqHdr[1]
	atyp := reqHdr[3]
	var host string
	switch atyp {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(c, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return
		}
		dom := make([]byte, int(l[0]))
		if _, err := io.ReadFull(c, dom); err != nil {
			return
		}
		host = string(dom)
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(c, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	default:
		return
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(c, portBuf[:]); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(portBuf[:]))

	switch cmd {
	case 0x01: // CONNECT
		s.mu.Lock()
		s.seenTCPTargets = append(s.seenTCPTargets, fmt.Sprintf("%s:%d", host, port))
		s.mu.Unlock()

		dialAddr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
		if s.domainDial != nil {
			mapped, err := s.domainDial(host, port)
			if err != nil {
				_, _ = c.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				return
			}
			dialAddr = mapped
		}
		up, err := net.DialTimeout("tcp", dialAddr, 5*time.Second)
		if err != nil {
			_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer up.Close()

		_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
		done := make(chan struct{})
		go func() {
			_, _ = io.Copy(up, c)
			_ = up.Close()
			close(done)
		}()
		_, _ = io.Copy(c, up)
		_ = c.Close()
		<-done

	case 0x03: // UDP ASSOCIATE
		if !s.allowUDP {
			_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		relayConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		if err != nil {
			_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		s.mu.Lock()
		s.udpRelays = append(s.udpRelays, relayConn)
		s.mu.Unlock()
		defer relayConn.Close()

		rport := relayConn.LocalAddr().(*net.UDPAddr).Port
		bndIP := [4]byte{127, 0, 0, 1}
		if s.returnZeroIP {
			bndIP = [4]byte{0, 0, 0, 0}
		}
		reply := []byte{0x05, 0x00, 0x00, 0x01, bndIP[0], bndIP[1], bndIP[2], bndIP[3], byte(rport >> 8), byte(rport)}
		if _, err := c.Write(reply); err != nil {
			return
		}

		// Relay UDP packets between client and destination until TCP control conn closes.
		outSock, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		if err != nil {
			return
		}
		defer outSock.Close()

		var clientMu sync.Mutex
		var clientAddr *net.UDPAddr

		go func() {
			buf := make([]byte, 8192)
			for {
				n, from, rerr := outSock.ReadFromUDP(buf)
				if rerr != nil {
					return
				}
				clientMu.Lock()
				ca := clientAddr
				clientMu.Unlock()
				if ca == nil {
					continue
				}
				hdr := []byte{0, 0, 0}
				pkt, err := appendSOCKS5Addr(hdr, "", from.IP, from.Port)
				if err != nil {
					continue
				}
				pkt = append(pkt, buf[:n]...)
				_, _ = relayConn.WriteToUDP(pkt, ca)
			}
		}()

		go func() {
			buf := make([]byte, 8192)
			for {
				n, from, rerr := relayConn.ReadFromUDP(buf)
				if rerr != nil {
					return
				}
				if n < 10 || buf[2] != 0 {
					continue
				}
				clientMu.Lock()
				clientAddr = from
				clientMu.Unlock()

				var dst *net.UDPAddr
				var payload []byte
				switch buf[3] {
				case 0x01:
					ip := make(net.IP, 4)
					copy(ip, buf[4:8])
					p := int(binary.BigEndian.Uint16(buf[8:10]))
					dst = &net.UDPAddr{IP: ip, Port: p}
					payload = buf[10:n]
					s.mu.Lock()
					s.seenUDPTargets = append(s.seenUDPTargets, dst.String())
					s.mu.Unlock()
				case 0x03:
					dlen := int(buf[4])
					if 5+dlen+2 > n {
						continue
					}
					dom := string(buf[5 : 5+dlen])
					p := int(binary.BigEndian.Uint16(buf[5+dlen : 5+dlen+2]))
					payload = buf[5+dlen+2 : n]
					s.mu.Lock()
					s.seenUDPTargets = append(s.seenUDPTargets, fmt.Sprintf("%s:%d", dom, p))
					s.mu.Unlock()
					if s.udpResolve != nil {
						dst, _ = s.udpResolve(dom, p)
					}
				}
				if dst != nil {
					_, _ = outSock.WriteToUDP(payload, dst)
				}
			}
		}()

		_, _ = io.Copy(io.Discard, c)
	default:
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	}
}

func TestRouterMatchingAndPriority(t *testing.T) {
	cfg := &Config{
		Upstreams: []UpstreamConfig{
			{Tag: "isp", Type: "socks5", Address: "127.0.0.1:1080"},
			{Tag: "rot", Type: "socks5", Address: "127.0.0.1:1081", UDPPolicy: "reject"},
		},
		Routing: RoutingConfig{
			DefaultOutbound: "direct",
			Rules: []RoutingRuleConfig{
				{Type: RuleTypeDomainSuffix, Value: "*.openai.com.", Outbound: "isp"},
				{Type: RuleTypeDomainSuffix, Value: "chat.openai.com", Outbound: "rot"},
				{Type: RuleTypeDomain, Value: "exact.chat.openai.com", Outbound: "isp"},
				{Type: RuleTypeDomainKeyword, Value: "anthropic", Outbound: "rot"},
				{Type: RuleTypeCIDR, Value: "104.18.0.0/16", Outbound: "rot"},
				{Type: RuleTypeCIDR, Value: "104.18.32.0/24", Outbound: "isp"},
			},
		},
	}

	rm, err := NewRouteManager(cfg, newSystemDialer(cfg), nil)
	if err != nil {
		t.Fatalf("NewRouteManager: %v", err)
	}
	defer rm.Close()

	cases := []struct {
		target string
		want   string
	}{
		{"exact.chat.openai.com", "isp"}, // exact > suffix
		{"sub.chat.openai.com", "rot"},   // longer suffix wins over openai.com
		{"api.openai.com", "isp"},        // suffix match
		{"openai.com", "isp"},            // apex matches suffix
		{"api.anthropic.com", "rot"},     // keyword match
		{"104.18.32.9", "isp"},           // /24 wins over /16
		{"104.18.1.9", "rot"},            // /16 match
		{"github.com", "direct"},         // fallback default
		{"8.8.8.8", "direct"},            // unmatched IP
	}

	for _, tc := range cases {
		dec := rm.Match(tc.target)
		if dec.Outbound != tc.want {
			t.Errorf("Match(%q) = %q (rule=%+v), want %q", tc.target, dec.Outbound, dec.Rule, tc.want)
		}
	}
}

func TestRoutingRulesDBAndHotReload(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "routing.db")
	db, err := NewStatsDB(dbPath)
	if err != nil {
		t.Fatalf("NewStatsDB: %v", err)
	}
	defer db.Close()

	cfg := &Config{
		Upstreams: []UpstreamConfig{
			{Tag: "isp", Type: "socks5", Address: "127.0.0.1:1080"},
			{Tag: "rot", Type: "socks5", Address: "127.0.0.1:1081"},
		},
		Routing: RoutingConfig{
			Rules: []RoutingRuleConfig{
				{Type: RuleTypeDomainSuffix, Value: "seed.example", Outbound: "isp"},
			},
		},
	}

	rm, err := NewRouteManager(cfg, newSystemDialer(cfg), db)
	if err != nil {
		t.Fatalf("NewRouteManager: %v", err)
	}
	defer rm.Close()

	if dec := rm.Match("a.seed.example"); dec.Outbound != "isp" {
		t.Fatalf("expected seed rule to match isp, got %q", dec.Outbound)
	}

	// Create new rule and verify hot reload takes effect immediately
	created, rev1, err := rm.CreateRule(RuleTypeDomainSuffix, ".chatgpt.com", "isp", "ChatGPT", true)
	if err != nil {
		t.Fatalf("CreateRule: %v", err)
	}
	if dec := rm.Match("ios.chatgpt.com"); dec.Outbound != "isp" {
		t.Fatalf("expected chatgpt.com to route to isp, got %q", dec.Outbound)
	}

	// Disable rule via UpdateRule and verify immediate fallback to direct
	_, rev2, err := rm.UpdateRule(created.ID, created.Type, created.Value, "rot", "disabled", false)
	if err != nil {
		t.Fatalf("UpdateRule: %v", err)
	}
	if rev2 <= rev1 {
		t.Fatalf("expected revision to increment: rev1=%d rev2=%d", rev1, rev2)
	}
	if dec := rm.Match("ios.chatgpt.com"); dec.Outbound != "direct" {
		t.Fatalf("expected disabled rule to fall back to direct, got %q", dec.Outbound)
	}

	// Batch import
	raw := "# comment\n.claude.ai\napi.perplexity.ai\n198.51.100.5\n198.51.100.0/24\n"
	ins, skipped, parseErrs, _, err := rm.BatchImportRules(raw, "rot", "batch")
	if err != nil || len(parseErrs) != 0 || ins != 4 || skipped != 0 {
		t.Fatalf("BatchImportRules unexpected: ins=%d skipped=%d parseErrs=%v err=%v", ins, skipped, parseErrs, err)
	}
	if dec := rm.Match("web.claude.ai"); dec.Outbound != "rot" {
		t.Fatalf("expected claude.ai -> rot, got %q", dec.Outbound)
	}
	if dec := rm.Match("198.51.100.5"); dec.Outbound != "rot" {
		t.Fatalf("expected 198.51.100.5 -> rot, got %q", dec.Outbound)
	}

	// Delete rule and verify it stays deleted on restart
	if del, _, err := rm.DeleteRule(created.ID); err != nil || !del {
		t.Fatalf("DeleteRule failed: del=%v err=%v", del, err)
	}
	rm2, err := NewRouteManager(cfg, newSystemDialer(cfg), db)
	if err != nil {
		t.Fatalf("second NewRouteManager: %v", err)
	}
	defer rm2.Close()
	if dec := rm2.Match("ios.chatgpt.com"); dec.Outbound != "direct" {
		t.Fatalf("deleted rule resurrected after reload: got %q", dec.Outbound)
	}
}

func TestSOCKS5DialerTCPAndUDPAssociate(t *testing.T) {
	// Local TCP echo server
	echoTCP, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo TCP: %v", err)
	}
	defer echoTCP.Close()
	go func() {
		for {
			c, err := echoTCP.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Local UDP echo server
	echoUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen echo UDP: %v", err)
	}
	defer echoUDP.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := echoUDP.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echoUDP.WriteToUDP(buf[:n], from)
		}
	}()

	socksSrv := startMockSOCKS5Server(t, "mock_user", "pwd_country-us_session-123", true)
	socksSrv.domainDial = func(host string, port int) (string, error) {
		if host == "remote.example.test" && port == 443 {
			return echoTCP.Addr().String(), nil
		}
		return "", fmt.Errorf("unexpected host %s:%d", host, port)
	}
	socksSrv.udpResolve = func(host string, port int) (*net.UDPAddr, error) {
		if host == "udp.example.test" && port == 443 {
			return echoUDP.LocalAddr().(*net.UDPAddr), nil
		}
		return nil, fmt.Errorf("unexpected udp host %s:%d", host, port)
	}

	d, err := newSOCKS5Dialer(UpstreamConfig{
		Tag:      "upstream-isp",
		Type:     "socks5",
		Address:  socksSrv.Addr(),
		Username: "mock_user",
		Password: "pwd_country-us_session-123",
	})
	if err != nil {
		t.Fatalf("newSOCKS5Dialer: %v", err)
	}

	// 1. TCP CONNECT with domain name (remote DNS via ATYP=0x03)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", "remote.example.test:443")
	if err != nil {
		t.Fatalf("SOCKS5 DialContext: %v", err)
	}
	_, _ = conn.Write([]byte("ping-tcp"))
	buf := make([]byte, 16)
	n, err := io.ReadFull(conn, buf[:8])
	_ = conn.Close()
	if err != nil || string(buf[:n]) != "ping-tcp" {
		t.Fatalf("TCP echo mismatch: n=%d got=%q err=%v", n, string(buf[:n]), err)
	}

	// 2. UDP ASSOCIATE with 0.0.0.0 BND.ADDR substitution + WriteDomainTo (ATYP=0x03)
	pc, err := d.ListenPacket(ctx)
	if err != nil {
		t.Fatalf("SOCKS5 ListenPacket: %v", err)
	}
	defer pc.Close()
	dpc, ok := pc.(DomainPacketConn)
	if !ok {
		t.Fatalf("expected DomainPacketConn")
	}
	if _, err := dpc.WriteDomainTo([]byte("ping-udp-domain"), "udp.example.test", 443); err != nil {
		t.Fatalf("WriteDomainTo: %v", err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	rbuf := make([]byte, 1024)
	rn, from, err := pc.ReadFrom(rbuf)
	if err != nil || string(rbuf[:rn]) != "ping-udp-domain" || from == nil {
		t.Fatalf("UDP echo mismatch: n=%d got=%q from=%v err=%v", rn, string(rbuf[:rn]), from, err)
	}

	// 3. Probe on UDP-enabled server vs TCP-only server
	probeOK := d.Probe(ctx)
	if !probeOK.TCPOK || !probeOK.UDPOK {
		t.Fatalf("expected Probe TCPOK+UDPOK, got %+v", probeOK)
	}

	tcpOnlySrv := startMockSOCKS5Server(t, "u", "p", false)
	d2, _ := newSOCKS5Dialer(UpstreamConfig{
		Tag:      "upstream-rot",
		Type:     "socks5",
		Address:  tcpOnlySrv.Addr(),
		Username: "u",
		Password: "p",
	})
	probeTCPOnly := d2.Probe(ctx)
	if !probeTCPOnly.TCPOK || probeTCPOnly.UDPOK {
		t.Fatalf("expected TCPOK=true UDPOK=false on TCP-only socks5, got %+v", probeTCPOnly)
	}

	// 4. Wrong password must fail
	dBad, _ := newSOCKS5Dialer(UpstreamConfig{
		Tag:      "bad",
		Type:     "socks5",
		Address:  socksSrv.Addr(),
		Username: "mock_user",
		Password: "wrong",
	})
	if _, err := dBad.DialContext(ctx, "tcp", "remote.example.test:443"); err == nil {
		t.Fatalf("expected auth failure with wrong password")
	}
}

func startTestHTTPSProxyInstance(t *testing.T, pki *testPKI, prx *Proxy) (addr string, closeFn func()) {
	t.Helper()
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen TCP: %v", err)
	}
	port := tcpLn.Addr().(*net.TCPAddr).Port

	udpLn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: port})
	if err != nil {
		_ = tcpLn.Close()
		t.Fatalf("listen UDP on same port %d: %v", port, err)
	}

	srv := &http.Server{
		Handler: prx,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{pki.serverCert},
			ClientCAs:    pki.caPool,
			ClientAuth:   tls.RequestClientCert,
			NextProtos:   []string{"http/1.1"},
		},
	}
	tlsLn := tls.NewListener(tcpLn, srv.TLSConfig)
	go func() { _ = srv.Serve(tlsLn) }()

	h3Srv, h3Tr, err := newHTTP3ServerOnConn(prx.Config, pki.serverCert, pki.caPool, prx, udpLn)
	if err != nil {
		_ = srv.Close()
		_ = udpLn.Close()
		t.Fatalf("start HTTP/3: %v", err)
	}

	return fmt.Sprintf("127.0.0.1:%d", port), func() {
		_ = h3Srv.Close()
		_ = h3Tr.Close()
		_ = udpLn.Close()
		_ = srv.Close()
	}
}

func dialTLSConnect(t *testing.T, proxyAddr string, pki *testPKI, target string, extraHeaders http.Header) (net.Conn, *http.Response, error) {
	t.Helper()
	raw, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		return nil, nil, err
	}
	tlsConn := tls.Client(raw, &tls.Config{
		Certificates: []tls.Certificate{pki.clientCert},
		RootCAs:      pki.caPool,
		ServerName:   "localhost",
		NextProtos:   []string{"http/1.1"},
	})
	if err := tlsConn.Handshake(); err != nil {
		_ = raw.Close()
		return nil, nil, err
	}
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: target},
		Host:   target,
		Header: extraHeaders,
	}
	if req.Header == nil {
		req.Header = make(http.Header)
	}
	if err := req.Write(tlsConn); err != nil {
		_ = tlsConn.Close()
		return nil, nil, err
	}
	br := bufio.NewReader(tlsConn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		_ = tlsConn.Close()
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		_ = tlsConn.Close()
		return nil, resp, nil
	}
	return &bufferedTLSConn{tlsConn: tlsConn, br: br}, resp, nil
}

func TestCascadedHTTPSProxyTCPAndMASQUEUDPAndLoopPrevention(t *testing.T) {
	pki := generateTestPKI(t)

	// Echo TCP & UDP targets behind Exit proxy
	echoTCP, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo TCP: %v", err)
	}
	defer echoTCP.Close()
	go func() {
		for {
			c, err := echoTCP.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	echoUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen echo UDP: %v", err)
	}
	defer echoUDP.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := echoUDP.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echoUDP.WriteToUDP(append([]byte("EXIT:"), buf[:n]...), from)
		}
	}()

	// 1. Start Exit https-proxy (allow private UDP so localhost echo works in tests)
	exitCfg := &Config{
		Server: ServerConfig{
			HTTP3: HTTP3Config{AllowPrivateUDP: true},
		},
		Routing: RoutingConfig{MaxHops: 3},
	}
	exitCfg.applyHTTP3Defaults()
	exitCfg.applyOutboundDefaults()
	exitCfg.applyRoutingDefaults()

	var exitDialHits atomic.Int32
	exitBaseDialer := newSystemDialer(exitCfg)
	exitProxy := &Proxy{
		Config:         exitCfg,
		CACertPool:     pki.caPool,
		OutboundDialer: &countingDirectDialer{inner: exitBaseDialer, hits: &exitDialHits, udpTarget: echoUDP.LocalAddr().(*net.UDPAddr), tcpTarget: echoTCP.Addr().String()},
	}
	exitAddr, closeExit := startTestHTTPSProxyInstance(t, pki, exitProxy)
	defer closeExit()

	// 2. Start Entry https-proxy configured with Exit https-proxy as upstream "home-exit"
	//    plus a reject-UDP SOCKS5 upstream "rot-no-udp" and a dead upstream "dead-socks"
	entryCfg := &Config{
		Server: ServerConfig{
			HTTP3: HTTP3Config{AllowPrivateUDP: true},
		},
		Upstreams: []UpstreamConfig{
			{
				Tag:        "rot-no-udp",
				Type:       "socks5",
				Address:    "127.0.0.1:1",
				UDPPolicy:  "reject",
				DialTimeout: 2,
			},
			{
				Tag:        "dead-socks",
				Type:       "socks5",
				Address:    "127.0.0.1:1",
				UDPPolicy:  "proxy",
				DialTimeout: 1,
			},
		},
		Routing: RoutingConfig{
			DefaultOutbound: "direct",
			MaxHops:         3,
		},
	}
	entryCfg.applyHTTP3Defaults()
	entryCfg.applyOutboundDefaults()
	entryCfg.applyRoutingDefaults()

	entryDirect := newSystemDialer(entryCfg)
	entryRM, err := NewRouteManager(entryCfg, entryDirect, nil)
	if err != nil {
		t.Fatalf("NewRouteManager: %v", err)
	}
	defer entryRM.Close()

	// Inject in-memory TLS certs for the cascaded https-proxy upstream (avoids temp PEM files)
	blockPrivFalse := false
	cascadeDialer := newHTTPSProxyDialerWithTLS(
		"home-exit", exitAddr, "localhost", UDPPolicyProxy, "masque-bind",
		5*time.Second, blockPrivFalse,
		[]tls.Certificate{pki.clientCert}, pki.caPool, false,
	)
	entryRM.outbounds["home-exit"] = cascadeDialer
	entryRM.upstreamOrder = append(entryRM.upstreamOrder, "home-exit")
	entryRM.upstreamCfgs["home-exit"] = UpstreamConfig{
		Tag:          "home-exit",
		Type:         "https-proxy",
		Address:      exitAddr,
		ServerName:   "localhost",
		UDPPolicy:    UDPPolicyProxy,
		UDPMode:      "masque-bind",
		BlockPrivate: &blockPrivFalse,
	}

	if _, _, err := entryRM.CreateRule(RuleTypeDomainSuffix, "claude.test", "home-exit", "cascade", true); err != nil {
		t.Fatalf("CreateRule home-exit: %v", err)
	}
	if _, _, err := entryRM.CreateRule(RuleTypeDomainSuffix, "rejectudp.test", "rot-no-udp", "no-udp", true); err != nil {
		t.Fatalf("CreateRule rot-no-udp: %v", err)
	}
	if _, _, err := entryRM.CreateRule(RuleTypeDomainSuffix, "dead.test", "dead-socks", "fail-closed", true); err != nil {
		t.Fatalf("CreateRule dead-socks: %v", err)
	}

	entryProxy := &Proxy{
		Config:         entryCfg,
		CACertPool:     pki.caPool,
		OutboundDialer: entryDirect,
		Router:         entryRM,
	}
	entryAddr, closeEntry := startTestHTTPSProxyInstance(t, pki, entryProxy)
	defer closeEntry()

	// Subtest A: Cascaded TCP CONNECT Entry -> Exit -> Echo TCP
	t.Run("cascaded TCP CONNECT", func(t *testing.T) {
		beforeHits := exitDialHits.Load()
		conn, resp, err := dialTLSConnect(t, entryAddr, pki, "api.claude.test:443", nil)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("cascaded CONNECT failed: resp=%v err=%v", resp, err)
		}
		_, _ = conn.Write([]byte("hello-cascade-tcp"))
		buf := make([]byte, 32)
		n, err := io.ReadFull(conn, buf[:17])
		_ = conn.Close()
		if err != nil || string(buf[:n]) != "hello-cascade-tcp" {
			t.Fatalf("unexpected TCP cascade payload: %q err=%v", string(buf[:n]), err)
		}
		if exitDialHits.Load() <= beforeHits {
			t.Fatalf("expected request to traverse Exit proxy")
		}
	})

	// Subtest B: Fail-Closed on dead upstream (must return 502, never direct)
	t.Run("fail-closed on dead upstream", func(t *testing.T) {
		_, resp, err := dialTLSConnect(t, entryAddr, pki, "app.dead.test:443", nil)
		if err != nil {
			t.Fatalf("dial error: %v", err)
		}
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("expected 502 Bad Gateway on dead upstream, got %d", resp.StatusCode)
		}
	})

	// Subtest C: Loop prevention returns 508 Loop Detected
	t.Run("loop prevention 508", func(t *testing.T) {
		hdr := http.Header{proxyHopsHeader: []string{"3"}}
		_, resp, err := dialTLSConnect(t, entryAddr, pki, "api.claude.test:443", hdr)
		if err != nil {
			t.Fatalf("dial error: %v", err)
		}
		if resp.StatusCode != http.StatusLoopDetected {
			t.Fatalf("expected 508 Loop Detected, got %d", resp.StatusCode)
		}
	})

	// Subtest D: Probe cascaded https-proxy upstream (TCP + HTTP/3 MASQUE)
	t.Run("probe cascaded https-proxy", func(t *testing.T) {
		pr, err := entryRM.ProbeOutbound(context.Background(), "home-exit")
		if err != nil {
			t.Fatalf("ProbeOutbound: %v", err)
		}
		if !pr.TCPOK || !pr.UDPOK {
			t.Fatalf("expected TCPOK+UDPOK for cascaded https-proxy, got %+v", pr)
		}
	})

	// Subtest E: Cascaded HTTP/3 MASQUE connect-udp-bind Entry -> Exit -> Echo UDP
	t.Run("cascaded MASQUE connect-udp-bind", func(t *testing.T) {
		qconn, cc := dialTestHTTP3Client(t, entryAddr, pki.caPool, &pki.clientCert)
		defer qconn.CloseWithError(0, "done")

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		rstr, err := cc.OpenRequestStream(ctx)
		if err != nil {
			t.Fatalf("OpenRequestStream: %v", err)
		}
		req := &http.Request{
			Method: http.MethodConnect,
			Proto:  masqueProtoConnectUDPBind,
			Host:   "localhost",
			URL:    &url.URL{Scheme: "https", Host: "localhost", Path: "/.well-known/masque/udp/*/*/"},
			Header: http.Header{http3.CapsuleProtocolHeader: []string{"?1"}},
		}
		if err := rstr.SendRequestHeader(req); err != nil {
			t.Fatalf("SendRequestHeader: %v", err)
		}
		resp, err := rstr.ReadResponse()
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("MASQUE bind failed: resp=%v err=%v", resp, err)
		}

		// Send domain datagram targeting "udp.claude.test:<echoUDPPort>" -> routed to Exit https-proxy!
		echoUDPPort := echoUDP.LocalAddr().(*net.UDPAddr).Port
		frame, err := encodeBindDomainDatagram(nil, "udp.claude.test", echoUDPPort, []byte("hello-h3-cascade"))
		if err != nil {
			t.Fatalf("encodeBindDomainDatagram: %v", err)
		}
		if err := rstr.SendDatagram(frame); err != nil {
			t.Fatalf("SendDatagram: %v", err)
		}

		gotFrame, err := rstr.ReceiveDatagram(ctx)
		if err != nil {
			t.Fatalf("ReceiveDatagram: %v", err)
		}
		_, _, _, payload, known, err := decodeBindDatagram(gotFrame)
		if err != nil || !known {
			t.Fatalf("decodeBindDatagram: err=%v known=%v", err, known)
		}
		if string(payload) != "EXIT:hello-h3-cascade" {
			t.Fatalf("expected EXIT:hello-h3-cascade, got %q", string(payload))
		}
	})

	// Subtest F: MASQUE single connect-udp with udp_policy=reject returns 502 (prevents VPS IP leak)
	t.Run("MASQUE connect-udp reject policy", func(t *testing.T) {
		qconn, cc := dialTestHTTP3Client(t, entryAddr, pki.caPool, &pki.clientCert)
		defer qconn.CloseWithError(0, "done")

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		rstr, err := cc.OpenRequestStream(ctx)
		if err != nil {
			t.Fatalf("OpenRequestStream: %v", err)
		}
		req := &http.Request{
			Method: http.MethodConnect,
			Proto:  masqueProtoConnectUDP,
			Host:   "localhost",
			URL:    &url.URL{Scheme: "https", Host: "localhost", Path: "/.well-known/masque/udp/api.rejectudp.test/443/"},
			Header: http.Header{http3.CapsuleProtocolHeader: []string{"?1"}},
		}
		if err := rstr.SendRequestHeader(req); err != nil {
			t.Fatalf("SendRequestHeader: %v", err)
		}
		resp, err := rstr.ReadResponse()
		if err != nil {
			t.Fatalf("ReadResponse: %v", err)
		}
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("expected 502 on udp_policy=reject, got %d", resp.StatusCode)
		}
	})
}

type countingDirectDialer struct {
	inner     OutboundDialer
	hits      *atomic.Int32
	tcpTarget string
	udpTarget *net.UDPAddr
}

func (c *countingDirectDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	c.hits.Add(1)
	if strings.HasPrefix(addr, "api.claude.test:") {
		return c.inner.DialContext(ctx, network, c.tcpTarget)
	}
	return c.inner.DialContext(ctx, network, addr)
}

func (c *countingDirectDialer) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	return c.inner.ListenPacket(ctx)
}

func (c *countingDirectDialer) ResolveUDPAddr(ctx context.Context, host string, port int) (*net.UDPAddr, error) {
	if host == "udp.claude.test" && c.udpTarget != nil {
		return &net.UDPAddr{IP: c.udpTarget.IP, Port: port}, nil
	}
	return c.inner.ResolveUDPAddr(ctx, host, port)
}

func (c *countingDirectDialer) Close() error { return c.inner.Close() }

func TestV2RoutingAPIAndCredentialMasking(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "api_routing.db")
	db, err := NewStatsDB(dbPath)
	if err != nil {
		t.Fatalf("NewStatsDB: %v", err)
	}
	defer db.Close()

	socksSrv := startMockSOCKS5Server(t, "secret_user", "super_secret_password_999", true)
	cfg := &Config{
		Upstreams: []UpstreamConfig{
			{
				Tag:      "upstream-us",
				Type:     "socks5",
				Address:  socksSrv.Addr(),
				Username: "secret_user",
				Password: "super_secret_password_999",
			},
		},
	}
	rm, err := NewRouteManager(cfg, newSystemDialer(cfg), db)
	if err != nil {
		t.Fatalf("NewRouteManager: %v", err)
	}
	defer rm.Close()

	mux := http.NewServeMux()
	registerV2RoutingAPI(mux, rm)

	// 1. GET /api/v2/routing/outbounds must NEVER leak password
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v2/routing/outbounds", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET outbounds: status %d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "super_secret_password_999") {
		t.Fatalf("SECURITY VIOLATION: password leaked in /api/v2/routing/outbounds response!")
	}

	// 2. POST single rule (must include X-Requested-With + application/json)
	newJSONReq := func(method, target, body string) *http.Request {
		var r io.Reader
		if body != "" {
			r = bytes.NewBufferString(body)
		}
		req := httptest.NewRequest(method, target, r)
		req.Header.Set("X-Requested-With", "fetch")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		return req
	}

	// CSRF guards must reject text/plain form submissions, missing custom header, and cross-site Sec-Fetch-Site
	csrfFormReq := httptest.NewRequest(http.MethodPost, "/api/v2/routing/rules", bytes.NewBufferString(`{"type":"domain","value":"evil.com","outbound":"direct"}`))
	csrfFormReq.Header.Set("Content-Type", "text/plain")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, csrfFormReq)
	if rec.Code != http.StatusForbidden && rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected CSRF text/plain POST to be rejected, got %d", rec.Code)
	}

	csrfCrossSiteReq := newJSONReq(http.MethodPost, "/api/v2/routing/rules", `{"type":"domain","value":"evil.com","outbound":"direct"}`)
	csrfCrossSiteReq.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, csrfCrossSiteReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected cross-site POST to be rejected with 403, got %d", rec.Code)
	}

	body := `{"type":"domain_suffix","value":".openai.com","outbound":"upstream-us","note":"OpenAI"}`
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, newJSONReq(http.MethodPost, "/api/v2/routing/rules", body))
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST rule: status %d body=%s", rec.Code, rec.Body.String())
	}

	var createResp struct {
		Success bool `json:"success"`
		Data    struct {
			Rule RoutingRule `json:"rule"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &createResp); err != nil || createResp.Data.Rule.ID <= 0 {
		t.Fatalf("decode createResp failed: %v body=%s", err, rec.Body.String())
	}
	ruleID := createResp.Data.Rule.ID

	// 3. GET /api/v2/routing/match
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v2/routing/match?target=api.openai.com&proto=udp", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"outbound":"upstream-us"`) {
		t.Fatalf("GET match failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 4. POST batch import
	batchBody := `{"raw":".chatgpt.com\n104.18.0.0/16","outbound":"upstream-us","note":"batch"}`
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, newJSONReq(http.MethodPost, "/api/v2/routing/rules", batchBody))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"inserted":2`) {
		t.Fatalf("POST batch failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 5a. PUT with stale expected_updated_at must return 409 Conflict
	stalePut := `{"type":"domain_suffix","value":"openai.com","outbound":"upstream-us","enabled":false,"note":"stale","expected_updated_at":"1999-01-01 00:00:00"}`
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, newJSONReq(http.MethodPut, fmt.Sprintf("/api/v2/routing/rules/%d", ruleID), stalePut))
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict for stale expected_updated_at, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 5b. PUT update rule (disable) with current updated_at
	putBody := fmt.Sprintf(`{"type":"domain_suffix","value":"openai.com","outbound":"upstream-us","enabled":false,"note":"paused","expected_updated_at":%q}`, createResp.Data.Rule.UpdatedAt)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, newJSONReq(http.MethodPut, fmt.Sprintf("/api/v2/routing/rules/%d", ruleID), putBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT rule failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 6. POST probe outbound
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, newJSONReq(http.MethodPost, "/api/v2/routing/outbounds/test", `{"tag":"upstream-us"}`))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"tcp_ok":true`) || !strings.Contains(rec.Body.String(), `"udp_ok":true`) {
		t.Fatalf("POST probe failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 7. DELETE rule
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, newJSONReq(http.MethodDelete, fmt.Sprintf("/api/v2/routing/rules/%d", ruleID), ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE rule failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 8. Admin security middleware adds clickjacking headers
	wrapped := adminSecurityMiddleware(mux)
	rec = httptest.NewRecorder()
	wrapped.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v2/routing/outbounds", nil))
	if rec.Header().Get("X-Frame-Options") != "DENY" || !strings.Contains(rec.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatalf("missing clickjacking protection headers: XFO=%q CSP=%q", rec.Header().Get("X-Frame-Options"), rec.Header().Get("Content-Security-Policy"))
	}
}

func TestCodexReviewRegressions(t *testing.T) {
	t.Run("deleting last rule does not resurrect config seed rules on restart", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "seed.db")
		db, err := NewStatsDB(dbPath)
		if err != nil {
			t.Fatalf("NewStatsDB: %v", err)
		}
		defer db.Close()

		cfg := &Config{
			Upstreams: []UpstreamConfig{{Tag: "isp", Type: "socks5", Address: "127.0.0.1:1080"}},
			Routing: RoutingConfig{
				Rules: []RoutingRuleConfig{{Type: RuleTypeDomainSuffix, Value: "once.example", Outbound: "isp"}},
			},
		}
		rm, err := NewRouteManager(cfg, newSystemDialer(cfg), db)
		if err != nil {
			t.Fatalf("NewRouteManager: %v", err)
		}
		rules, _ := rm.ListRules()
		if len(rules) != 1 {
			t.Fatalf("expected 1 seeded rule, got %d", len(rules))
		}
		if _, _, err := rm.DeleteRule(rules[0].ID); err != nil {
			t.Fatalf("DeleteRule: %v", err)
		}
		_ = rm.Close()

		// Restart with the exact same config containing seed rules
		rm2, err := NewRouteManager(cfg, newSystemDialer(cfg), db)
		if err != nil {
			t.Fatalf("second NewRouteManager: %v", err)
		}
		defer rm2.Close()
		rules2, _ := rm2.ListRules()
		if len(rules2) != 0 {
			t.Fatalf("expected 0 rules after deleting all rules and restarting, got %d", len(rules2))
		}
	})

	t.Run("rule pointing to removed upstream stays fail-closed instead of leaking to direct", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "removed_up.db")
		db, err := NewStatsDB(dbPath)
		if err != nil {
			t.Fatalf("NewStatsDB: %v", err)
		}
		defer db.Close()

		// Initially configure "isp" and save a rule targeting it
		cfg1 := &Config{
			Upstreams: []UpstreamConfig{{Tag: "isp", Type: "socks5", Address: "127.0.0.1:1080"}},
		}
		rm1, err := NewRouteManager(cfg1, newSystemDialer(cfg1), db)
		if err != nil {
			t.Fatalf("rm1: %v", err)
		}
		if _, _, err := rm1.CreateRule(RuleTypeDomainSuffix, "sensitive.test", "isp", "", true); err != nil {
			t.Fatalf("CreateRule: %v", err)
		}
		_ = rm1.Close()

		// Restart with "isp" removed from config.json
		cfg2 := &Config{}
		rm2, err := NewRouteManager(cfg2, newSystemDialer(cfg2), db)
		if err != nil {
			t.Fatalf("rm2: %v", err)
		}
		defer rm2.Close()

		dec := rm2.Match("api.sensitive.test")
		if !dec.Matched || dec.Outbound != "isp" {
			t.Fatalf("expected removed upstream rule to remain matched for fail-closed, got %+v", dec)
		}
		if _, ok := rm2.GetOutbound(dec.Outbound); ok {
			t.Fatalf("expected GetOutbound('isp') to fail")
		}
		// Admin should still be able to disable the orphaned rule without changing its outbound
		rules2, _ := rm2.ListRules()
		if len(rules2) != 1 {
			t.Fatalf("expected 1 rule, got %d", len(rules2))
		}
		if _, _, err := rm2.UpdateRule(rules2[0].ID, rules2[0].Type, rules2[0].Value, rules2[0].Outbound, "paused", false); err != nil {
			t.Fatalf("expected disabling orphaned rule to succeed, got %v", err)
		}
		// Re-enabling an orphaned rule pointing to a non-existent outbound must be rejected
		if _, _, err := rm2.UpdateRule(rules2[0].ID, rules2[0].Type, rules2[0].Value, rules2[0].Outbound, "reenable", true); err == nil {
			t.Fatalf("expected re-enabling orphaned rule to fail")
		}
	})

	t.Run("extractMatchHost handles IPv6 literals, bracketed ports, and URLs", func(t *testing.T) {
		cases := map[string]string{
			"[2001:db8::1]:443":            "2001:db8::1",
			"https://[2001:db8::1]:8443/a": "2001:db8::1",
			"2001:db8::1":                  "2001:db8::1",
			"https://api.openai.com:443/v1": "api.openai.com",
			"104.18.0.1:443":               "104.18.0.1",
		}
		for in, want := range cases {
			if got := extractMatchHost(in); got != want {
				t.Errorf("extractMatchHost(%q) = %q, want %q", in, got, want)
			}
		}
	})

	t.Run("isBlockedHost blocks localhost, single-label, internal, and non-canonical numeric IPs", func(t *testing.T) {
		blocked := []string{
			"localhost",
			"sub.localhost",
			"nas.local",
			"metadata.google.internal",
			"router.home.arpa",
			"intranet",
			"127.1",
			"0177.0.0.1",
			"0x7f000001",
			"2130706433",
			"169.254.169.254",
			"::1",
		}
		for _, h := range blocked {
			if !isBlockedHost(h, false) {
				t.Errorf("expected isBlockedHost(%q, false) == true", h)
			}
		}
		allowed := []string{"api.openai.com", "chatgpt.com", "8.8.8.8", "2606:4700:4700::1111"}
		for _, h := range allowed {
			if isBlockedHost(h, false) {
				t.Errorf("expected isBlockedHost(%q, false) == false", h)
			}
		}
	})

	t.Run("NormalizeRoutingRule unmaps IPv4-mapped IPv6 CIDR", func(t *testing.T) {
		_, val, err := NormalizeRoutingRule(RuleTypeCIDR, "::ffff:10.0.0.1/104")
		if err != nil || val != "10.0.0.0/8" {
			t.Fatalf("expected 10.0.0.0/8, got %q err=%v", val, err)
		}
	})

	t.Run("SOCKS5 UDP ASSOCIATE rejects malicious private BND.ADDR differing from server IP", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			buf := make([]byte, 32)
			_, _ = c.Read(buf)
			_, _ = c.Write([]byte{0x05, 0x00})
			_, _ = c.Read(buf)
			// Maliciously claim UDP relay is cloud metadata 169.254.169.254:53
			_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 169, 254, 169, 254, 0x00, 0x35})
		}()

		d, _ := newSOCKS5Dialer(UpstreamConfig{Tag: "evil", Type: "socks5", Address: ln.Addr().String()})
		if pc, err := d.ListenPacket(context.Background()); err == nil {
			_ = pc.Close()
			t.Fatalf("expected ListenPacket to reject malicious BND.ADDR 169.254.169.254")
		}
	})

	t.Run("in-memory UpdateRule rejects duplicate normalized key", func(t *testing.T) {
		cfg := &Config{
			Upstreams: []UpstreamConfig{{Tag: "isp", Type: "socks5", Address: "127.0.0.1:1080"}},
		}
		rm, err := NewRouteManager(cfg, newSystemDialer(cfg), nil)
		if err != nil {
			t.Fatalf("NewRouteManager: %v", err)
		}
		defer rm.Close()

		r1, _, err := rm.CreateRule(RuleTypeDomainSuffix, "a.example", "isp", "", true)
		if err != nil {
			t.Fatalf("r1: %v", err)
		}
		r2, _, err := rm.CreateRule(RuleTypeDomainSuffix, "b.example", "isp", "", true)
		if err != nil {
			t.Fatalf("r2: %v", err)
		}
		if _, _, err := rm.UpdateRule(r2.ID, RuleTypeDomainSuffix, "a.example", "isp", "", true); err == nil {
			t.Fatalf("expected duplicate error updating r2 to r1's value")
		}
		// Updating r1 in place with same key must still succeed
		if _, _, err := rm.UpdateRule(r1.ID, RuleTypeDomainSuffix, "a.example", "isp", "renamed", true); err != nil {
			t.Fatalf("unexpected error updating r1 in place: %v", err)
		}
	})

	t.Run("https-proxy rejects unsupported udp_mode masque-single", func(t *testing.T) {
		_, err := newHTTPSProxyDialer(UpstreamConfig{
			Tag:     "h3",
			Type:    "https-proxy",
			Address: "127.0.0.1:9443",
			UDPMode: "masque-single",
		})
		if err == nil {
			t.Fatalf("expected error for unsupported udp_mode masque-single")
		}
	})

	t.Run("concurrent CreateRule and ReloadRules stays consistent with race detector", func(t *testing.T) {
		cfg := &Config{
			Upstreams: []UpstreamConfig{{Tag: "isp", Type: "socks5", Address: "127.0.0.1:1080"}},
		}
		rm, err := NewRouteManager(cfg, newSystemDialer(cfg), nil)
		if err != nil {
			t.Fatalf("NewRouteManager: %v", err)
		}
		defer rm.Close()

		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				_, _, _ = rm.CreateRule(RuleTypeDomain, fmt.Sprintf("host%d.example", idx), "isp", "", true)
			}(i)
		}
		wg.Wait()
		for i := 0; i < 8; i++ {
			if dec := rm.Match(fmt.Sprintf("host%d.example", i)); dec.Outbound != "isp" {
				t.Fatalf("expected host%d.example -> isp after concurrent reload, got %+v", i, dec)
			}
		}
	})
}
