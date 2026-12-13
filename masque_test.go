package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"

	"https-proxy/internal/congestion/bbr"
)

type testPKI struct {
	caPool       *x509.CertPool
	serverCert   tls.Certificate
	clientCert   tls.Certificate
	disabledCert tls.Certificate
}

func generateTestPKI(t *testing.T) *testPKI {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Proxy CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	signLeaf := func(serial int64, cn string, isServer bool) tls.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate leaf key: %v", err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
		}
		if isServer {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
			tmpl.DNSNames = []string{"localhost"}
		} else {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatalf("sign leaf %s: %v", cn, err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyBytes, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatalf("marshal key: %v", err)
		}
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatalf("load leaf pair: %v", err)
		}
		return pair
	}

	return &testPKI{
		caPool:       caPool,
		serverCert:   signLeaf(2, "localhost", true),
		clientCert:   signLeaf(3, "alice", false),
		disabledCert: signLeaf(4, "bob-disabled", false),
	}
}

func dialTestHTTP3Client(t *testing.T, addr string, caPool *x509.CertPool, clientCert *tls.Certificate) (*quic.Conn, *http3.ClientConn) {
	t.Helper()
	tlsConf := &tls.Config{
		RootCAs:    caPool,
		ServerName: "localhost",
		NextProtos: []string{http3.NextProtoH3},
		MinVersion: tls.VersionTLS13,
	}
	if clientCert != nil {
		tlsConf.Certificates = []tls.Certificate{*clientCert}
	}
	quicConf := &quic.Config{
		EnableDatagrams:   true,
		InitialPacketSize: masqueQUICInitPktSize,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	qconn, err := quic.DialAddr(ctx, addr, tlsConf, quicConf)
	if err != nil {
		t.Fatalf("quic dial %s: %v", addr, err)
	}
	bbr.UseBBR(qconn, bbr.ProfileStandard)
	tr := &http3.Transport{EnableDatagrams: true}
	cc := tr.NewClientConn(qconn)
	select {
	case <-cc.ReceivedSettings():
	case <-ctx.Done():
		t.Fatalf("timed out waiting for HTTP/3 settings")
	}
	return qconn, cc
}

func TestMASQUECodecAndSSRFGuard(t *testing.T) {
	host, port, err := parseConnectUDPPath("/.well-known/masque/udp/dns.google/53/")
	if err != nil || host != "dns.google" || port != 53 {
		t.Fatalf("parse domain path failed: host=%q port=%d err=%v", host, port, err)
	}

	host, port, err = parseConnectUDPPath("/.well-known/masque/udp/%5B2001%3Adb8%3A%3A1%5D/443/")
	if err != nil || host != "2001:db8::1" || port != 443 {
		t.Fatalf("parse IPv6 path failed: host=%q port=%d err=%v", host, port, err)
	}

	if _, _, err := parseConnectUDPPath("/.well-known/masque/udp/example.com/0/"); err == nil {
		t.Fatalf("expected error for port 0")
	}

	// Bind datagram IPv4 round-trip
	frame, err := encodeBindDatagram(nil, &net.UDPAddr{IP: net.ParseIP("8.8.8.8"), Port: 53}, []byte("hello"))
	if err != nil {
		t.Fatalf("encodeBindDatagram: %v", err)
	}
	h, ip, p, payload, known, err := decodeBindDatagram(frame)
	if err != nil || !known || h != "" || !ip.Equal(net.ParseIP("8.8.8.8")) || p != 53 || string(payload) != "hello" {
		t.Fatalf("decodeBindDatagram mismatch: h=%q ip=%v p=%d payload=%q known=%v err=%v", h, ip, p, payload, known, err)
	}

	// Bind datagram port 0 rejected
	if _, err := encodeBindDatagram(nil, &net.UDPAddr{IP: net.ParseIP("8.8.8.8"), Port: 0}, []byte("x")); err == nil {
		t.Fatalf("expected error for port 0 in encodeBindDatagram")
	}

	// SSRF guard checks (expanded RFC 6890 blocklist)
	for _, blocked := range []string{
		"0.0.0.0",
		"0.1.2.3",
		"10.88.0.2",
		"100.64.0.1",
		"127.0.0.1",
		"169.254.169.254",
		"172.16.0.1",
		"192.0.0.1",
		"192.168.1.1",
		"198.18.0.1",
		"198.19.0.1",
		"224.0.0.1",
		"240.0.0.1",
		"255.255.255.255",
		"::",
		"::1",
		"::ffff:127.0.0.1",
		"fc00::1",
		"fe80::1",
		"ff02::1",
		"100::1",
		"64:ff9b::127.0.0.1",
	} {
		if !isBlockedUDPTarget(net.ParseIP(blocked), false) {
			t.Fatalf("expected %s blocked when allowPrivate=false", blocked)
		}
	}
	if isBlockedUDPTarget(net.ParseIP("127.0.0.1"), true) {
		t.Fatalf("expected loopback allowed when allowPrivate=true")
	}
	if isBlockedUDPTarget(net.ParseIP("8.8.8.8"), false) {
		t.Fatalf("expected public IP allowed")
	}
	for _, alwaysBlocked := range []string{"0.1.2.3", "224.0.0.1", "240.0.0.1", "255.255.255.255", "::", "ff02::1", "100::1"} {
		if !isBlockedUDPTarget(net.ParseIP(alwaysBlocked), true) {
			t.Fatalf("expected %s always blocked even when allowPrivate=true", alwaysBlocked)
		}
	}
}

func TestHTTP3MASQUEFullConeAndCapsuleFallbackAndAuth(t *testing.T) {
	pki := generateTestPKI(t)

	// Fake camouflage default site for unauthorized HTTP/3 requests
	defaultSite := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("camouflage-home"))
	}))
	defer defaultSite.Close()

	cfg := &Config{
		Proxy: ProxyConfig{DefaultSite: defaultSite.URL},
		Stats: StatsConfig{Enabled: true},
	}
	cfg.applyOutboundDefaults()
	cfg.applyHTTP3Defaults()
	cfg.Server.HTTP3.AllowPrivateUDP = true
	cfg.Server.HTTP3.UDPIdleTimeout = 10

	statsMgr := NewStatsManager(cfg)
	defer statsMgr.Stop()
	statsMgr.DisableUser("bob-disabled")

	dialer, err := NewOutboundDialer(cfg)
	if err != nil {
		t.Fatalf("NewOutboundDialer: %v", err)
	}
	defer dialer.Close()

	prx := &Proxy{
		Config:         cfg,
		CACertPool:     pki.caPool,
		StatsManager:   statsMgr,
		OutboundDialer: dialer,
	}

	udpLn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen UDP: %v", err)
	}
	h3Server, h3Tr, err := newHTTP3ServerOnConn(cfg, pki.serverCert, pki.caPool, wrapCompressionHandler(prx), udpLn)
	if err != nil {
		t.Fatalf("newHTTP3ServerOnConn: %v", err)
	}
	defer func() {
		_ = h3Server.Close()
		_ = h3Tr.Close()
	}()
	serverAddr := udpLn.LocalAddr().String()

	// Start two independent UDP peers to verify true Full-Cone NAT:
	// 1. Endpoint-Independent Mapping: Peer A and Peer B see the EXACT SAME proxy outbound port.
	// 2. Endpoint-Independent Filtering: Peer B can send an unsolicited packet to proxy's port
	//    learned via Peer A, and the client receives it with Peer B's source address!
	peerA, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen peerA: %v", err)
	}
	defer peerA.Close()

	peerB, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen peerB: %v", err)
	}
	defer peerB.Close()

	peerASeenCh := make(chan *net.UDPAddr, 2)
	peerBSeenCh := make(chan *net.UDPAddr, 2)
	go func() {
		buf := make([]byte, 8192)
		for {
			n, from, err := peerA.ReadFromUDP(buf)
			if err != nil {
				return
			}
			select {
			case peerASeenCh <- from:
			default:
			}
			_, _ = peerA.WriteToUDP(buf[:n], from)
		}
	}()
	go func() {
		buf := make([]byte, 8192)
		for {
			n, from, err := peerB.ReadFromUDP(buf)
			if err != nil {
				return
			}
			select {
			case peerBSeenCh <- from:
			default:
			}
			_, _ = peerB.WriteToUDP(buf[:n], from)
		}
	}()

	t.Run("Full-Cone bind: unsolicited peer reply, shared NAT mapping, oversized capsule fallback, and stats", func(t *testing.T) {
		qconn, cc := dialTestHTTP3Client(t, serverAddr, pki.caPool, &pki.clientCert)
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
			Host:   serverAddr,
			URL: &url.URL{
				Scheme: "https",
				Host:   serverAddr,
				Path:   "/.well-known/masque/udp/*/*/",
			},
			Header: http.Header{
				http3.CapsuleProtocolHeader: []string{"?1"},
			},
		}
		if err := rstr.SendRequestHeader(req); err != nil {
			t.Fatalf("SendRequestHeader: %v", err)
		}
		resp, err := rstr.ReadResponse()
		if err != nil {
			t.Fatalf("ReadResponse: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", resp.StatusCode)
		}

		// Receive both datagrams and capsules from server
		type recvPkt struct {
			ip      net.IP
			port    int
			payload []byte
		}
		recvCh := make(chan recvPkt, 16)
		readCtx, readCancel := context.WithCancel(context.Background())
		defer readCancel()
		go func() {
			for {
				frame, err := rstr.ReceiveDatagram(readCtx)
				if err != nil {
					return
				}
				_, ip, port, pl, known, err := decodeBindDatagram(frame)
				if err == nil && known {
					cp := append([]byte(nil), pl...)
					recvCh <- recvPkt{ip: ip, port: port, payload: cp}
				}
			}
		}()
		go func() {
			parser := http3.NewCapsuleParser(rstr)
			buf := make([]byte, maxMASQUECapsuleBytes)
			for {
				ct, cr, err := parser.Next()
				if err != nil {
					return
				}
				if ct != masqueCapsuleDatagram {
					_ = cr.Discard()
					continue
				}
				rem := cr.Remaining()
				if _, err := io.ReadFull(cr, buf[:rem]); err != nil {
					return
				}
				_, ip, port, pl, known, err := decodeBindDatagram(buf[:rem])
				if err == nil && known {
					cp := append([]byte(nil), pl...)
					recvCh <- recvPkt{ip: ip, port: port, payload: cp}
				}
			}
		}()

		// 1. Send packet to peerA via QUIC Datagram
		fA, err := encodeBindDatagram(nil, peerA.LocalAddr().(*net.UDPAddr), []byte("hello-peer-A"))
		if err != nil {
			t.Fatalf("encode fA: %v", err)
		}
		if err := rstr.SendDatagram(fA); err != nil {
			t.Fatalf("SendDatagram fA: %v", err)
		}
		select {
		case got := <-recvCh:
			if string(got.payload) != "hello-peer-A" || got.port != peerA.LocalAddr().(*net.UDPAddr).Port {
				t.Fatalf("unexpected echo from peerA: %+v", got)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for peerA echo")
		}

		natAddrOnA := <-peerASeenCh

		// 2. True Full-Cone check: peerB sends an UNSOLICITED packet to natAddrOnA
		//    (client has NEVER sent anything to peerB yet!)
		if _, err := peerB.WriteToUDP([]byte("unsolicited-from-B"), natAddrOnA); err != nil {
			t.Fatalf("peerB unsolicited write: %v", err)
		}
		select {
		case got := <-recvCh:
			if string(got.payload) != "unsolicited-from-B" || got.port != peerB.LocalAddr().(*net.UDPAddr).Port {
				t.Fatalf("expected unsolicited packet from peerB, got %+v", got)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("Full-Cone failed: timed out waiting for unsolicited packet from peerB")
		}

		// 3. Endpoint-Independent Mapping check: send to peerB and verify same outbound NAT port
		fB, _ := encodeBindDatagram(nil, peerB.LocalAddr().(*net.UDPAddr), []byte("hello-peer-B"))
		if err := rstr.SendDatagram(fB); err != nil {
			t.Fatalf("SendDatagram fB: %v", err)
		}
		select {
		case got := <-recvCh:
			if string(got.payload) != "hello-peer-B" {
				t.Fatalf("unexpected echo from peerB: %q", got.payload)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for peerB echo")
		}
		natAddrOnB := <-peerBSeenCh
		if natAddrOnA.Port != natAddrOnB.Port {
			t.Fatalf("Full-Cone EIM violated: peerA saw port %d, peerB saw port %d", natAddrOnA.Port, natAddrOnB.Port)
		}

		// 4. Oversized UDP payload (4096 bytes) -> exceeds QUIC Datagram MTU -> Capsule fallback
		bigPayload := bytes.Repeat([]byte("Z"), 4096)
		fBig, _ := encodeBindDatagram(nil, peerA.LocalAddr().(*net.UDPAddr), bigPayload)
		var capMu sync.Mutex
		if err := writeCapsuleFrame(rstr, &capMu, masqueCapsuleDatagram, fBig); err != nil {
			t.Fatalf("write oversized capsule: %v", err)
		}
		select {
		case got := <-recvCh:
			if !bytes.Equal(got.payload, bigPayload) {
				t.Fatalf("oversized payload mismatch: got %d bytes", len(got.payload))
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for oversized capsule echo")
		}

		// Close stream and verify stats flush
		_ = rstr.Close()
		readCancel()

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if us := statsMgr.GetUserStats()["alice"]; us != nil && us.TotalBytes > 8000 {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		us := statsMgr.GetUserStats()["alice"]
		if us == nil || us.TotalBytes < 8000 {
			t.Fatalf("expected stats for alice >= 8000 bytes, got %+v", us)
		}
	})

	t.Run("RFC 9298 single-target connect-udp", func(t *testing.T) {
		qconn, cc := dialTestHTTP3Client(t, serverAddr, pki.caPool, &pki.clientCert)
		defer qconn.CloseWithError(0, "done")

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		rstr, err := cc.OpenRequestStream(ctx)
		if err != nil {
			t.Fatalf("OpenRequestStream: %v", err)
		}
		peerAPort := peerA.LocalAddr().(*net.UDPAddr).Port
		req := &http.Request{
			Method: http.MethodConnect,
			Proto:  masqueProtoConnectUDP,
			Host:   serverAddr,
			URL: &url.URL{
				Scheme: "https",
				Host:   serverAddr,
				Path:   "/.well-known/masque/udp/127.0.0.1/" + strconv.Itoa(peerAPort) + "/",
			},
			Header: http.Header{
				http3.CapsuleProtocolHeader: []string{"?1"},
			},
		}
		if err := rstr.SendRequestHeader(req); err != nil {
			t.Fatalf("SendRequestHeader: %v", err)
		}
		resp, err := rstr.ReadResponse()
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("ReadResponse: resp=%v err=%v", resp, err)
		}

		frame := encodeSingleDatagram(nil, []byte("rfc9298-ping"))
		if err := rstr.SendDatagram(frame); err != nil {
			t.Fatalf("SendDatagram: %v", err)
		}
		got, err := rstr.ReceiveDatagram(ctx)
		if err != nil {
			t.Fatalf("ReceiveDatagram: %v", err)
		}
		pl, known, err := decodeSingleDatagram(got)
		if err != nil || !known || string(pl) != "rfc9298-ping" {
			t.Fatalf("unexpected RFC 9298 reply: pl=%q known=%v err=%v", pl, known, err)
		}
		_ = rstr.Close()
	})

	t.Run("mTLS auth rejection and camouflage on HTTP/3", func(t *testing.T) {
		// 1. No client cert -> CONNECT rejected 405, GET returns default_site camouflage
		qconnNoCert, ccNoCert := dialTestHTTP3Client(t, serverAddr, pki.caPool, nil)
		defer qconnNoCert.CloseWithError(0, "done")

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		rstr, err := ccNoCert.OpenRequestStream(ctx)
		if err != nil {
			t.Fatalf("OpenRequestStream: %v", err)
		}
		req := &http.Request{
			Method: http.MethodConnect,
			Proto:  masqueProtoConnectUDPBind,
			Host:   serverAddr,
			URL:    &url.URL{Scheme: "https", Host: serverAddr, Path: "/.well-known/masque/udp/*/*/"},
		}
		if err := rstr.SendRequestHeader(req); err != nil {
			t.Fatalf("SendRequestHeader: %v", err)
		}
		resp, err := rstr.ReadResponse()
		if err != nil {
			t.Fatalf("ReadResponse: %v", err)
		}
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405 without client cert, got %d", resp.StatusCode)
		}
		_ = rstr.Close()

		getReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+serverAddr+"/", nil)
		getResp, err := ccNoCert.RoundTrip(getReq)
		if err != nil {
			t.Fatalf("GET camouflage failed: %v", err)
		}
		body, _ := io.ReadAll(getResp.Body)
		getResp.Body.Close()
		if getResp.StatusCode != http.StatusOK || string(body) != "camouflage-home" {
			t.Fatalf("expected camouflage response, got status=%d body=%q", getResp.StatusCode, string(body))
		}

		// 2. Disabled client cert -> 403 Forbidden
		qconnDis, ccDis := dialTestHTTP3Client(t, serverAddr, pki.caPool, &pki.disabledCert)
		defer qconnDis.CloseWithError(0, "done")

		rstrDis, err := ccDis.OpenRequestStream(ctx)
		if err != nil {
			t.Fatalf("OpenRequestStream disabled: %v", err)
		}
		if err := rstrDis.SendRequestHeader(req); err != nil {
			t.Fatalf("SendRequestHeader disabled: %v", err)
		}
		respDis, err := rstrDis.ReadResponse()
		if err != nil {
			t.Fatalf("ReadResponse disabled: %v", err)
		}
		if respDis.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for disabled user, got %d", respDis.StatusCode)
		}
		_ = rstrDis.Close()
	})
}

func TestMASQUEDatagramTooLargeFallbackHelper(t *testing.T) {
	// Verify errors.As matches *quic.DatagramTooLargeError as expected by sendMASQUEFrame
	var tooLarge *quic.DatagramTooLargeError
	err := &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 1200}
	if !errors.As(err, &tooLarge) || tooLarge.MaxDatagramPayloadSize != 1200 {
		t.Fatalf("unexpected DatagramTooLargeError unwrap behavior")
	}
}

func TestUDPSessionStatsCapAndIncrementalFlush(t *testing.T) {
	cfg := &Config{Stats: StatsConfig{Enabled: true}}
	statsMgr := NewStatsManager(cfg)
	defer statsMgr.Stop()

	prx := &Proxy{StatsManager: statsMgr}
	s := newUDPSessionStats(prx)
	if s == nil {
		t.Fatalf("expected non-nil udpSessionStats when StatsManager is set")
	}
	for i := 0; i < masqueStatsMaxBuckets+50; i++ {
		ip := "198.51.100." + strconv.Itoa(i%250+1)
		s.add("d"+strconv.Itoa(i)+".example", ip, 10, 20)
	}
	s.mu.Lock()
	numBuckets := len(s.buckets)
	other := s.buckets["_other_|"]
	s.mu.Unlock()
	if numBuckets != masqueStatsMaxBuckets+1 {
		t.Fatalf("expected %d buckets (cap + _other_), got %d", masqueStatsMaxBuckets+1, numBuckets)
	}
	if other == nil || other.upload != 50*10 || other.download != 50*20 {
		t.Fatalf("unexpected _other_ bucket: %+v", other)
	}

	// Incremental flush empties active buckets while allowing further flushes,
	// and StatsCollector must NOT inflate ConnCount on subsequent flushes for the same domain.
	db, err := NewStatsDB(filepath.Join(t.TempDir(), "udp_stats.db"))
	if err != nil {
		t.Fatalf("NewStatsDB: %v", err)
	}
	defer db.Close()
	collector := NewStatsCollector(db, nil, 60)
	prxWithCollector := &Proxy{StatsManager: statsMgr, StatsCollector: collector}

	s.flush(prxWithCollector, "alice")
	// Subsequent flush for an existing tracked target AND brand-new post-cap targets
	// must NOT inflate TotalConns (post-cap targets fold into the already-reported _other_ bucket).
	s.add("d0.example", "198.51.100.1", 100, 0)
	s.add("post-cap-a.example", "198.51.100.251", 40, 0)
	s.flush(prxWithCollector, "alice")
	s.add("post-cap-a.example", "198.51.100.251", 60, 0)
	s.flush(prxWithCollector, "alice")
	collector.Stop()

	us := statsMgr.GetUserStats()["alice"]
	want := uint64((masqueStatsMaxBuckets+50)*30 + 200)
	if us == nil || us.TotalBytes != want {
		t.Fatalf("expected total bytes %d, got %+v", want, us)
	}
	overview, err := db.GetOverview()
	if err != nil {
		t.Fatalf("GetOverview: %v", err)
	}
	// First flush had 257 distinct buckets (256 tracked + _other_); subsequent flushes
	// (both tracked d0.example and post-cap targets folded into _other_) must keep TotalConns == 257.
	if overview.TotalConns != masqueStatsMaxBuckets+1 {
		t.Fatalf("expected TotalConns=%d after multi-flush post-cap targets, got %d", masqueStatsMaxBuckets+1, overview.TotalConns)
	}
	if overview.TotalUpload+overview.TotalDownload != want {
		t.Fatalf("expected collector total bytes %d, got %d", want, overview.TotalUpload+overview.TotalDownload)
	}

	// Nil-safe when stats disabled
	if nilStats := newUDPSessionStats(&Proxy{}); nilStats != nil {
		t.Fatalf("expected nil stats when both collector and manager are nil")
	}
}

func TestDNSCacheSingleflightAndNegativeCache(t *testing.T) {
	c := newDNSCache(time.Minute, 16)

	var calls int
	var mu sync.Mutex
	gate := make(chan struct{})

	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ips, err := c.resolveSingleflight(context.Background(), "sf.example", true, func(ctx context.Context) ([]net.IP, error) {
				mu.Lock()
				calls++
				mu.Unlock()
				<-gate
				return []net.IP{net.ParseIP("93.184.216.34")}, nil
			})
			if err != nil || len(ips) != 1 || !ips[0].Equal(net.ParseIP("93.184.216.34")) {
				errs <- errors.New("unexpected singleflight result")
			}
		}()
	}
	time.Sleep(30 * time.Millisecond)
	close(gate)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("expected singleflight to coalesce 4 concurrent lookups into 1, got %d", calls)
	}

	// Negative cache test
	negErr := errors.New("nxdomain")
	_, err := c.resolveSingleflight(context.Background(), "nx.example", true, func(ctx context.Context) ([]net.IP, error) {
		return nil, negErr
	})
	if !errors.Is(err, negErr) {
		t.Fatalf("expected negErr, got %v", err)
	}
	if gotErr, hit := c.getNegative("nx.example", true); !hit || !errors.Is(gotErr, negErr) {
		t.Fatalf("expected negative cache hit, got hit=%v err=%v", hit, gotErr)
	}
}

type rotatingMockDialer struct {
	mu    sync.Mutex
	calls int
	ips   []net.IP
}

func (d *rotatingMockDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return nil, errors.New("not implemented")
}

func (d *rotatingMockDialer) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	return net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
}

func (d *rotatingMockDialer) ResolveUDPAddr(ctx context.Context, host string, port int) (*net.UDPAddr, error) {
	d.mu.Lock()
	idx := d.calls
	if idx >= len(d.ips) {
		idx = len(d.ips) - 1
	}
	d.calls++
	ip := d.ips[idx]
	d.mu.Unlock()
	return &net.UDPAddr{IP: ip, Port: port}, nil
}

func (d *rotatingMockDialer) Close() error { return nil }

func encodeBindDomainFrame(host string, port int, payload []byte) []byte {
	buf := []byte{byte(masqueContextIDBind), masqueAtypDomain, byte(len(host))}
	buf = append(buf, []byte(host)...)
	buf = append(buf, byte(port>>8), byte(port&0xff))
	buf = append(buf, payload...)
	return buf
}

func TestMASQUEHardeningSessionPinnedDomainCapsuleOnlyAndOversizedClose(t *testing.T) {
	pki := generateTestPKI(t)
	cfg := &Config{
		Proxy: ProxyConfig{DefaultSite: "http://127.0.0.1:1"},
	}
	cfg.applyOutboundDefaults()
	cfg.applyHTTP3Defaults()
	cfg.Server.HTTP3.AllowPrivateUDP = true
	cfg.Server.HTTP3.UDPIdleTimeout = 10

	// Reject invalid congestion_control
	badCfg := *cfg
	badCfg.Server.HTTP3.CongestionControl = "cubic-invalid"
	tmpUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen tmp: %v", err)
	}
	if _, _, err := newHTTP3ServerOnConn(&badCfg, pki.serverCert, pki.caPool, http.NotFoundHandler(), tmpUDP); err == nil {
		t.Fatalf("expected error for invalid congestion_control")
	}
	_ = tmpUDP.Close()

	// Start echo peer on 127.0.0.1; second rotating IP is 127.0.0.2 (no listener)
	peer, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen peer: %v", err)
	}
	defer peer.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := peer.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = peer.WriteToUDP(buf[:n], from)
		}
	}()

	mockDialer := &rotatingMockDialer{
		ips: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("127.0.0.2")},
	}
	prx := &Proxy{
		Config:         cfg,
		CACertPool:     pki.caPool,
		OutboundDialer: mockDialer,
	}

	udpLn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen UDP: %v", err)
	}
	h3Server, h3Tr, err := newHTTP3ServerOnConn(cfg, pki.serverCert, pki.caPool, prx, udpLn)
	if err != nil {
		t.Fatalf("newHTTP3ServerOnConn: %v", err)
	}
	defer func() {
		_ = h3Server.Close()
		_ = h3Tr.Close()
		_ = udpLn.Close()
	}()
	serverAddr := udpLn.LocalAddr().String()
	peerPort := peer.LocalAddr().(*net.UDPAddr).Port

	t.Run("Session-pinned domainToIP resolves once and stays pinned", func(t *testing.T) {
		qconn, cc := dialTestHTTP3Client(t, serverAddr, pki.caPool, &pki.clientCert)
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
			Host:   serverAddr,
			URL:    &url.URL{Scheme: "https", Host: serverAddr, Path: "/.well-known/masque/udp/*/*/"},
			Header: http.Header{http3.CapsuleProtocolHeader: []string{"?1"}},
		}
		if err := rstr.SendRequestHeader(req); err != nil {
			t.Fatalf("SendRequestHeader: %v", err)
		}
		if resp, err := rstr.ReadResponse(); err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("ReadResponse: resp=%v err=%v", resp, err)
		}

		// Send two domain packets; both must hit 127.0.0.1 and resolve only once.
		if err := rstr.SendDatagram(encodeBindDomainFrame("sticky.example", peerPort, []byte("pkt1"))); err != nil {
			t.Fatalf("SendDatagram 1: %v", err)
		}
		got1, err := rstr.ReceiveDatagram(ctx)
		if err != nil {
			t.Fatalf("ReceiveDatagram 1: %v", err)
		}
		_, _, _, pl1, _, err := decodeBindDatagram(got1)
		if err != nil || string(pl1) != "pkt1" {
			t.Fatalf("unexpected pkt1 reply: %q err=%v", pl1, err)
		}

		if err := rstr.SendDatagram(encodeBindDomainFrame("sticky.example", peerPort, []byte("pkt2"))); err != nil {
			t.Fatalf("SendDatagram 2: %v", err)
		}
		got2, err := rstr.ReceiveDatagram(ctx)
		if err != nil {
			t.Fatalf("ReceiveDatagram 2: %v", err)
		}
		_, _, _, pl2, _, err := decodeBindDatagram(got2)
		if err != nil || string(pl2) != "pkt2" {
			t.Fatalf("unexpected pkt2 reply: %q err=%v", pl2, err)
		}

		mockDialer.mu.Lock()
		calls := mockDialer.calls
		mockDialer.mu.Unlock()
		if calls != 1 {
			t.Fatalf("expected domainToIP to resolve once per session, got %d calls", calls)
		}
		_ = rstr.Close()
	})

	t.Run("Capsule-only client (EnableDatagrams=false) receives replies via Capsule", func(t *testing.T) {
		tlsConf := &tls.Config{
			RootCAs:      pki.caPool,
			ServerName:   "localhost",
			NextProtos:   []string{http3.NextProtoH3},
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{pki.clientCert},
		}
		quicConf := &quic.Config{EnableDatagrams: false}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		qconn, err := quic.DialAddr(ctx, serverAddr, tlsConf, quicConf)
		if err != nil {
			t.Fatalf("quic dial capsule-only: %v", err)
		}
		defer qconn.CloseWithError(0, "done")
		tr := &http3.Transport{EnableDatagrams: false}
		cc := tr.NewClientConn(qconn)
		select {
		case <-cc.ReceivedSettings():
		case <-ctx.Done():
			t.Fatalf("settings timeout")
		}

		rstr, err := cc.OpenRequestStream(ctx)
		if err != nil {
			t.Fatalf("OpenRequestStream: %v", err)
		}
		req := &http.Request{
			Method: http.MethodConnect,
			Proto:  masqueProtoConnectUDPBind,
			Host:   serverAddr,
			URL:    &url.URL{Scheme: "https", Host: serverAddr, Path: "/.well-known/masque/udp/*/*/"},
			Header: http.Header{http3.CapsuleProtocolHeader: []string{"?1"}},
		}
		if err := rstr.SendRequestHeader(req); err != nil {
			t.Fatalf("SendRequestHeader: %v", err)
		}
		if resp, err := rstr.ReadResponse(); err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("ReadResponse: resp=%v err=%v", resp, err)
		}

		frame, _ := encodeBindDatagram(nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: peerPort}, []byte("capsule-only-hello"))
		var capMu sync.Mutex
		if err := writeCapsuleFrame(rstr, &capMu, masqueCapsuleDatagram, frame); err != nil {
			t.Fatalf("writeCapsuleFrame: %v", err)
		}

		parser := http3.NewCapsuleParser(rstr)
		ct, cr, err := parser.Next()
		if err != nil || ct != masqueCapsuleDatagram {
			t.Fatalf("expected DATAGRAM capsule reply, got ct=%d err=%v", ct, err)
		}
		got, err := io.ReadAll(cr)
		if err != nil {
			t.Fatalf("read capsule reply: %v", err)
		}
		_, _, _, pl, known, err := decodeBindDatagram(got)
		if err != nil || !known || string(pl) != "capsule-only-hello" {
			t.Fatalf("unexpected capsule-only reply: pl=%q known=%v err=%v", pl, known, err)
		}
		_ = rstr.Close()
	})

	t.Run("Oversized DATAGRAM capsule aborts stream immediately", func(t *testing.T) {
		qconn, cc := dialTestHTTP3Client(t, serverAddr, pki.caPool, &pki.clientCert)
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
			Host:   serverAddr,
			URL:    &url.URL{Scheme: "https", Host: serverAddr, Path: "/.well-known/masque/udp/*/*/"},
			Header: http.Header{http3.CapsuleProtocolHeader: []string{"?1"}},
		}
		if err := rstr.SendRequestHeader(req); err != nil {
			t.Fatalf("SendRequestHeader: %v", err)
		}
		if resp, err := rstr.ReadResponse(); err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("ReadResponse: resp=%v err=%v", resp, err)
		}

		// Write a capsule header claiming 100MB payload without sending 100MB; server must abort immediately.
		hdr := []byte{0x00}                   // DATAGRAM capsule type = 0
		hdr = append(hdr, 0x85, 0xf5, 0xe1, 0x00) // quicvarint 100_000_000 (4-byte varint: 0x80000000 | 100000000 = 0x85f5e100)
		if _, err := rstr.Write(hdr); err != nil {
			t.Fatalf("write oversized capsule header: %v", err)
		}
		_ = rstr.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 16)
		_, rerr := rstr.Read(buf)
		if rerr == nil {
			t.Fatalf("expected stream abort/EOF after oversized capsule header")
		}
	})
}
