package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
)

func generateP2TestPKI(t *testing.T) (tls.Certificate, tls.Certificate, *x509.CertPool) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "P2TestCA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create ca cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse ca cert: %v", err)
	}
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen srv key: %v", err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create srv cert: %v", err)
	}
	serverCert := tls.Certificate{Certificate: [][]byte{srvDER}, PrivateKey: srvKey}

	cliKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen cli key: %v", err)
	}
	cliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "P2Client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDER, err := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, &cliKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create cli cert: %v", err)
	}
	clientCert := tls.Certificate{Certificate: [][]byte{cliDER}, PrivateKey: cliKey}

	return serverCert, clientCert, caPool
}

func startEchoTCPServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func startSendAndCloseTCPServer(t *testing.T, payload []byte) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen send-close: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write(payload)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestHTTP3TCPConnectMultiplexed(t *testing.T) {
	serverCert, clientCert, caPool := generateP2TestPKI(t)
	echoAddr := startEchoTCPServer(t)
	sendClosePayload := []byte("server-closes-first-payload")
	sendCloseAddr := startSendAndCloseTCPServer(t, sendClosePayload)

	cfg := &Config{}
	cfg.Server.LogLevel = "error"
	cfg.applyOutboundDefaults()
	cfg.applyHTTP3Defaults()
	cfg.applyRoutingDefaults()

	dialer := newSystemDialer(cfg)
	rm, err := NewRouteManager(cfg, dialer, nil)
	if err != nil {
		t.Fatalf("NewRouteManager: %v", err)
	}
	defer rm.Close()

	prx := &Proxy{
		Config:         cfg,
		CACertPool:     caPool,
		OutboundDialer: dialer,
		Router:         rm,
	}

	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	h3Server, tr, err := newHTTP3ServerOnConn(cfg, serverCert, caPool, prx, udpConn)
	if err != nil {
		t.Fatalf("newHTTP3ServerOnConn: %v", err)
	}
	t.Cleanup(func() {
		_ = h3Server.Close()
		_ = tr.Close()
		_ = udpConn.Close()
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	clientTLS := &tls.Config{
		Certificates: []tls.Certificate{clientCert},
		RootCAs:      caPool,
		ServerName:   "127.0.0.1",
		NextProtos:   []string{http3.NextProtoH3},
		MinVersion:   tls.VersionTLS13,
	}
	qconn, err := quic.DialAddr(ctx, udpConn.LocalAddr().String(), clientTLS, &quic.Config{
		EnableDatagrams: true,
	})
	if err != nil {
		t.Fatalf("quic dial: %v", err)
	}
	defer qconn.CloseWithError(0, "done")

	h3tr := &http3.Transport{EnableDatagrams: true}
	cc := h3tr.NewClientConn(qconn)

	// 1) Multiplex 4 concurrent bidirectional echo tunnels over 1 QUIC conn
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			str, err := cc.OpenRequestStream(ctx)
			if err != nil {
				t.Errorf("stream %d open: %v", id, err)
				return
			}
			req := &http.Request{
				Method: http.MethodConnect,
				Host:   echoAddr,
				URL:    &url.URL{Host: echoAddr},
			}
			if err := str.SendRequestHeader(req); err != nil {
				t.Errorf("stream %d send header: %v", id, err)
				return
			}
			resp, err := str.ReadResponse()
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Errorf("stream %d resp=%v err=%v", id, resp, err)
				return
			}

			msg := bytes.Repeat([]byte(fmt.Sprintf("h3-stream-%d-", id)), 2000)
			go func() {
				_, _ = str.Write(msg)
				_ = str.Close()
			}()
			got, err := io.ReadAll(str)
			if err != nil {
				t.Errorf("stream %d read: %v", id, err)
				return
			}
			if !bytes.Equal(got, msg) {
				t.Errorf("stream %d mismatch: got %d bytes, want %d", id, len(got), len(msg))
			}
		}(i)
	}
	wg.Wait()

	// 2) Verify target-closes-first terminates cleanly without deadlock
	str, err := cc.OpenRequestStream(ctx)
	if err != nil {
		t.Fatalf("open sendClose stream: %v", err)
	}
	if err := str.SendRequestHeader(&http.Request{
		Method: http.MethodConnect,
		Host:   sendCloseAddr,
		URL:    &url.URL{Host: sendCloseAddr},
	}); err != nil {
		t.Fatalf("send header: %v", err)
	}
	resp, err := str.ReadResponse()
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("sendClose resp=%v err=%v", resp, err)
	}
	got, err := io.ReadAll(str)
	if err != nil {
		t.Fatalf("sendClose read: %v", err)
	}
	if !bytes.Equal(got, sendClosePayload) {
		t.Fatalf("sendClose payload=%q want %q", got, sendClosePayload)
	}
	_ = str.Close()
}

func TestHTTP2AndHTTP1ConnectCompatibility(t *testing.T) {
	serverCert, clientCert, caPool := generateP2TestPKI(t)
	echoAddr := startEchoTCPServer(t)
	sendClosePayload := []byte("h2-server-closes-first")
	sendCloseAddr := startSendAndCloseTCPServer(t, sendClosePayload)

	cfg := &Config{}
	cfg.Server.LogLevel = "error"
	cfg.applyOutboundDefaults()
	cfg.applyHTTP3Defaults()
	cfg.applyRoutingDefaults()

	dialer := newSystemDialer(cfg)
	rm, err := NewRouteManager(cfg, dialer, nil)
	if err != nil {
		t.Fatalf("NewRouteManager: %v", err)
	}
	defer rm.Close()

	prx := &Proxy{
		Config:         cfg,
		CACertPool:     caPool,
		OutboundDialer: dialer,
		Router:         rm,
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	srv := &http.Server{
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{serverCert},
			ClientCAs:    caPool,
			ClientAuth:   tls.RequestClientCert,
			NextProtos:   []string{"h2", "http/1.1"},
		},
		Handler: prx,
		HTTP2:   &http.HTTP2Config{MaxConcurrentStreams: 128},
	}
	tlsLn := tls.NewListener(ln, srv.TLSConfig)
	go srv.Serve(tlsLn)
	t.Cleanup(func() { _ = srv.Close() })

	// 1) HTTP/2 multiplexed CONNECT (multiple concurrent streams + target-closes-first)
	h2Transport := &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{
			Certificates: []tls.Certificate{clientCert},
			RootCAs:      caPool,
			ServerName:   "127.0.0.1",
			NextProtos:   []string{"h2"},
		},
	}
	defer h2Transport.CloseIdleConnections()

	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			pr, pw := io.Pipe()
			req := &http.Request{
				Method: http.MethodConnect,
				URL:    &url.URL{Scheme: "https", Host: echoAddr},
				Host:   echoAddr,
				Header: make(http.Header),
				Body:   pr,
			}
			// Go http.Transport uses req.URL.Host as dial target & :authority for CONNECT.
			// Use a custom DialTLSContext to dial proxy while setting req.URL.Host = echoAddr.
			tr := &http.Transport{
				ForceAttemptHTTP2: true,
				DialTLSContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return tls.Dial(network, ln.Addr().String(), h2Transport.TLSClientConfig)
				},
			}
			defer tr.CloseIdleConnections()
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Errorf("h2 stream %d roundtrip: %v", id, err)
				return
			}
			defer resp.Body.Close()
			if resp.ProtoMajor != 2 || resp.StatusCode != http.StatusOK {
				t.Errorf("h2 stream %d proto=%s status=%d", id, resp.Proto, resp.StatusCode)
				return
			}
			payload := bytes.Repeat([]byte(fmt.Sprintf("h2-%d-", id)), 1500)
			go func() {
				_, _ = pw.Write(payload)
				_ = pw.Close()
			}()
			got, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Errorf("h2 stream %d read: %v", id, err)
				return
			}
			if !bytes.Equal(got, payload) {
				t.Errorf("h2 stream %d mismatch: got %d want %d", id, len(got), len(payload))
			}
		}(i)
	}
	wg.Wait()

	// Target-closes-first over H2 without client closing pw first (deadlock regression test!)
	trSC := &http.Transport{
		ForceAttemptHTTP2: true,
		DialTLSContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return tls.Dial(network, ln.Addr().String(), h2Transport.TLSClientConfig)
		},
	}
	defer trSC.CloseIdleConnections()
	pr, pw := io.Pipe()
	defer pw.Close()
	respSC, err := trSC.RoundTrip(&http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Scheme: "https", Host: sendCloseAddr},
		Host:   sendCloseAddr,
		Header: make(http.Header),
		Body:   pr,
	})
	if err != nil || respSC.StatusCode != http.StatusOK {
		t.Fatalf("h2 sendClose roundtrip: resp=%v err=%v", respSC, err)
	}
	gotSC, err := io.ReadAll(respSC.Body)
	_ = respSC.Body.Close()
	if err != nil || !bytes.Equal(gotSC, sendClosePayload) {
		t.Fatalf("h2 sendClose got=%q err=%v want %q", gotSC, err, sendClosePayload)
	}

	// 2) HTTP/1.1 CONNECT on the EXACT same server (Shadowrocket compatibility test)
	h1Conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		Certificates: []tls.Certificate{clientCert},
		RootCAs:      caPool,
		ServerName:   "127.0.0.1",
		NextProtos:   []string{"http/1.1"},
	})
	if err != nil {
		t.Fatalf("h1 dial: %v", err)
	}
	defer h1Conn.Close()
	if _, err := fmt.Fprintf(h1Conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echoAddr, echoAddr); err != nil {
		t.Fatalf("h1 write CONNECT: %v", err)
	}
	br := bufio.NewReader(h1Conn)
	h1Resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || h1Resp.StatusCode != http.StatusOK {
		t.Fatalf("h1 CONNECT resp=%v err=%v", h1Resp, err)
	}
	if _, err := h1Conn.Write([]byte("shadowrocket-ok")); err != nil {
		t.Fatalf("h1 write payload: %v", err)
	}
	buf := make([]byte, len("shadowrocket-ok"))
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "shadowrocket-ok" {
		t.Fatalf("h1 echo got=%q err=%v", buf, err)
	}
}
