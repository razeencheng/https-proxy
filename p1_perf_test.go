package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func generateTestCertPair(t *testing.T) (*x509.CertPool, *x509.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "TestCA"},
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
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	cliKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen cli key: %v", err)
	}
	cliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "TestClient"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDER, err := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, &cliKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create cli cert: %v", err)
	}
	cliCert, err := x509.ParseCertificate(cliDER)
	if err != nil {
		t.Fatalf("parse cli cert: %v", err)
	}
	return pool, cliCert
}

func TestCertVerifyCacheAndConnLimit(t *testing.T) {
	pool, cert := generateTestCertPair(t)
	cfg := &Config{}
	cfg.Server.LogLevel = "error"
	cfg.Server.Performance.MaxConcurrentConns = 2

	p := &Proxy{
		Config:     cfg,
		CACertPool: pool,
	}

	if !p.verifyClientCert(cert) {
		t.Fatal("expected valid client cert on first verify")
	}
	// Replace CA pool with empty pool; cached entry should still validate within TTL.
	p.CACertPool = x509.NewCertPool()
	if !p.verifyClientCert(cert) {
		t.Fatal("expected cached cert verify hit")
	}

	// Verify max_concurrent_conns slot accounting
	if !p.acquireConnSlot() || !p.acquireConnSlot() {
		t.Fatal("expected first 2 conn slots to succeed")
	}
	if p.acquireConnSlot() {
		t.Fatal("expected 3rd conn slot to be rejected")
	}
	p.releaseConnSlot()
	if !p.acquireConnSlot() {
		t.Fatal("expected slot acquisition after release to succeed")
	}
	p.releaseConnSlot()
	p.releaseConnSlot()
}

func TestSelectCopyBufPoolSizing(t *testing.T) {
	for _, tc := range []struct {
		reqSize int
		wantCap int
	}{
		{16 * 1024, 32 * 1024},
		{32 * 1024, 32 * 1024},
		{64 * 1024, 64 * 1024},
		{128 * 1024, 128 * 1024},
	} {
		pl := selectCopyBufPool(tc.reqSize)
		ptr := pl.Get().(*[]byte)
		gotCap := len(*ptr)
		pl.Put(ptr)
		if gotCap != tc.wantCap {
			t.Fatalf("selectCopyBufPool(%d) len=%d, want %d", tc.reqSize, gotCap, tc.wantCap)
		}
	}
}

func TestDNSCacheFamilyIsolation(t *testing.T) {
	c := newDNSCache(time.Minute, 64)
	v6 := []net.IP{net.ParseIP("2606:4700::1")}
	v4 := []net.IP{net.ParseIP("1.1.1.1")}

	c.setForFamily("example.com", true, v6)
	if _, ok := c.getForFamily("example.com", false); ok {
		t.Fatal("IPv6 cache entry must not poison IPv4 lookup")
	}
	c.setForFamily("example.com", false, v4)

	gotV4, ok := c.getForFamily("example.com", false)
	if !ok || len(gotV4) != 1 || gotV4[0].String() != "1.1.1.1" {
		t.Fatalf("unexpected v4 result: %v ok=%v", gotV4, ok)
	}
	gotV6, ok := c.getForFamily("example.com", true)
	if !ok || len(gotV6) != 1 || gotV6[0].String() != "2606:4700::1" {
		t.Fatalf("unexpected v6 result: %v ok=%v", gotV6, ok)
	}
}

func TestRouteManagerAtomicTrafficAndFlush(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "stats.db")
	sdb, err := NewStatsDB(dbPath)
	if err != nil {
		t.Fatalf("NewStatsDB: %v", err)
	}
	defer sdb.Close()

	cfg := &Config{}
	cfg.applyOutboundDefaults()
	cfg.applyHTTP3Defaults()
	cfg.applyRoutingDefaults()

	rm, err := NewRouteManager(cfg, newSystemDialer(cfg), sdb)
	if err != nil {
		t.Fatalf("NewRouteManager: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				rm.RecordTraffic(DirectOutboundTag, 100, 250, 1)
			}
		}()
	}
	wg.Wait()

	if err := rm.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	today, err := sdb.GetTodayOutboundStats()
	if err != nil {
		t.Fatalf("GetTodayOutboundStats: %v", err)
	}
	got := today[DirectOutboundTag]
	if got.Upload != 8*200*100 || got.Download != 8*200*250 || got.ConnCount != 8*200 {
		t.Fatalf("unexpected flushed stats: %+v", got)
	}
}

func TestSOCKS5PipelinedWarmPoolAndStaleRetry(t *testing.T) {
	// Target echo server
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	s5 := startMockSOCKS5Server(t, "u1", "p1", false)
	pipe := true
	blockPriv := false
	d, err := newSOCKS5Dialer(UpstreamConfig{
		Tag:               "test-s5",
		Type:              "socks5",
		Address:           s5.Addr(),
		Username:          "u1",
		Password:          "p1",
		DialTimeout:       5,
		BlockPrivate:      &blockPriv,
		PipelineHandshake: &pipe,
		IdlePoolSize:      4,
		IdlePoolTTL:       15,
	})
	if err != nil {
		t.Fatalf("newSOCKS5Dialer: %v", err)
	}
	defer d.Close()

	// 1) Cold pipelined dial should succeed and lazily warm idle pool
	c1, err := d.DialContext(context.Background(), "tcp", echoLn.Addr().String())
	if err != nil {
		t.Fatalf("cold pipelined dial failed: %v", err)
	}
	if _, err := c1.Write([]byte("ping")); err != nil {
		t.Fatalf("write c1: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c1, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo c1 mismatch: %q err=%v", string(buf), err)
	}
	_ = c1.Close()

	// Wait briefly for lazy refill to populate warm pool
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		d.poolMu.Lock()
		n := len(d.idlePool)
		d.poolMu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// 2) Inject a deliberately closed stale conn on top of idle pool to verify transparent retry
	staleClient, staleServer := net.Pipe()
	_ = staleServer.Close()
	_ = staleClient.Close()
	d.putIdleConn(staleClient)

	c2, err := d.DialContext(context.Background(), "tcp", echoLn.Addr().String())
	if err != nil {
		t.Fatalf("dial with stale pooled conn failed to retry cleanly: %v", err)
	}
	if _, err := c2.Write([]byte("pong")); err != nil {
		t.Fatalf("write c2: %v", err)
	}
	if _, err := io.ReadFull(c2, buf); err != nil || string(buf) != "pong" {
		t.Fatalf("echo c2 mismatch: %q err=%v", string(buf), err)
	}
	_ = c2.Close()
}
