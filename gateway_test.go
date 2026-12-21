package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func TestCertGenerationAndValidation(t *testing.T) {
	dir := t.TempDir()
	paths := certPathsForDir(dir)

	regen, err := EnsureCertificates(paths, defaultWhitelist)
	if err != nil {
		t.Fatalf("EnsureCertificates failed: %v", err)
	}
	if !regen {
		t.Fatalf("expected regenerated=true on empty dir")
	}

	// CA private key must never be persisted on disk.
	if _, err := os.Stat(filepath.Join(dir, "ca.key")); !os.IsNotExist(err) {
		t.Fatalf("expected ca.key not to exist on disk")
	}

	// Re-running should reuse existing valid certs.
	regen2, err := EnsureCertificates(paths, defaultWhitelist)
	if err != nil {
		t.Fatalf("second EnsureCertificates failed: %v", err)
	}
	if regen2 {
		t.Fatalf("expected regenerated=false when valid certs already exist")
	}

	if _, err := ValidatePublicCertificates(paths, defaultWhitelist); err != nil {
		t.Fatalf("ValidatePublicCertificates failed: %v", err)
	}

	// Missing host in SAN should fail validation.
	if _, err := ValidateCertificates(paths, []string{"other.example.com"}); err == nil {
		t.Fatalf("expected validation error for non-SAN host")
	}
}

func TestLoggerRotationAndCleanup(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "gateway.log")

	// Pre-create an expired rotated log and a fresh rotated log.
	oldRotated := filepath.Join(dir, "gateway.log.old")
	freshRotated := filepath.Join(dir, "gateway.log.keep")
	if err := os.WriteFile(oldRotated, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(freshRotated, []byte("fresh"), 0o644); err != nil {
		t.Fatal(err)
	}
	expiredTime := time.Now().Add(-10 * 24 * time.Hour)
	if err := os.Chtimes(oldRotated, expiredTime, expiredTime); err != nil {
		t.Fatal(err)
	}

	l := NewLogger(logPath, false)
	defer l.Close()

	// NewLogger should immediately clean expired rotated files and keep fresh ones.
	if _, err := os.Stat(oldRotated); !os.IsNotExist(err) {
		t.Fatalf("expected expired rotated log to be cleaned up")
	}
	if _, err := os.Stat(freshRotated); err != nil {
		t.Fatalf("expected fresh rotated log to be preserved: %v", err)
	}

	// Trigger size-based rotation with a small threshold: line 1 (~67B) fits, line 2 exceeds 100B and rotates line 1 into .1.
	l.mu.Lock()
	l.maxBytes = 100
	l.mu.Unlock()

	l.Log("start", "first message line that occupies space")
	l.Log("req", "second message line goes into fresh log")
	l.Close()

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	if !strings.Contains(string(data), "second message line goes into fresh log") {
		t.Fatalf("unexpected current log contents: %q", string(data))
	}
	rotData, err := os.ReadFile(logPath + ".1")
	if err != nil {
		t.Fatalf("expected rotated log .1 to exist: %v", err)
	}
	if !strings.Contains(string(rotData), "first message line") {
		t.Fatalf("unexpected rotated log contents: %q", string(rotData))
	}

	// Empty logPath must never scan or delete files in CWD.
	cwdDir := t.TempDir()
	t.Chdir(cwdDir)
	dotOld := filepath.Join(cwdDir, "..old")
	if err := os.WriteFile(dotOld, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(dotOld, expiredTime, expiredTime)
	emptyLogger := NewLogger("", false)
	emptyLogger.Log("info", "console-less no-op")
	emptyLogger.Close()
	if _, err := os.Stat(dotOld); err != nil {
		t.Fatalf("empty-path logger unexpectedly touched CWD file: %v", err)
	}
}

func TestHeaderSanitization(t *testing.T) {
	in := http.Header{
		"User-Agent":        {"Antigravity/2.41.1"},
		"X-Goog-Api-Client": {"gl-go/1.25 agy/2.41.1"},
		"Authorization":     {"Bearer secret-token"},
		"X-Multi":           {"v1", "v2"},
		"Connection":        {"keep-alive, X-Custom-Hop"},
		"X-Custom-Hop":      {"drop-me"},
		"Keep-Alive":        {"timeout=5"},
		"Transfer-Encoding": {"chunked"},
		"Te":                {"trailers"},
	}

	out := cloneSanitizedRequestHeaders(in)
	if got := out.Get("User-Agent"); got != "Antigravity/2.41.1" {
		t.Fatalf("User-Agent mismatch: %q", got)
	}
	if got := out.Get("X-Goog-Api-Client"); got != "gl-go/1.25 agy/2.41.1" {
		t.Fatalf("X-Goog-Api-Client mismatch: %q", got)
	}
	if got := out.Get("Authorization"); got != "Bearer secret-token" {
		t.Fatalf("Authorization mismatch: %q", got)
	}
	if vals := out.Values("X-Multi"); len(vals) != 2 || vals[0] != "v1" || vals[1] != "v2" {
		t.Fatalf("multi-value header mismatch: %v", vals)
	}
	if got := out.Get("Te"); got != "trailers" {
		t.Fatalf("TE: trailers should be preserved, got %q", got)
	}
	for _, stripped := range []string{"Connection", "Keep-Alive", "Transfer-Encoding", "X-Custom-Hop", "X-Forwarded-For", "Via"} {
		if _, exists := out[stripped]; exists {
			t.Fatalf("header %s should not be present", stripped)
		}
	}

	// Non-trailers TE must be stripped.
	inBadTE := http.Header{"Te": {"gzip"}}
	outBadTE := cloneSanitizedRequestHeaders(inBadTE)
	if _, exists := outBadTE["Te"]; exists {
		t.Fatalf("non-trailers TE should be stripped")
	}
	// Mixed TE values including trailers must also be stripped for HTTP/2 compliance.
	inMixedTE := http.Header{"Te": {"trailers", "deflate"}}
	if _, exists := cloneSanitizedRequestHeaders(inMixedTE)["Te"]; exists {
		t.Fatalf("mixed TE should be stripped")
	}
	// RFC 9110 §10.1.4: HTTP/1.1 clients may list "TE" in Connection while sending "TE: Trailers".
	// Must normalize to lowercase single "trailers" for HTTP/2 (gRPC/Connect).
	inConnTE := http.Header{
		"Connection": {"keep-alive, TE"},
		"Te":         {"Trailers"},
	}
	outConnTE := cloneSanitizedRequestHeaders(inConnTE)
	if vals := outConnTE.Values("Te"); len(vals) != 1 || vals[0] != "trailers" {
		t.Fatalf("expected Connection: TE + TE: Trailers -> [trailers], got %v", vals)
	}
	// Missing User-Agent must be explicitly nil so Go Transport won't inject Go-http-client.
	ua, hasUA := outBadTE["User-Agent"]
	if !hasUA || ua != nil {
		t.Fatalf("expected explicit nil User-Agent key to suppress Go-http-client, got has=%v val=%v", hasUA, ua)
	}
}

// h2PingSnifferConn wraps a decrypted HTTP/2 client stream to passively count
// client-initiated HTTP/2 PING frames (type=0x06, ACK flag=0) directly on the wire.
type h2PingSnifferConn struct {
	net.Conn
	prefaceLeft int
	hdrBuf      [9]byte
	hdrPos      int
	payloadLeft int
	pings       *atomic.Int32
}

func (c *h2PingSnifferConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		b := p[:n]
		for len(b) > 0 {
			if c.prefaceLeft > 0 {
				skip := len(b)
				if skip > c.prefaceLeft {
					skip = c.prefaceLeft
				}
				c.prefaceLeft -= skip
				b = b[skip:]
				continue
			}
			if c.payloadLeft > 0 {
				skip := len(b)
				if skip > c.payloadLeft {
					skip = c.payloadLeft
				}
				c.payloadLeft -= skip
				b = b[skip:]
				continue
			}
			need := 9 - c.hdrPos
			take := len(b)
			if take > need {
				take = need
			}
			copy(c.hdrBuf[c.hdrPos:], b[:take])
			c.hdrPos += take
			b = b[take:]
			if c.hdrPos == 9 {
				frameLen := int(c.hdrBuf[0])<<16 | int(c.hdrBuf[1])<<8 | int(c.hdrBuf[2])
				frameType := c.hdrBuf[3]
				frameFlags := c.hdrBuf[4]
				if frameType == 0x06 && (frameFlags&0x01) == 0 {
					c.pings.Add(1)
				}
				c.hdrPos = 0
				c.payloadLeft = frameLen
			}
		}
	}
	return n, err
}

// testEnv spins up:
//   - a mock upstream HTTPS/HTTP2 server with a self-signed cert for testHost
//     (and a wire-level HTTP/2 PING frame sniffer)
//   - a mock upstream CONNECT proxy (simulating FlClash) routing testHost -> mockUpstream
//   - our real Gateway pointing at the mock CONNECT proxy
type testEnv struct {
	t            *testing.T
	gw           *Gateway
	client       *http.Client
	upstreamAddr string
	proxyHits    atomic.Int32
	clientPings  atomic.Int32
	cleanup      func()
}

func newTestEnv(t *testing.T, handler http.Handler, pingInterval, pingTimeout, idleTimeout time.Duration) *testEnv {
	t.Helper()

	const testHost = "daily-cloudcode-pa.googleapis.com"
	upCert, upCA := makeTestServerCert(t, testHost)

	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	env := &testEnv{t: t, upstreamAddr: upLn.Addr().String()}
	upTLS := &tls.Config{
		Certificates: []tls.Certificate{upCert},
		NextProtos:   []string{"h2", "http/1.1"},
	}

	upInnerLn := newChanListener(upLn.Addr())
	var upProtos http.Protocols
	upProtos.SetHTTP1(true)
	upProtos.SetUnencryptedHTTP2(true)
	upSrv := &http.Server{Handler: handler, Protocols: &upProtos, ErrorLog: discardStdLogger()}
	go func() { _ = upSrv.Serve(upInnerLn) }()

	go func() {
		for {
			raw, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				tlsConn := tls.Server(c, upTLS)
				if err := tlsConn.Handshake(); err != nil {
					_ = tlsConn.Close()
					return
				}
				p1, p2 := net.Pipe()
				if !upInnerLn.Enqueue(p2) {
					_ = p1.Close()
					_ = p2.Close()
					_ = tlsConn.Close()
					return
				}
				var src net.Conn = tlsConn
				if tlsConn.ConnectionState().NegotiatedProtocol == "h2" {
					src = &h2PingSnifferConn{Conn: tlsConn, prefaceLeft: 24, pings: &env.clientPings}
				}
				var wg sync.WaitGroup
				wg.Add(2)
				go func() { defer wg.Done(); _, _ = io.Copy(p1, src); _ = p1.Close() }()
				go func() { defer wg.Done(); _, _ = io.Copy(tlsConn, p1); _ = tlsConn.Close() }()
				wg.Wait()
			}(raw)
		}
	}()

	// Mock upstream CONNECT proxy (simulating FlClash).
	// Routes whitelisted testHost:443 -> mock upstream TLS server, and other host:port directly to localhost target.
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock proxy: %v", err)
	}
	proxySrv := &http.Server{
		ErrorLog: discardStdLogger(),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect {
				http.Error(w, "connect only", http.StatusMethodNotAllowed)
				return
			}
			env.proxyHits.Add(1)
			target := r.Host
			if strings.EqualFold(target, testHost+":443") {
				target = upLn.Addr().String()
			}
			dst, err := net.DialTimeout("tcp", target, 5*time.Second)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			hj := w.(http.Hijacker)
			src, brw, err := hj.Hijack()
			if err != nil {
				_ = dst.Close()
				return
			}
			_, _ = src.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			wrappedSrc := wrapBufferedConn(src, brw.Reader)
			go func() {
				defer dst.Close()
				defer wrappedSrc.Close()
				var wg sync.WaitGroup
				wg.Add(2)
				go func() { defer wg.Done(); _, _ = io.Copy(dst, wrappedSrc); closeWrite(dst) }()
				go func() { defer wg.Done(); _, _ = io.Copy(wrappedSrc, dst); closeWrite(wrappedSrc) }()
				wg.Wait()
			}()
		}),
	}
	go func() { _ = proxySrv.Serve(proxyLn) }()

	certDir := t.TempDir()
	paths := certPathsForDir(certDir)
	if _, err := EnsureCertificates(paths, defaultWhitelist); err != nil {
		t.Fatalf("EnsureCertificates: %v", err)
	}

	upRoots := x509.NewCertPool()
	upRoots.AppendCertsFromPEM(upCA)

	cfg := Config{
		ListenAddr:       "127.0.0.1:0",
		UpstreamProxyURL: "http://" + proxyLn.Addr().String(),
		CertDir:          certDir,
		LogPath:          filepath.Join(t.TempDir(), "gateway.log"),
		Whitelist:        defaultWhitelist,
		PingInterval:     pingInterval,
		PingTimeout:      pingTimeout,
		IdleConnTimeout:  idleTimeout,
		DialTimeout:      5 * time.Second,
		HandshakeTimeout: 5 * time.Second,
		UpstreamTLS:      &tls.Config{RootCAs: upRoots, MinVersion: tls.VersionTLS12},
	}

	logger := NewLogger(cfg.LogPath, false)
	gw, err := NewGateway(cfg, logger)
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	if err := gw.Start(); err != nil {
		t.Fatalf("gw.Start: %v", err)
	}
	env.gw = gw

	mitmCA, err := os.ReadFile(paths.CACert)
	if err != nil {
		t.Fatalf("read mitm ca: %v", err)
	}
	mitmRoots := x509.NewCertPool()
	mitmRoots.AppendCertsFromPEM(mitmCA)
	gwURL, _ := url.Parse("http://" + gw.Addr())
	env.client = &http.Client{
		Transport: &http.Transport{
			Proxy:              http.ProxyURL(gwURL),
			ForceAttemptHTTP2:  true,
			DisableCompression: true,
			TLSClientConfig:    &tls.Config{RootCAs: mitmRoots, MinVersion: tls.VersionTLS12},
		},
	}

	env.cleanup = func() {
		env.client.CloseIdleConnections()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = gw.Shutdown(ctx)
		_ = proxySrv.Close()
		_ = upLn.Close()
		_ = upInnerLn.Close()
		_ = upSrv.Close()
		logger.Close()
	}
	t.Cleanup(env.cleanup)
	return env
}

func makeTestServerCert(t *testing.T, host string) (tls.Certificate, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: host},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{host},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return pair, certPEM
}

func TestGatewayHealthAndStrictPassthrough(t *testing.T) {
	var (
		seenMu        sync.Mutex
		seenProto     string
		seenUA        string
		seenXGoog     string
		seenXFF       string
		seenAcceptEnc string
		seenBody      string
	)
	getSeen := func() (proto, ua, xgoog, xff, acceptEnc, body string) {
		seenMu.Lock()
		defer seenMu.Unlock()
		return seenProto, seenUA, seenXGoog, seenXFF, seenAcceptEnc, seenBody
	}

	env := newTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		seenMu.Lock()
		seenProto = r.Proto
		seenUA = r.Header.Get("User-Agent")
		seenXGoog = r.Header.Get("X-Goog-Api-Client")
		seenXFF = r.Header.Get("X-Forwarded-For")
		seenAcceptEnc = r.Header.Get("Accept-Encoding")
		seenBody = string(b)
		seenMu.Unlock()
		w.Header().Set("X-Test-Resp", "preserved")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("pong:" + string(b)))
	}), 20*time.Second, 15*time.Second, 18*time.Second)

	// 1) Health endpoint (origin-form only; absolute-form proxied /health must be rejected with 502)
	hcResp, err := http.Get("http://" + env.gw.Addr() + "/health")
	if err != nil {
		t.Fatalf("/health failed: %v", err)
	}
	hcBody, _ := io.ReadAll(hcResp.Body)
	_ = hcResp.Body.Close()
	if hcResp.StatusCode != 200 || string(hcBody) != "ok" {
		t.Fatalf("unexpected /health response: %d %q", hcResp.StatusCode, string(hcBody))
	}

	absConn, err := net.DialTimeout("tcp", env.gw.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial gateway for absolute-form /health test: %v", err)
	}
	_, _ = fmt.Fprintf(absConn, "GET http://example.com/health HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
	absResp, err := http.ReadResponse(bufio.NewReader(absConn), &http.Request{Method: http.MethodGet})
	_ = absConn.Close()
	if err != nil {
		t.Fatalf("read absolute-form /health response: %v", err)
	}
	if absResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 for absolute-form proxied /health, got %d", absResp.StatusCode)
	}

	// 2) POST request with official-style headers
	req, _ := http.NewRequest(http.MethodPost, "https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse", strings.NewReader(`{"hello":"world"}`))
	req.Header.Set("User-Agent", "Antigravity-Official/2.41.1")
	req.Header.Set("X-Goog-Api-Client", "gl-go/1.25")
	resp, err := env.client.Do(req)
	if err != nil {
		t.Fatalf("proxied POST failed: %v", err)
	}
	respBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	proto, ua, xgoog, xff, acceptEnc, _ := getSeen()
	if resp.StatusCode != 200 || string(respBody) != `pong:{"hello":"world"}` {
		t.Fatalf("unexpected response: %d %q", resp.StatusCode, string(respBody))
	}
	if proto != "HTTP/2.0" {
		t.Fatalf("expected upstream HTTP/2.0, got %s", proto)
	}
	if ua != "Antigravity-Official/2.41.1" {
		t.Fatalf("User-Agent altered: %q", ua)
	}
	if xgoog != "gl-go/1.25" {
		t.Fatalf("X-Goog-Api-Client altered: %q", xgoog)
	}
	if xff != "" {
		t.Fatalf("unexpected X-Forwarded-For injected: %q", xff)
	}
	if acceptEnc != "" {
		t.Fatalf("unexpected Accept-Encoding injected: %q", acceptEnc)
	}
	if resp.Header.Get("X-Test-Resp") != "preserved" {
		t.Fatalf("response header lost")
	}

	// 3) Request WITHOUT User-Agent must NOT receive Go-http-client
	req2, _ := http.NewRequest(http.MethodGet, "https://daily-cloudcode-pa.googleapis.com/no-ua", nil)
	req2.Header["User-Agent"] = nil
	resp2, err := env.client.Do(req2)
	if err != nil {
		t.Fatalf("no-ua request failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp2.Body)
	_ = resp2.Body.Close()
	_, ua, _, _, _, _ = getSeen()
	if ua != "" {
		t.Fatalf("expected empty User-Agent upstream, got %q", ua)
	}

	// 4) Client HTTP/1.1 Connection: close must NOT tear down upstream HTTP/2 connection pooling.
	hitsBefore := env.proxyHits.Load()
	gwURL, _ := url.Parse("http://" + env.gw.Addr())
	mitmRoots := env.client.Transport.(*http.Transport).TLSClientConfig.RootCAs
	h1CloseClient := &http.Client{
		Transport: &http.Transport{
			Proxy:              http.ProxyURL(gwURL),
			DisableKeepAlives:  true, // sends Connection: close on HTTP/1.1
			ForceAttemptHTTP2:  false,
			TLSNextProto:       map[string]func(string, *tls.Conn) http.RoundTripper{},
			TLSClientConfig:    &tls.Config{RootCAs: mitmRoots, MinVersion: tls.VersionTLS12},
			DisableCompression: true,
		},
	}
	for i := 0; i < 2; i++ {
		rH1, err := h1CloseClient.Get("https://daily-cloudcode-pa.googleapis.com/h1-close")
		if err != nil {
			t.Fatalf("h1 Connection: close request %d failed: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, rH1.Body)
		_ = rH1.Body.Close()
		proto, _, _, _, _, _ = getSeen()
		if proto != "HTTP/2.0" {
			t.Fatalf("expected upstream HTTP/2.0 for h1 client, got %s", proto)
		}
	}
	if env.proxyHits.Load() != hitsBefore {
		t.Fatalf("upstream H2 conn was unexpectedly redialed on client Connection: close (before=%d after=%d)", hitsBefore, env.proxyHits.Load())
	}
}

func TestGatewayResponseTrailers(t *testing.T) {
	env := newTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Trailer", "Grpc-Status, Grpc-Message")
		w.Header().Set("Content-Type", "application/grpc")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("payload"))
		w.Header().Set("Grpc-Status", "0")
		w.Header().Set("Grpc-Message", "ok-trailer")
	}), 20*time.Second, 15*time.Second, 18*time.Second)

	resp, err := env.client.Get("https://daily-cloudcode-pa.googleapis.com/grpc")
	if err != nil {
		t.Fatalf("trailer request failed: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || string(body) != "payload" {
		t.Fatalf("unexpected body: %q err=%v", string(body), err)
	}
	if got := resp.Trailer.Get("Grpc-Status"); got != "0" {
		t.Fatalf("expected Grpc-Status trailer \"0\", got %q", got)
	}
	if got := resp.Trailer.Get("Grpc-Message"); got != "ok-trailer" {
		t.Fatalf("expected Grpc-Message trailer \"ok-trailer\", got %q", got)
	}
}

func TestGatewaySSERealtimeAndMidStreamAbort(t *testing.T) {
	chunk1Ack := make(chan struct{})
	env := newTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flusher := http.NewResponseController(w)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)

		if r.URL.Path == "/abort" {
			_, _ = w.Write([]byte("data: partial\n\n"))
			_ = flusher.Flush()
			// Abruptly reset stream mid-response.
			panic(http.ErrAbortHandler)
		}

		_, _ = w.Write([]byte("data: chunk1\n\n"))
		_ = flusher.Flush()

		// Only send chunk2 AFTER client proves it already received chunk1 (proves zero buffering).
		select {
		case <-chunk1Ack:
		case <-time.After(3 * time.Second):
			return
		}
		_, _ = w.Write([]byte("data: chunk2\n\n"))
		_ = flusher.Flush()
	}), 20*time.Second, 15*time.Second, 18*time.Second)

	// 1) Real-time non-buffered SSE streaming
	resp, err := env.client.Get("https://daily-cloudcode-pa.googleapis.com/sse")
	if err != nil {
		t.Fatalf("SSE request failed: %v", err)
	}
	br := bufio.NewReader(resp.Body)
	line1, err := br.ReadString('\n')
	if err != nil || line1 != "data: chunk1\n" {
		t.Fatalf("expected chunk1 immediately, got %q err=%v", line1, err)
	}
	_, _ = br.ReadString('\n')
	close(chunk1Ack)

	line2, err := br.ReadString('\n')
	if err != nil || line2 != "data: chunk2\n" {
		t.Fatalf("expected chunk2, got %q err=%v", line2, err)
	}
	_ = resp.Body.Close()

	// 2) Mid-stream abort must surface an error to the client, NOT clean EOF
	respAbort, err := env.client.Get("https://daily-cloudcode-pa.googleapis.com/abort")
	if err != nil {
		t.Fatalf("abort request headers failed: %v", err)
	}
	_, readErr := io.ReadAll(respAbort.Body)
	_ = respAbort.Body.Close()
	if readErr == nil {
		t.Fatalf("expected error on mid-stream abort, got clean EOF")
	}
}

func TestGatewayKeepaliveSilentStreamAndIdleClose(t *testing.T) {
	// IdleConnTimeout (120ms) < PingInterval (150ms):
	//   - Active silent stream (350ms) triggers HTTP/2 PING(s) and completes cleanly.
	//   - Pure idle connection closes cleanly at 120ms BEFORE PingInterval fires (0 idle PINGs),
	//     and a subsequent request transparently creates a fresh connection.
	env := newTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/think" {
			time.Sleep(350 * time.Millisecond)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("done"))
	}), 150*time.Millisecond, 1*time.Second, 120*time.Millisecond)

	// Silent active stream longer than 2x PingInterval: must actually emit client HTTP/2 PING(s) on wire.
	resp, err := env.client.Get("https://daily-cloudcode-pa.googleapis.com/think")
	if err != nil {
		t.Fatalf("long silent stream failed: %v", err)
	}
	b, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || string(b) != "done" {
		t.Fatalf("unexpected silent stream result: %q err=%v", string(b), err)
	}
	pingsDuringActive := env.clientPings.Load()
	if pingsDuringActive < 1 {
		t.Fatalf("expected >=1 wire HTTP/2 PING during silent active stream, got %d", pingsDuringActive)
	}
	hitsAfterFirst := env.proxyHits.Load()

	// Wait longer than IdleConnTimeout (120ms) AND PingInterval (150ms):
	// idle H2 session must close cleanly with ZERO additional pure-idle PING frames on the wire.
	time.Sleep(250 * time.Millisecond)
	if pingsAfterIdle := env.clientPings.Load(); pingsAfterIdle != pingsDuringActive {
		t.Fatalf("expected 0 pure-idle PINGs on wire, got %d extra (before=%d after=%d)", pingsAfterIdle-pingsDuringActive, pingsDuringActive, pingsAfterIdle)
	}

	// Next request should succeed seamlessly on a new upstream connection
	resp2, err := env.client.Get("https://daily-cloudcode-pa.googleapis.com/fast")
	if err != nil {
		t.Fatalf("post-idle request failed: %v", err)
	}
	b2, err := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if err != nil || string(b2) != "done" {
		t.Fatalf("unexpected post-idle result: %q err=%v", string(b2), err)
	}
	if env.proxyHits.Load() <= hitsAfterFirst {
		t.Fatalf("expected idle H2 session to close and dial a fresh connection (hits before=%d after=%d)", hitsAfterFirst, env.proxyHits.Load())
	}
}

func TestGatewayNonWhitelistTCPPassthrough(t *testing.T) {
	// Raw TCP echo server simulating non-whitelisted host (e.g. oauth2.googleapis.com:443)
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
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

	env := newTestEnv(t, http.NotFoundHandler(), 20*time.Second, 15*time.Second, 18*time.Second)

	conn, err := net.DialTimeout("tcp", env.gw.Addr(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	target := echoLn.Addr().String()
	_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT passthrough failed: resp=%v err=%v", resp, err)
	}

	payload := []byte("raw-opaque-tls-bytes-untouched")
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("passthrough bytes altered: got %q want %q", got, payload)
	}
}

func TestGatewayShutdownClosesActivePassthroughTunnel(t *testing.T) {
	// Silent TCP server that holds accepted connections open until peer closes.
	holdLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer holdLn.Close()
	go func() {
		for {
			c, err := holdLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	env := newTestEnv(t, http.NotFoundHandler(), 20*time.Second, 15*time.Second, 18*time.Second)

	conn, err := net.DialTimeout("tcp", env.gw.Addr(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	target := holdLn.Addr().String()
	_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT passthrough failed: resp=%v err=%v", resp, err)
	}

	// Shut down gateway while tunnel is active; must unblock promptly and close tunnel.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	_ = env.gw.Shutdown(ctx)
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("Shutdown blocked too long with active tunnel: %v", elapsed)
	}

	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 16)
	if _, err := br.Read(buf); err == nil {
		t.Fatalf("expected active tunnel socket to close on Shutdown")
	}
}

func TestGatewayShutdownDuringSlowUpstreamConnect(t *testing.T) {
	// Mock upstream proxy that accepts TCP and reads CONNECT, then stalls forever without replying.
	stallEntered := make(chan struct{}, 1)
	stallLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stallLn.Close()
	go func() {
		for {
			c, err := stallLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 256)
				_, _ = conn.Read(buf)
				select {
				case stallEntered <- struct{}{}:
				default:
				}
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	certDir := t.TempDir()
	if _, err := EnsureCertificates(certPathsForDir(certDir), defaultWhitelist); err != nil {
		t.Fatal(err)
	}
	logger := NewLogger("", false)
	defer logger.Close()
	cfg := Config{
		ListenAddr:       "127.0.0.1:0",
		UpstreamProxyURL: "http://" + stallLn.Addr().String(),
		CertDir:          certDir,
		Whitelist:        defaultWhitelist,
		PingInterval:     15 * time.Second,
		PingTimeout:      15 * time.Second,
		IdleConnTimeout:  8 * time.Second,
		DialTimeout:      10 * time.Second, // long dial timeout that must NOT block Shutdown
		HandshakeTimeout: 5 * time.Second,
	}
	gw, err := NewGateway(cfg, logger)
	if err != nil {
		t.Fatal(err)
	}
	if err := gw.Start(); err != nil {
		t.Fatal(err)
	}

	c, err := net.DialTimeout("tcp", gw.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = fmt.Fprintf(c, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")

	select {
	case <-stallEntered:
	case <-time.After(2 * time.Second):
		t.Fatalf("upstream stall proxy never received CONNECT")
	}

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = gw.Shutdown(ctx)
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("Shutdown stalled on slow upstream CONNECT handshake: %v", elapsed)
	}
}

func TestGatewayConcurrentPassthroughShutdown(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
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
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	env := newTestEnv(t, http.NotFoundHandler(), 20*time.Second, 15*time.Second, 18*time.Second)
	target := echoLn.Addr().String()

	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.DialTimeout("tcp", env.gw.Addr(), time.Second)
			if err != nil {
				return
			}
			defer c.Close()
			_, _ = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
			_ = c.SetReadDeadline(time.Now().Add(time.Second))
			buf := make([]byte, 64)
			_, _ = c.Read(buf)
		}()
	}

	time.Sleep(15 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = env.gw.Shutdown(ctx)
	wg.Wait()
}

func TestGatewayRejectsSpoofedInnerHost(t *testing.T) {
	env := newTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), 20*time.Second, 15*time.Second, 18*time.Second)

	req, _ := http.NewRequest(http.MethodGet, "https://daily-cloudcode-pa.googleapis.com/", nil)
	req.Host = "evil.example.com"
	resp, err := env.client.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 for spoofed Host header, got %d", resp.StatusCode)
	}
	// Verify non-443 port in inner Host header is also rejected.
	reqPort, _ := http.NewRequest(http.MethodGet, "https://daily-cloudcode-pa.googleapis.com/", nil)
	reqPort.Host = "daily-cloudcode-pa.googleapis.com:8443"
	respPort, err := env.client.Do(reqPort)
	if err != nil {
		t.Fatalf("non-443 request failed: %v", err)
	}
	_ = respPort.Body.Close()
	if respPort.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 for non-443 inner Host, got %d", respPort.StatusCode)
	}
}

func TestChanListenerFullCloseNoDeadlock(t *testing.T) {
	cl := newChanListener(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 18765})
	// Fill buffer completely
	for i := 0; i < cap(cl.ch); i++ {
		c1, c2 := net.Pipe()
		_ = c2.Close()
		if !cl.Enqueue(c1) {
			t.Fatalf("unexpected Enqueue failure at %d", i)
		}
	}
	// Launch blocked Enqueue while buffer is full, then Close() must wake it without deadlocking.
	c1, c2 := net.Pipe()
	defer c2.Close()
	enqDone := make(chan bool, 1)
	go func() {
		enqDone <- cl.Enqueue(c1)
	}()
	time.Sleep(30 * time.Millisecond)
	_ = cl.Close()
	select {
	case ok := <-enqDone:
		if ok {
			t.Fatalf("expected blocked Enqueue to return false after Close")
		}
		_ = c1.Close()
	case <-time.After(2 * time.Second):
		t.Fatalf("deadlock detected between Enqueue and Close")
	}
}

type trackedCloseConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *trackedCloseConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

func TestChanListenerConcurrentCloseNoLeak(t *testing.T) {
	cl := newChanListener(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 18765})

	const producers = 12
	const perProducer = 30
	var (
		mu       sync.Mutex
		allConns = make([]*trackedCloseConn, 0, producers*perProducer)
		prodWG   sync.WaitGroup
		accDone  = make(chan struct{})
	)

	go func() {
		defer close(accDone)
		for {
			c, err := cl.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	for p := 0; p < producers; p++ {
		prodWG.Add(1)
		go func() {
			defer prodWG.Done()
			for i := 0; i < perProducer; i++ {
				c1, c2 := net.Pipe()
				_ = c2.Close()
				tc := &trackedCloseConn{Conn: c1}
				mu.Lock()
				allConns = append(allConns, tc)
				mu.Unlock()
				if !cl.Enqueue(tc) {
					_ = tc.Close()
				}
			}
		}()
	}

	time.Sleep(5 * time.Millisecond)
	_ = cl.Close()
	prodWG.Wait()
	<-accDone

	for i, tc := range allConns {
		if !tc.closed.Load() {
			t.Fatalf("connection %d leaked unclosed after concurrent Enqueue/Close", i)
		}
	}
}

func TestConfigFlagsAndBinPath(t *testing.T) {
	if p, ok := parsePort("19001"); !ok || p != 19001 {
		t.Fatalf("parsePort valid = (%d, %v), want (19001, true)", p, ok)
	}
	for _, bad := range []string{"0", "-5", "65536", "abc", ""} {
		if p, ok := parsePort(bad); ok {
			t.Fatalf("parsePort(%q) = (%d, true), want false", bad, p)
		}
	}

	// clampIdleBelowPing guarantees IdleConnTimeout < PingInterval (0 pure-idle PINGs)
	cClamp := DefaultConfig(`C:\ProgramData\AntigravityKeepalive`)
	cClamp.PingInterval = 10 * time.Second
	cClamp.IdleConnTimeout = 12 * time.Second // >= 10s must clamp to 8s
	clampIdleBelowPing(&cClamp)
	if cClamp.IdleConnTimeout != 8*time.Second {
		t.Fatalf("expected IdleConnTimeout clamped to 8s for Ping=10s, got %s", cClamp.IdleConnTimeout)
	}
	cClamp2 := DefaultConfig(`C:\ProgramData\AntigravityKeepalive`)
	cClamp2.PingInterval = 2 * time.Second
	cClamp2.IdleConnTimeout = 5 * time.Second
	clampIdleBelowPing(&cClamp2)
	if cClamp2.IdleConnTimeout != 1*time.Second {
		t.Fatalf("expected IdleConnTimeout clamped to 1s for Ping=2s, got %s", cClamp2.IdleConnTimeout)
	}

	exe := `C:\ProgramData\AntigravityKeepalive\antigravity-keepalive.exe`
	defCfg := DefaultConfig(`C:\ProgramData\AntigravityKeepalive`)
	bp, err := buildServiceBinPath(exe, defaultPort, defCfg)
	if err != nil {
		t.Fatalf("default buildServiceBinPath failed: %v", err)
	}
	if bp != `"`+exe+`" service` {
		t.Fatalf("unexpected default binPath: %q", bp)
	}

	customCfg := defCfg
	customCfg.UpstreamProxyURL = "http://127.0.0.1:10809"
	customCfg.PingInterval = 20 * time.Second
	customCfg.PingTimeout = 10 * time.Second
	customCfg.IdleConnTimeout = 18 * time.Second
	bpCustom, err := buildServiceBinPath(exe, 19000, customCfg)
	if err != nil {
		t.Fatalf("custom buildServiceBinPath failed: %v", err)
	}
	wantCustom := `"` + exe + `" service -port 19000 -upstream http://127.0.0.1:10809 -ping 20 -ping-timeout 10 -idle 18`
	if bpCustom != wantCustom {
		t.Fatalf("custom binPath = %q, want %q", bpCustom, wantCustom)
	}

	// extractServiceArgs + applyServiceFlags round-trip (including exe paths with spaces)
	spacedBP := `"C:\Program Files\My App\antigravity-keepalive.exe" service -port 19000 -upstream http://127.0.0.1:10809 -ping 20 -ping-timeout 10 -idle 18`
	extracted := extractServiceArgs(spacedBP)
	parsed := DefaultConfig(`C:\ProgramData\AntigravityKeepalive`)
	if err := applyServiceFlags(&parsed, extracted); err != nil {
		t.Fatalf("applyServiceFlags failed: %v", err)
	}
	if parsed.ListenAddr != "127.0.0.1:19000" || parsed.UpstreamProxyURL != "http://127.0.0.1:10809" ||
		parsed.PingInterval != 20*time.Second || parsed.PingTimeout != 10*time.Second || parsed.IdleConnTimeout != 18*time.Second {
		t.Fatalf("applyServiceFlags mismatch: %+v", parsed)
	}
	if got := extractServiceArgs(`"C:\ProgramData\AntigravityKeepalive\Legacy.exe"`); len(got) != 0 {
		t.Fatalf("expected empty args for legacy binPath, got %v", got)
	}

	// applyEnvConfigOverrides preserves inherited config when env vars are unset, and overrides when set
	t.Setenv("AGY_KEEPALIVE_PORT", "")
	t.Setenv("AGY_KEEPALIVE_UPSTREAM", "")
	t.Setenv("AGY_KEEPALIVE_UPSTREAM_PORT", "")
	t.Setenv("AGY_KEEPALIVE_PING_SEC", "")
	t.Setenv("AGY_KEEPALIVE_PING_TIMEOUT_SEC", "")
	t.Setenv("AGY_KEEPALIVE_IDLE_SEC", "")
	applyEnvConfigOverrides(&parsed)
	if parsed.ListenAddr != "127.0.0.1:19000" || parsed.UpstreamProxyURL != "http://127.0.0.1:10809" {
		t.Fatalf("empty env unexpectedly overwrote inherited config: %+v", parsed)
	}
	t.Setenv("AGY_KEEPALIVE_PING_SEC", "10")
	applyEnvConfigOverrides(&parsed)
	clampIdleBelowPing(&parsed)
	if parsed.PingInterval != 10*time.Second || parsed.IdleConnTimeout != 8*time.Second {
		t.Fatalf("expected ping=10s idle=8s after env override+clamp, got ping=%s idle=%s", parsed.PingInterval, parsed.IdleConnTimeout)
	}

	// Direct upstream mode
	directCfg := defCfg
	directCfg.UpstreamProxyURL = ""
	bpDirect, err := buildServiceBinPath(exe, defaultPort, directCfg)
	if err != nil || !strings.HasSuffix(bpDirect, " service -upstream direct") {
		t.Fatalf("direct binPath = %q err=%v", bpDirect, err)
	}
	parsedDirect := DefaultConfig(`C:\ProgramData\AntigravityKeepalive`)
	if err := applyServiceFlags(&parsedDirect, extractServiceArgs(bpDirect)); err != nil {
		t.Fatalf("applyServiceFlags direct failed: %v", err)
	}
	if parsedDirect.UpstreamProxyURL != "" {
		t.Fatalf("expected empty UpstreamProxyURL for direct, got %q", parsedDirect.UpstreamProxyURL)
	}

	// Reject malformed, injectable, authenticated, or out-of-range-port upstream URLs
	for _, bad := range []string{
		`http://127.0.0.1:7890" -port 1`,
		"socks5://127.0.0.1:1080",
		"http://bad host:7890",
		"http://",
		"http://user:pass@127.0.0.1:7890",
		"http://127.0.0.1:0",
		"http://127.0.0.1:99999",
	} {
		badCfg := defCfg
		badCfg.UpstreamProxyURL = bad
		if _, err := buildServiceBinPath(exe, defaultPort, badCfg); err == nil {
			t.Fatalf("expected buildServiceBinPath to reject %q", bad)
		}
		if _, err := validateUpstreamProxyURL(bad); err == nil {
			t.Fatalf("expected validateUpstreamProxyURL to reject %q", bad)
		}
	}

	// Reject sub-2s PingInterval in buildServiceBinPath
	tooFastPing := defCfg
	tooFastPing.PingInterval = time.Second
	if _, err := buildServiceBinPath(exe, defaultPort, tooFastPing); err == nil {
		t.Fatalf("expected buildServiceBinPath to reject 1s PingInterval")
	}

	// upstreamDialAddr default ports
	if got := upstreamDialAddr("http://127.0.0.1:7890"); got != "127.0.0.1:7890" {
		t.Fatalf("upstreamDialAddr explicit port = %q", got)
	}
	if got := upstreamDialAddr("http://proxy.local"); got != "proxy.local:80" {
		t.Fatalf("upstreamDialAddr default port = %q", got)
	}
	if got := upstreamDialAddr(""); got != "" {
		t.Fatalf("upstreamDialAddr empty = %q", got)
	}
}

func readDACLSDDL(t *testing.T, path string) string {
	t.Helper()
	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	var sd uintptr
	ret, _, _ := procGetNamedSecurityInfoW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		seFileObject,
		daclSecurityInfo,
		0, 0, 0, 0,
		uintptr(unsafe.Pointer(&sd)),
	)
	runtime.KeepAlive(pathPtr)
	if ret != 0 {
		t.Fatalf("GetNamedSecurityInfoW(%s): win32=%d", path, ret)
	}
	defer syscall.LocalFree(syscall.Handle(sd))

	procSDToStr := advapi32DLL.NewProc("ConvertSecurityDescriptorToStringSecurityDescriptorW")
	var strPtr *uint16
	r1, _, callErr := procSDToStr.Call(
		sd,
		sddlRevision1,
		daclSecurityInfo,
		uintptr(unsafe.Pointer(&strPtr)),
		0,
	)
	if r1 == 0 {
		t.Fatalf("ConvertSecurityDescriptorToStringSecurityDescriptorW: %v", callErr)
	}
	defer syscall.LocalFree(syscall.Handle(uintptr(unsafe.Pointer(strPtr))))
	return syscall.UTF16ToString((*[1 << 16]uint16)(unsafe.Pointer(strPtr))[:])
}

func TestProtectedDACLStripsStaleACEsAndBlocksOI(t *testing.T) {
	sid, err := currentUserSID()
	if err != nil {
		t.Fatalf("currentUserSID: %v", err)
	}
	dir := t.TempDir()
	certsSub := filepath.Join(dir, "certs")
	if err := os.MkdirAll(certsSub, 0o750); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = setProtectedDACL(certsSub, fmt.Sprintf("D:P(A;OICI;FA;;;%s)", sid))
	})

	// 1) Seed directory with a stale Everyone (WD) ACE.
	if err := setProtectedDACL(certsSub, fmt.Sprintf("D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FR;;;WD)(A;OICI;FA;;;%s)", sid)); err != nil {
		t.Fatalf("seed stale ACE: %v", err)
	}
	if sddl := readDACLSDDL(t, certsSub); !strings.Contains(sddl, ";;;WD)") {
		t.Fatalf("expected seeded WD ACE, got %s", sddl)
	}

	// 2) Replace with protected CI-only (NO OI) user ACE and NO Everyone ACE.
	if err := setProtectedDACL(certsSub, fmt.Sprintf("D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;CI;FA;;;%s)", sid)); err != nil {
		t.Fatalf("replace DACL: %v", err)
	}
	afterDir := readDACLSDDL(t, certsSub)
	if !strings.HasPrefix(afterDir, "D:P") {
		t.Fatalf("expected protected DACL (D:P), got %s", afterDir)
	}
	if strings.Contains(afterDir, ";;;WD)") {
		t.Fatalf("stale Everyone (WD) ACE was not stripped: %s", afterDir)
	}

	// 3) Newly created file inside CI-only dir must NOT inherit user ACE.
	child := filepath.Join(certsSub, "leaf.key.tmp")
	if err := os.WriteFile(child, []byte("secret"), 0o600); err != nil {
		t.Fatalf("create child file: %v", err)
	}
	t.Cleanup(func() {
		_ = setProtectedDACL(child, fmt.Sprintf("D:P(A;;FA;;;%s)", sid))
	})
	childSDDL := readDACLSDDL(t, child)
	if strings.Contains(childSDDL, sid) {
		t.Fatalf("child file unexpectedly inherited user SID %s: %s", sid, childSDDL)
	}
}

func TestWindowsHelpers(t *testing.T) {
	sid, err := currentUserSID()
	if err != nil || !strings.HasPrefix(sid, "S-1-5-") {
		t.Fatalf("currentUserSID failed: sid=%q err=%v", sid, err)
	}
	t.Logf("currentUserSID=%s isAdmin=%v", sid, isAdmin())

	// Non-existent dir should pass assertSafeRuntimeDir cleanly.
	if err := assertSafeRuntimeDir(filepath.Join(t.TempDir(), "does-not-exist")); err != nil {
		t.Fatalf("assertSafeRuntimeDir non-existent failed: %v", err)
	}

	// Verify loopback helper and host:port parsing.
	if !isLoopbackRemote("127.0.0.1:12345") || !isLoopbackRemote("[::1]:12345") || isLoopbackRemote("192.168.1.10:12345") {
		t.Fatalf("isLoopbackRemote unexpected result")
	}
	if h, p := splitHostPortDefault("daily-cloudcode-pa.googleapis.com:443", "443"); h != "daily-cloudcode-pa.googleapis.com" || p != "443" {
		t.Fatalf("splitHostPortDefault mismatch: %q %q", h, p)
	}
	if h, p := splitHostPortDefault("daily-cloudcode-pa.googleapis.com", "443"); h != "daily-cloudcode-pa.googleapis.com" || p != "443" {
		t.Fatalf("splitHostPortDefault default port mismatch: %q %q", h, p)
	}
	if !isValidTargetHostPort("daily-cloudcode-pa.googleapis.com", "443") ||
		isValidTargetHostPort("", "443") ||
		isValidTargetHostPort("evil\r\nInjected: 1", "443") ||
		isValidTargetHostPort("example.com", "abc") {
		t.Fatalf("isValidTargetHostPort validation failed")
	}

	// Verify listening PID detection on an ephemeral local TCP listener.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	pid, found, err := findListeningPIDWithErr(port)
	if err != nil {
		t.Logf("GetExtendedTcpTable restricted in current environment (%v); skipping PID assertion", err)
		return
	}
	if !found || pid != uint32(os.Getpid()) {
		t.Fatalf("findListeningPID(%d) = (%d, %v), want (%d, true)", port, pid, found, os.Getpid())
	}
	if img := processImagePath(pid); img == "" {
		t.Fatalf("processImagePath(%d) returned empty", pid)
	}
}
