package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var defaultWhitelist = []string{
	"daily-cloudcode-pa.googleapis.com",
	"generativelanguage.googleapis.com",
	"cloudcode-pa.googleapis.com",
}

// Config controls the keepalive gateway behavior.
type Config struct {
	ListenAddr       string
	UpstreamProxyURL string // e.g. http://127.0.0.1:7890 (empty = direct)
	CertDir          string
	LogPath          string
	Whitelist        []string
	PingInterval     time.Duration // HTTP/2 SendPingTimeout: sends PING only after this much read silence
	PingTimeout      time.Duration // HTTP/2 PingTimeout: closes dead conn if no PING ACK within this duration
	IdleConnTimeout  time.Duration // Closes idle H2 conn BEFORE PingInterval fires -> 0 pure-idle PINGs
	DialTimeout      time.Duration
	HandshakeTimeout time.Duration
	UpstreamTLS      *tls.Config // nil in production (uses unmodified Go stdlib TLS fingerprint & system roots)
}

func DefaultConfig(runtimeDir string) Config {
	return Config{
		ListenAddr:       fmt.Sprintf("127.0.0.1:%d", defaultPort),
		UpstreamProxyURL: fmt.Sprintf("http://127.0.0.1:%d", defaultUpstreamPort),
		CertDir:          filepath.Join(runtimeDir, "certs"),
		LogPath:          filepath.Join(runtimeDir, "logs", "gateway.log"),
		Whitelist:        append([]string(nil), defaultWhitelist...),
		PingInterval:     15 * time.Second, // strictly below ~20s/60s relay idle cutoffs
		PingTimeout:      15 * time.Second, // Go stdlib default
		IdleConnTimeout:  8 * time.Second,  // closes pure-idle H2 conn before ~10s relay cutoff & PingInterval -> 0 idle PINGs
		DialTimeout:      15 * time.Second,
		HandshakeTimeout: 15 * time.Second,
	}
}

// clampIdleBelowPing enforces IdleConnTimeout < PingInterval so pure-idle HTTP/2
// connections always close before SendPingTimeout fires (zero unsolicited idle PINGs).
func clampIdleBelowPing(cfg *Config) {
	if cfg.PingInterval <= 0 {
		return
	}
	if cfg.IdleConnTimeout <= 0 || cfg.IdleConnTimeout >= cfg.PingInterval {
		switch {
		case cfg.PingInterval > 2*time.Second:
			cfg.IdleConnTimeout = cfg.PingInterval - 2*time.Second
		case cfg.PingInterval > time.Second:
			cfg.IdleConnTimeout = cfg.PingInterval - time.Second
		default:
			cfg.IdleConnTimeout = cfg.PingInterval / 2
		}
	}
}

func validateUpstreamProxyURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if strings.ContainsAny(raw, "\"' \t\r\n") {
		return nil, fmt.Errorf("invalid upstream proxy URL %q (contains quotes or whitespace)", raw)
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return nil, fmt.Errorf("invalid upstream proxy URL %q (contains control characters)", raw)
		}
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "http") || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid upstream proxy URL %q (expected http://host:port)", raw)
	}
	if u.User != nil {
		return nil, fmt.Errorf("upstream proxy URL must not contain embedded credentials")
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("invalid upstream proxy port in %q", raw)
		}
	}
	return u, nil
}

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

// Gateway is a local loopback CONNECT proxy that terminates TLS strictly for
// whitelisted Google LLM API hosts and forwards upstream over native Go HTTP/2
// with active-silence keepalive PINGs and zero pure-idle PINGs.
type Gateway struct {
	cfg           Config
	logger        *Logger
	whitelist     map[string]struct{}
	upstreamProxy *url.URL
	transport     *http.Transport
	outerServer   *http.Server
	innerServer   *http.Server
	mitmListener  *chanListener
	mitmTLSConfig *tls.Config
	listener      net.Listener

	baseCtx    context.Context
	baseCancel context.CancelFunc
	closed     atomic.Bool

	tunnelMu     sync.Mutex
	tunnelClosed bool
	tunnelConns  map[net.Conn]struct{}
	tunnelWG     sync.WaitGroup
}

func NewGateway(cfg Config, logger *Logger) (*Gateway, error) {
	clampIdleBelowPing(&cfg)
	if len(cfg.Whitelist) == 0 {
		cfg.Whitelist = append([]string(nil), defaultWhitelist...)
	}
	wl := make(map[string]struct{}, len(cfg.Whitelist))
	for _, h := range cfg.Whitelist {
		wl[strings.ToLower(strings.TrimSpace(h))] = struct{}{}
	}

	paths := certPathsForDir(cfg.CertDir)
	leafCert, err := tls.LoadX509KeyPair(paths.LeafCert, paths.LeafKey)
	if err != nil {
		return nil, fmt.Errorf("load MITM certificate: %w", err)
	}

	proxyURL, err := validateUpstreamProxyURL(cfg.UpstreamProxyURL)
	if err != nil {
		return nil, err
	}
	var proxyFunc func(*http.Request) (*url.URL, error)
	if proxyURL != nil {
		proxyFunc = http.ProxyURL(proxyURL)
	}

	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 15 * time.Second
	}
	handshakeTimeout := cfg.HandshakeTimeout
	if handshakeTimeout <= 0 {
		handshakeTimeout = 15 * time.Second
	}

	var protocols http.Protocols
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)

	baseCtx, baseCancel := context.WithCancel(context.Background())

	g := &Gateway{
		cfg:           cfg,
		logger:        logger,
		whitelist:     wl,
		upstreamProxy: proxyURL,
		mitmTLSConfig: &tls.Config{
			Certificates: []tls.Certificate{leafCert},
			NextProtos:   []string{"h2", "http/1.1"},
			MinVersion:   tls.VersionTLS12,
		},
		baseCtx:     baseCtx,
		baseCancel:  baseCancel,
		tunnelConns: make(map[net.Conn]struct{}),
	}

	g.transport = &http.Transport{
		Proxy: proxyFunc,
		DialContext: (&net.Dialer{
			Timeout:   dialTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:   true,
		Protocols:           &protocols,
		TLSClientConfig:     cfg.UpstreamTLS, // nil in production => native Go TLS fingerprint + strict cert verification
		TLSHandshakeTimeout: handshakeTimeout,
		MaxIdleConns:        16,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     cfg.IdleConnTimeout,
		DisableCompression:  true, // never inject Accept-Encoding or transparently decompress
		HTTP2: &http.HTTP2Config{
			SendPingTimeout: cfg.PingInterval,
			PingTimeout:     cfg.PingTimeout,
			CountError: func(errType string) {
				// Active stream failures are already logged with full context in handleInner;
				// skip routine EOF, post-close health checks, and shutdown socket closes.
				if g.closed.Load() || errType == "read_frame_eof" || errType == "conn_close_lost_ping" {
					return
				}
				logger.Log("h2err", errType)
			},
		},
	}

	g.innerServer = &http.Server{
		Handler:           http.HandlerFunc(g.handleInner),
		ReadHeaderTimeout: handshakeTimeout,
		ReadTimeout:       0, // unlimited for large request payloads
		WriteTimeout:      0, // unlimited for long-thinking SSE streams
		IdleTimeout:       5 * time.Minute,
		ErrorLog:          discardStdLogger(),
	}

	g.outerServer = &http.Server{
		Handler:           http.HandlerFunc(g.handleOuter),
		ReadHeaderTimeout: handshakeTimeout,
		ReadTimeout:       0,
		WriteTimeout:      0,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          discardStdLogger(),
	}

	return g, nil
}

// Start binds the listener and begins serving in background goroutines.
func (g *Gateway) Start() error {
	ln, err := net.Listen("tcp", g.cfg.ListenAddr)
	if err != nil {
		return err
	}
	g.listener = ln
	g.mitmListener = newChanListener(ln.Addr())

	go func() {
		if err := g.innerServer.Serve(g.mitmListener); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			g.logger.Log("innererr", err.Error())
		}
	}()

	go func() {
		if err := g.outerServer.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			g.logger.Log("outererr", err.Error())
		}
	}()

	upDesc := "direct"
	if g.upstreamProxy != nil {
		upDesc = proxyDialAddr(g.upstreamProxy)
	}
	g.logger.Log("start", fmt.Sprintf(
		"listening=%s upstream=%s whitelist=%d ping=%s pingTimeout=%s idleClose=%s",
		ln.Addr().String(), upDesc, len(g.whitelist),
		g.cfg.PingInterval, g.cfg.PingTimeout, g.cfg.IdleConnTimeout,
	))
	return nil
}

func (g *Gateway) Addr() string {
	if g.listener == nil {
		return g.cfg.ListenAddr
	}
	return g.listener.Addr().String()
}

// Shutdown gracefully closes listeners, active tunnels, and idle upstream connections.
func (g *Gateway) Shutdown(ctx context.Context) error {
	if !g.closed.CompareAndSwap(false, true) {
		return nil
	}
	g.baseCancel()

	var (
		wg       sync.WaitGroup
		errMu    sync.Mutex
		firstErr error
	)
	recordErr := func(err error) {
		if err == nil || errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
			return
		}
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		errMu.Unlock()
	}

	if g.mitmListener != nil {
		_ = g.mitmListener.Close()
	}
	if g.outerServer != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := g.outerServer.Shutdown(ctx); err != nil {
				recordErr(err)
				_ = g.outerServer.Close()
			}
		}()
	}
	if g.innerServer != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := g.innerServer.Shutdown(ctx); err != nil {
				recordErr(err)
				_ = g.innerServer.Close()
			}
		}()
	}

	g.closeAllTunnels()
	wg.Wait()

	tunnelDone := make(chan struct{})
	go func() {
		g.tunnelWG.Wait()
		close(tunnelDone)
	}()
	select {
	case <-tunnelDone:
	case <-ctx.Done():
	}

	g.transport.CloseIdleConnections()
	g.logger.Log("stop", "gateway stopped")
	return firstErr
}

func (g *Gateway) beginTunnel(c net.Conn) bool {
	g.tunnelMu.Lock()
	defer g.tunnelMu.Unlock()
	if g.tunnelClosed {
		return false
	}
	g.tunnelWG.Add(1)
	g.tunnelConns[c] = struct{}{}
	return true
}

func (g *Gateway) trackTunnelConn(c net.Conn) bool {
	g.tunnelMu.Lock()
	defer g.tunnelMu.Unlock()
	if g.tunnelClosed {
		return false
	}
	g.tunnelConns[c] = struct{}{}
	return true
}

func (g *Gateway) untrackTunnelConn(c net.Conn) {
	g.tunnelMu.Lock()
	delete(g.tunnelConns, c)
	g.tunnelMu.Unlock()
}

func (g *Gateway) closeAllTunnels() {
	g.tunnelMu.Lock()
	g.tunnelClosed = true
	conns := make([]net.Conn, 0, len(g.tunnelConns))
	for c := range g.tunnelConns {
		conns = append(conns, c)
	}
	g.tunnelMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (g *Gateway) handleOuter(w http.ResponseWriter, r *http.Request) {
	if !isLoopbackRemote(r.RemoteAddr) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Method == http.MethodConnect {
		g.handleConnect(w, r)
		return
	}
	if r.Method == http.MethodGet && r.URL.Host == "" && (r.URL.Path == "/health" || r.URL.Path == "/healthz") {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusBadGateway)
	_, _ = w.Write([]byte("antigravity-keepalive: use CONNECT for proxied hosts"))
}

func (g *Gateway) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, port := splitHostPortDefault(r.Host, "443")
	if host == "" {
		host, port = splitHostPortDefault(r.URL.Host, "443")
	}
	host = strings.ToLower(host)
	if !isValidTargetHostPort(host, port) {
		http.Error(w, "invalid target", http.StatusBadRequest)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	rawConn, brw, err := hj.Hijack()
	if err != nil {
		g.logger.Log("hijackerr", err.Error())
		return
	}
	clientConn := wrapBufferedConn(rawConn, brw.Reader)

	// Only MITM whitelisted LLM hosts on port 443; everything else is pure TCP passthrough.
	if _, allowed := g.whitelist[host]; !allowed || port != "443" {
		g.passthrough(clientConn, host, port)
		return
	}

	if err := writeBanner(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = clientConn.Close()
		return
	}

	tlsConn := tls.Server(clientConn, g.mitmTLSConfig)
	if !g.mitmListener.Enqueue(tlsConn) {
		_ = tlsConn.Close()
	}
}

func (g *Gateway) passthrough(clientConn net.Conn, host, port string) {
	if !g.beginTunnel(clientConn) {
		_ = clientConn.Close()
		return
	}
	defer func() {
		g.untrackTunnelConn(clientConn)
		_ = clientConn.Close()
		g.tunnelWG.Done()
	}()

	target := net.JoinHostPort(host, port)
	upConn, err := g.dialTunnel(g.baseCtx, target)
	if err != nil {
		if !g.closed.Load() {
			g.logger.Log("passerr", fmt.Sprintf("%s %v", target, err))
			_ = writeBanner(clientConn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		}
		return
	}
	defer upConn.Close()

	if !g.trackTunnelConn(upConn) {
		return
	}
	defer g.untrackTunnelConn(upConn)

	g.logger.Log("tunnel", target)
	if err := writeBanner(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	pipe := func(dst, src net.Conn) {
		defer wg.Done()
		bufPtr := copyBufPool.Get().(*[]byte)
		defer copyBufPool.Put(bufPtr)
		if _, err := io.CopyBuffer(dst, src, *bufPtr); err != nil {
			// On transport error (non-EOF), abort both sides to avoid half-open stalls.
			_ = dst.Close()
			_ = src.Close()
			return
		}
		closeWrite(dst)
	}
	go pipe(upConn, clientConn)
	go pipe(clientConn, upConn)
	wg.Wait()
}

func (g *Gateway) dialTunnel(ctx context.Context, target string) (net.Conn, error) {
	dialTimeout := g.cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 15 * time.Second
	}
	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	dialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}

	if g.upstreamProxy == nil {
		return dialer.DialContext(dialCtx, "tcp", target)
	}

	upConn, err := dialer.DialContext(dialCtx, "tcp", proxyDialAddr(g.upstreamProxy))
	if err != nil {
		return nil, err
	}
	// Abort an in-flight proxy CONNECT handshake immediately if the gateway shuts down.
	stopCancel := context.AfterFunc(ctx, func() { _ = upConn.Close() })
	defer stopCancel()

	if err := upConn.SetDeadline(time.Now().Add(dialTimeout)); err != nil {
		_ = upConn.Close()
		return nil, err
	}

	reqLine := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	if _, err := io.WriteString(upConn, reqLine); err != nil {
		_ = upConn.Close()
		return nil, err
	}

	br := bufio.NewReader(upConn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = upConn.Close()
		return nil, fmt.Errorf("read CONNECT response: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = upConn.Close()
		return nil, fmt.Errorf("upstream CONNECT status %s", resp.Status)
	}
	if err := upConn.SetDeadline(time.Time{}); err != nil {
		_ = upConn.Close()
		return nil, err
	}
	if !stopCancel() {
		_ = upConn.Close()
		return nil, ctx.Err()
	}
	return wrapBufferedConn(upConn, br), nil
}

func (g *Gateway) handleInner(w http.ResponseWriter, r *http.Request) {
	host, port := splitHostPortDefault(r.Host, "443")
	host = strings.ToLower(host)
	if _, allowed := g.whitelist[host]; !allowed || port != "443" {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("host not allowed"))
		return
	}

	t0 := time.Now()
	pathOnly := r.URL.Path

	outURL := *r.URL
	outURL.Scheme = "https"
	outURL.Host = host

	outReq := r.Clone(r.Context())
	outReq.URL = &outURL
	outReq.RequestURI = ""
	outReq.Host = host
	outReq.Close = false // never leak client HTTP/1.1 Connection: close into upstream H2 pooling
	outReq.TransferEncoding = nil
	outReq.GetBody = nil // never silently replay a non-idempotent streaming POST
	if r.ContentLength == 0 {
		outReq.Body = nil
	} else if outReq.Body != nil {
		defer outReq.Body.Close()
	}
	outReq.Header = cloneSanitizedRequestHeaders(r.Header)

	// Use RoundTrip directly so redirects (3xx) are passed through transparently.
	resp, err := g.transport.RoundTrip(outReq)
	if err != nil {
		if r.Context().Err() != nil {
			g.logger.Log("cancel", fmt.Sprintf("%s %s %s %dms", host, r.Method, pathOnly, time.Since(t0).Milliseconds()))
			return
		}
		g.logger.Log("reqerr", fmt.Sprintf("%s %s %s %v", host, r.Method, pathOnly, err))
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("upstream error"))
		return
	}
	defer resp.Body.Close()

	dstHeader := w.Header()
	copySanitizedResponseHeaders(dstHeader, resp.Header)

	w.WriteHeader(resp.StatusCode)
	rc := http.NewResponseController(w)
	_ = rc.Flush()

	bufPtr := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bufPtr)
	buf := *bufPtr

	var totalBytes int64
	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			written, writeErr := w.Write(buf[:n])
			totalBytes += int64(written)
			if writeErr != nil {
				g.logger.Log("clienterr", fmt.Sprintf("%s %s %s %d %dB %dms", host, r.Method, pathOnly, resp.StatusCode, totalBytes, time.Since(t0).Milliseconds()))
				return
			}
			_ = rc.Flush()
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			g.logger.Log("reqerr", fmt.Sprintf("%s %s %s mid-stream %v (%dB %dms)", host, r.Method, pathOnly, readErr, totalBytes, time.Since(t0).Milliseconds()))
			// Abort client stream (RST_STREAM on H2 / drop TCP on H1) instead of sending clean EOF.
			panic(http.ErrAbortHandler)
		}
	}

	for k, vv := range resp.Trailer {
		for _, v := range vv {
			dstHeader.Add(http.TrailerPrefix+k, v)
		}
	}
	_ = rc.Flush()

	g.logger.Log("req", fmt.Sprintf(
		"%s %s %s %d %s %dB %dms",
		host, r.Method, pathOnly, resp.StatusCode, resp.Proto, totalBytes, time.Since(t0).Milliseconds(),
	))
}

var hopByHopHeaders = map[string]struct{}{
	"Connection":          {},
	"Proxy-Connection":    {},
	"Keep-Alive":          {},
	"Transfer-Encoding":   {},
	"Upgrade":             {},
	"Te":                  {},
	"Proxy-Authenticate":  {},
	"Proxy-Authorization": {},
}

// cloneSanitizedRequestHeaders preserves all application headers (User-Agent, x-goog-*,
// Authorization, multi-value headers, TE: trailers) verbatim while removing only RFC hop-by-hop
// headers and preventing Go's http.Transport from injecting a default Go-http-client User-Agent.
func cloneSanitizedRequestHeaders(src http.Header) http.Header {
	dst := make(http.Header, len(src))
	connTokens := connectionHeaderTokens(src)

	for k, vv := range src {
		ck := http.CanonicalHeaderKey(k)
		if _, isHop := hopByHopHeaders[ck]; isHop {
			continue
		}
		if _, listed := connTokens[ck]; listed {
			continue
		}
		cp := make([]string, len(vv))
		copy(cp, vv)
		dst[ck] = cp
	}

	// RFC 9113 §8.2.2: HTTP/2 permits TE only with single lowercase value "trailers"
	// (even when an HTTP/1.1 client also listed "TE" inside Connection per RFC 9110 §10.1.4).
	if hasOnlyTrailers(src.Values("Te")) {
		dst["Te"] = []string{"trailers"}
	}

	// Prevent net/http.Transport from auto-injecting "User-Agent: Go-http-client/2.0"
	// when the original client omitted User-Agent.
	if _, hasUA := dst["User-Agent"]; !hasUA {
		dst["User-Agent"] = nil
	}
	return dst
}

func copySanitizedResponseHeaders(dst, src http.Header) {
	connTokens := connectionHeaderTokens(src)
	for k, vv := range src {
		ck := http.CanonicalHeaderKey(k)
		if _, isHop := hopByHopHeaders[ck]; isHop {
			continue
		}
		if _, listed := connTokens[ck]; listed {
			continue
		}
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

func connectionHeaderTokens(h http.Header) map[string]struct{} {
	vals := h.Values("Connection")
	if len(vals) == 0 {
		return nil
	}
	tokens := make(map[string]struct{})
	for _, v := range vals {
		for _, part := range strings.Split(v, ",") {
			if t := strings.TrimSpace(part); t != "" {
				tokens[http.CanonicalHeaderKey(t)] = struct{}{}
			}
		}
	}
	return tokens
}

func hasOnlyTrailers(vals []string) bool {
	if len(vals) == 0 {
		return false
	}
	for _, v := range vals {
		if !strings.EqualFold(strings.TrimSpace(v), "trailers") {
			return false
		}
	}
	return true
}

func isLoopbackRemote(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

func splitHostPortDefault(hostport, defaultPort string) (string, string) {
	hostport = strings.TrimSpace(hostport)
	if hostport == "" {
		return "", defaultPort
	}
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		if p == "" {
			p = defaultPort
		}
		return h, p
	}
	return strings.Trim(hostport, "[]"), defaultPort
}

func isValidTargetHostPort(host, port string) bool {
	if host == "" || port == "" {
		return false
	}
	if strings.ContainsAny(host, " \t\r\n") || strings.ContainsAny(port, " \t\r\n") {
		return false
	}
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
	}
	return true
}

func proxyDialAddr(u *url.URL) string {
	if u == nil {
		return ""
	}
	host := u.Hostname()
	if host == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		if strings.EqualFold(u.Scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
	}
	return net.JoinHostPort(host, port)
}

// bufferedConn drains any already-buffered bytes from a bufio.Reader before reading from net.Conn.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func wrapBufferedConn(c net.Conn, r *bufio.Reader) net.Conn {
	if r == nil || r.Buffered() == 0 {
		return c
	}
	return &bufferedConn{Conn: c, r: r}
}

func (bc *bufferedConn) Read(p []byte) (int, error) {
	if bc.r != nil {
		if bc.r.Buffered() > 0 {
			return bc.r.Read(p)
		}
		bc.r = nil
	}
	return bc.Conn.Read(p)
}

func closeWrite(c net.Conn) {
	type halfCloser interface {
		CloseWrite() error
	}
	if hc, ok := c.(halfCloser); ok {
		_ = hc.CloseWrite()
		return
	}
	if bc, ok := c.(*bufferedConn); ok {
		if hc, ok := bc.Conn.(halfCloser); ok {
			_ = hc.CloseWrite()
		}
	}
}

func writeBanner(c net.Conn, banner string) error {
	_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := io.WriteString(c, banner)
	_ = c.SetWriteDeadline(time.Time{})
	return err
}

// chanListener feeds hijacked CONNECT TLS sockets into the inner http.Server.
// Enqueue tracks in-flight sends via wg; Close signals done before waiting on wg
// and draining ch, guaranteeing zero deadlocks and zero leaked connections.
type chanListener struct {
	addr   net.Addr
	ch     chan net.Conn
	done   chan struct{}
	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
}

func newChanListener(addr net.Addr) *chanListener {
	return &chanListener{
		addr: addr,
		ch:   make(chan net.Conn, 64),
		done: make(chan struct{}),
	}
}

func (l *chanListener) Enqueue(c net.Conn) bool {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return false
	}
	l.wg.Add(1)
	l.mu.Unlock()
	defer l.wg.Done()

	select {
	case <-l.done:
		return false
	default:
	}
	select {
	case l.ch <- c:
		return true
	case <-l.done:
		return false
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case <-l.done:
		return nil, net.ErrClosed
	default:
	}
	select {
	case <-l.done:
		return nil, net.ErrClosed
	case c := <-l.ch:
		return c, nil
	}
}

func (l *chanListener) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	close(l.done)
	l.mu.Unlock()

	// All in-flight Enqueue calls wake immediately on <-l.done and exit without deadlocking.
	l.wg.Wait()
	for {
		select {
		case c := <-l.ch:
			_ = c.Close()
		default:
			return nil
		}
	}
}

func (l *chanListener) Addr() net.Addr {
	return l.addr
}
