package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	appName             = "antigravity-keepalive"
	appVersion          = "2.0.0-go"
	defaultPort         = 18765
	defaultUpstreamPort = 7890
)

func main() {
	cmd := "run"
	args := os.Args[1:]
	if len(args) > 0 {
		cmd = strings.ToLower(args[0])
		args = args[1:]
	}

	runtimeDir := defaultRuntimeDir()

	switch cmd {
	case "service":
		cfg := DefaultConfig(exeDirOr(runtimeDir))
		if err := applyServiceFlags(&cfg, args); err != nil {
			fmt.Fprintf(os.Stderr, "[%s] service flags error: %v\n", appName, err)
			os.Exit(2)
		}
		clampIdleBelowPing(&cfg)
		if err := runAsWindowsService(cfg); err != nil {
			fmt.Fprintf(os.Stderr, "[%s] service error: %v\n", appName, err)
			os.Exit(1)
		}

	case "run":
		dir := exeDirOr(runtimeDir)
		if v := strings.TrimSpace(os.Getenv("AGY_KEEPALIVE_DIR")); v != "" {
			dir = v
		}
		cfg, _ := resolveEffectiveConfig(dir, false)
		if _, err := EnsureCertificates(certPathsForDir(cfg.CertDir), cfg.Whitelist); err != nil {
			fmt.Fprintf(os.Stderr, "[%s] cert error: %v\n", appName, err)
			os.Exit(1)
		}
		if err := runForeground(cfg); err != nil {
			fmt.Fprintf(os.Stderr, "[%s] run error: %v\n", appName, err)
			os.Exit(1)
		}

	case "start":
		cfg, port := resolveEffectiveConfig(runtimeDir, true)
		if err := cmdStart(runtimeDir, port, cfg, false); err != nil {
			fmt.Fprintf(os.Stderr, "[%s] 失败: %v\n", appName, err)
			os.Exit(1)
		}

	case "restart":
		cfg, port := resolveEffectiveConfig(runtimeDir, true)
		if err := cmdStart(runtimeDir, port, cfg, true); err != nil {
			fmt.Fprintf(os.Stderr, "[%s] 失败: %v\n", appName, err)
			os.Exit(1)
		}

	case "stop":
		_, port := resolveEffectiveConfig(runtimeDir, true)
		if err := cmdStop(port); err != nil {
			fmt.Fprintf(os.Stderr, "[%s] 失败: %v\n", appName, err)
			os.Exit(1)
		}

	case "status":
		dir := runtimeDir
		if v := strings.TrimSpace(os.Getenv("AGY_KEEPALIVE_DIR")); v != "" {
			dir = v
		}
		probe := false
		for _, a := range args {
			if a == "-probe" || a == "--probe" {
				probe = true
			}
		}
		cfg, port := resolveEffectiveConfig(dir, true)
		if err := cmdStatus(dir, port, cfg.UpstreamProxyURL, probe); err != nil {
			os.Exit(1)
		}

	case "version", "-v", "--version":
		fmt.Printf("%s %s\n", appName, appVersion)

	default:
		printUsage()
		os.Exit(2)
	}
}

func resolveEffectiveConfig(baseDir string, inheritInstalled bool) (Config, int) {
	cfg := DefaultConfig(baseDir)
	if inheritInstalled {
		if svc := queryService(serviceName); svc.Exists && svc.BinPath != "" {
			if svcArgs := extractServiceArgs(svc.BinPath); len(svcArgs) > 0 {
				_ = applyServiceFlags(&cfg, svcArgs)
			}
		}
	}
	applyEnvConfigOverrides(&cfg)
	clampIdleBelowPing(&cfg)
	return cfg, portFromListenAddr(cfg.ListenAddr, defaultPort)
}

func applyEnvConfigOverrides(cfg *Config) {
	if p, ok := parsePort(os.Getenv("AGY_KEEPALIVE_PORT")); ok {
		cfg.ListenAddr = fmt.Sprintf("127.0.0.1:%d", p)
	}
	if u := strings.TrimSpace(os.Getenv("AGY_KEEPALIVE_UPSTREAM")); u != "" {
		cfg.UpstreamProxyURL = normalizeUpstream(u)
	} else if p, ok := parsePort(os.Getenv("AGY_KEEPALIVE_UPSTREAM_PORT")); ok {
		cfg.UpstreamProxyURL = fmt.Sprintf("http://127.0.0.1:%d", p)
	}
	if sec := envInt("AGY_KEEPALIVE_PING_SEC", 0); sec > 0 {
		cfg.PingInterval = time.Duration(sec) * time.Second
	}
	if sec := envInt("AGY_KEEPALIVE_PING_TIMEOUT_SEC", 0); sec > 0 {
		cfg.PingTimeout = time.Duration(sec) * time.Second
	}
	if sec := envInt("AGY_KEEPALIVE_IDLE_SEC", 0); sec > 0 {
		cfg.IdleConnTimeout = time.Duration(sec) * time.Second
	}
}

func parsePort(raw string) (int, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, false
	}
	p, err := strconv.Atoi(raw)
	if err != nil || p < 1 || p > 65535 {
		return 0, false
	}
	return p, true
}

func portFromListenAddr(addr string, def int) int {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return def
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return def
	}
	return p
}

func normalizeUpstream(v string) string {
	v = strings.TrimSpace(v)
	if strings.EqualFold(v, "direct") || strings.EqualFold(v, "none") {
		return ""
	}
	return v
}

func applyServiceFlags(cfg *Config, args []string) error {
	if len(args) == 0 {
		return nil
	}
	fs := flag.NewFlagSet("service", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	port := fs.Int("port", 0, "listen port")
	upstream := fs.String("upstream", "", "upstream proxy url")
	pingSec := fs.Int("ping", 0, "ping interval seconds")
	pingTimeoutSec := fs.Int("ping-timeout", 0, "ping timeout seconds")
	idleSec := fs.Int("idle", 0, "idle close seconds")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *port > 0 && *port <= 65535 {
		cfg.ListenAddr = fmt.Sprintf("127.0.0.1:%d", *port)
	}
	if strings.TrimSpace(*upstream) != "" {
		cfg.UpstreamProxyURL = normalizeUpstream(*upstream)
	}
	if *pingSec > 0 {
		cfg.PingInterval = time.Duration(*pingSec) * time.Second
	}
	if *pingTimeoutSec > 0 {
		cfg.PingTimeout = time.Duration(*pingTimeoutSec) * time.Second
	}
	if *idleSec > 0 {
		cfg.IdleConnTimeout = time.Duration(*idleSec) * time.Second
	}
	clampIdleBelowPing(cfg)
	return nil
}

func runForeground(cfg Config) error {
	logger := NewLogger(cfg.LogPath, true)
	defer logger.Close()

	gw, err := NewGateway(cfg, logger)
	if err != nil {
		return err
	}
	if err := gw.Start(); err != nil {
		return err
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return gw.Shutdown(ctx)
}

func exeDirOr(fallback string) string {
	exe, err := os.Executable()
	if err != nil {
		return fallback
	}
	return filepath.Dir(exe)
}

func envInt(name string, def int) int {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return def
	}
	return n
}

func discardStdLogger() *log.Logger {
	return log.New(io.Discard, "", 0)
}

func printUsage() {
	fmt.Printf("%s %s\n", appName, appVersion)
	fmt.Println("Usage: antigravity-keepalive.exe <start|stop|restart|status [-probe]|run|service|version>")
}
