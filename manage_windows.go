//go:build windows

package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	serviceName               = "AntigravityKeepalive"
	legacyServiceName         = "AntigravityKeepaliveGateway"
	legacyScheduledTask       = "Antigravity-Keepalive-2026-12-14"
	serviceDisplayName        = "Antigravity Keepalive Gateway"
	serviceAccount            = `NT AUTHORITY\LocalService`
	runtimeExeName            = "antigravity-keepalive.exe"
	sidAdministrators         = "S-1-5-32-544"
	sidLocalSystem            = "S-1-5-18"
	sidLocalService           = "S-1-5-19"
	envProxyURL               = "AGY_LLM_GATEWAY_PROXY_URL"
	envGatewayCACert          = "AGY_LLM_GATEWAY_CA_CERT"
	envCACert                 = "AGY_CA_CERT"
	seFileObject              = 1
	sddlRevision1             = 1
	ownerSecurityInfo         = 0x00000001
	daclSecurityInfo          = 0x00000004
	protectedDaclSecurityInfo = 0x80000000
	hwndBroadcast             = 0xffff
	wmSettingChange           = 0x001a
	smtoAbortIfHung           = 0x0002
	tcpTableOwnerPIDList      = 3 // TCP_TABLE_OWNER_PID_LISTENER
	afInet                    = 2
	procQueryLimitedInfo      = 0x1000
	procTerminate             = 0x0001
	procSynchronize           = 0x00100000
)

var (
	shell32DLL                 = syscall.NewLazyDLL("shell32.dll")
	user32DLL                  = syscall.NewLazyDLL("user32.dll")
	kernel32DLL                = syscall.NewLazyDLL("kernel32.dll")
	iphlpapiDLL                = syscall.NewLazyDLL("iphlpapi.dll")
	procIsUserAnAdmin          = shell32DLL.NewProc("IsUserAnAdmin")
	procGetNamedSecurityInfoW  = advapi32DLL.NewProc("GetNamedSecurityInfoW")
	procSetNamedSecurityInfoW  = advapi32DLL.NewProc("SetNamedSecurityInfoW")
	procConvertStringSDToSDW   = advapi32DLL.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procGetSecurityDescDacl    = advapi32DLL.NewProc("GetSecurityDescriptorDacl")
	procRegSetValueExW         = advapi32DLL.NewProc("RegSetValueExW")
	procRegDeleteValueW        = advapi32DLL.NewProc("RegDeleteValueW")
	procSendMessageTimeoutW    = user32DLL.NewProc("SendMessageTimeoutW")
	procGetExtendedTcpTable    = iphlpapiDLL.NewProc("GetExtendedTcpTable")
	procQueryFullProcImageName = kernel32DLL.NewProc("QueryFullProcessImageNameW")
)

func defaultRuntimeDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "AntigravityKeepalive")
}

func isAdmin() bool {
	r, _, _ := procIsUserAnAdmin.Call()
	return r != 0
}

func currentUserSID() (string, error) {
	var token syscall.Token
	proc, err := syscall.GetCurrentProcess()
	if err != nil {
		return "", err
	}
	if err := syscall.OpenProcessToken(proc, syscall.TOKEN_QUERY, &token); err != nil {
		return "", err
	}
	defer token.Close()

	tu, err := token.GetTokenUser()
	if err != nil {
		return "", err
	}
	return tu.User.Sid.String()
}

func assertSafeRuntimeDir(path string) error {
	ptr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attrs, err := syscall.GetFileAttributes(ptr)
	if err != nil {
		if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) || errors.Is(err, syscall.ERROR_PATH_NOT_FOUND) {
			return nil
		}
		return fmt.Errorf("stat %s: %w", path, err)
	}
	if attrs&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("拒绝使用重解析点（junction/symlink）目录: %s", path)
	}

	var ownerSID *syscall.SID
	var sd uintptr
	ret, _, _ := procGetNamedSecurityInfoW.Call(
		uintptr(unsafe.Pointer(ptr)),
		seFileObject,
		ownerSecurityInfo,
		uintptr(unsafe.Pointer(&ownerSID)),
		0, 0, 0,
		uintptr(unsafe.Pointer(&sd)),
	)
	runtime.KeepAlive(ptr)
	if ret != 0 {
		return fmt.Errorf("读取目录所有者失败 (%s): win32=%d", path, ret)
	}
	defer syscall.LocalFree(syscall.Handle(sd))

	ownerStr, err := ownerSID.String()
	if err != nil {
		return fmt.Errorf("解析所有者 SID 失败: %w", err)
	}
	if ownerStr != sidAdministrators && ownerStr != sidLocalSystem {
		return fmt.Errorf("运行目录所有者不是 Administrators/SYSTEM (%s, owner=%s)，请手动删除该目录后重试", path, ownerStr)
	}
	return nil
}

func sysBin(name string) string {
	sr := os.Getenv("SystemRoot")
	if sr == "" {
		sr = `C:\Windows`
	}
	return filepath.Join(sr, "System32", name)
}

func runNative(bin string, args ...string) (string, int) {
	cmd := exec.Command(bin, args...)
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			code = -1
		}
	}
	return strings.TrimSpace(string(out)), code
}

// setProtectedDACL atomically replaces the entire DACL of path using an SDDL string
// with PROTECTED_DACL_SECURITY_INFORMATION, stripping all inherited and stale explicit ACEs.
func setProtectedDACL(path, sddl string) error {
	sddlPtr, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return err
	}
	var sd uintptr
	r1, _, callErr := procConvertStringSDToSDW.Call(
		uintptr(unsafe.Pointer(sddlPtr)),
		sddlRevision1,
		uintptr(unsafe.Pointer(&sd)),
		0,
	)
	runtime.KeepAlive(sddlPtr)
	if r1 == 0 {
		return fmt.Errorf("ConvertStringSecurityDescriptorToSecurityDescriptorW(%s): %w", path, callErr)
	}
	defer syscall.LocalFree(syscall.Handle(sd))

	var daclPresent int32
	var dacl uintptr
	var daclDefaulted int32
	r1, _, callErr = procGetSecurityDescDacl.Call(
		sd,
		uintptr(unsafe.Pointer(&daclPresent)),
		uintptr(unsafe.Pointer(&dacl)),
		uintptr(unsafe.Pointer(&daclDefaulted)),
	)
	runtime.KeepAlive(&daclDefaulted)
	if r1 == 0 {
		return fmt.Errorf("GetSecurityDescriptorDacl(%s): %w", path, callErr)
	}
	if daclPresent == 0 {
		return fmt.Errorf("GetSecurityDescriptorDacl(%s): missing DACL", path)
	}

	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	ret, _, _ := procSetNamedSecurityInfoW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		seFileObject,
		daclSecurityInfo|protectedDaclSecurityInfo,
		0, 0,
		dacl,
		0,
	)
	runtime.KeepAlive(pathPtr)
	if ret != 0 {
		return fmt.Errorf("SetNamedSecurityInfoW(%s): %w", path, syscall.Errno(ret))
	}
	return nil
}

func userSIDClause(userSID, flags, rights string) string {
	if userSID == "" || userSID == sidAdministrators || userSID == sidLocalSystem || userSID == sidLocalService {
		return ""
	}
	return fmt.Sprintf("(A;%s;%s;;;%s)", flags, rights, userSID)
}

func lockRuntimeDirACL(dir, userSID string) error {
	// Administrators & SYSTEM: Full; LocalService & current user: Read+Execute only.
	// LocalService must NOT write into the executable directory (logs live under logs\).
	sddl := "D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;LS)" + userSIDClause(userSID, "OICI", "0x1200a9")
	if err := setProtectedDACL(dir, sddl); err != nil {
		return fmt.Errorf("锁定运行目录权限失败 %s: %w", dir, err)
	}
	return nil
}

func lockLogsDirACL(dir, userSID string) error {
	// Administrators & SYSTEM: Full; LocalService: Modify (for gateway.log rotation); current user: Read+Execute.
	sddl := "D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;LS)" + userSIDClause(userSID, "OICI", "0x1200a9")
	if err := setProtectedDACL(dir, sddl); err != nil {
		return fmt.Errorf("锁定日志目录权限失败 %s: %w", dir, err)
	}
	return nil
}

func lockCertsDirACL(dir, userSID string) error {
	// Administrators & SYSTEM: Full; LocalService: Read+Execute only;
	// current user: CI-only Read+Execute (no OI) so newly created leaf.key/leaf.key.tmp never inherit user read.
	sddl := "D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;LS)" + userSIDClause(userSID, "CI", "0x1200a9")
	if err := setProtectedDACL(dir, sddl); err != nil {
		return fmt.Errorf("锁定证书目录权限失败 %s: %w", dir, err)
	}
	return nil
}

func lockRuntimeExeACL(exePath, userSID string) error {
	// Prevent LocalService from modifying its own executable while allowing read/execute.
	sddl := "D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x1200a9;;;LS)" + userSIDClause(userSID, "", "0x1200a9")
	if err := setProtectedDACL(exePath, sddl); err != nil {
		return fmt.Errorf("锁定二进制权限失败 %s: %w", exePath, err)
	}
	return nil
}

func lockCertACLs(paths CertPaths, userSID string) error {
	// leaf.key: strictly Administrators / SYSTEM / LocalService read-only (never readable by normal user).
	if err := setProtectedDACL(paths.LeafKey, "D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;LS)"); err != nil {
		return fmt.Errorf("锁定 leaf.key 权限失败: %w", err)
	}
	// ca.pem / leaf.pem: readable by service and current user (so Antigravity can load ca.pem).
	pubSDDL := "D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;LS)" + userSIDClause(userSID, "", "FR")
	for _, f := range []string{paths.CACert, paths.LeafCert} {
		if err := setProtectedDACL(f, pubSDDL); err != nil {
			return fmt.Errorf("锁定证书权限失败 %s: %w", f, err)
		}
	}
	return nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	tmp := dst + ".new"
	if _, statErr := os.Stat(tmp); statErr == nil {
		_ = setProtectedDACL(tmp, "D:P(A;;FA;;;BA)(A;;FA;;;SY)")
		_ = os.Remove(tmp)
	}
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	// Retry briefly to ride out transient antivirus or service-process image-mapping release on Windows.
	var lastErr error
	for attempt := 0; attempt < 10; attempt++ {
		if err := os.Remove(dst); err != nil && !os.IsNotExist(err) {
			lastErr = err
			time.Sleep(150 * time.Millisecond)
			continue
		}
		if err := os.Rename(tmp, dst); err == nil {
			return nil
		} else {
			lastErr = err
			time.Sleep(150 * time.Millisecond)
		}
	}
	_ = os.Remove(tmp)
	return lastErr
}

// ---------------- Windows Registry User Environment Variables ----------------

func setUserEnv(name, val string) error {
	subkey, _ := syscall.UTF16PtrFromString("Environment")
	var hKey syscall.Handle
	if err := syscall.RegOpenKeyEx(syscall.HKEY_CURRENT_USER, subkey, 0, syscall.KEY_SET_VALUE, &hKey); err != nil {
		return fmt.Errorf("open HKCU\\Environment: %w", err)
	}
	defer syscall.RegCloseKey(hKey)

	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	valUTF16, err := syscall.UTF16FromString(val)
	if err != nil {
		return err
	}
	byteLen := uint32(len(valUTF16) * 2)
	r1, _, _ := procRegSetValueExW.Call(
		uintptr(hKey),
		uintptr(unsafe.Pointer(namePtr)),
		0,
		syscall.REG_SZ,
		uintptr(unsafe.Pointer(&valUTF16[0])),
		uintptr(byteLen),
	)
	runtime.KeepAlive(namePtr)
	runtime.KeepAlive(valUTF16)
	if r1 != 0 {
		return fmt.Errorf("RegSetValueExW(%s): win32=%d", name, r1)
	}
	return nil
}

func deleteUserEnv(name string) error {
	subkey, _ := syscall.UTF16PtrFromString("Environment")
	var hKey syscall.Handle
	if err := syscall.RegOpenKeyEx(syscall.HKEY_CURRENT_USER, subkey, 0, syscall.KEY_SET_VALUE, &hKey); err != nil {
		return fmt.Errorf("open HKCU\\Environment: %w", err)
	}
	defer syscall.RegCloseKey(hKey)

	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	r1, _, _ := procRegDeleteValueW.Call(uintptr(hKey), uintptr(unsafe.Pointer(namePtr)))
	runtime.KeepAlive(namePtr)
	if r1 != 0 && r1 != uintptr(syscall.ERROR_FILE_NOT_FOUND) {
		return fmt.Errorf("RegDeleteValueW(%s): win32=%d", name, r1)
	}
	return nil
}

func getUserEnv(name string) string {
	subkey, _ := syscall.UTF16PtrFromString("Environment")
	var hKey syscall.Handle
	if err := syscall.RegOpenKeyEx(syscall.HKEY_CURRENT_USER, subkey, 0, syscall.KEY_QUERY_VALUE, &hKey); err != nil {
		return ""
	}
	defer syscall.RegCloseKey(hKey)

	namePtr, _ := syscall.UTF16PtrFromString(name)
	var typ uint32
	var n uint32
	if err := syscall.RegQueryValueEx(hKey, namePtr, nil, &typ, nil, &n); err != nil || n == 0 {
		return ""
	}
	buf := make([]uint16, (n+1)/2)
	if err := syscall.RegQueryValueEx(hKey, namePtr, nil, &typ, (*byte)(unsafe.Pointer(&buf[0])), &n); err != nil {
		return ""
	}
	return syscall.UTF16ToString(buf)
}

func broadcastEnvChange() {
	envPtr, _ := syscall.UTF16PtrFromString("Environment")
	var result uintptr
	_, _, _ = procSendMessageTimeoutW.Call(
		hwndBroadcast,
		wmSettingChange,
		0,
		uintptr(unsafe.Pointer(envPtr)),
		smtoAbortIfHung,
		3000,
		uintptr(unsafe.Pointer(&result)),
	)
	runtime.KeepAlive(envPtr)
	runtime.KeepAlive(&result)
}

// ---------------- TCP Port Ownership Inspection (iphlpapi) ----------------

type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPID  uint32
}

func findListeningPID(port uint16) (uint32, bool) {
	pid, found, _ := findListeningPIDWithErr(port)
	return pid, found
}

func findListeningPIDWithErr(port uint16) (uint32, bool, error) {
	const errInsufficientBuffer = 122
	var size uint32 = 16 * 1024
	var buf []byte
	var lastCode uintptr
	for attempt := 0; attempt < 4; attempt++ {
		buf = make([]byte, size)
		r1, _, _ := procGetExtendedTcpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
			afInet,
			tcpTableOwnerPIDList,
			0,
		)
		runtime.KeepAlive(buf)
		runtime.KeepAlive(&size)
		lastCode = r1
		if r1 == 0 {
			break
		}
		if r1 == errInsufficientBuffer {
			size += 4096
			continue
		}
		return 0, false, syscall.Errno(r1)
	}
	if lastCode != 0 || len(buf) < 4 {
		return 0, false, syscall.Errno(lastCode)
	}
	count := binary.LittleEndian.Uint32(buf[0:4])
	rowSize := unsafe.Sizeof(mibTCPRowOwnerPID{})
	for i := uint32(0); i < count; i++ {
		off := 4 + uintptr(i)*rowSize
		if off+rowSize > uintptr(len(buf)) {
			break
		}
		row := (*mibTCPRowOwnerPID)(unsafe.Pointer(&buf[off]))
		p := uint16((row.LocalPort&0xff)<<8 | (row.LocalPort>>8)&0xff)
		if p == port {
			return row.OwningPID, true, nil
		}
	}
	return 0, false, nil
}

func processImagePath(pid uint32) string {
	h, err := syscall.OpenProcess(procQueryLimitedInfo, false, pid)
	if err != nil {
		return ""
	}
	defer syscall.CloseHandle(h)
	buf := make([]uint16, 1024)
	n := uint32(len(buf))
	r1, _, _ := procQueryFullProcImageName.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)))
	runtime.KeepAlive(buf)
	runtime.KeepAlive(&n)
	if r1 == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf[:n])
}

func terminatePID(pid uint32) error {
	h, err := syscall.OpenProcess(procTerminate, false, pid)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(h)
	return syscall.TerminateProcess(h, 1)
}

func waitProcessExit(pid uint32, timeout time.Duration) {
	if pid == 0 {
		return
	}
	h, err := syscall.OpenProcess(procSynchronize, false, pid)
	if err != nil {
		return
	}
	defer syscall.CloseHandle(h)
	ms := uint32(timeout / time.Millisecond)
	if ms == 0 {
		ms = 1
	}
	_, _ = syscall.WaitForSingleObject(h, ms)
}

// ---------------- Service Control Helpers (sc.exe) ----------------

type svcInfo struct {
	Exists  bool
	State   string // RUNNING / STOPPED / START_PENDING / ...
	PID     uint32
	BinPath string
	Account string
	Start   string
}

func queryService(name string) svcInfo {
	sc := sysBin("sc.exe")
	out, code := runNative(sc, "queryex", name)
	if code != 0 {
		return svcInfo{Exists: false}
	}
	info := svcInfo{Exists: true}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.Contains(line, "RUNNING") {
			info.State = "RUNNING"
		} else if strings.Contains(line, "STOPPED") {
			info.State = "STOPPED"
		} else if strings.Contains(line, "START_PENDING") {
			info.State = "START_PENDING"
		} else if strings.Contains(line, "STOP_PENDING") {
			info.State = "STOP_PENDING"
		}
		if strings.HasPrefix(line, "PID") {
			if idx := strings.Index(line, ":"); idx >= 0 {
				if v, err := strconv.ParseUint(strings.TrimSpace(line[idx+1:]), 10, 32); err == nil {
					info.PID = uint32(v)
				}
			}
		}
	}
	if qcOut, qcCode := runNative(sc, "qc", name); qcCode == 0 {
		for _, line := range strings.Split(qcOut, "\n") {
			line = strings.TrimSpace(line)
			switch {
			case strings.HasPrefix(line, "BINARY_PATH_NAME"):
				if idx := strings.Index(line, ":"); idx >= 0 {
					info.BinPath = strings.TrimSpace(line[idx+1:])
				}
			case strings.HasPrefix(line, "SERVICE_START_NAME"):
				if idx := strings.Index(line, ":"); idx >= 0 {
					info.Account = strings.TrimSpace(line[idx+1:])
				}
			case strings.HasPrefix(line, "START_TYPE"):
				if idx := strings.Index(line, ":"); idx >= 0 {
					info.Start = strings.TrimSpace(line[idx+1:])
				}
			}
		}
	}
	return info
}

func stopServiceWait(name string, timeout time.Duration) error {
	info := queryService(name)
	if !info.Exists {
		return nil
	}
	oldPID := info.PID
	if info.State != "STOPPED" {
		sc := sysBin("sc.exe")
		stopSent := false
		deadline := time.Now().Add(timeout)
		stopped := false
		for time.Now().Before(deadline) {
			cur := queryService(name)
			if cur.PID != 0 {
				oldPID = cur.PID
			}
			if !cur.Exists || cur.State == "STOPPED" {
				stopped = true
				break
			}
			// Wait until the service leaves START_PENDING before issuing sc stop,
			// and only mark stopSent once SCM accepts the control request.
			if !stopSent && cur.State != "START_PENDING" && cur.State != "STOP_PENDING" {
				if _, code := runNative(sc, "stop", name); code == 0 {
					stopSent = true
				}
			}
			time.Sleep(200 * time.Millisecond)
		}
		if !stopped {
			return fmt.Errorf("停止服务超时: %s", name)
		}
	}
	// Wait briefly for the OS process handle to release its executable image mapping.
	waitProcessExit(oldPID, 3*time.Second)
	return nil
}

func deleteServiceWait(name string, timeout time.Duration) error {
	info := queryService(name)
	if !info.Exists {
		return nil
	}
	_ = stopServiceWait(name, 10*time.Second)
	sc := sysBin("sc.exe")
	_, _ = runNative(sc, "delete", name)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if !queryService(name).Exists {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("删除服务超时: %s（可能被服务管理器窗口占用句柄）", name)
}

func removeLegacyArtifacts() error {
	if queryService(legacyServiceName).Exists {
		if err := deleteServiceWait(legacyServiceName, 10*time.Second); err != nil {
			return fmt.Errorf("清理旧版服务 %s 失败: %w", legacyServiceName, err)
		}
		fmt.Printf("[%s] 已清理旧版服务: %s\n", appName, legacyServiceName)
	}
	_, _ = runNative(sysBin("schtasks.exe"), "/Delete", "/TN", legacyScheduledTask, "/F")
	return nil
}

func extractServiceArgs(binPath string) []string {
	s := strings.TrimSpace(binPath)
	if s == "" {
		return nil
	}
	var fields []string
	if strings.HasPrefix(s, `"`) {
		end := strings.Index(s[1:], `"`)
		if end < 0 {
			return nil
		}
		fields = strings.Fields(s[end+2:])
		if len(fields) == 0 || !strings.EqualFold(fields[0], "service") {
			return nil
		}
		return fields[1:]
	}
	fields = strings.Fields(s)
	for i := 1; i < len(fields); i++ {
		if strings.EqualFold(fields[i], "service") {
			return fields[i+1:]
		}
	}
	return nil
}

func buildServiceBinPath(runtimeExe string, port int, cfg Config) (string, error) {
	clampIdleBelowPing(&cfg)
	defCfg := DefaultConfig(filepath.Dir(runtimeExe))
	defUpstream := fmt.Sprintf("http://127.0.0.1:%d", defaultUpstreamPort)

	parts := []string{fmt.Sprintf(`"%s"`, runtimeExe), "service"}
	if port != defaultPort {
		if port < 1 || port > 65535 {
			return "", fmt.Errorf("无效监听端口: %d", port)
		}
		parts = append(parts, "-port", strconv.Itoa(port))
	}

	up := strings.TrimSpace(cfg.UpstreamProxyURL)
	if up == "" {
		parts = append(parts, "-upstream", "direct")
	} else {
		if _, err := validateUpstreamProxyURL(up); err != nil {
			return "", err
		}
		if up != defUpstream {
			parts = append(parts, "-upstream", up)
		}
	}

	if cfg.PingInterval > 0 {
		if cfg.PingInterval < 2*time.Second {
			return "", fmt.Errorf("无效心跳间隔 %s（至少为 2s）", cfg.PingInterval)
		}
		if cfg.PingInterval != defCfg.PingInterval {
			parts = append(parts, "-ping", strconv.Itoa(int(cfg.PingInterval/time.Second)))
		}
	}
	if cfg.PingTimeout > 0 && cfg.PingTimeout != defCfg.PingTimeout {
		parts = append(parts, "-ping-timeout", strconv.Itoa(int(cfg.PingTimeout/time.Second)))
	}
	if cfg.IdleConnTimeout > 0 && cfg.IdleConnTimeout != defCfg.IdleConnTimeout {
		parts = append(parts, "-idle", strconv.Itoa(int(cfg.IdleConnTimeout/time.Second)))
	}
	return strings.Join(parts, " "), nil
}

func upstreamDialAddr(upstreamProxyURL string) string {
	raw := strings.TrimSpace(upstreamProxyURL)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return proxyDialAddr(u)
}

func checkUnrelatedPortOwner(port int, ignorePID uint32) error {
	if pid, busy := findListeningPID(uint16(port)); busy && (ignorePID == 0 || pid != ignorePID) {
		img := processImagePath(pid)
		if !strings.EqualFold(filepath.Base(img), runtimeExeName) {
			return fmt.Errorf("端口 %d 被其它进程占用: PID=%d (%s)", port, pid, img)
		}
	}
	return nil
}

// ---------------- Deploy / Start / Stop / Status Commands ----------------

func cmdStart(runtimeDir string, port int, cfg Config, forceRestart bool) error {
	if !isAdmin() {
		return errors.New("需要管理员权限（请通过 antigravity-keepalive.cmd 运行）")
	}

	runtimeExe := filepath.Join(runtimeDir, runtimeExeName)
	expectedBinPath, err := buildServiceBinPath(runtimeExe, port, cfg)
	if err != nil {
		return err
	}

	// Preflight check: fail fast BEFORE touching certs, binary, or SCM if target port
	// is occupied by an unrelated process. If the legacy service is currently running,
	// defer the strict check until immediately after removeLegacyArtifacts() stops it.
	initialSvc := queryService(serviceName)
	legacySvc := queryService(legacyServiceName)
	legacyActive := legacySvc.Exists && legacySvc.State != "STOPPED"
	if !legacyActive {
		if err := checkUnrelatedPortOwner(port, initialSvc.PID); err != nil {
			return err
		}
	}

	userSID, err := currentUserSID()
	if err != nil {
		return fmt.Errorf("获取当前用户 SID 失败: %w", err)
	}

	// 1) Verify & harden runtime, certs, and logs directories
	certsDir := filepath.Join(runtimeDir, "certs")
	logsDir := filepath.Join(runtimeDir, "logs")
	for _, d := range []string{runtimeDir, certsDir, logsDir} {
		if err := assertSafeRuntimeDir(d); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(certsDir, 0o750); err != nil {
		return fmt.Errorf("创建运行目录失败: %w", err)
	}
	if err := os.MkdirAll(logsDir, 0o750); err != nil {
		return fmt.Errorf("创建日志目录失败: %w", err)
	}
	for _, d := range []string{runtimeDir, certsDir, logsDir} {
		if err := assertSafeRuntimeDir(d); err != nil {
			return err
		}
	}
	if err := lockRuntimeDirACL(runtimeDir, userSID); err != nil {
		return err
	}
	if err := lockCertsDirACL(certsDir, userSID); err != nil {
		return err
	}
	if err := lockLogsDirACL(logsDir, userSID); err != nil {
		return err
	}
	fmt.Printf("[%s] 运行目录: %s\n", appName, runtimeDir)

	// 2) Ensure valid pure-Go CA + leaf certificates
	certPaths := certPathsForDir(certsDir)
	// If legacy/locked cert files exist and fail validation, reset DACL for Administrators before regenerating.
	if _, err := ValidateCertificates(certPaths, defaultWhitelist); err != nil {
		for _, f := range []string{
			certPaths.CACert, certPaths.LeafCert, certPaths.LeafKey,
			certPaths.CACert + ".tmp", certPaths.LeafCert + ".tmp", certPaths.LeafKey + ".tmp",
		} {
			if _, statErr := os.Stat(f); statErr == nil {
				_ = setProtectedDACL(f, "D:P(A;;FA;;;BA)(A;;FA;;;SY)")
			}
		}
	}
	certsChanged, err := EnsureCertificates(certPaths, defaultWhitelist)
	if err != nil {
		return fmt.Errorf("证书准备失败: %w", err)
	}
	if err := lockCertACLs(certPaths, userSID); err != nil {
		return err
	}
	if certsChanged {
		fmt.Printf("[%s] 证书: 已生成新自签 CA 与叶子证书（纯 Go，不写系统信任库）\n", appName)
	} else {
		fmt.Printf("[%s] 证书: OK（复用有效证书）\n", appName)
	}

	// Clean up legacy Node/C# service & old scheduled task only after runtime dir and certs are verified.
	if err := removeLegacyArtifacts(); err != nil {
		return err
	}
	if legacyActive {
		if err := checkUnrelatedPortOwner(port, initialSvc.PID); err != nil {
			return err
		}
	}

	// Track restore-on-failure if we stop or reconfigure a previously running service.
	// Remains armed through sc start and waitHealth so failed port/config switches roll back cleanly.
	restoreOnFail := false
	startAttempted := false
	prevBinPath := ""
	prevAccount := ""
	defer func() {
		if !restoreOnFail {
			return
		}
		if startAttempted && prevBinPath == "" {
			return
		}
		sc := sysBin("sc.exe")
		if prevBinPath != "" {
			_ = stopServiceWait(serviceName, 5*time.Second)
			args := []string{"config", serviceName, "binPath=", prevBinPath}
			if prevAccount != "" {
				args = append(args, "obj=", prevAccount)
			}
			_, _ = runNative(sc, args...)
		}
		_, _ = runNative(sc, "start", serviceName)
		fmt.Printf("[%s] 警告: 部署失败，已尝试恢复启动原服务\n", appName)
	}()

	// 3) Deploy Go binary to protected runtime dir if changed
	selfExe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("定位当前可执行文件失败: %w", err)
	}
	binChanged := true
	if h1, err1 := fileSHA256(selfExe); err1 == nil {
		if h2, err2 := fileSHA256(runtimeExe); err2 == nil && h1 == h2 {
			binChanged = false
		}
	}

	svc := queryService(serviceName)
	if binChanged {
		if svc.Exists && svc.State != "STOPPED" {
			if err := stopServiceWait(serviceName, 10*time.Second); err != nil {
				return err
			}
			restoreOnFail = true
		}
		if err := copyFile(selfExe, runtimeExe); err != nil {
			return fmt.Errorf("部署二进制到 %s 失败: %w", runtimeExe, err)
		}
		fmt.Printf("[%s] 二进制: 已更新部署\n", appName)
	} else {
		fmt.Printf("[%s] 二进制: OK（无变化）\n", appName)
	}
	if err := lockRuntimeExeACL(runtimeExe, userSID); err != nil {
		return err
	}

	// Clean obsolete Node/C# artifacts and legacy root logs (logs now live under logs\)
	for _, obsolete := range []string{"gateway.js", "AntigravityKeepaliveService.exe", "service.sha256", "gateway.log", "gateway.log.1"} {
		_ = os.Remove(filepath.Join(runtimeDir, obsolete))
	}

	// 4) Configure Windows Service (native Go service host, LocalService, Auto, failure recovery)
	sc := sysBin("sc.exe")
	svc = queryService(serviceName)
	configChanged := false
	if !svc.Exists {
		out, code := runNative(sc, "create", serviceName,
			"binPath=", expectedBinPath,
			"DisplayName=", serviceDisplayName,
			"start=", "auto",
			"obj=", serviceAccount,
		)
		if code != 0 {
			return fmt.Errorf("注册服务失败 (code=%d): %s", code, out)
		}
		configChanged = true
		fmt.Printf("[%s] 服务已注册: %s (%s)\n", appName, serviceName, serviceAccount)
	} else if !strings.EqualFold(svc.BinPath, expectedBinPath) || !strings.EqualFold(svc.Account, serviceAccount) || !strings.Contains(svc.Start, "AUTO_START") {
		if svc.State != "STOPPED" {
			if err := stopServiceWait(serviceName, 10*time.Second); err != nil {
				return err
			}
			restoreOnFail = true
		}
		origBinPath, origAccount := svc.BinPath, svc.Account
		out, code := runNative(sc, "config", serviceName,
			"binPath=", expectedBinPath,
			"DisplayName=", serviceDisplayName,
			"start=", "auto",
			"obj=", serviceAccount,
		)
		if code != 0 {
			return fmt.Errorf("更新服务配置失败 (code=%d): %s", code, out)
		}
		prevBinPath, prevAccount = origBinPath, origAccount
		configChanged = true
		fmt.Printf("[%s] 服务配置已更新\n", appName)
	}
	desc := fmt.Sprintf("Local Go HTTP/2 keepalive gateway for Google Antigravity. Listens on 127.0.0.1:%d only; intercepts only whitelisted Google LLM API hosts.", port)
	_, _ = runNative(sc, "description", serviceName, desc)
	if out, code := runNative(sc, "failure", serviceName, "reset=", "86400", "actions=", "restart/5000/restart/10000/restart/30000"); code != 0 {
		return fmt.Errorf("设置失败恢复策略失败 (code=%d): %s", code, out)
	}

	// 5) Check port ownership before start (clean orphan gateway processes, never kill unrelated apps)
	svc = queryService(serviceName)
	if pid, busy := findListeningPID(uint16(port)); busy && (svc.PID == 0 || pid != svc.PID) {
		img := processImagePath(pid)
		base := strings.ToLower(filepath.Base(img))
		if base == strings.ToLower(runtimeExeName) {
			_ = terminatePID(pid)
			waitProcessExit(pid, 2*time.Second)
			fmt.Printf("[%s] 已清理残留网关进程 (PID %d)\n", appName, pid)
		} else {
			return fmt.Errorf("端口 %d 被其它进程占用: PID=%d (%s)", port, pid, img)
		}
	}

	// 6) Start or restart service (handle STOP_PENDING / START_PENDING cleanly)
	needRestart := forceRestart || binChanged || certsChanged || configChanged
	svc = queryService(serviceName)
	if svc.State == "STOP_PENDING" {
		if err := stopServiceWait(serviceName, 10*time.Second); err != nil {
			return err
		}
		svc = queryService(serviceName)
	}
	if svc.State != "STOPPED" && needRestart {
		if err := stopServiceWait(serviceName, 10*time.Second); err != nil {
			return err
		}
		restoreOnFail = true
		svc = queryService(serviceName)
	}
	if svc.State == "START_PENDING" {
		svc = waitServiceRunning(serviceName, 10*time.Second)
	}
	if svc.State != "RUNNING" {
		startAttempted = true
		if out, code := runNative(sc, "start", serviceName); code != 0 {
			return fmt.Errorf("启动服务失败 (code=%d): %s", code, out)
		}
	}

	// 7) Wait for /health = 200 ok AND SCM RUNNING state before disarming rollback or mutating HKCU env
	if err := waitHealth(port, 15*time.Second); err != nil {
		return fmt.Errorf("%w（请检查 %s\\logs\\gateway.log）", err, runtimeDir)
	}
	svc = waitServiceRunning(serviceName, 5*time.Second)
	if svc.State != "RUNNING" {
		return fmt.Errorf("服务未进入 RUNNING 状态 (State=%s, PID=%d)（请检查 %s\\logs\\gateway.log）", svc.State, svc.PID, runtimeDir)
	}
	restoreOnFail = false
	fmt.Printf("[%s] 服务状态: %s  State=%s  PID=%d  Account=%s\n", appName, serviceName, svc.State, svc.PID, svc.Account)
	fmt.Printf("[%s] 网关健康: 200 ok (127.0.0.1:%d)\n", appName, port)

	// 8) Set User environment variables only after gateway is healthy
	proxyVal := fmt.Sprintf("http://127.0.0.1:%d", port)
	for k, v := range map[string]string{
		envProxyURL:      proxyVal,
		envGatewayCACert: certPaths.CACert,
		envCACert:        certPaths.CACert,
	} {
		if err := setUserEnv(k, v); err != nil {
			return fmt.Errorf("设置环境变量 %s 失败: %w", k, err)
		}
	}
	broadcastEnvChange()
	fmt.Printf("[%s] 环境变量: OK\n", appName)

	// 9) Passive local check of upstream proxy (no unsolicited 404 probe to Google)
	if upAddr := upstreamDialAddr(cfg.UpstreamProxyURL); upAddr == "" {
		fmt.Printf("[%s] 上游代理: direct（直连模式）\n", appName)
	} else if c, err := net.DialTimeout("tcp", upAddr, time.Second); err == nil {
		_ = c.Close()
		fmt.Printf("[%s] 上游代理: %s 可达\n", appName, upAddr)
	} else {
		fmt.Printf("[%s] 提示: 上游代理 %s 当前未监听（请确认代理客户端已启动）\n", appName, upAddr)
	}

	fmt.Println()
	fmt.Printf("[%s] READY —— Go 保活网关已就绪并设为开机自启。\n", appName)
	fmt.Printf("[%s] 若 Antigravity 正在运行，请完全退出后重启（托盘 -> Quit）以加载最新环境变量。\n", appName)
	return nil
}

func waitServiceRunning(name string, timeout time.Duration) svcInfo {
	deadline := time.Now().Add(timeout)
	for {
		svc := queryService(name)
		if svc.State == "RUNNING" || svc.State == "STOPPED" || time.Now().After(deadline) {
			return svc
		}
		time.Sleep(150 * time.Millisecond)
	}
}

func cmdStop(port int) error {
	if !isAdmin() {
		return errors.New("需要管理员权限（请通过 antigravity-keepalive.cmd 运行）")
	}

	var errs []string
	if err := deleteServiceWait(serviceName, 10*time.Second); err != nil {
		errs = append(errs, err.Error())
	} else {
		fmt.Printf("[%s] 服务已停止并删除: %s\n", appName, serviceName)
	}
	if queryService(legacyServiceName).Exists {
		if err := deleteServiceWait(legacyServiceName, 10*time.Second); err != nil {
			errs = append(errs, err.Error())
		} else {
			fmt.Printf("[%s] 旧版服务已停止并删除: %s\n", appName, legacyServiceName)
		}
	}
	_, _ = runNative(sysBin("schtasks.exe"), "/Delete", "/TN", legacyScheduledTask, "/F")

	for _, k := range []string{envProxyURL, envGatewayCACert, envCACert} {
		if err := deleteUserEnv(k); err != nil {
			errs = append(errs, err.Error())
		}
	}
	broadcastEnvChange()
	fmt.Printf("[%s] 环境变量已清除\n", appName)

	if pid, busy := findListeningPID(uint16(port)); busy {
		img := processImagePath(pid)
		if strings.EqualFold(filepath.Base(img), runtimeExeName) {
			_ = terminatePID(pid)
			fmt.Printf("[%s] 已结束残留网关进程 PID %d\n", appName, pid)
		}
	}

	released := false
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, busy := findListeningPID(uint16(port)); !busy {
			released = true
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if !released {
		errs = append(errs, fmt.Sprintf("端口 %d 仍被占用", port))
	} else {
		fmt.Printf("[%s] 端口 %d 已释放\n", appName, port)
	}

	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	fmt.Println()
	fmt.Printf("[%s] DONE —— 服务已卸载、环境变量已清除。若 Antigravity 正在运行，请重启以恢复直连。\n", appName)
	return nil
}

func cmdStatus(runtimeDir string, port int, upstreamProxyURL string, probe bool) error {
	svc := queryService(serviceName)
	legacy := queryService(legacyServiceName)

	fmt.Println("=== Antigravity Keepalive Gateway Status ===")
	if svc.Exists {
		fmt.Printf("  Service    : %s (%s, PID=%d, Account=%s)\n", serviceName, svc.State, svc.PID, svc.Account)
	} else if legacy.Exists {
		fmt.Printf("  Service    : [LEGACY] %s (%s, PID=%d) -- 请运行 start 迁移到 Go 版\n", legacyServiceName, legacy.State, legacy.PID)
	} else {
		fmt.Printf("  Service    : 未安装 (%s)\n", serviceName)
	}

	if err := checkHealthOnce(port); err == nil {
		fmt.Printf("  Health     : 200 ok (http://127.0.0.1:%d/health)\n", port)
	} else {
		fmt.Printf("  Health     : 未就绪 (%v)\n", err)
	}

	if upAddr := upstreamDialAddr(upstreamProxyURL); upAddr == "" {
		fmt.Printf("  Upstream   : direct (直连模式)\n")
	} else if c, err := net.DialTimeout("tcp", upAddr, time.Second); err == nil {
		_ = c.Close()
		fmt.Printf("  Upstream   : %s (可达)\n", upAddr)
	} else {
		fmt.Printf("  Upstream   : %s (不可达)\n", upAddr)
	}

	certPaths := certPathsForDir(filepath.Join(runtimeDir, "certs"))
	if exp, err := ValidatePublicCertificates(certPaths, defaultWhitelist); err == nil {
		fmt.Printf("  Cert       : OK (有效期至 %s)\n", exp.Format("2006-01-02"))
	} else {
		fmt.Printf("  Cert       : 不可用 (%v)\n", err)
	}

	fmt.Printf("  Env Proxy  : %s\n", valueOrUnset(getUserEnv(envProxyURL)))
	fmt.Printf("  Env CA     : %s\n", valueOrUnset(getUserEnv(envCACert)))
	fmt.Printf("  RuntimeDir : %s\n", runtimeDir)

	if probe {
		fmt.Print("  E2E Probe  : ")
		code, proto, err := probeGoogleViaGateway(port, certPaths.CACert)
		if err != nil {
			fmt.Printf("FAIL (%v)\n", err)
			return err
		}
		fmt.Printf("OK (HTTP %d via %s)\n", code, proto)
	}
	return nil
}

func valueOrUnset(v string) string {
	if v == "" {
		return "(未设置)"
	}
	return v
}

func checkHealthOnce(port int) error {
	// Bypass any HTTP_PROXY env vars so health check always hits loopback directly.
	client := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
	}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/health", port))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != "ok" {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

func waitHealth(port int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if err := checkHealthOnce(port); err == nil {
			return nil
		}
		time.Sleep(300 * time.Millisecond)
	}
	return fmt.Errorf("网关在 %s 内未就绪", timeout)
}

func probeGoogleViaGateway(port int, caPath string) (int, string, error) {
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return 0, "", err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return 0, "", errors.New("parse ca.pem failed")
	}
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
	client := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			ForceAttemptHTTP2: true,
			TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		},
	}
	resp, err := client.Get("https://daily-cloudcode-pa.googleapis.com/")
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, resp.Proto, nil
}
