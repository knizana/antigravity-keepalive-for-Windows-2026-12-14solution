//go:build windows

package main

import (
	"context"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	serviceWin32OwnProcess = 0x00000010
	serviceStopped         = 1
	serviceStartPending    = 2
	serviceStopPending     = 3
	serviceRunning         = 4
	serviceAcceptStop      = 0x00000001
	serviceAcceptShutdown  = 0x00000004
	serviceControlStop     = 1
	serviceControlInterr   = 4
	serviceControlShutdown = 5
	errCallNotImplemented  = 120
	noError                = 0
)

type serviceTableEntry struct {
	ServiceName *uint16
	ServiceProc uintptr
}

type serviceStatus struct {
	ServiceType             uint32
	CurrentState            uint32
	ControlsAccepted        uint32
	Win32ExitCode           uint32
	ServiceSpecificExitCode uint32
	CheckPoint              uint32
	WaitHint                uint32
}

var (
	advapi32DLL                = syscall.NewLazyDLL("advapi32.dll")
	procStartServiceCtrlDispW  = advapi32DLL.NewProc("StartServiceCtrlDispatcherW")
	procRegisterServiceCtrlExW = advapi32DLL.NewProc("RegisterServiceCtrlHandlerExW")
	procSetServiceStatus       = advapi32DLL.NewProc("SetServiceStatus")
)

var (
	svcRunCfg   Config
	svcRunErrMu sync.Mutex
	svcRunErr   error
)

func runAsWindowsService(cfg Config) error {
	svcRunCfg = cfg
	namePtr, err := syscall.UTF16PtrFromString(serviceName)
	if err != nil {
		return err
	}

	mainCB := syscall.NewCallback(serviceMain)
	table := [2]serviceTableEntry{
		{ServiceName: namePtr, ServiceProc: mainCB},
		{ServiceName: nil, ServiceProc: 0},
	}

	r1, _, callErr := procStartServiceCtrlDispW.Call(uintptr(unsafe.Pointer(&table[0])))
	runtime.KeepAlive(namePtr)
	runtime.KeepAlive(&table)
	if r1 == 0 {
		return fmt.Errorf("StartServiceCtrlDispatcherW: %w", callErr)
	}

	svcRunErrMu.Lock()
	defer svcRunErrMu.Unlock()
	return svcRunErr
}

func setSvcStatus(handle uintptr, state, accepted, exitCode, checkPoint, waitHint uint32) {
	st := serviceStatus{
		ServiceType:      serviceWin32OwnProcess,
		CurrentState:     state,
		ControlsAccepted: accepted,
		Win32ExitCode:    exitCode,
		CheckPoint:       checkPoint,
		WaitHint:         waitHint,
	}
	_, _, _ = procSetServiceStatus.Call(handle, uintptr(unsafe.Pointer(&st)))
	runtime.KeepAlive(&st)
}

func serviceMain(_ uint32, _ **uint16) uintptr {
	namePtr, err := syscall.UTF16PtrFromString(serviceName)
	if err != nil {
		return 0
	}

	stopCh := make(chan struct{})
	var stopOnce sync.Once
	triggerStop := func() {
		stopOnce.Do(func() { close(stopCh) })
	}

	var statusHandle atomic.Uintptr
	handlerCB := syscall.NewCallback(func(ctrl, _, _, _ uintptr) uintptr {
		switch uint32(ctrl) {
		case serviceControlStop, serviceControlShutdown:
			if h := statusHandle.Load(); h != 0 {
				setSvcStatus(h, serviceStopPending, 0, 0, 1, 10000)
			}
			triggerStop()
			return noError
		case serviceControlInterr:
			return noError
		default:
			return errCallNotImplemented
		}
	})

	h, _, _ := procRegisterServiceCtrlExW.Call(
		uintptr(unsafe.Pointer(namePtr)),
		handlerCB,
		0,
	)
	runtime.KeepAlive(namePtr)
	if h == 0 {
		return 0
	}
	statusHandle.Store(h)

	setSvcStatus(h, serviceStartPending, 0, 0, 1, 10000)

	logger := NewLogger(svcRunCfg.LogPath, false)

	gw, err := NewGateway(svcRunCfg, logger)
	if err != nil {
		logger.Log("fatal", fmt.Sprintf("init gateway: %v", err))
		logger.Close()
		svcRunErrMu.Lock()
		svcRunErr = err
		svcRunErrMu.Unlock()
		setSvcStatus(h, serviceStopped, 0, 1, 0, 0)
		return 0
	}

	if err := gw.Start(); err != nil {
		logger.Log("fatal", fmt.Sprintf("start gateway: %v", err))
		logger.Close()
		svcRunErrMu.Lock()
		svcRunErr = err
		svcRunErrMu.Unlock()
		setSvcStatus(h, serviceStopped, 0, 1, 0, 0)
		return 0
	}

	setSvcStatus(h, serviceRunning, serviceAcceptStop|serviceAcceptShutdown, 0, 0, 0)

	<-stopCh

	setSvcStatus(h, serviceStopPending, 0, 0, 2, 10000)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	_ = gw.Shutdown(ctx)
	cancel()
	logger.Close()

	setSvcStatus(h, serviceStopped, 0, 0, 0, 0)
	return 0
}
