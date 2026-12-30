//go:build windows

// ProxySwitch patch for github.com/sagernet/sing-box/cmd/sing-box.
package main

import (
	"os"
	"syscall"
	"unsafe"
)

const eventSynchronize = 0x00100000

var openEventW = syscall.NewLazyDLL("kernel32.dll").NewProc("OpenEventW")

// watchStopEvent waits on the named Win32 event supplied by ProxySwitchSvc
// and posts os.Interrupt so sing-box runs instance.Close() and closes
// upstream proxy connections cleanly before process exit.
func watchStopEvent(signals chan<- os.Signal) {
	name := os.Getenv("PROXYSWITCH_STOP_EVENT")
	if name == "" {
		return
	}
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return
	}
	r0, _, _ := openEventW.Call(
		uintptr(eventSynchronize),
		0,
		uintptr(unsafe.Pointer(namePtr)),
	)
	if r0 == 0 {
		return
	}
	handle := syscall.Handle(r0)
	go func() {
		defer syscall.CloseHandle(handle)
		_, _ = syscall.WaitForSingleObject(handle, syscall.INFINITE)
		select {
		case signals <- os.Interrupt:
		default:
		}
	}()
}
