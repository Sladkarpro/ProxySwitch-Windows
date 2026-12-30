//go:build windows

package main

import (
	"fmt"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

var (
	testKernel32 = syscall.NewLazyDLL("kernel32.dll")
	createEventW = testKernel32.NewProc("CreateEventW")
	setEventProc = testKernel32.NewProc("SetEvent")
	testEventSeq atomic.Uint64
)

func TestWatchStopEvent(t *testing.T) {
	name := fmt.Sprintf("Local\\ProxySwitchStopGoTest-%d-%d", os.Getpid(), testEventSeq.Add(1))
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		t.Fatal(err)
	}
	handle, _, callErr := createEventW.Call(0, 1, 0, uintptr(unsafe.Pointer(namePtr)))
	if handle == 0 {
		t.Fatalf("CreateEventW failed: %v", callErr)
	}
	defer syscall.CloseHandle(syscall.Handle(handle))

	t.Setenv("PROXYSWITCH_STOP_EVENT", name)
	signals := make(chan os.Signal, 1)
	watchStopEvent(signals)

	r0, _, setErr := setEventProc.Call(handle)
	if r0 == 0 {
		t.Fatalf("SetEvent failed: %v", setErr)
	}

	select {
	case sig := <-signals:
		if sig != os.Interrupt {
			t.Fatalf("expected os.Interrupt, got %v", sig)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for stop event signal")
	}
}
