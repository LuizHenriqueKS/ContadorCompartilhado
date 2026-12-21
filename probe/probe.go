package main

import (
	"fmt"
	"strings"
	"syscall"
	"unsafe"
)

var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	pSnap    = kernel32.NewProc("CreateToolhelp32Snapshot")
	pFirst   = kernel32.NewProc("Process32FirstW")
	pNext    = kernel32.NewProc("Process32NextW")
	pOpen    = kernel32.NewProc("OpenProcess")
	pClose   = kernel32.NewProc("CloseHandle")
	pRead    = kernel32.NewProc("ReadProcessMemory")
	pWrite   = kernel32.NewProc("WriteProcessMemory")
	pQuery   = kernel32.NewProc("VirtualQueryEx")
	pDbg     = kernel32.NewProc("DebugActiveProcess")
	pWait    = kernel32.NewProc("WaitForDebugEvent")
	pCont    = kernel32.NewProc("ContinueDebugEvent")
)

type processEntry32 struct {
	Size, Usage, ProcessID             uint32
	DefaultHeapID                      uintptr
	ModuleID, Threads, ParentProcessID uint32
	PriClassBase                       int32
	Flags                              uint32
	ExeFile                            [260]uint16
}
type memBasic struct {
	BaseAddress, AllocationBase uintptr
	AllocationProtect           uint32
	PartitionId                 uint16
	RegionSize                  uintptr
	State, Protect, Type        uint32
}
type debugEvent struct {
	DebugEventCode uint32
	ProcessID      uint32
	ThreadID       uint32
	_              [4]byte
	U              [200]byte
}
type excRecord struct {
	Code, Flags uint32
	Record      uintptr
	Address     uintptr
	NumParams   uint32
	_           uint32
	Info        [15]uintptr
}
type excDbgInfo struct {
	Rec   excRecord
	First uint32
}

const (
	dbgContinue            = 0x00010002
	dbgExceptionNotHandled = 0x00010004
)

func main() {
	snap, _, _ := pSnap.Call(2, 0)
	defer pClose.Call(snap)
	var e processEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	r, _, _ := pFirst.Call(snap, uintptr(unsafe.Pointer(&e)))
	var pid uint32
	for r != 0 {
		if strings.ToUpper(syscall.UTF16ToString(e.ExeFile[:])) == "CONTADOR.EXE" {
			pid = e.ProcessID
			break
		}
		r, _, _ = pNext.Call(snap, uintptr(unsafe.Pointer(&e)))
	}
	fmt.Println("pid:", pid)
	h, _, _ := pOpen.Call(0x001F0FFF, 0, uintptr(pid))
	defer pClose.Call(h)

	pattern := []byte{0x48, 0x8b, 0x05, 0x9c, 0x5e, 0x00, 0x00}
	var bpAddr uintptr
	var addr uintptr
	for {
		var info memBasic
		r, _, _ := pQuery.Call(h, addr, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Sizeof(info)))
		if r == 0 {
			break
		}
		if info.State == 0x1000 && info.RegionSize > 0 && info.RegionSize < 64<<20 {
			buf := make([]byte, info.RegionSize)
			var rd uintptr
			ok, _, _ := pRead.Call(h, info.BaseAddress, uintptr(unsafe.Pointer(&buf[0])), info.RegionSize, uintptr(unsafe.Pointer(&rd)))
			if ok != 0 && rd > 0 {
				for off := 0; off+7 <= int(rd); off++ {
					if buf[off] == pattern[0] && string(buf[off:off+7]) == string(pattern) {
						bpAddr = info.BaseAddress + uintptr(off)
					}
				}
			}
		}
		next := info.BaseAddress + info.RegionSize
		if next <= addr {
			break
		}
		addr = next
	}
	fmt.Println("bpAddr:", fmt.Sprintf("0x%x", bpAddr))
	orig := []byte{0x48}
	cc := []byte{0xCC}
	pWrite.Call(h, bpAddr, uintptr(unsafe.Pointer(&cc[0])), 1, 0)

	pDbg.Call(uintptr(pid))
	fmt.Println("attached (spurious bp -> NOT_HANDLED), looping...")

	for i := 0; i < 60; i++ {
		var evt debugEvent
		r, _, _ := pWait.Call(uintptr(unsafe.Pointer(&evt)), 0)
		if r == 0 {
			kernel32.NewProc("Sleep").Call(500)
			continue
		}
		info := (*excDbgInfo)(unsafe.Pointer(&evt.U))
		fmt.Printf("[%d] evt code=%d tid=%d exc=0x%08x addr=0x%x\n", i, evt.DebugEventCode, evt.ThreadID, info.Rec.Code, info.Rec.Address)
		if evt.DebugEventCode == 1 && info.Rec.Code == 0x80000003 && info.Rec.Address != bpAddr {
			fmt.Println("  -> spurious bp, NOT_HANDLED")
			pCont.Call(uintptr(evt.ProcessID), uintptr(evt.ThreadID), dbgExceptionNotHandled)
			continue
		}
		pCont.Call(uintptr(evt.ProcessID), uintptr(evt.ThreadID), dbgContinue)
	}
	pWrite.Call(h, bpAddr, uintptr(unsafe.Pointer(&orig[0])), 1, 0)
}
