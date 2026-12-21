package core

import (
	"syscall"
	"unsafe"
)

// Interop com o Windows para depuracao (OpenProcess, memoria, DebugActiveProcess,
// WaitForDebugEvent, GetThreadContext).

var (
	dbgKernel32                 = syscall.NewLazyDLL("kernel32.dll")
	procDbgOpenProcess          = dbgKernel32.NewProc("OpenProcess")
	procDbgCloseHandle          = dbgKernel32.NewProc("CloseHandle")
	procDbgReadProcessMemory    = dbgKernel32.NewProc("ReadProcessMemory")
	procDbgWriteProcessMemory   = dbgKernel32.NewProc("WriteProcessMemory")
	procDbgVirtualQueryEx       = dbgKernel32.NewProc("VirtualQueryEx")
	procDbgVirtualProtectEx     = dbgKernel32.NewProc("VirtualProtectEx")
	procDbgFlushInstructionCache = dbgKernel32.NewProc("FlushInstructionCache")
	procDbgOpenThread           = dbgKernel32.NewProc("OpenThread")
	procDbgDebugActiveProcess   = dbgKernel32.NewProc("DebugActiveProcess")
	procDbgDebugActiveProcessStop = dbgKernel32.NewProc("DebugActiveProcessStop")
	procDbgWaitForDebugEvent    = dbgKernel32.NewProc("WaitForDebugEvent")
	procDbgContinueDebugEvent   = dbgKernel32.NewProc("ContinueDebugEvent")
	procDbgGetThreadContext     = dbgKernel32.NewProc("GetThreadContext")
	procDbgSetThreadContext     = dbgKernel32.NewProc("SetThreadContext")
	procDbgGetLastError        = dbgKernel32.NewProc("GetLastError")
	procDbgVirtualAllocEx       = dbgKernel32.NewProc("VirtualAllocEx")
	procDbgVirtualFreeEx        = dbgKernel32.NewProc("VirtualFreeEx")
	procDbgCreateRemoteThread   = dbgKernel32.NewProc("CreateRemoteThread")
	procDbgWaitForSingleObject  = dbgKernel32.NewProc("WaitForSingleObject")
	procDbgGetExitCodeThread    = dbgKernel32.NewProc("GetExitCodeThread")
	procDbgModule32First        = dbgKernel32.NewProc("Module32FirstW")
	procDbgModule32Next         = dbgKernel32.NewProc("Module32NextW")
)

const (
	dbgProcessAllAccess = 0x001F0FFF
	dbgThreadAllAccess  = 0x001F03FF
	dbgPageExecuteReadWrite = 0x00000040
	dbgPageNoAccess     = 0x00000001
	dbgPageGuard        = 0x00000100
	dbgMemCommit        = 0x00001000
	dbgInfinite         = 0xFFFFFFFF

	dbgExceptionBreakpoint = 0x80000003
	dbgExceptionSingleStep = 0x80000004

	dbgContinue            = 0x00010002
	dbgExceptionNotHandled = 0x00010004

	dbgTrapFlag = 0x00000100

	th32csSnapModule   = 0x00000008
	th32csSnapModule32 = 0x00000010

	dbgMemCommitReserve = 0x00003000
	dbgPageReadWrite    = 0x00000004
	dbgMemRelease       = 0x00008000
	dbgInfiniteWait     = 0xFFFFFFFF

	dbgContextFull = 0x00010002 | 0x00000001 | 0x00000017
)

type dbgMemoryBasicInformation struct {
	BaseAddress       uintptr
	AllocationBase    uintptr
	AllocationProtect uint32
	PartitionId       uint16
	RegionSize        uintptr
	State             uint32
	Protect           uint32
	Type              uint32
}

// dbgContext replica do CONTEXT Win64 (campos ate Rip importam para Rbp/Rip/EFlags).
type dbgContext struct {
	P1Home, P2Home, P3Home, P4Home, P5Home, P6Home uint64
	ContextFlags                                   uint32
	MxCsr                                          uint32
	SegCs, SegDs, SegEs, SegFs, SegGs, SegSs       uint16
	EFlags                                         uint32
	Dr0, Dr1, Dr2, Dr3, Dr6, Dr7                   uint64
	Rax, Rcx, Rdx, Rbx, Rsp, Rbp, Rsi, Rdi         uint64
	R8, R9, R10, R11, R12, R13, R14, R15           uint64
	Rip                                            uint64
	FloatingSave                                   [16]byte
	VectorRegister                                 [26][16]byte
	VectorControl                                  uint64
	DebugControl                                   uint64
	LastBranchToRip                                uint64
	LastBranchFromRip                              uint64
	LastExceptionToRip                             uint64
	LastExceptionFromRip                           uint64
}

type dbgExceptionRecord struct {
	ExceptionCode        uint32
	ExceptionFlags       uint32
	ExceptionRecord      uintptr
	ExceptionAddress     uintptr
	NumberParameters     uint32
	_                    uint32
	ExceptionInformation [15]uintptr
}

type dbgExceptionDebugInfo struct {
	ExceptionRecord dbgExceptionRecord
	FirstChance     uint32
}

type dbgDebugEvent struct {
	DebugEventCode uint32
	ProcessID      uint32
	ThreadID       uint32
	_              [4]byte
	U              [200]byte
}

// moduleEntry32 eh o layout nativo retornado pelo Module32FirstW/NextW.
type moduleEntry32 struct {
	Size          uint32
	ModuleID      uint32
	ProcessID     uint32
	GlblCntUsage  uint32
	ProcCntUsage  uint32
	BaseAddress   uintptr
	BaseSize      uint32
	Module        uintptr
	SzModule      [256]uint16
	SzExePath     [260]uint16
}

func dbgOpenProcess(pid int) uintptr {
	h, _, _ := procDbgOpenProcess.Call(dbgProcessAllAccess, 0, uintptr(pid))
	if h == 0 || h == ^uintptr(0) {
		return 0
	}
	return h
}

func dbgCloseHandle(h uintptr) {
	procDbgCloseHandle.Call(h)
}

func dbgReadMemory(h uintptr, addr uintptr, size uintptr) ([]byte, bool) {
	buf := make([]byte, size)
	var bytesRead uintptr
	ok, _, _ := procDbgReadProcessMemory.Call(h, addr, uintptr(unsafe.Pointer(&buf[0])), size, uintptr(unsafe.Pointer(&bytesRead)))
	return buf, ok != 0 && bytesRead == size
}

func dbgWriteMemory(h uintptr, addr uintptr, data []byte) bool {
	var written uintptr
	ok, _, _ := procDbgWriteProcessMemory.Call(h, addr, uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)), uintptr(unsafe.Pointer(&written)))
	return ok != 0 && written == uintptr(len(data))
}

func dbgVirtualProtect(h uintptr, addr uintptr, size uintptr) uint32 {
	var old uint32
	procDbgVirtualProtectEx.Call(h, addr, size, dbgPageExecuteReadWrite, uintptr(unsafe.Pointer(&old)))
	return old
}

func dbgRestoreProtect(h uintptr, addr uintptr, size uintptr, old uint32) {
	procDbgVirtualProtectEx.Call(h, addr, size, uintptr(old), uintptr(unsafe.Pointer(&old)))
	procDbgFlushInstructionCache.Call(h, addr, size)
}

func dbgReadable(protect uint32) bool {
	return protect != dbgPageNoAccess && protect&dbgPageGuard == 0
}

func dbgGetThreadContext(threadHandle uintptr) (dbgContext, bool) {
	var ctx dbgContext
	ctx.ContextFlags = dbgContextFull
	ret, _, _ := procDbgGetThreadContext.Call(threadHandle, uintptr(unsafe.Pointer(&ctx)))
	return ctx, ret != 0
}

func dbgSetThreadContext(threadHandle uintptr, ctx *dbgContext) bool {
	ctx.ContextFlags = dbgContextFull
	ret, _, _ := procDbgSetThreadContext.Call(threadHandle, uintptr(unsafe.Pointer(ctx)))
	return ret != 0
}

func dbgGetLastError() uint32 {
	e, _, _ := procDbgGetLastError.Call()
	return uint32(e)
}

func dbgModuleSnapshot(pid int) uintptr {
	snapshot, _, _ := procCreateToolhelp32.Call(th32csSnapModule|th32csSnapModule32, uintptr(pid))
	if snapshot == 0 || snapshot == ^uintptr(0) {
		return 0
	}
	return snapshot
}

func dbgFirstModule(snapshot uintptr, entry *moduleEntry32) bool {
	entry.Size = uint32(unsafe.Sizeof(*entry))
	ret, _, _ := procDbgModule32First.Call(snapshot, uintptr(unsafe.Pointer(entry)))
	return ret != 0
}

func dbgNextModule(snapshot uintptr, entry *moduleEntry32) bool {
	ret, _, _ := procDbgModule32Next.Call(snapshot, uintptr(unsafe.Pointer(entry)))
	return ret != 0
}
