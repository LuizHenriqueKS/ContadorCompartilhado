package core

import (
	"syscall"
	"unsafe"
)

// Interop com o Windows (Toolhelp32) para enumerar processos.

var (
	kernel32            = syscall.NewLazyDLL("kernel32.dll")
	procCreateToolhelp32 = kernel32.NewProc("CreateToolhelp32Snapshot")
	procProcess32FirstW  = kernel32.NewProc("Process32FirstW")
	procProcess32NextW   = kernel32.NewProc("Process32NextW")
	procCloseHandle      = kernel32.NewProc("CloseHandle")
)

const th32csSnapProcess = 0x00000002

// processEntry32 eh o layout nativo retornado pelo Process32FirstW/NextW.
type processEntry32 struct {
	Size            uint32
	Usage           uint32
	ProcessID       uint32
	DefaultHeapID   uintptr
	ModuleID        uint32
	Threads         uint32
	ParentProcessID uint32
	PriClassBase    int32
	Flags           uint32
	ExeFile         [260]uint16
}

// snapshotProcesses devolve o handle do snapshot de processos, ou 0 se falhou.
func snapshotProcesses() uintptr {
	snapshot, _, _ := procCreateToolhelp32.Call(th32csSnapProcess, 0)
	if snapshot == 0 || snapshot == ^uintptr(0) {
		return 0
	}
	return snapshot
}

// closeSnapshot libera o handle do snapshot.
func closeSnapshot(snapshot uintptr) {
	procCloseHandle.Call(snapshot)
}

// firstProcess preenche entry com o primeiro processo do snapshot.
func firstProcess(snapshot uintptr, entry *processEntry32) bool {
	entry.Size = uint32(unsafe.Sizeof(*entry))
	ret, _, _ := procProcess32FirstW.Call(snapshot, uintptr(unsafe.Pointer(entry)))
	return ret != 0
}

// nextProcess avanca para o proximo processo do snapshot.
func nextProcess(snapshot uintptr, entry *processEntry32) bool {
	ret, _, _ := procProcess32NextW.Call(snapshot, uintptr(unsafe.Pointer(entry)))
	return ret != 0
}

// utf16ToString converte o buffer UTF-16 nativo (ExeFile) em string Go.
func utf16ToString(buf []uint16) string {
	return syscall.UTF16ToString(buf)
}
