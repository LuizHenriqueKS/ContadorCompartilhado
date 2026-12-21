package main

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

var (
	kernel32                     = syscall.NewLazyDLL("kernel32.dll")
	procCreateToolhelp32Snapshot = kernel32.NewProc("CreateToolhelp32Snapshot")
	procProcess32FirstW          = kernel32.NewProc("Process32FirstW")
	procProcess32NextW           = kernel32.NewProc("Process32NextW")
	procOpenProcess              = kernel32.NewProc("OpenProcess")
	procCloseHandle              = kernel32.NewProc("CloseHandle")
	procReadProcessMemory        = kernel32.NewProc("ReadProcessMemory")
	procWriteProcessMemory       = kernel32.NewProc("WriteProcessMemory")
	procVirtualQueryEx           = kernel32.NewProc("VirtualQueryEx")
	procVirtualProtectEx         = kernel32.NewProc("VirtualProtectEx")
)

const (
	th32csSnapProcess    = 0x00000002
	memCommit            = 0x00001000
	pageNoAccess         = 0x00000001
	pageGuard            = 0x00000100
	pageExecuteReadWrite = 0x00000040
	processAllAccess    = 0x001F0FFF
)

type processEntry32 struct {
	Size              uint32
	Usage             uint32
	ProcessID         uint32
	DefaultHeapID     uintptr
	ModuleID          uint32
	Threads           uint32
	ParentProcessID   uint32
	PriClassBase      int32
	Flags             uint32
	ExeFile           [260]uint16
}

type memoryBasicInformation struct {
	BaseAddress       uintptr
	AllocationBase    uintptr
	AllocationProtect uint32
	PartitionId       uint16
	RegionSize        uintptr
	State             uint32
	Protect           uint32
	Type              uint32
}

var (
	search      = []byte{0x48, 0x83, 0x45, 0xF8, 0x01} // add qword ptr [rbp-8], 1
	replacement = []byte{0x48, 0x83, 0x6D, 0xF8, 0x01} // sub qword ptr [rbp-8], 1
)

func findProcessByName(name string) (uint32, error) {
	snapshot, _, err := procCreateToolhelp32Snapshot.Call(th32csSnapProcess, 0)
	if snapshot == 0 || snapshot == ^uintptr(0) {
		return 0, fmt.Errorf("CreateToolhelp32Snapshot falhou: %w", err)
	}
	defer procCloseHandle.Call(snapshot)

	var entry processEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	ret, _, _ := procProcess32FirstW.Call(snapshot, uintptr(unsafe.Pointer(&entry)))
	if ret == 0 {
		return 0, fmt.Errorf("nenhum processo encontrado")
	}

	target := strings.ToUpper(name)
	for {
		if strings.ToUpper(syscall.UTF16ToString(entry.ExeFile[:])) == target {
			return entry.ProcessID, nil
		}
		ret, _, _ = procProcess32NextW.Call(snapshot, uintptr(unsafe.Pointer(&entry)))
		if ret == 0 {
			break
		}
	}
	return 0, fmt.Errorf("processo %q nao esta em execucao", name)
}

func readable(protect uint32) bool {
	if protect == pageNoAccess {
		return false
	}
	if protect&pageGuard != 0 {
		return false
	}
	return true
}

func patchRegion(handle uintptr, base uintptr, size uintptr, search, replacement []byte) (int, error) {
	buf := make([]byte, size)
	var bytesRead uintptr
	ret, _, err := procReadProcessMemory.Call(
		handle, base, uintptr(unsafe.Pointer(&buf[0])), size, uintptr(unsafe.Pointer(&bytesRead)),
	)
	if ret == 0 {
		return 0, fmt.Errorf("ReadProcessMemory em %x falhou: %w", base, err)
	}
	buf = buf[:bytesRead]

	count := 0
	offset := 0
	for {
		idx := bytes.Index(buf[offset:], search)
		if idx < 0 {
			break
		}
		matchAddr := base + uintptr(offset+idx)

		var oldProtect uint32
		ok, _, perr := procVirtualProtectEx.Call(
			handle, matchAddr, uintptr(len(search)), pageExecuteReadWrite, uintptr(unsafe.Pointer(&oldProtect)),
		)
		if ok == 0 {
			return count, fmt.Errorf("VirtualProtectEx em %x falhou: %w", matchAddr, perr)
		}

		var bytesWritten uintptr
		wret, _, werr := procWriteProcessMemory.Call(
			handle, matchAddr, uintptr(unsafe.Pointer(&replacement[0])), uintptr(len(replacement)), uintptr(unsafe.Pointer(&bytesWritten)),
		)

		procVirtualProtectEx.Call(handle, matchAddr, uintptr(len(search)), uintptr(oldProtect), 0)

		if wret == 0 {
			return count, fmt.Errorf("WriteProcessMemory em %x falhou: %w", matchAddr, werr)
		}

		// verifica se a escrita pegou
		check := make([]byte, len(replacement))
		procReadProcessMemory.Call(handle, matchAddr, uintptr(unsafe.Pointer(&check[0])), uintptr(len(replacement)), 0)
		if !bytes.Equal(check, replacement) {
			return count, fmt.Errorf("verificacao falhou em %x", matchAddr)
		}

		count++
		offset += idx + len(search)
	}
	return count, nil
}

func patchProcess(pid uint32, search, replacement []byte) (int, error) {
	handle, _, err := procOpenProcess.Call(processAllAccess, 0, uintptr(pid))
	if handle == 0 || handle == ^uintptr(0) {
		return 0, fmt.Errorf("OpenProcess falhou (pid %d): %w", pid, err)
	}
	defer procCloseHandle.Call(handle)

	total := 0
	var address uintptr
	for {
		var info memoryBasicInformation
		ret, _, _ := procVirtualQueryEx.Call(
			handle, address, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Sizeof(info)),
		)
		if ret == 0 {
			break
		}

		if info.State == memCommit && readable(info.Protect) && info.RegionSize > 0 {
			n, perr := patchRegion(handle, info.BaseAddress, info.RegionSize, search, replacement)
			if perr != nil {
				return total, perr
			}
			total += n
		}

		next := info.BaseAddress + info.RegionSize
		if next <= address {
			break
		}
		address = next
	}
	return total, nil
}

func main() {
	processName := "contador.exe"
	search, replacement := search, replacement

	if len(os.Args) > 1 && strings.EqualFold(os.Args[1], "restore") {
		search, replacement = replacement, search
		fmt.Println("Modo restore: voltando add a partir de sub")
	}

	pid, err := findProcessByName(processName)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("Processo %s encontrado (pid %d)\n", processName, pid)

	count, err := patchProcess(pid, search, replacement)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	fmt.Printf("Substituicoes em memoria: %d\n", count)
	if count == 0 {
		fmt.Fprintln(os.Stderr, "padrao nao encontrado na memoria do processo")
		os.Exit(1)
	}
}

