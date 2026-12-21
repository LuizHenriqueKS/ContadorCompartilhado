package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	ntdll    = syscall.NewLazyDLL("ntdll.dll")

	procCreateToolhelp32Snapshot = kernel32.NewProc("CreateToolhelp32Snapshot")
	procProcess32FirstW          = kernel32.NewProc("Process32FirstW")
	procProcess32NextW           = kernel32.NewProc("Process32NextW")
	procOpenProcess              = kernel32.NewProc("OpenProcess")
	procCloseHandle              = kernel32.NewProc("CloseHandle")
	procVirtualAllocEx           = kernel32.NewProc("VirtualAllocEx")
	procVirtualFreeEx            = kernel32.NewProc("VirtualFreeEx")
	procWriteProcessMemory       = kernel32.NewProc("WriteProcessMemory")
	procReadProcessMemory        = kernel32.NewProc("ReadProcessMemory")
	procCreateRemoteThread       = kernel32.NewProc("CreateRemoteThread")
	procWaitForSingleObject      = kernel32.NewProc("WaitForSingleObject")
	procGetExitCodeThread        = kernel32.NewProc("GetExitCodeThread")
	procLoadLibraryW             = kernel32.NewProc("LoadLibraryW")

	procNtQueryInformationProcess = ntdll.NewProc("NtQueryInformationProcess")
)

const (
	th32csSnapProcess    = 0x00000002
	processAllAccess     = 0x001F0FFF
	memCommitReserve     = 0x00003000
	pageExecuteReadWrite = 0x00000040
	infinite             = 0xFFFFFFFF
	processBasicInfo     = 0
)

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

type processBasicInformation struct {
	ExitStatus      uintptr
	PebBaseAddress  uintptr
	Reserved2       [2]uintptr
	UniqueProcessID uintptr
	Reserved3       uintptr
}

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

func readRemote(handle uintptr, addr uintptr, size int) ([]byte, error) {
	buf := make([]byte, size)
	var bytesRead uintptr
	ret, _, err := procReadProcessMemory.Call(
		handle, addr, uintptr(unsafe.Pointer(&buf[0])), uintptr(size), uintptr(unsafe.Pointer(&bytesRead)),
	)
	if ret == 0 {
		return nil, fmt.Errorf("ReadProcessMemory em 0x%x falhou: %w", addr, err)
	}
	return buf[:bytesRead], nil
}

func le64(b []byte) uintptr {
	var v uintptr
	for i := 7; i >= 0; i-- {
		v = v<<8 | uintptr(b[i])
	}
	return v
}

func readRemotePtr(handle uintptr, addr uintptr) (uintptr, error) {
	buf, err := readRemote(handle, addr, 8)
	if err != nil {
		return 0, err
	}
	return le64(buf), nil
}

func utf16BytesToString(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if len(b)%2 != 0 {
		b = b[:len(b)-1]
	}
	u := unsafe.Slice((*uint16)(unsafe.Pointer(&b[0])), len(b)/2)
	return syscall.UTF16ToString(u)
}

func readRemoteString(handle uintptr, addr uintptr) (string, error) {
	head, err := readRemote(handle, addr, 16)
	if err != nil {
		return "", err
	}
	length := uint16(head[0]) | uint16(head[1])<<8
	buffer := le64(head[8:])
	if buffer == 0 || length == 0 {
		return "", nil
	}
	data, err := readRemote(handle, buffer, int(length))
	if err != nil {
		return "", err
	}
	return utf16BytesToString(data), nil
}

func injectDLL(handle uintptr, dllPath string) (uintptr, error) {
	loadLibraryAddr := procLoadLibraryW.Addr()

	wide, _ := syscall.UTF16FromString(dllPath)
	remoteMem, _, _ := procVirtualAllocEx.Call(
		handle, 0, uintptr(len(wide)*2), memCommitReserve, pageExecuteReadWrite,
	)
	if remoteMem == 0 || remoteMem == ^uintptr(0) {
		return 0, fmt.Errorf("VirtualAllocEx falhou")
	}
	defer procVirtualFreeEx.Call(handle, remoteMem, 0, 0x8000)

	var written uintptr
	ok, _, _ := procWriteProcessMemory.Call(
		handle, remoteMem, uintptr(unsafe.Pointer(&wide[0])), uintptr(len(wide)*2), uintptr(unsafe.Pointer(&written)),
	)
	if ok == 0 {
		return 0, fmt.Errorf("WriteProcessMemory falhou")
	}

	thread, _, _ := procCreateRemoteThread.Call(
		handle, 0, 0, loadLibraryAddr, remoteMem, 0, 0,
	)
	if thread == 0 || thread == ^uintptr(0) {
		return 0, fmt.Errorf("CreateRemoteThread falhou")
	}
	defer procCloseHandle.Call(thread)

	procWaitForSingleObject.Call(thread, infinite)

	var exitCode uint32
	procGetExitCodeThread.Call(thread, uintptr(unsafe.Pointer(&exitCode)))
	return uintptr(exitCode), nil
}

func findModuleBase(handle uintptr, name string) (uintptr, error) {
	var pbi processBasicInformation
	pbiSize := uint32(unsafe.Sizeof(pbi))
	st, _, _ := procNtQueryInformationProcess.Call(
		handle, processBasicInfo, uintptr(unsafe.Pointer(&pbi)), uintptr(pbiSize), 0,
	)
	if st != 0 {
		return 0, fmt.Errorf("NtQueryInformationProcess falhou (status 0x%X)", st)
	}
	peb := pbi.PebBaseAddress
	if peb == 0 {
		return 0, fmt.Errorf("PEB base vazio")
	}

	ldr, err := readRemotePtr(handle, peb+0x18)
	if err != nil {
		return 0, fmt.Errorf("leitura de PEB->Ldr falhou: %w", err)
	}
	head, err := readRemotePtr(handle, ldr+0x20)
	if err != nil {
		return 0, fmt.Errorf("leitura de InMemoryOrderModuleList falhou: %w", err)
	}

	target := strings.ToUpper(name)
	cur, err := readRemotePtr(handle, head)
	if err != nil {
		return 0, err
	}
	for i := 0; i < 512 && cur != 0 && cur != head; i++ {
		dllBase, err := readRemotePtr(handle, cur+0x20)
		if err != nil {
			return 0, err
		}
		modName, err := readRemoteString(handle, cur+0x48)
		if err != nil {
			return 0, err
		}
		if strings.ToUpper(modName) == target {
			return dllBase, nil
		}
		cur, err = readRemotePtr(handle, cur)
		if err != nil {
			return 0, err
		}
	}
	return 0, fmt.Errorf("modulo %q nao encontrado na memoria do alvo", name)
}

func le16(b []byte) uint16 { return uint16(b[0]) | uint16(b[1])<<8 }
func le32(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}

func readRemoteU32(handle uintptr, addr uintptr) (uint32, error) {
	buf, err := readRemote(handle, addr, 4)
	if err != nil {
		return 0, err
	}
	return le32(buf), nil
}

// readRemoteASCII le ate 64 bytes e corta no primeiro nul.
func readRemoteASCII(handle uintptr, addr uintptr) (string, error) {
	buf, err := readRemote(handle, addr, 64)
	if err != nil {
		return "", err
	}
	for i, c := range buf {
		if c == 0 {
			return string(buf[:i]), nil
		}
	}
	return string(buf), nil
}

// getRemoteExport resolve o endereco de uma funcao exportada pela DLL carregada
// em `dllBase`, lendo a tabela de exports do PE na memoria remota.
func getRemoteExport(handle uintptr, dllBase uintptr, name string) (uintptr, error) {
	// DOS header: e_lfanew em 0x3C
	dos, err := readRemote(handle, dllBase, 0x40)
	if err != nil {
		return 0, err
	}
	eLfanew := le32(dos[0x3C:])
	peOff := dllBase + uintptr(eLfanew)

	// NT headers: FILE_HEADER com SizeOfOptionalHeader em offset 16
	fh, err := readRemote(handle, peOff+4, 20)
	if err != nil {
		return 0, err
	}
	sizeOpt := le16(fh[16:])
	optBase := peOff + 4 + 20

	// Optional header: Magic em 0; para PE32+ (0x20B) data dirs em 112.
	oh, err := readRemote(handle, optBase, 120)
	if err != nil {
		return 0, err
	}
	magic := le16(oh[0:])
	if magic != 0x20B {
		return 0, fmt.Errorf("esperava PE32+ (magic 0x20B), achei 0x%X", magic)
	}
	_ = sizeOpt
	exportRVA := le32(oh[112:])
	if exportRVA == 0 {
		return 0, fmt.Errorf("DLL sem export table")
	}

	// IMAGE_EXPORT_DIRECTORY
	exp, err := readRemote(handle, dllBase+uintptr(exportRVA), 48)
	if err != nil {
		return 0, err
	}
	numNames := le32(exp[24:])
	addrNames := le32(exp[32:])
	addrFuncs := le32(exp[28:])
	addrOrds := le32(exp[36:])

	for i := uint32(0); i < numNames; i++ {
		nameRVA, err := readRemoteU32(handle, dllBase+uintptr(addrNames)+uintptr(i*4))
		if err != nil {
			return 0, err
		}
		funcName, err := readRemoteASCII(handle, dllBase+uintptr(nameRVA))
		if err != nil {
			return 0, err
		}
		if funcName == name {
			ord, err := readRemote(handle, dllBase+uintptr(addrOrds)+uintptr(i*2), 2)
			if err != nil {
				return 0, err
			}
			ordinal := le16(ord)
			funcRVA, err := readRemoteU32(handle, dllBase+uintptr(addrFuncs)+uintptr(ordinal*4))
			if err != nil {
				return 0, err
			}
			return dllBase + uintptr(funcRVA), nil
		}
	}
	return 0, fmt.Errorf("export %q nao encontrado", name)
}
func main() {
	processName := "contador.exe"
	dllPath := filepath.Join("builds", "injecao.dll")

	if len(os.Args) > 1 {
		processName = os.Args[1]
	}
	if len(os.Args) > 2 {
		dllPath = os.Args[2]
	}

	dllName := filepath.Base(dllPath)
	absDLL, err := filepath.Abs(dllPath)
	if err != nil {
		absDLL = dllPath
	}

	pid, err := findProcessByName(processName)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("Processo %s encontrado (pid %d)\n", processName, pid)

	handle, _, oerr := procOpenProcess.Call(processAllAccess, 0, uintptr(pid))
	if handle == 0 || handle == ^uintptr(0) {
		fmt.Fprintf(os.Stderr, "OpenProcess falhou: %v\n", oerr)
		os.Exit(1)
	}
	defer procCloseHandle.Call(handle)

	fmt.Printf("Injetando %s (%s) em %s...\n", dllName, absDLL, processName)
	if _, err := injectDLL(handle, absDLL); err != nil {
		fmt.Fprintf(os.Stderr, "Falha na injecao: %v\n", err)
		os.Exit(1)
	}

	base, err := findModuleBase(handle, dllName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "DLL injetada mas nao foi possivel localizar o endereco: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("injecao.dll carregada em 0x%x\n", base)

	sleeAddr, err := getRemoteExport(handle, base, "my_sleep")
	if err != nil {
		fmt.Fprintf(os.Stderr, "export \"my_sleep\" nao resolvido: %v\n", err)
	} else {
		fmt.Printf("my_sleep em 0x%x\n", sleeAddr)
	}

	exportName := "was_injected"
	if len(os.Args) > 3 {
		exportName = os.Args[3]
	}
	funcAddr, err := getRemoteExport(handle, base, exportName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "DLL carregada mas export %q nao resolvido: %v\n", exportName, err)
		os.Exit(1)
	}
	fmt.Printf("Chamando %s em 0x%x...\n", exportName, funcAddr)

	thread, _, _ := procCreateRemoteThread.Call(handle, 0, 0, funcAddr, 0, 0, 0)
	if thread == 0 || thread == ^uintptr(0) {
		fmt.Fprintln(os.Stderr, "CreateRemoteThread para o export falhou")
		os.Exit(1)
	}
	procWaitForSingleObject.Call(thread, infinite)
	procCloseHandle.Call(thread)
	fmt.Printf("%s executado com sucesso.\n", exportName)

}
