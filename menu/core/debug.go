package core

import (
	"encoding/binary"
	"fmt"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// Address eh um endereco de memoria no processo depurado.
type Address struct {
	Value uintptr
}

// BreakpointContext eh entregue ao callback quando o breakpoint dispara.
type BreakpointContext struct {
	RBP   Address
	addr  Address
	state *breakpointState
}

type breakpointState struct {
	process     Process
	handle      uintptr
	addr        Address
	origByte    byte
	tid         uint32
	pendingStep bool
	removed     bool
}

var (
	bpMutex     sync.Mutex
	breakpoints = map[uintptr]*breakpointState{}
)

// FindProcessAddressByBytes abre o processo e varre a memoria ate achar o padrao.
func FindProcessAddressByBytes(process Process, pattern []byte) Address {
	h := dbgOpenProcess(process.PID)
	if h == 0 {
		return Address{}
	}
	defer dbgCloseHandle(h)

	var address uintptr
	for {
		var info dbgMemoryBasicInformation
		ret, _, _ := procDbgVirtualQueryEx.Call(h, address, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Sizeof(info)))
		if ret == 0 {
			break
		}
		if info.State == dbgMemCommit && dbgReadable(info.Protect) && info.RegionSize > 0 && info.RegionSize < 64<<20 {
			buf, ok := dbgReadMemory(h, info.BaseAddress, info.RegionSize)
			if ok {
				if idx := indexOf(buf, pattern); idx >= 0 {
					return Address{Value: info.BaseAddress + uintptr(idx)}
				}
			}
		}
		next := info.BaseAddress + info.RegionSize
		if next <= address {
			break
		}
		address = next
	}
	return Address{}
}

// ReadProcessAddressValueAsInt le um qword (8 bytes) do processo e devolve como int.
func ReadProcessAddressValueAsInt(process Process, address Address) int {
	h := dbgOpenProcess(process.PID)
	if h == 0 {
		return 0
	}
	defer dbgCloseHandle(h)

	buf, ok := dbgReadMemory(h, address.Value, 8)
	if !ok {
		return 0
	}
	return int(int64(binary.LittleEndian.Uint64(buf)))
}

func WriteProcessAddressValueAsInt(process Process, address Address, newValue int) {
	h := dbgOpenProcess(process.PID)
	if h == 0 {
		return
	}
	defer dbgCloseHandle(h)

	buf := make([]byte, 8)
	binary.LittleEndian.PutUint64(buf, uint64(newValue))
	dbgWriteMemory(h, address.Value, buf)
}

// AddBreakpoint instala um INT 3 em address, anexa o depurador e dispara callback
// (em goroutine) quando o breakpoint for alcancado.
func AddBreakpoint(process Process, address Address, callback func(ctx BreakpointContext)) {
	h := dbgOpenProcess(process.PID)
	if h == 0 {
		return
	}

	origBuf, ok := dbgReadMemory(h, address.Value, 1)
	if !ok {
		dbgCloseHandle(h)
		return
	}
	origByte := origBuf[0]

	old := dbgVirtualProtect(h, address.Value, 1)
	dbgWriteMemory(h, address.Value, []byte{0xCC})
	dbgRestoreProtect(h, address.Value, 1, old)

	ret, _, _ := procDbgDebugActiveProcess.Call(uintptr(process.PID))
	if ret == 0 {
		dbgWriteMemory(h, address.Value, origBuf)
		dbgCloseHandle(h)
		return
	}

	state := &breakpointState{process: process, handle: h, addr: address, origByte: origByte}
	bpMutex.Lock()
	breakpoints[address.Value] = state
	bpMutex.Unlock()

	go debugLoop(state, callback)
}

// ContinueBreakpoint restaura o byte original e continua a execucao da thread.
// O RIP ja foi reposicionado no loop antes do callback.
func ContinueBreakpoint(ctx BreakpointContext) {
	state := ctx.state
	if state == nil {
		return
	}
	old := dbgVirtualProtect(state.handle, state.addr.Value, 1)
	dbgWriteMemory(state.handle, state.addr.Value, []byte{state.origByte})
	dbgRestoreProtect(state.handle, state.addr.Value, 1, old)
	procDbgContinueDebugEvent.Call(uintptr(state.process.PID), uintptr(state.tid), dbgContinue)
}

// RemoveBreakpoint marca o breakpoint para remocao; o detach de fato eh feito pelo
// loop apos processar o evento pendente, evitando matar o processo.
func RemoveBreakpoint(process Process, address Address) {
	bpMutex.Lock()
	if state := breakpoints[address.Value]; state != nil {
		state.removed = true
	}
	bpMutex.Unlock()
}

// debugLoop consome os debug events ate o breakpoint disparar e ser removido, ou o
// processo encerrar. No breakpoint capturamos o RBP, reposicionamos o RIP para
// reexecutar a instrucao, restauramos o byte original e continuamos, sem trap flag.
func debugLoop(state *breakpointState, callback func(ctx BreakpointContext)) {
	for {
		var evt dbgDebugEvent
		ret, _, _ := procDbgWaitForDebugEvent.Call(uintptr(unsafe.Pointer(&evt)), dbgInfinite)
		if ret == 0 {
			time.Sleep(time.Millisecond * 100)
			continue
		}

		switch evt.DebugEventCode {
		case 1: // EXCEPTION
			info := (*dbgExceptionDebugInfo)(unsafe.Pointer(&evt.U))
			code := info.ExceptionRecord.ExceptionCode
			addr := info.ExceptionRecord.ExceptionAddress
			state.tid = evt.ThreadID

			if code == dbgExceptionBreakpoint && addr == state.addr.Value {
				threadHandle, _, _ := procDbgOpenThread.Call(dbgThreadAllAccess, 0, uintptr(state.tid))
				ctx := BreakpointContext{RBP: Address{}, addr: state.addr, state: state}
				if threadHandle != 0 && threadHandle != ^uintptr(0) {
					if tctx, ok := dbgGetThreadContext(threadHandle); ok {
						ctx.RBP = Address{Value: uintptr(tctx.Rbp)}
						tctx.Rip = uint64(state.addr.Value)
						dbgSetThreadContext(threadHandle, &tctx)
					}
					dbgCloseHandle(threadHandle)
				}
				callback(ctx)
				if state.removed {
					detach(state)
					return
				}
				continue
			}

			procDbgContinueDebugEvent.Call(uintptr(evt.ProcessID), uintptr(evt.ThreadID), dbgContinue)

		case 5: // EXIT_PROCESS
			detach(state)
			return

		default:
			procDbgContinueDebugEvent.Call(uintptr(evt.ProcessID), uintptr(evt.ThreadID), dbgContinue)
		}
	}
}

// detach restaura o byte original, desanexa o depurador e libera o handle.
func detach(state *breakpointState) {
	bpMutex.Lock()
	delete(breakpoints, state.addr.Value)
	bpMutex.Unlock()

	old := dbgVirtualProtect(state.handle, state.addr.Value, 1)
	dbgWriteMemory(state.handle, state.addr.Value, []byte{state.origByte})
	dbgRestoreProtect(state.handle, state.addr.Value, 1, old)
	procDbgDebugActiveProcessStop.Call(uintptr(state.process.PID))
	dbgCloseHandle(state.handle)
}

// indexOf eh um helper local para buscar o padrao sem importar bytes no topo.
func indexOf(buf, pattern []byte) int {
	for i := 0; i+len(pattern) <= len(buf); i++ {
		match := true
		for j, p := range pattern {
			if buf[i+j] != p {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func ReplaceProcessMemory(process Process, addr Address, newBytes []byte) {
	h := dbgOpenProcess(process.PID)
	if h == 0 {
		return
	}
	defer dbgCloseHandle(h)

	size := uintptr(len(newBytes))
	old := dbgVirtualProtect(h, addr.Value, size)
	dbgWriteMemory(h, addr.Value, newBytes)
	dbgRestoreProtect(h, addr.Value, size, old)
}

// InjectDLL faz a injecao clasica de DLL: aloca a memoria com o caminho da DLL
// no processo remoto e chama LoadLibraryW via CreateRemoteThread.
func InjectDLL(process Process, dllPath string) error {
	h := dbgOpenProcess(process.PID)
	if h == 0 {
		return fmt.Errorf("nao foi possivel abrir o processo %d", process.PID)
	}
	defer dbgCloseHandle(h)

	kernel32 := GetProcessDLL(process, "kernel32.dll")
	if kernel32 == (Address{}) {
		return fmt.Errorf("kernel32.dll nao encontrado no processo %d", process.PID)
	}
	loadLibraryW := GetDLLFunctionAddress(process, kernel32, "LoadLibraryW")
	if loadLibraryW == (Address{}) {
		return fmt.Errorf("LoadLibraryW nao encontrado no kernel32 do processo %d", process.PID)
	}

	pathPtr, err := syscall.UTF16PtrFromString(dllPath)
	if err != nil {
		return err
	}
	pathSize := uintptr(len(dllPath)+1) * 2
	remotePath, _, _ := procDbgVirtualAllocEx.Call(h, 0, pathSize, dbgMemCommitReserve, dbgPageReadWrite)
	if remotePath == 0 || remotePath == ^uintptr(0) {
		return fmt.Errorf("VirtualAllocEx falhou no processo %d", process.PID)
	}
	remotePathAddr := remotePath

	var written uintptr
	ok, _, _ := procDbgWriteProcessMemory.Call(h, remotePathAddr, uintptr(unsafe.Pointer(pathPtr)), pathSize, uintptr(unsafe.Pointer(&written)))
	if ok == 0 || written != pathSize {
		procDbgVirtualFreeEx.Call(h, remotePathAddr, 0, dbgMemRelease)
		return fmt.Errorf("falha ao escrever o caminho da DLL no processo %d", process.PID)
	}

	thread, _, _ := procDbgCreateRemoteThread.Call(h, 0, 0, loadLibraryW.Value, remotePathAddr, 0, 0)
	if thread == 0 || thread == ^uintptr(0) {
		procDbgVirtualFreeEx.Call(h, remotePathAddr, 0, dbgMemRelease)
		return fmt.Errorf("CreateRemoteThread falhou no processo %d", process.PID)
	}

	procDbgWaitForSingleObject.Call(thread, dbgInfiniteWait)
	var exitCode uint32
	procDbgGetExitCodeThread.Call(thread, uintptr(unsafe.Pointer(&exitCode)))
	procDbgCloseHandle.Call(thread)
	procDbgVirtualFreeEx.Call(h, remotePathAddr, 0, dbgMemRelease)

	if exitCode == 0 {
		return fmt.Errorf("LoadLibraryW falhou para %q no processo %d", dllPath, process.PID)
	}
	return nil
}

// GetProcessDLL retorna o endereco base de uma DLL carregada no processo,
// ou Address{} se ela nao estiver carregada.
func GetProcessDLL(process Process, dllName string) Address {
	snapshot := dbgModuleSnapshot(process.PID)
	if snapshot == 0 {
		return Address{}
	}
	defer procCloseHandle.Call(snapshot)

	var entry moduleEntry32
	if !dbgFirstModule(snapshot, &entry) {
		return Address{}
	}
	target := strings.ToLower(dllName)
	for {
		if strings.ToLower(syscall.UTF16ToString(entry.SzModule[:])) == target {
			return Address{Value: entry.BaseAddress}
		}
		if !dbgNextModule(snapshot, &entry) {
			break
		}
	}
	return Address{}
}

// GetDLLFunctionAddress parse a tabela de exports da DLL no processo remoto
// e devolve o endereco absoluto da funcao pedida, ou Address{} se nao achar.
func GetDLLFunctionAddress(process Process, dllHandle Address, funcName string) Address {
	h := dbgOpenProcess(process.PID)
	if h == 0 {
		return Address{}
	}
	defer dbgCloseHandle(h)

	exportRva, ok := readExportDirectoryRva(h, dllHandle.Value)
	if !ok {
		return Address{}
	}

	dir, ok := dbgReadMemory(h, dllHandle.Value+exportRva, 40)
	if !ok {
		return Address{}
	}
	numberOfNames := binary.LittleEndian.Uint32(dir[24:])
	addrOfFunctions := dllHandle.Value + uintptr(binary.LittleEndian.Uint32(dir[28:]))
	addrOfNames := dllHandle.Value + uintptr(binary.LittleEndian.Uint32(dir[32:]))
	addrOfOrdinals := dllHandle.Value + uintptr(binary.LittleEndian.Uint32(dir[36:]))

	for i := uint32(0); i < numberOfNames; i++ {
		namePtr, ok := dbgReadMemory(h, addrOfNames+uintptr(4*i), 4)
		if !ok {
			break
		}
		nameRva := uintptr(binary.LittleEndian.Uint32(namePtr))
		nameBuf, ok := dbgReadMemory(h, dllHandle.Value+nameRva, 128)
		if !ok {
			continue
		}
		name := string(nameBuf)
		if idx := strings.IndexByte(name, 0); idx >= 0 {
			name = name[:idx]
		}
		if !strings.EqualFold(name, funcName) {
			continue
		}
		ordBuf, ok := dbgReadMemory(h, addrOfOrdinals+uintptr(2*i), 2)
		if !ok {
			break
		}
		ordinal := binary.LittleEndian.Uint16(ordBuf)
		funcPtr, ok := dbgReadMemory(h, addrOfFunctions+uintptr(4*ordinal), 4)
		if !ok {
			break
		}
		return Address{Value: dllHandle.Value + uintptr(binary.LittleEndian.Uint32(funcPtr))}
	}
	return Address{}
}

// readExportDirectoryRva le os headers PE da DLL e devolve o RVA do diretorio
// de exports (data directory 0).
func readExportDirectoryRva(h uintptr, dllBase uintptr) (uintptr, bool) {
	dos, ok := dbgReadMemory(h, dllBase, 64)
	if !ok || dos[0] != 'M' || dos[1] != 'Z' {
		return 0, false
	}
	ntOffset := uintptr(binary.LittleEndian.Uint32(dos[0x3C:]))

	nt, ok := dbgReadMemory(h, dllBase+ntOffset, 248)
	if !ok || nt[0] != 'P' || nt[1] != 'E' {
		return 0, false
	}
	opt := nt[24:]
	magic := binary.LittleEndian.Uint16(opt)
	dataDirOffset := 96
	if magic == 0x20B {
		dataDirOffset = 112
	}
	return uintptr(binary.LittleEndian.Uint32(opt[dataDirOffset:])), true
}

// CreateRemoteThread cria uma thread remota executando startAddress e devolve
// o handle da thread (0 se falhou).
func CreateRemoteThread(process Process, startAddress Address) uintptr {
	h := dbgOpenProcess(process.PID)
	if h == 0 {
		return 0
	}
	defer dbgCloseHandle(h)

	thread, _, _ := procDbgCreateRemoteThread.Call(h, 0, 0, startAddress.Value, 0, 0, 0)
	if thread == 0 || thread == ^uintptr(0) {
		return 0
	}
	return thread
}

func CreateRemoteThreadWithStrParam(process Process, startAddress Address, param string) uintptr {
	h := dbgOpenProcess(process.PID)
	if h == 0 {
		return 0
	}
	defer dbgCloseHandle(h)

	data := append([]byte(param), 0)
	remoteParam, _, _ := procDbgVirtualAllocEx.Call(h, 0, uintptr(len(data)), dbgMemCommitReserve, dbgPageReadWrite)
	if remoteParam == 0 || remoteParam == ^uintptr(0) {
		return 0
	}

	var written uintptr
	ok, _, _ := procDbgWriteProcessMemory.Call(h, remoteParam, uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)), uintptr(unsafe.Pointer(&written)))
	if ok == 0 || written != uintptr(len(data)) {
		procDbgVirtualFreeEx.Call(h, remoteParam, 0, dbgMemRelease)
		return 0
	}

	thread, _, _ := procDbgCreateRemoteThread.Call(h, 0, 0, startAddress.Value, remoteParam, 0, 0)
	if thread == 0 || thread == ^uintptr(0) {
		procDbgVirtualFreeEx.Call(h, remoteParam, 0, dbgMemRelease)
		return 0
	}

	procDbgWaitForSingleObject.Call(thread, dbgInfiniteWait)
	procDbgCloseHandle.Call(thread)
	procDbgVirtualFreeEx.Call(h, remoteParam, 0, dbgMemRelease)
	return thread
}
