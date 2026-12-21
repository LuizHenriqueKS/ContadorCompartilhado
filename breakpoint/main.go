package main

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")

	procCreateToolhelp32Snapshot = kernel32.NewProc("CreateToolhelp32Snapshot")
	procProcess32FirstW          = kernel32.NewProc("Process32FirstW")
	procProcess32NextW           = kernel32.NewProc("Process32NextW")
	procOpenProcess              = kernel32.NewProc("OpenProcess")
	procOpenThread               = kernel32.NewProc("OpenThread")
	procCloseHandle              = kernel32.NewProc("CloseHandle")
	procReadProcessMemory        = kernel32.NewProc("ReadProcessMemory")
	procWriteProcessMemory       = kernel32.NewProc("WriteProcessMemory")
	procVirtualQueryEx           = kernel32.NewProc("VirtualQueryEx")
	procVirtualProtectEx         = kernel32.NewProc("VirtualProtectEx")
	procFlushInstructionCache    = kernel32.NewProc("FlushInstructionCache")
	procDebugActiveProcess       = kernel32.NewProc("DebugActiveProcess")
	procDebugActiveProcessStop   = kernel32.NewProc("DebugActiveProcessStop")
	procWaitForDebugEvent        = kernel32.NewProc("WaitForDebugEvent")
	procContinueDebugEvent       = kernel32.NewProc("ContinueDebugEvent")
	procGetThreadContext         = kernel32.NewProc("GetThreadContext")
	procSetThreadContext         = kernel32.NewProc("SetThreadContext")
)

const (
	th32csSnapProcess = 0x00000002
	processAllAccess  = 0x001F0FFF
	threadAllAccess   = 0x001F03FF

	memCommit    = 0x00001000
	pageNoAccess = 0x00000001
	pageGuard    = 0x00000100

	pageExecuteReadWrite = 0x00000040

	infinite = 0xFFFFFFFF

	debugException    = 1
	debugCreateThread = 3
	debugExitProcess  = 5
	debugExitThread   = 6
	debugLoadDll      = 7
	debugUnloadDll    = 8
	debugOutputString = 9
	debugRipEvent     = 10

	exceptionBreakpoint = 0x80000003
	exceptionSingleStep = 0x80000004

	dbgContinue            = 0x00010002
	dbgExceptionNotHandled = 0x00010004

	trapFlag = 0x00000100

	contextControl = 0x00000001
	contextInteger = 0x00000002
	contextFull    = contextControl | contextInteger | 0x00000017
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

// context replica do CONTEXT do Win64 (campos ate Rip importam para Rbp/Rip/EFlags).
type context struct {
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

type exceptionRecord struct {
	ExceptionCode        uint32
	ExceptionFlags       uint32
	ExceptionRecord      uintptr
	ExceptionAddress     uintptr
	NumberParameters     uint32
	_                    uint32
	ExceptionInformation [15]uintptr
}

type exceptionDebugInfo struct {
	ExceptionRecord exceptionRecord
	FirstChance     uint32
}

type debugEvent struct {
	DebugEventCode uint32
	ProcessID      uint32
	ThreadID       uint32
	_              [4]byte
	U              [200]byte
}

// processInfo descreve uma instancia encontrada do processo alvo.
type processInfo struct {
	pid     uint32
	threads uint32
}

// findAllProcessesByName retorna todas as instancias em execucao com o nome dado.
func findAllProcessesByName(name string) []processInfo {
	snapshot, _, err := procCreateToolhelp32Snapshot.Call(th32csSnapProcess, 0)
	if snapshot == 0 || snapshot == ^uintptr(0) {
		fmt.Fprintf(os.Stderr, "CreateToolhelp32Snapshot falhou: %v\n", err)
		return nil
	}
	defer procCloseHandle.Call(snapshot)

	var entry processEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	ret, _, _ := procProcess32FirstW.Call(snapshot, uintptr(unsafe.Pointer(&entry)))
	if ret == 0 {
		return nil
	}

	target := strings.ToUpper(name)
	var matches []processInfo
	for {
		if strings.ToUpper(syscall.UTF16ToString(entry.ExeFile[:])) == target {
			matches = append(matches, processInfo{pid: entry.ProcessID, threads: entry.Threads})
		}
		ret, _, _ = procProcess32NextW.Call(snapshot, uintptr(unsafe.Pointer(&entry)))
		if ret == 0 {
			break
		}
	}
	return matches
}

func readable(protect uint32) bool {
	return protect != pageNoAccess && protect&pageGuard == 0
}

// findPattern varre todas as regioes commitadas/legiveis e devolve o primeiro
// endereco onde a sequencia de bytes aparece.
func findPattern(handle uintptr, pattern []byte) (uintptr, bool) {
	var address uintptr
	for {
		var info memoryBasicInformation
		ret, _, _ := procVirtualQueryEx.Call(
			handle, address, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Sizeof(info)),
		)
		if ret == 0 {
			break
		}
		if info.State == memCommit && readable(info.Protect) && info.RegionSize > 0 && info.RegionSize < 64<<20 {
			buf := make([]byte, info.RegionSize)
			var bytesRead uintptr
			ok, _, _ := procReadProcessMemory.Call(
				handle, info.BaseAddress, uintptr(unsafe.Pointer(&buf[0])), info.RegionSize, uintptr(unsafe.Pointer(&bytesRead)),
			)
			if ok != 0 && bytesRead > 0 {
				if idx := bytes.Index(buf[:bytesRead], pattern); idx >= 0 {
					return info.BaseAddress + uintptr(idx), true
				}
			}
		}
		next := info.BaseAddress + info.RegionSize
		if next <= address {
			break
		}
		address = next
	}
	return 0, false
}

func writeByte(handle uintptr, addr uintptr, b byte) error {
	var oldProtect uint32
	ok, _, _ := procVirtualProtectEx.Call(
		handle, addr, 1, pageExecuteReadWrite, uintptr(unsafe.Pointer(&oldProtect)),
	)
	if ok == 0 {
		return fmt.Errorf("VirtualProtectEx em 0x%x falhou", addr)
	}
	var written uintptr
	ok, _, _ = procWriteProcessMemory.Call(
		handle, addr, uintptr(unsafe.Pointer(&b)), 1, uintptr(unsafe.Pointer(&written)),
	)
	procVirtualProtectEx.Call(handle, addr, 1, uintptr(oldProtect), uintptr(unsafe.Pointer(&oldProtect)))
	procFlushInstructionCache.Call(handle, addr, 1)
	if ok == 0 || written != 1 {
		return fmt.Errorf("WriteProcessMemory em 0x%x falhou", addr)
	}
	return nil
}

func readByte(handle uintptr, addr uintptr) (byte, error) {
	var b [1]byte
	var bytesRead uintptr
	ok, _, _ := procReadProcessMemory.Call(
		handle, addr, uintptr(unsafe.Pointer(&b[0])), 1, uintptr(unsafe.Pointer(&bytesRead)),
	)
	if ok == 0 || bytesRead != 1 {
		return 0, fmt.Errorf("ReadProcessMemory em 0x%x falhou", addr)
	}
	return b[0], nil
}

// readQword le 8 bytes (qword) do memoria do processo depurado.
func readQword(handle uintptr, addr uintptr) (uint64, error) {
	var val uint64
	var bytesRead uintptr
	ok, _, _ := procReadProcessMemory.Call(
		handle, addr, uintptr(unsafe.Pointer(&val)), 8, uintptr(unsafe.Pointer(&bytesRead)),
	)
	if ok == 0 || bytesRead != 8 {
		return 0, fmt.Errorf("ReadProcessMemory qword em 0x%x falhou", addr)
	}
	return val, nil
}

func getThreadContext(threadHandle uintptr) (context, error) {
	var ctx context
	ctx.ContextFlags = contextFull
	ret, _, _ := procGetThreadContext.Call(threadHandle, uintptr(unsafe.Pointer(&ctx)))
	if ret == 0 {
		return ctx, fmt.Errorf("GetThreadContext falhou")
	}
	return ctx, nil
}

func setThreadContext(threadHandle uintptr, ctx *context) error {
	ctx.ContextFlags = contextFull
	ret, _, _ := procSetThreadContext.Call(threadHandle, uintptr(unsafe.Pointer(ctx)))
	if ret == 0 {
		return fmt.Errorf("SetThreadContext falhou")
	}
	return nil
}

func main() {
	processName := "contador.exe"
	pattern := []byte{0x48, 0x8b, 0x05, 0x9c, 0x5e, 0x00, 0x00}

	if len(os.Args) > 1 {
		processName = os.Args[1]
	}

	matches := findAllProcessesByName(processName)
	if len(matches) == 0 {
		fmt.Fprintf(os.Stderr, "processo %q nao esta em execucao\n", processName)
		os.Exit(1)
	}

	reader := bufio.NewReader(os.Stdin)
	var pid uint32
	if len(matches) == 1 {
		pid = matches[0].pid
	} else {
		fmt.Printf("Foram encontrados %d processos com o nome %q:\n", len(matches), processName)
		for i, m := range matches {
			fmt.Printf("  [%d] pid=%d threads=%d\n", i+1, m.pid, m.threads)
		}
		fmt.Printf("Escolha o processo [1-%d]: ", len(matches))
		for {
			line, _ := reader.ReadString('\n')
			n, cerr := strconv.Atoi(strings.TrimSpace(line))
			if cerr == nil && n >= 1 && n <= len(matches) {
				pid = matches[n-1].pid
				break
			}
			fmt.Printf("Opcao invalida, tente novamente [1-%d]: ", len(matches))
		}
	}
	fmt.Printf("Processo %s escolhido (pid %d)\n", processName, pid)

	handle, _, oerr := procOpenProcess.Call(processAllAccess, 0, uintptr(pid))
	if handle == 0 || handle == ^uintptr(0) {
		fmt.Fprintf(os.Stderr, "OpenProcess falhou: %v\n", oerr)
		os.Exit(1)
	}
	defer procCloseHandle.Call(handle)

	bpAddr, found := findPattern(handle, pattern)
	if !found {
		fmt.Fprintln(os.Stderr, "padrao de bytes nao encontrado na memoria do processo")
		os.Exit(1)
	}
	fmt.Printf("Padrao encontrado em 0x%x (mov rax, [rip+0x5e9c])\n", bpAddr)

	originalByte, err := readByte(handle, bpAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "falha ao ler byte original: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Byte original em 0x%x: 0x%02x\n", bpAddr, originalByte)

	if err := writeByte(handle, bpAddr, 0xCC); err != nil {
		fmt.Fprintf(os.Stderr, "falha ao gravar breakpoint: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("Breakpoint (INT 3) instalado.")

	ret, _, derr := procDebugActiveProcess.Call(uintptr(pid))
	if ret == 0 {
		fmt.Fprintf(os.Stderr, "DebugActiveProcess falhou (processo ja depurado?): %v\n", derr)
		os.Exit(1)
	}
	defer func() {
		procDebugActiveProcessStop.Call(uintptr(pid))
		procWriteProcessMemory.Call(handle, bpAddr, uintptr(unsafe.Pointer(&originalByte)), 1, 0)
		fmt.Println("Depurador desanexado.")
	}()

	fmt.Println("Aguardando o contador alcancar o breakpoint (Ctrl+C para sair)...")

	pendingSingleStep := false
	firstSpuriousBp := true

	for {
		var evt debugEvent
		ret, _, _ := procWaitForDebugEvent.Call(uintptr(unsafe.Pointer(&evt)), infinite)
		if ret == 0 {
			fmt.Fprintln(os.Stderr, "WaitForDebugEvent falhou")
			os.Exit(1)
		}

		ePID := evt.ProcessID
		eTID := evt.ThreadID

		switch evt.DebugEventCode {
		case debugException:
			info := (*exceptionDebugInfo)(unsafe.Pointer(&evt.U))
			code := info.ExceptionRecord.ExceptionCode
			addr := info.ExceptionRecord.ExceptionAddress
			fmt.Printf("[dbg] exc code=0x%08x addr=0x%x bp=0x%x\n", code, addr, bpAddr)

			if code == exceptionBreakpoint && addr == bpAddr {
				threadHandle, _, _ := procOpenThread.Call(threadAllAccess, 0, uintptr(eTID))
				if threadHandle == 0 || threadHandle == ^uintptr(0) {
					fmt.Fprintln(os.Stderr, "OpenThread falhou")
					procContinueDebugEvent.Call(uintptr(ePID), uintptr(eTID), dbgContinue)
					continue
				}

				ctx, cerr := getThreadContext(threadHandle)
				if cerr != nil {
					fmt.Fprintln(os.Stderr, cerr)
					procCloseHandle.Call(threadHandle)
					procContinueDebugEvent.Call(uintptr(ePID), uintptr(eTID), dbgContinue)
					continue
				}

				fmt.Printf("\n=== BREAKPOINT ALCANCADO ===\n")
				fmt.Printf("Thread %d | RIP = 0x%x\n", eTID, ctx.Rip)
				counterAddr := ctx.Rbp - 8
				if counter, cerr := readQword(handle, uintptr(counterAddr)); cerr == nil {
					fmt.Printf("RBP = 0x%016x | contador [RBP-8] @ 0x%x = %d\n", ctx.Rbp, counterAddr, int64(counter))
				} else {
					fmt.Printf("RBP = 0x%016x (leitura do contador falhou: %v)\n", ctx.Rbp, cerr)
				}
				fmt.Print("Pressione ENTER para continuar o contador.exe... ")
				reader.ReadString('\n')

				if err := writeByte(handle, bpAddr, originalByte); err != nil {
					fmt.Fprintln(os.Stderr, err)
				}
				ctx.Rip = uint64(bpAddr)
				ctx.EFlags |= trapFlag
				if serr := setThreadContext(threadHandle, &ctx); serr != nil {
					fmt.Fprintln(os.Stderr, serr)
				}
				procCloseHandle.Call(threadHandle)
				pendingSingleStep = true
				procContinueDebugEvent.Call(uintptr(ePID), uintptr(eTID), dbgContinue)
				continue
			}

			if code == exceptionSingleStep && pendingSingleStep {
				if err := writeByte(handle, bpAddr, 0xCC); err != nil {
					fmt.Fprintln(os.Stderr, err)
				}
				pendingSingleStep = false
				procContinueDebugEvent.Call(uintptr(ePID), uintptr(eTID), dbgContinue)
				continue
			}

			// Breakpoint em ntdll.dll e normal no Windows. Da DBG_CONTINUE apenas
			// na primeira vez (para testar); nas seguintes usa DBG_EXCEPTION_NOT_HANDLED.
			if firstSpuriousBp {
				firstSpuriousBp = false
				procContinueDebugEvent.Call(uintptr(ePID), uintptr(eTID), dbgContinue)
			} else {
				procContinueDebugEvent.Call(uintptr(ePID), uintptr(eTID), dbgExceptionNotHandled)
			}

		case debugExitProcess:
			fmt.Println("contador.exe encerrado.")
			return

		case debugCreateThread, debugExitThread, debugLoadDll, debugUnloadDll, debugOutputString, debugRipEvent:
			procContinueDebugEvent.Call(uintptr(ePID), uintptr(eTID), dbgContinue)

		default:
			procContinueDebugEvent.Call(uintptr(ePID), uintptr(eTID), dbgContinue)
		}
	}
}
