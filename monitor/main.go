package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"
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
	procVirtualQueryEx           = kernel32.NewProc("VirtualQueryEx")
)

const (
	th32csSnapProcess = 0x00000002
	memCommit         = 0x00001000
	memPrivate        = 0x00020000
	pageNoAccess      = 0x00000001
	pageGuard         = 0x00000100
	monitorAccess   = 0x00000410 // VM_READ | QUERY_INFORMATION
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

type region struct {
	base uintptr
	size uintptr
	data []byte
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

func readable(protect uint32) bool {
	return protect != pageNoAccess && protect&pageGuard == 0
}

// enumerateRegions retorna regioes commitadas, legiveis e private (stack/heap).
func enumerateRegions(handle uintptr) []region {
	var regions []region
	var address uintptr
	for {
		var info memoryBasicInformation
		ret, _, _ := procVirtualQueryEx.Call(
			handle, address, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Sizeof(info)),
		)
		if ret == 0 {
			break
		}
		if info.State == memCommit && info.Type == memPrivate && readable(info.Protect) && info.RegionSize > 0 {
			regions = append(regions, region{base: info.BaseAddress, size: info.RegionSize})
		}
		next := info.BaseAddress + info.RegionSize
		if next <= address {
			break
		}
		address = next
	}
	return regions
}

func readRegions(handle uintptr, regions []region) {
	for i := range regions {
		buf := make([]byte, regions[i].size)
		var bytesRead uintptr
		ret, _, _ := procReadProcessMemory.Call(
			handle, regions[i].base, uintptr(unsafe.Pointer(&buf[0])), regions[i].size, uintptr(unsafe.Pointer(&bytesRead)),
		)
		if ret == 0 {
			regions[i].data = nil
			continue
		}
		regions[i].data = buf[:bytesRead]
	}
}

// findCounter compara dois snapshots e devolve o endereco do qword que
// mudou de v para v+1 (o contador incrementa a cada 5s).
func findCounter(before, after []region) (uintptr, uint64, bool) {
	for i := range before {
		if i >= len(after) || before[i].data == nil || after[i].data == nil {
			continue
		}
		d1, d2 := before[i].data, after[i].data
		n := len(d1)
		if len(d2) < n {
			n = len(d2)
		}
		for off := 0; off+8 <= n; off += 8 {
			v1 := binary.LittleEndian.Uint64(d1[off : off+8])
			v2 := binary.LittleEndian.Uint64(d2[off : off+8])
			if v1 >= 1000 && v2 == v1+1 {
				return before[i].base + uintptr(off), v2, true
			}
		}
	}
	return 0, 0, false
}

func readQword(handle uintptr, addr uintptr) (uint64, bool) {
	var buf [8]byte
	var bytesRead uintptr
	ret, _, _ := procReadProcessMemory.Call(
		handle, addr, uintptr(unsafe.Pointer(&buf[0])), 8, uintptr(unsafe.Pointer(&bytesRead)),
	)
	if ret == 0 || bytesRead != 8 {
		return 0, false
	}
	return binary.LittleEndian.Uint64(buf[:]), true
}

func main() {
	processName := "contador.exe"

	pid, err := findProcessByName(processName)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("Monitorando %s (pid %d)\n", processName, pid)

	handle, _, oerr := procOpenProcess.Call(monitorAccess, 0, uintptr(pid))
	if handle == 0 || handle == ^uintptr(0) {
		fmt.Fprintf(os.Stderr, "OpenProcess falhou: %v\n", oerr)
		os.Exit(1)
	}
	defer procCloseHandle.Call(handle)

	regions := enumerateRegions(handle)
	if len(regions) == 0 {
		fmt.Fprintln(os.Stderr, "nenhuma regiao de memoria private encontrada")
		os.Exit(1)
	}
	fmt.Printf("Regioes analisadas: %d\n", len(regions))

	// snapshot antes
	readRegions(handle, regions)
	before := make([]region, len(regions))
	for i := range regions {
		before[i] = region{base: regions[i].base, size: regions[i].size, data: append([]byte(nil), regions[i].data...)}
	}

	fmt.Println("Aguardando o contador mudar (ate ~6s)...")
	time.Sleep(6 * time.Second)

	// snapshot depois (rele as mesmas regioes)
	readRegions(handle, regions)
	addr, value, found := findCounter(before, regions)
	if !found {
		fmt.Fprintln(os.Stderr, "nao foi possivel localizar o endereco do contador")
		os.Exit(1)
	}
	fmt.Printf("Endereco do contador: 0x%x (valor atual %d)\n", addr, value)
	fmt.Println("Valores (Ctrl+C para sair):")

	last := value
	for {
		cur, ok := readQword(handle, addr)
		if !ok {
			fmt.Fprintln(os.Stderr, "falha ao ler o contador (processo encerrado?)")
			os.Exit(1)
		}
		if cur != last {
			fmt.Printf("[%s] contador = %d\n", time.Now().Format("15:04:05"), cur)
			last = cur
		}
		time.Sleep(300 * time.Millisecond)
	}
}

