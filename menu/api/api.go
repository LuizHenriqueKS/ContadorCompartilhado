package api

import (
	"fmt"
	"menu/core"
	"os"
	"path/filepath"
	"time"
)

func ListCounterProcesses() []core.Process {
	return core.FindProcessesByName("contador.exe")
}

func GetCounterValueAddress(counterProcess core.Process) (counterValueAddress core.Address) {
	sleepAddress := core.FindProcessAddressByBytes(counterProcess, []byte{0x48, 0x8b, 0x05, 0x9c, 0x5e, 0x00, 0x00})
	counterValueAddress = core.Address{}
	core.AddBreakpoint(counterProcess, sleepAddress, func(ctx core.BreakpointContext) {
		counterValueAddress = core.Address{Value: ctx.RBP.Value - 0x8}
		core.ContinueBreakpoint(ctx)
		core.RemoveBreakpoint(counterProcess, sleepAddress)
	})
	for counterValueAddress == (core.Address{}) {
		time.Sleep(1 * time.Second)
	}
	return counterValueAddress
}

func ReadCounterValue(counterProcess core.Process, counterValueAddress core.Address) int {
	return core.ReadProcessAddressValueAsInt(counterProcess, counterValueAddress)
}

func WriteCounterValue(counterProcess core.Process, counterValueAddress core.Address, newValue int) {
	core.WriteProcessAddressValueAsInt(counterProcess, counterValueAddress, newValue)
}

func InvertCounterOperation(counterProcess core.Process) {
	addBytes := []byte{0x48, 0x83, 0x45, 0xf8, 0x01}
	subBytes := []byte{0x48, 0x83, 0x6d, 0xf8, 0x01}

	addBytesAddress := core.FindProcessAddressByBytes(counterProcess, addBytes)
	if addBytesAddress != (core.Address{}) {
		core.ReplaceProcessMemory(counterProcess, addBytesAddress, subBytes)
		return
	}

	subBytesAddress := core.FindProcessAddressByBytes(counterProcess, subBytes)
	if subBytesAddress != (core.Address{}) {
		core.ReplaceProcessMemory(counterProcess, subBytesAddress, addBytes)
	}
}

func InjectMyMsgDLL(counterProcess core.Process) error {
	dllName := "mymsg.dll"

	dllAlreadyInjected := core.GetProcessDLL(counterProcess, dllName)
	if dllAlreadyInjected != (core.Address{}) {
		return nil
	}

	dllPathAbs, err := getMyMsgDllPathAbs()
	if err != nil {
		return err
	}
	return core.InjectDLL(counterProcess, dllPathAbs)
}

func PrintMyMsg(counterProcess core.Process, msg string) {
	saveTmpTextFile("contador_msg.txt", msg)
	dllName := "mymsg.dll"
	dll := core.GetProcessDLL(counterProcess, dllName)
	printMyMsgAddress := core.GetDLLFunctionAddress(counterProcess, dll, "printMyMsg")
	core.CreateRemoteThread(counterProcess, printMyMsgAddress)
}

func getMyMsgDllPathAbs() (string, error) {
	dllRelativePath := "builds\\mymsg.dll"
	dllPathAbs, _ := filepath.Abs(dllRelativePath)
	if !fileExists(dllPathAbs) {
		dllRelativePath := "..\\builds\\mymsg.dll"
		dllPathAbs, _ = filepath.Abs(dllRelativePath)
		if !fileExists(dllPathAbs) {
			return "", fmt.Errorf("DLL not found: %s", dllPathAbs)
		}
	}
	return dllPathAbs, nil
}

func saveTmpTextFile(filename, content string) error {
	absPath := os.TempDir() + "\\" + filename
	return os.WriteFile(absPath, []byte(content), 0644)
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
