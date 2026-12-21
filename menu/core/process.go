package core

import "strings"

type Process struct {
	PID  int
	Name string
}

func FindProcessesByName(name string) []Process {
	snapshot := snapshotProcesses()
	if snapshot == 0 {
		return nil
	}
	defer closeSnapshot(snapshot)

	var entry processEntry32
	if !firstProcess(snapshot, &entry) {
		return nil
	}

	target := strings.ToLower(name)
	var found []Process
	for {
		exeName := utf16ToString(entry.ExeFile[:])
		if strings.ToLower(exeName) == target {
			found = append(found, Process{PID: int(entry.ProcessID), Name: exeName})
		}
		if !nextProcess(snapshot, &entry) {
			break
		}
	}
	return found
}
