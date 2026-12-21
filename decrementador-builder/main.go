package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
)

func patchExecutable(inputPath, outputPath string) (int, error) {
	input, err := os.ReadFile(inputPath)
	if err != nil {
		return 0, fmt.Errorf("lendo %s: %w", inputPath, err)
	}

	search := []byte{0x48, 0x83, 0x45, 0xF8, 0x01}
	replacement := []byte{0x48, 0x83, 0x6D, 0xF8, 0x01}
	count := bytes.Count(input, search)
	patched := bytes.ReplaceAll(input, search, replacement)

	if err := os.WriteFile(outputPath, patched, 0o755); err != nil {
		return 0, fmt.Errorf("salvando %s: %w", outputPath, err)
	}

	return count, nil
}

func main() {
	inputPath := filepath.Join("builds", "contador.exe")
	outputPath := filepath.Join("builds", "decrentador.exe")

	count, err := patchExecutable(inputPath, outputPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	fmt.Printf("Substituicoes realizadas: %d\n", count)
}
