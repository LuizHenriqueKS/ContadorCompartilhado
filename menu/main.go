package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"menu/api"
	"menu/core"
)

func main() {
	reader := bufio.NewReader(os.Stdin)

	counterProcess := findMyCounterProcess()
	counterValueAddress := getCounterValueAddressOrPrintError(counterProcess)
	injectMyMsgDLLOrPrintError(counterProcess)

	for {
		showMenu()
		fmt.Print("Escolha uma opcao: ")
		line, _ := reader.ReadString('\n')
		choice := strings.ToUpper(strings.TrimSpace(line))

		switch choice {
		case "1":
			lervValorAtual(counterProcess, counterValueAddress)
		case "2":
			sobrescreverValor(counterProcess, counterValueAddress)
		case "3":
			inverterOperacao(counterProcess)
		case "4":
			imprimirMensagem(counterProcess)
		case "S":
			fmt.Println("Ate logo!")
			return
		default:
			fmt.Printf("Opcao %q invalida.\n", choice)
		}
	}
}

func showMenu() {
	fmt.Println()
	fmt.Println("=== Menu ===")
	fmt.Println("1 - Ler valor atual do contador")
	fmt.Println("2 - Sobrescrever valor atual do contador")
	fmt.Println("3 - Inverter operacao do contador")
	fmt.Println("4 - Printar mensagem")
	fmt.Println("S - Sair")
}

func clearScreen() {
	cmd := exec.Command("cmd", "/c", "cls")
	cmd.Stdout = os.Stdout
	cmd.Run()
}

func injectMyMsgDLLOrPrintError(counterProcess core.Process) {
	fmt.Println("Injetando mymsg.dll...")
	err := api.InjectMyMsgDLL(counterProcess)
	if err != nil {
		fmt.Println("Erro ao injetar mymsg.dll:", err)
		os.Exit(1)
	}
}

func findMyCounterProcess() core.Process {
	fmt.Println("Procurando processo do contador...")
	processes := api.ListCounterProcesses()
	processesLen := len(processes)
	if processesLen == 0 {
		fmt.Println("Nenhum processo do contador encontrado.")
		os.Exit(1)
	} else if processesLen > 1 {
		fmt.Println("Mais de um processo do contador encontrado.")
		options := make([]string, processesLen)
		for i := range options {
			options[i] = fmt.Sprintf("%v", processes[i])
		}
		result := chooseOne("Escolha um dos processos abaixo: ", options)
		return processes[result-1]
	}
	return processes[0]
}

func getCounterValueAddressOrPrintError(counterProcess core.Process) core.Address {
	fmt.Println("Obtendo endereco do valor do contador...")
	address := api.GetCounterValueAddress(counterProcess)
	if address == (core.Address{}) {
		fmt.Println("Erro ao obter o endereco do valor do contador.")
		os.Exit(1)
	}
	return address
}

func chooseOne(prompt string, options []string) int {
	fmt.Println(prompt)
	for i, option := range options {
		fmt.Printf("%d - %s\n", i+1, option)
	}
	fmt.Print("> ")
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	choice := strings.ToUpper(strings.TrimSpace(line))
	choiceIndex, err := strconv.Atoi(choice)
	if err != nil || choiceIndex < 1 || choiceIndex > len(options) {
		fmt.Println("Opcao invalida.")
		return chooseOne(prompt, options)
	}
	return choiceIndex
}

// lervValorAtual eh o handler da opcao 1.
func lervValorAtual(counterProcess core.Process, counterValueAddress core.Address) {
	currentCounterValue := api.ReadCounterValue(counterProcess, counterValueAddress)
	fmt.Printf("-> Valor atual do contador: %v\n", currentCounterValue)
}

// sobrescreverValor eh o handler da opcao 2.
func sobrescreverValor(counterProcess core.Process, counterValueAddress core.Address) {
	fmt.Print("Digite o novo valor do contador: ")
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	newValue, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil {
		fmt.Println("Valor invalido.")
		return
	}
	api.WriteCounterValue(counterProcess, counterValueAddress, newValue)
	fmt.Printf("-> Novo valor do contador: %v\n", api.ReadCounterValue(counterProcess, counterValueAddress))
}

// inverterOperacao eh o handler da opcao 3.
func inverterOperacao(counterProcess core.Process) {
	fmt.Println("Invertendo operacao do contador...")
	api.InvertCounterOperation(counterProcess)
	fmt.Println("Operacao do contador invertida.")
}

// imprimirMensagem eh o handler da opcao 4.
func imprimirMensagem(counterProcess core.Process) {
	fmt.Print("Digite a mensagem: ")
	userMsg, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	api.PrintMyMsg(counterProcess, strings.TrimSpace(userMsg))
}
