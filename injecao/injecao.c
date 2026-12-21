#include <stdio.h>
#include <windows.h>
#include "injecao.h"

int main() {
    my_sleep();
    return 0;
}

void my_sleep() {
    unsigned long long contador_atual;
    __asm__ volatile (
        "mov %0, qword ptr [RBP + -0x8]" 
        : "=r" (contador_atual)
    );
    printf("Codigo injectado com sucesso. Contador atual: %llu\n", contador_atual);
    Sleep(5000);
}

void was_injected() {
    printf("O codigo foi injetado com sucesso.\n");
}