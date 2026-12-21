#include <stdio.h>
#include <windows.h>

int main(void) {
    unsigned long long contador = 1000;
    printf("Contador iniciado em %llu\n", contador);
    while (1) {
        Sleep(5000);
        printf("Contador: %llu\n", ++contador);
        fflush(stdout);
    }
}
