
#include <stdio.h>

__declspec(dllexport) void printMyMsg(char * msg) {
    printf("%s\n", msg);
}