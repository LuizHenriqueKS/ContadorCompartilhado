
#include <errno.h>
#include <stdio.h>
#include <wchar.h>
#include <windows.h>

__declspec(dllexport) void printMyMsg(void) {
    static const wchar_t filename[] = L"contador_msg.txt";
    wchar_t path[MAX_PATH + 1];
    DWORD length = GetTempPathW(MAX_PATH + 1, path);
    FILE *file;
    char buffer[4096];
    size_t bytes_read;

    if (length == 0 || length >= MAX_PATH + 1 ||
        length + sizeof(filename) / sizeof(filename[0]) > MAX_PATH + 1) {
        fprintf(stderr, "Nao foi possivel obter o caminho temporario.\n");
        return;
    }

    wcscpy(path + length, filename);
    file = _wfopen(path, L"r");
    if (file == NULL) {
        if (errno != ENOENT) {
            perror("Nao foi possivel abrir contador_msg.txt");
        }
        return;
    }

    while ((bytes_read = fread(buffer, 1, sizeof(buffer), file)) > 0) {
        if (fwrite(buffer, 1, bytes_read, stdout) != bytes_read) {
            perror("Nao foi possivel imprimir contador_msg.txt");
            break;
        }
    }
    if (ferror(file)) {
        perror("Nao foi possivel ler contador_msg.txt");
    }
    fclose(file);
}