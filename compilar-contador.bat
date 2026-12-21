@echo off
echo Compilando...
gcc -o builds/contador.exe contador/main.c
if %errorlevel% equ 0 (
    echo Compilacao de contador.exe concluida
) else (
    echo Erro na compilacao de contador.exe
    pause
)