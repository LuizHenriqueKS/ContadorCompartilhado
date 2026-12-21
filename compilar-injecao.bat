@echo off
echo Compilando injecao.dll
gcc -shared injecao/injecao.c -o builds/injecao.dll -g -O0 -masm=intel
if %errorlevel% neq 0 (
    echo Erro na compilacao.
    pause
    exit /b %errorlevel%
)
echo Compilacao concluida.