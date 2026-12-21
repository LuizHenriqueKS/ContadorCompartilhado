@echo off
pushd "%~dp0"

echo Compilando injecao.dll...
gcc -shared injecao/injecao.c -o builds/injecao.dll -g -O0 -masm=intel
if %errorlevel% neq 0 (
    echo Erro na compilacao da DLL.
    popd
    pause
    exit /b %errorlevel%
)

tasklist /FI "IMAGENAME eq contador.exe" 2>NUL | find /I "contador.exe" >NUL
if errorlevel 1 (
    echo Iniciando contador.exe...
    start "" "builds\contador.exe"
    timeout /t 1 /nobreak >NUL
)

echo Executando injecao-runtime...
go run ".\injecao-runtime\main.go" %*
if errorlevel 1 (
    echo Erro ao executar injecao-runtime
    popd
    pause
    exit /b 1
)

echo Execucao concluida
pause
popd
