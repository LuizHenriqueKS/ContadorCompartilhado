@echo off
pushd "%~dp0"
tasklist /FI "IMAGENAME eq contador.exe" 2>NUL | find /I "contador.exe" >NUL
if errorlevel 1 (
    echo Iniciando contador.exe...
    start "" "builds\contador.exe"
    timeout /t 1 /nobreak >NUL
)
echo Executando monitor...
go run ".\monitor\main.go" %*
if errorlevel 1 (
    echo Erro ao executar monitor
    popd
    pause
    exit /b 1
)
popd
