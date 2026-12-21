@echo off
pushd "%~dp0"
tasklist /FI "IMAGENAME eq contador.exe" 2>NUL | find /I "contador.exe" >NUL
if errorlevel 1 (
    echo Iniciando contador.exe...
    start "" "builds\contador.exe"
    timeout /t 1 /nobreak >NUL
)
pause
echo Executando decrementador-runtime...
go run ".\decrementador-runtime\main.go" %*
if errorlevel 1 (
    echo Erro ao executar decrementador-runtime
    popd
    pause
    exit /b 1
)
echo Execucao concluida
pause
popd
