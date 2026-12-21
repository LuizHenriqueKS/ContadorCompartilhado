@echo off 
if not exist "builds\contador.exe" (
    echo Contador nao encontrado
    echo Compilando contador...
    call compilar_contador.bat
)
start builds\contador.exe