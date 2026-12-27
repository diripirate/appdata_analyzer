# Compila AppData Inspector en un único ejecutable portable (.exe) para Windows
# Requiere: python -m pip install pyinstaller psutil

$ErrorActionPreference = "Stop"

$iconArgs = @()
if (Test-Path "assets\app.ico") {
    $iconArgs = @("--icon", "assets\app.ico", "--add-data", "assets\app.ico;assets")
}

python -m PyInstaller `
    --noconfirm `
    --clean `
    --onefile `
    --windowed `
    --name "AppDataInspector" `
    --hidden-import psutil `
    @iconArgs `
    main.py

Write-Host ""
Write-Host "Compilación finalizada. Ejecutable portable generado en: dist\AppDataInspector.exe"
