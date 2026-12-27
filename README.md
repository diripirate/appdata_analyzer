# AppData Inspector (Solo lectura)

Aplicación de escritorio portable para Windows que analiza las carpetas `AppData\Local`, `AppData\LocalLow` y `AppData\Roaming` del usuario actual, identificando posibles residuos de programas desinstalados, carpetas pertenecientes a programas instalados y directorios críticos de Windows.

> **Seguridad garantizada**: Esta herramienta funciona **100% en modo solo lectura**. Nunca elimina, mueve ni modifica archivos de tu equipo automáticamente.

## Ejecutable portable (sin instalar Python)

Puedes descargar directamente el archivo único portable desde este repositorio:

- **[dist/AppDataInspector.exe](dist/AppDataInspector.exe)** (~13 MB)

### Cómo usarlo en cualquier PC con Windows (10 / 11, 64 bits)
1. Descarga `AppDataInspector.exe` y cópialo a cualquier carpeta o memoria USB.
2. Haz doble clic para abrirlo (no requiere instalación ni Python).
3. Pulsa **Iniciar escaneo** para analizar tus carpetas `AppData`.
4. Tu lista blanca personalizada se guarda de forma portable en `AppDataInspector_whitelist.json` junto al ejecutable (o en `%LOCALAPPDATA%\AppDataInspector\whitelist.json` si se ejecuta desde una ubicación de solo lectura).

> Nota: Al ser un ejecutable nuevo sin firma comercial, Windows SmartScreen puede mostrar un aviso la primera vez; pulsa **Más información → Ejecutar de todas formas** si confías en el archivo o compílalo tú mismo desde el código fuente.

## Características principales

- **Detección avanzada multi-fuente**:
  - Registro de Windows (`Uninstall` HKLM/WOW6432Node/HKCU y `App Paths`).
  - Directorios de instalación (`Program Files`, `Program Files (x86)` y `AppData\Local\Programs`), verificando contenido real para evitar falsos positivos con carpetas vacías.
  - Aplicaciones de Microsoft Store / UWP (`Get-AppxPackage`).
  - Procesos activos en ejecución (`psutil` con alternativa integrada `tasklist`).
  - Accesos directos del Menú Inicio y ejecutables disponibles en `PATH`.
  - Diccionario de alias conocidos (ej. `Code` ↔ Visual Studio Code, `Mozilla` ↔ Firefox/Thunderbird, `VideoLAN` ↔ VLC, `pip` ↔ Python, `node-gyp` ↔ Node.js, etc.).
- **Cálculo real de tamaño y última actividad**:
  - Recorrido rápido multi-hilo con `os.scandir`, omitiendo enlaces simbólicos y *junctions* NTFS de Windows para evitar bucles o conteos duplicados.
  - Detección de actividad reciente configurable (por defecto 30 días) para marcar apps portables como **Revisar manualmente** en lugar de residuos.
- **Lista blanca editable + Reglas de sistema**:
  - Protección integrada de carpetas esenciales de Windows (`Microsoft`, `Windows`, `Packages`, `Crypto`, `Protect`, `Credentials`, `Programs`, controladores, etc.).
  - Lista blanca editable por el usuario con reclasificación instantánea.
- **Exportación de informes**:
  - Informe **HTML interactivo** con búsqueda y filtros.
  - Exportación a **CSV** (compatible con Excel) y **JSON**.

## Ejecutar desde código fuente

Requiere Python 3.10+ en Windows (`psutil` opcional y recomendado):

```powershell
pip install -r requirements.txt
python main.py
```

## Compilar el ejecutable portable (`.exe`)

```powershell
pip install pyinstaller psutil
.\build_exe.ps1
```

Esto generará el ejecutable único `dist\AppDataInspector.exe`.
