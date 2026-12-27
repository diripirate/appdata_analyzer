from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple


# Carpetas críticas del sistema operativo Windows y componentes esenciales
# Clave en minúsculas -> descripción clara en español
SYSTEM_PROTECTED_FOLDERS: Dict[str, str] = {
    "microsoft": "Componentes esenciales de Windows, Office, Edge y servicios de Microsoft.",
    "windows": "Archivos internos del sistema operativo Windows (temas, cachés y ajustes de usuario).",
    "packages": "Contenedor de aplicaciones UWP y Microsoft Store (no eliminar manualmente).",
    "programs": "Carpeta de instalación de aplicaciones por usuario (como VS Code, Python, etc.).",
    "comms": "Base de datos de comunicaciones internas de Windows (Correo, Contactos, Calendario).",
    "connecteddevicesplatform": "Servicio de dispositivos conectados e historial de actividad de Windows.",
    "d3dscache": "Caché de sombreadores Direct3D usada por Windows y aplicaciones gráficas.",
    "diagnostics": "Datos de diagnóstico del sistema Windows.",
    "elevateddiagnostics": "Registros de diagnóstico elevado de Windows.",
    "history": "Historial interno administrado por Windows.",
    "inetcache": "Caché de red de Windows (WinINet).",
    "inetcookies": "Cookies del subsistema WinINet de Windows.",
    "publishers": "Metadatos de editores para aplicaciones de Microsoft Store.",
    "temp": "Carpeta temporal del usuario gestionada por Windows y programas activos.",
    "temporary internet files": "Punto de unión interno de caché de Windows.",
    "tiledatalayer": "Metadatos de accesos y mosaicos de Windows.",
    "virtualstore": "Almacén de virtualización UAC de Windows para compatibilidad con apps antiguas.",
    "winstore": "Datos internos de Microsoft Store.",
    "windowsoobeapphost": "Asistente de configuración inicial (OOBE) integrado en Windows.",
    "windowsapps": "Ejecutables y alias de aplicaciones de Windows / Microsoft Store.",
    "winget": "Configuración y caché del Administrador de paquetes de Windows (winget).",
    "application data": "Punto de unión de compatibilidad del sistema Windows.",
    "identities": "Identidades del sistema Windows.",
    "systemcertificates": "Almacén de certificados del usuario en Windows (crítico para seguridad).",
    "crypto": "Claves criptográficas de Windows DPAPI (NO BORRAR: provoca pérdida de credenciales).",
    "protect": "Claves maestras de protección de datos de Windows (NO BORRAR).",
    "credentials": "Credenciales guardadas por el Administrador de credenciales de Windows.",
    "vault": "Almacén seguro (Web Credentials / Vault) de Windows.",
    "network shortcuts": "Accesos directos de red del usuario en Windows.",
    "printer shortcuts": "Accesos directos de impresoras del usuario en Windows.",
    "recent": "Lista de elementos recientes del Explorador de Windows.",
    "sendto": "Accesos directos del menú contextual 'Enviar a' de Windows.",
    "templates": "Plantillas de documentos del sistema.",
    "start menu": "Entradas del Menú Inicio del usuario.",
    "crashdumps": "Volcados de fallos de aplicaciones gestionados por Windows Error Reporting.",
    "placeholdertilelogofolder": "Recursos visuales del Menú Inicio de Windows.",
    "peerdistrepub": "Servicio BranchCache / Peer Distribution de Windows.",
    "speech": "Datos del motor de reconocimiento y síntesis de voz de Windows.",
    "toastnotificationmanagercompat": "Sistema de notificaciones emergentes de Windows.",
    "fontcache": "Caché de fuentes de Windows.",
    "assembly": "Caché de ensamblados .NET de Windows.",
    "isolatedstorage": "Almacenamiento aislado administrado por .NET Framework.",
    "appdata": "Punto de unión interno del sistema.",
    "local": "Estructura base del perfil de usuario.",
    "locallow": "Estructura base del perfil de usuario.",
    "roaming": "Estructura base del perfil de usuario.",
    "dbg": "Símbolos y datos de depuración de Windows.",
    "cef": "Chromium Embedded Framework compartido por aplicaciones.",
    "squirreltemp": "Temporales del actualizador Squirrel (usado por apps modernas).",
    "cache": "Caché genérica del usuario (revisar contenido antes de tocar).",
    "intel": "Controladores y utilidades de gráficos/chipset Intel.",
    "amd": "Controladores, perfiles y caché de sombreadores AMD.",
    "nvidia": "Controladores, perfiles y caché de sombreadores NVIDIA.",
    "nvidia corporation": "Componentes de controladores y software NVIDIA.",
    "realtek": "Utilidades y configuración de audio/red Realtek.",
    "adobe": "Directorio compartido de productos Adobe (Acrobat, Creative Cloud, Reader).",
    "mozilla": "Perfiles y configuración de navegadores/clientes Mozilla (Firefox, Thunderbird).",
    "google": "Perfiles y datos de productos Google (Chrome, Drive, herramientas).",
    "sun": "Configuración heredada de Java Runtime.",
    "java": "Configuración y caché de Java Runtime.",
    "oracle": "Componentes y configuración de Java / Oracle.",
}

# Carpetas que NO son estrictamente del núcleo de Windows pero suelen ser compartidas
# por múltiples apps o controladores. Las clasificamos aparte para que los drivers/proveedores
# solo se marquen como "Sistema" si son realmente del SO, mientras que los proveedores de
# hardware se marquen como sistema/hardware protegido.
CORE_OS_ONLY_PROTECTED: Dict[str, str] = {
    k: v
    for k, v in SYSTEM_PROTECTED_FOLDERS.items()
    if k not in {"adobe", "mozilla", "google", "sun", "java", "oracle", "cef", "squirreltemp", "cache"}
}

SHARED_VENDOR_OR_CACHE_HINTS: Dict[str, str] = {
    "adobe": "Carpeta compartida de productos Adobe.",
    "mozilla": "Carpeta compartida de perfiles Mozilla (Firefox/Thunderbird).",
    "google": "Carpeta compartida de productos Google.",
    "sun": "Datos compartidos de Java Runtime.",
    "java": "Datos compartidos de Java Runtime.",
    "oracle": "Datos compartidos de Oracle / Java.",
    "cef": "Caché compartida de Chromium Embedded Framework.",
    "squirreltemp": "Carpeta temporal de instaladores Squirrel.",
    "cache": "Carpeta genérica de caché de aplicaciones.",
}


@dataclass
class WhitelistEntry:
    kind: str  # "name" or "path"
    value: str
    scope: str = "ALL"  # ALL, Local, LocalLow, Roaming
    note: str = ""

    def matches(self, folder_name: str, folder_path: str, folder_scope: str) -> bool:
        if self.scope != "ALL" and self.scope.lower() != folder_scope.lower():
            return False
        if self.kind == "path":
            return os.path.normcase(os.path.abspath(self.value)) == os.path.normcase(
                os.path.abspath(folder_path)
            )
        return self.value.strip().lower() == folder_name.strip().lower()

    def to_dict(self) -> Dict[str, str]:
        return {
            "kind": self.kind,
            "value": self.value,
            "scope": self.scope,
            "note": self.note,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, str]) -> "WhitelistEntry":
        return cls(
            kind=data.get("kind", "name"),
            value=data.get("value", ""),
            scope=data.get("scope", "ALL"),
            note=data.get("note", ""),
        )


def get_default_whitelist_path() -> Path:
    """Devuelve una ruta portable junto al ejecutable (o proyecto), con respaldo en LocalAppData."""
    if getattr(sys, "frozen", False):
        base_dir = Path(sys.executable).resolve().parent
        candidate = base_dir / "AppDataInspector_whitelist.json"
    else:
        base_dir = Path(__file__).resolve().parent.parent
        candidate = base_dir / "config" / "whitelist.json"

    try:
        candidate.parent.mkdir(parents=True, exist_ok=True)
        if candidate.exists():
            if os.access(candidate, os.W_OK):
                return candidate
        else:
            probe = candidate.parent / ".appdata_inspector_write_test"
            probe.write_text("ok", encoding="utf-8")
            probe.unlink(missing_ok=True)
            return candidate
    except OSError:
        pass

    fallback_dir = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "AppDataInspector"
    fallback_dir.mkdir(parents=True, exist_ok=True)
    return fallback_dir / "whitelist.json"


class WhitelistManager:
    """Gestiona la lista blanca editable del usuario y las reglas protegidas del sistema."""

    def __init__(self, config_path: Optional[Path] = None) -> None:
        if config_path is None:
            self.config_path = get_default_whitelist_path()
        else:
            self.config_path = Path(config_path)
            self.config_path.parent.mkdir(parents=True, exist_ok=True)

        self.entries: List[WhitelistEntry] = []
        self.load()

    def load(self) -> None:
        if not self.config_path.exists():
            self.entries = []
            self.save()
            return
        try:
            raw = json.loads(self.config_path.read_text(encoding="utf-8"))
            items = raw.get("user_whitelist", []) if isinstance(raw, dict) else []
            self.entries = [
                WhitelistEntry.from_dict(item)
                for item in items
                if isinstance(item, dict) and item.get("value")
            ]
        except (OSError, json.JSONDecodeError):
            self.entries = []

    def save(self) -> None:
        payload = {
            "version": 1,
            "description": "Lista blanca personalizada de carpetas protegidas en AppData.",
            "user_whitelist": [e.to_dict() for e in self.entries],
        }
        self.config_path.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    def add_entry(self, entry: WhitelistEntry) -> bool:
        val_norm = entry.value.strip()
        if not val_norm:
            return False
        for existing in self.entries:
            if (
                existing.kind == entry.kind
                and existing.scope.lower() == entry.scope.lower()
                and existing.value.strip().lower() == val_norm.lower()
            ):
                existing.note = entry.note
                self.save()
                return False
        self.entries.append(
            WhitelistEntry(
                kind=entry.kind,
                value=val_norm,
                scope=entry.scope,
                note=entry.note.strip(),
            )
        )
        self.save()
        return True

    def remove_at(self, index: int) -> bool:
        if 0 <= index < len(self.entries):
            self.entries.pop(index)
            self.save()
            return True
        return False

    def remove_matching(self, folder_name: str, folder_path: str, folder_scope: str) -> int:
        before = len(self.entries)
        self.entries = [
            e
            for e in self.entries
            if not e.matches(folder_name, folder_path, folder_scope)
        ]
        removed = before - len(self.entries)
        if removed:
            self.save()
        return removed

    def match_user_whitelist(
        self, folder_name: str, folder_path: str, folder_scope: str
    ) -> Optional[WhitelistEntry]:
        for entry in self.entries:
            if entry.matches(folder_name, folder_path, folder_scope):
                return entry
        return None

    @staticmethod
    def match_system_protected(folder_name: str) -> Optional[str]:
        return CORE_OS_ONLY_PROTECTED.get(folder_name.strip().lower())

    @staticmethod
    def match_shared_hint(folder_name: str) -> Optional[str]:
        return SHARED_VENDOR_OR_CACHE_HINTS.get(folder_name.strip().lower())

    @staticmethod
    def get_system_rules() -> List[Tuple[str, str]]:
        return sorted(CORE_OS_ONLY_PROTECTED.items(), key=lambda kv: kv[0])
