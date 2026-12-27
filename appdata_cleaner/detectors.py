from __future__ import annotations

import json
import os
import re
import subprocess
import winreg
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from .models import DiscoveryStats, EvidenceItem

try:
    import psutil  # type: ignore
except ImportError:  # pragma: no cover
    psutil = None


GENERIC_TOKENS: Set[str] = {
    "app",
    "apps",
    "application",
    "applications",
    "bin",
    "cache",
    "client",
    "cloud",
    "co",
    "com",
    "common",
    "company",
    "corp",
    "corporation",
    "data",
    "desk",
    "desktop",
    "dev",
    "dll",
    "edition",
    "exe",
    "files",
    "foundation",
    "free",
    "game",
    "games",
    "gmbh",
    "group",
    "helper",
    "home",
    "host",
    "inc",
    "installer",
    "international",
    "labs",
    "launcher",
    "limited",
    "llc",
    "local",
    "log",
    "logs",
    "ltd",
    "manager",
    "master",
    "microsoft",
    "msi",
    "net",
    "org",
    "pc",
    "play",
    "pro",
    "prod",
    "program",
    "programs",
    "project",
    "runtime",
    "server",
    "service",
    "services",
    "setup",
    "software",
    "store",
    "studio",
    "studios",
    "suite",
    "sync",
    "system",
    "systems",
    "team",
    "tech",
    "technologies",
    "technology",
    "temp",
    "tmp",
    "tool",
    "tools",
    "update",
    "updater",
    "user",
    "util",
    "utilities",
    "version",
    "win",
    "win32",
    "win64",
    "windows",
    "x64",
    "x86",
}

# Alias conocidos entre nombres de carpetas en AppData y programas/herramientas reales
KNOWN_FOLDER_ALIASES: Dict[str, List[str]] = {
    "code": ["visual studio code", "vscode"],
    "code - insiders": ["visual studio code insiders"],
    "mozilla": ["firefox", "thunderbird", "mozilla"],
    "videolan": ["vlc", "videolan"],
    "bravesoftware": ["brave", "brave browser"],
    "valve": ["steam"],
    "epic": ["epic games", "epicgameslauncher"],
    "epic games": ["epic games", "epicgameslauncher"],
    "epicgameslauncher": ["epic games"],
    "jetbrains": ["pycharm", "intellij", "webstorm", "clion", "rider", "datagrip", "goland", "phpstorm", "jetbrains"],
    "pip": ["python", "python3"],
    "python": ["python", "python3"],
    "npm": ["node", "nodejs", "npm"],
    "npm-cache": ["node", "nodejs", "npm"],
    "node-gyp": ["node", "nodejs", "npm"],
    "yarn": ["yarn", "node"],
    "pnpm": ["pnpm", "node"],
    "nuget": ["dotnet", "visual studio", "msbuild"],
    "uv": ["uv", "python"],
    "ruff": ["ruff", "python"],
    "mypy": ["mypy", "python"],
    "pytest": ["pytest", "python"],
    "go-build": ["go"],
    "telegram desktop": ["telegram"],
    "whatsapp": ["whatsapp"],
    "blender foundation": ["blender"],
    "obs-studio": ["obs studio", "obs64"],
    "sublime text": ["sublime text", "sublime_text"],
    "sublime text 3": ["sublime text"],
    "7-zip": ["7-zip", "7zfm"],
    "notepad++": ["notepad++"],
    "github desktop": ["github desktop", "githubdesktop"],
    "github cli": ["gh"],
    "docker": ["docker desktop", "docker"],
    "google": ["google chrome", "chrome", "google drive", "antigravity", "android studio"],
    "adobe": ["adobe acrobat", "adobe reader", "creative cloud", "photoshop", "illustrator", "premiere"],
    "discord": ["discord"],
    "spotify": ["spotify"],
    "slack": ["slack"],
    "notion": ["notion"],
    "obsidian": ["obsidian"],
    "cursor": ["cursor"],
    "antigravity": ["antigravity"],
    "claude": ["claude"],
    "postman": ["postman"],
    "figma": ["figma"],
    "zoom": ["zoom"],
    "winrar": ["winrar"],
    "audacity": ["audacity"],
    "gimp": ["gimp"],
    "inkscape": ["inkscape"],
    "krita": ["krita"],
    "qbittorrent": ["qbittorrent"],
    "bitwarden": ["bitwarden"],
    "1password": ["1password"],
    "keepass": ["keepass"],
    "keepassxc": ["keepassxc"],
    "everything": ["everything"],
    "powertoys": ["powertoys"],
    "tailscale": ["tailscale"],
    "wireguard": ["wireguard"],
    "nordvpn": ["nordvpn"],
    "proton": ["proton vpn", "proton pass", "proton mail", "proton drive"],
    "razer": ["razer synapse", "razer central"],
    "logitech": ["logi options", "logitech g hub", "lghub"],
    "lghub": ["logitech g hub", "lghub"],
    "corsair": ["icue", "corsair"],
    "steelseries": ["steelseries gg", "steelseries"],
    "asus": ["armoury crate", "asus"],
    "msi": ["msi center", "msi afterburner"],
    "ea": ["ea app", "ea desktop", "electronic arts"],
    "electronic arts": ["ea app", "ea desktop", "origin"],
    "ubisoft": ["ubisoft connect"],
    "battle.net": ["battle.net", "blizzard"],
    "blizzard entertainment": ["battle.net", "blizzard"],
    "riot games": ["riot client", "valorant", "league of legends"],
    "minecraft": ["minecraft launcher", "minecraft"],
    ".minecraft": ["minecraft launcher", "minecraft"],
    "roblox": ["roblox"],
    "gog.com": ["gog galaxy"],
    "itch": ["itch"],
    "curseforge": ["curseforge"],
    "parsec": ["parsec"],
    "anydesk": ["anydesk"],
    "teamviewer": ["teamviewer"],
    "vlc": ["vlc", "videolan"],
    "handbrake": ["handbrake"],
    "davinci resolve": ["davinci resolve"],
    "blackmagic design": ["davinci resolve", "blackmagic"],
    "virtualbox": ["oracle vm virtualbox", "virtualbox"],
    "vmware": ["vmware workstation", "vmware player"],
    "wsl": ["windows subsystem for linux", "wsl"],
    "git": ["git"],
    "putty": ["putty"],
    "winscp": ["winscp"],
    "filezilla": ["filezilla"],
    "heidisql": ["heidisql"],
    "dbeaver": ["dbeaver"],
    "dbeaverdata": ["dbeaver"],
    "mongodb": ["mongodb compass", "mongod"],
    "pgadmin": ["pgadmin", "postgresql"],
    "redis": ["redis"],
    "android": ["android studio", "adb"],
    "gradle": ["gradle", "android studio"],
    "flutter": ["flutter"],
    "dart": ["dart", "flutter"],
    "ms-playwright": ["playwright"],
    "playwright": ["playwright"],
    "puppeteer": ["puppeteer"],
    "electron": ["electron"],
    "gtk-3.0": ["gimp", "inkscape"],
    "fontconfig": ["gimp", "inkscape", "vlc", "ffmpeg"],
    "gtk": ["gimp", "inkscape"],
    "d3d12": ["directx"],
}

_GUID_RE = re.compile(r"^\{?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}?$")
_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_VERSION_RE = re.compile(r"\b(?:v?\d+(?:\.\d+)+|20\d{2}|x64|x86|64-?bit|32-?bit)\b", re.IGNORECASE)
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")


def normalize_key(text: str) -> str:
    """Normaliza un nombre para comparaciones exactas sin signos ni sufijos de versión."""
    if not text:
        return ""
    cleaned = text.replace("®", " ").replace("™", " ").replace("©", " ")
    cleaned = _VERSION_RE.sub(" ", cleaned)
    cleaned = _NON_ALNUM_RE.sub("", cleaned.lower())
    return cleaned.strip()


def tokenize(text: str) -> Set[str]:
    """Extrae tokens significativos (incluye separación CamelCase y filtra palabras genéricas)."""
    if not text:
        return set()
    cleaned = text.replace("®", " ").replace("™", " ").replace("©", " ")
    cleaned = _CAMEL_RE.sub(" ", cleaned)
    cleaned = _VERSION_RE.sub(" ", cleaned)
    parts = [p for p in _NON_ALNUM_RE.split(cleaned.lower()) if len(p) >= 3]
    tokens = {p for p in parts if p not in GENERIC_TOKENS}
    return tokens


def _extract_path_segments(raw_path: str) -> List[str]:
    """Extrae nombres relevantes de directorio/ejecutable de una ruta de instalación."""
    if not raw_path:
        return []
    candidate = raw_path.strip().strip('"')
    # Cortar argumentos en UninstallString o DisplayIcon (ej: "C:\...\app.exe" /uninstall o ,0)
    if "," in candidate and not os.path.exists(candidate):
        candidate = candidate.split(",", 1)[0].strip().strip('"')
    if ".exe" in candidate.lower():
        idx = candidate.lower().find(".exe")
        candidate = candidate[: idx + 4].strip().strip('"')

    try:
        p = Path(candidate)
    except Exception:
        return []

    segments: List[str] = []
    if p.suffix.lower() in {".exe", ".msi", ".ico", ".bat", ".cmd"}:
        stem = p.stem
        if stem.lower() not in {"uninstall", "uninst", "unins000", "unins001", "setup", "update", "installer", "msiexec", "rundll32"}:
            segments.append(stem)
        parent = p.parent
    else:
        parent = p

    skip_dirs = {
        "",
        "c:",
        "d:",
        "e:",
        "program files",
        "program files (x86)",
        "programdata",
        "users",
        "appdata",
        "local",
        "locallow",
        "roaming",
        "programs",
        "windows",
        "system32",
        "syswow64",
        "bin",
        "app",
        "current",
        "resources",
        "installer",
    }
    for part in parent.parts:
        low = part.strip("\\/").lower()
        if low and low not in skip_dirs and not _GUID_RE.match(low):
            segments.append(part.strip("\\/"))
    return segments


@dataclass
class SourceRecord:
    source: str
    display: str
    raw_names: List[str] = field(default_factory=list)
    normalized_keys: Set[str] = field(default_factory=set)
    tokens: Set[str] = field(default_factory=set)
    appdata_paths: Set[str] = field(default_factory=set)


class InstalledSoftwareIndex:
    """Índice unificado de programas instalados, apps Store, procesos activos y herramientas."""

    def __init__(self) -> None:
        self.stats = DiscoveryStats()
        self.records: List[SourceRecord] = []
        self._key_index: Dict[str, List[SourceRecord]] = {}
        self._token_index: Dict[str, List[SourceRecord]] = {}
        self._active_appdata_paths: Dict[str, List[str]] = {}  # normcase path -> process names

    def build(self) -> DiscoveryStats:
        self._scan_registry()
        self._scan_program_directories()
        self._scan_appx_packages()
        self._scan_running_processes()
        self._scan_start_menu()
        self._scan_path_executables()
        self._build_lookup_tables()
        return self.stats

    def _add_record(
        self,
        source: str,
        display: str,
        raw_names: List[str],
        appdata_paths: Optional[List[str]] = None,
    ) -> None:
        norm_keys: Set[str] = set()
        tokens: Set[str] = set()
        clean_names = [n.strip() for n in raw_names if n and n.strip() and not _GUID_RE.match(n.strip())]
        for name in clean_names:
            nk = normalize_key(name)
            if len(nk) >= 2:
                norm_keys.add(nk)
            tokens.update(tokenize(name))

        rec = SourceRecord(
            source=source,
            display=display.strip() or (clean_names[0] if clean_names else source),
            raw_names=clean_names,
            normalized_keys=norm_keys,
            tokens=tokens,
            appdata_paths={os.path.normcase(os.path.abspath(p)) for p in (appdata_paths or [])},
        )
        self.records.append(rec)

    def _build_lookup_tables(self) -> None:
        self._key_index.clear()
        self._token_index.clear()
        for rec in self.records:
            for k in rec.normalized_keys:
                self._key_index.setdefault(k, []).append(rec)
            for t in rec.tokens:
                self._token_index.setdefault(t, []).append(rec)

    def _scan_registry(self) -> None:
        uninstall_paths = [
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        ]
        seen_displays: Set[str] = set()

        for hive, subkey in uninstall_paths:
            try:
                root = winreg.OpenKey(hive, subkey)
            except OSError:
                continue
            with root:
                index = 0
                while True:
                    try:
                        name = winreg.EnumKey(root, index)
                        index += 1
                    except OSError:
                        break
                    try:
                        sub = winreg.OpenKey(root, name)
                    except OSError:
                        continue
                    with sub:
                        display_name = self._read_reg_str(sub, "DisplayName")
                        publisher = self._read_reg_str(sub, "Publisher")
                        install_loc = self._read_reg_str(sub, "InstallLocation")
                        display_icon = self._read_reg_str(sub, "DisplayIcon")
                        uninstall_str = self._read_reg_str(sub, "UninstallString")
                        system_component = self._read_reg_int(sub, "SystemComponent")

                        if not display_name and not install_loc:
                            continue
                        if system_component == 1 and not display_name:
                            continue

                        raw_names: List[str] = []
                        if display_name:
                            raw_names.append(display_name)
                        if publisher:
                            raw_names.append(publisher)
                        if not _GUID_RE.match(name):
                            raw_names.append(name)

                        appdata_refs: List[str] = []
                        for path_val in (install_loc, display_icon, uninstall_str):
                            if path_val:
                                raw_names.extend(_extract_path_segments(path_val))
                                if "appdata" in path_val.lower():
                                    cleaned = path_val.strip().strip('"').split(",", 1)[0]
                                    if ".exe" in cleaned.lower():
                                        cleaned = cleaned[: cleaned.lower().find(".exe") + 4]
                                        cleaned = str(Path(cleaned).parent)
                                    if cleaned:
                                        appdata_refs.append(cleaned)

                        label = display_name or name
                        if publisher and publisher.lower() not in label.lower():
                            label = f"{label} ({publisher})"

                        dedup_key = label.lower()
                        if dedup_key not in seen_displays:
                            seen_displays.add(dedup_key)
                            self.stats.registry_entries += 1
                        self._add_record("Registro de Windows", label, raw_names, appdata_refs)

        # App Paths (ejecutables registrados)
        app_paths_keys = [
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"),
            (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"),
        ]
        for hive, subkey in app_paths_keys:
            try:
                root = winreg.OpenKey(hive, subkey)
            except OSError:
                continue
            with root:
                index = 0
                while True:
                    try:
                        exe_key = winreg.EnumKey(root, index)
                        index += 1
                    except OSError:
                        break
                    try:
                        sub = winreg.OpenKey(root, exe_key)
                    except OSError:
                        continue
                    with sub:
                        exe_path = self._read_reg_str(sub, "")
                        raw_names = [Path(exe_key).stem]
                        if exe_path:
                            raw_names.extend(_extract_path_segments(exe_path))
                        self._add_record("Registro (App Paths)", exe_key, raw_names)

    @staticmethod
    def _read_reg_str(key: winreg.HKEYType, value_name: str) -> str:
        try:
            val, _ = winreg.QueryValueEx(key, value_name)
            return str(val).strip() if val is not None else ""
        except OSError:
            return ""

    @staticmethod
    def _read_reg_int(key: winreg.HKEYType, value_name: str) -> int:
        try:
            val, _ = winreg.QueryValueEx(key, value_name)
            return int(val)
        except (OSError, ValueError, TypeError):
            return 0

    def _scan_program_directories(self) -> None:
        roots = [
            os.environ.get("ProgramFiles", r"C:\Program Files"),
            os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
            os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs"),
        ]
        for base in roots:
            if not base or not os.path.isdir(base):
                continue
            source_label = "Local\\Programs" if base.lower().endswith("\\programs") else "Program Files"
            try:
                with os.scandir(base) as it:
                    for entry in it:
                        if not entry.is_dir(follow_symlinks=False):
                            continue
                        if not self._dir_has_real_content(entry.path):
                            continue
                        self.stats.program_dirs += 1
                        names = [entry.name]
                        # Inspeccionar 1 nivel de profundidad (ej. VideoLAN\VLC, JetBrains\PyCharm)
                        try:
                            with os.scandir(entry.path) as sub_it:
                                for sub in sub_it:
                                    if sub.is_dir(follow_symlinks=False):
                                        if sub.name.lower() not in {"bin", "lib", "resources", "locales", "data", "plugins", "common"}:
                                            names.append(sub.name)
                                    elif sub.is_file(follow_symlinks=False) and sub.name.lower().endswith(".exe"):
                                        stem = Path(sub.name).stem
                                        if stem.lower() not in {"uninstall", "uninst", "unins000", "update", "crashpad_handler"}:
                                            names.append(stem)
                        except OSError:
                            pass
                        self._add_record(source_label, f"{entry.name} ({base})", names)
            except OSError:
                continue

    @staticmethod
    def _dir_has_real_content(path: str, max_checks: int = 80) -> bool:
        """Verifica que la carpeta en Program Files tenga al menos un archivo ejecutable o contenido útil."""
        checked = 0
        try:
            stack = [path]
            while stack and checked < max_checks:
                current = stack.pop()
                try:
                    with os.scandir(current) as it:
                        for entry in it:
                            checked += 1
                            if entry.is_file(follow_symlinks=False):
                                ext = os.path.splitext(entry.name)[1].lower()
                                if ext in {".exe", ".dll", ".msi", ".bat", ".cmd", ".ps1", ".py", ".jar"}:
                                    return True
                            elif entry.is_dir(follow_symlinks=False) and len(stack) < 12:
                                stack.append(entry.path)
                except OSError:
                    continue
        except OSError:
            return False
        return False

    def _scan_appx_packages(self) -> None:
        cmd = [
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
            "Get-AppxPackage | Select-Object Name, PackageFamilyName, Publisher | ConvertTo-Json -Compress",
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=12,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            if proc.returncode != 0 or not proc.stdout or not proc.stdout.strip():
                return
            data = json.loads(proc.stdout)
            if isinstance(data, dict):
                data = [data]
            if not isinstance(data, list):
                return
            for pkg in data:
                if not isinstance(pkg, dict):
                    continue
                name = str(pkg.get("Name") or "").strip()
                pfn = str(pkg.get("PackageFamilyName") or "").strip()
                publisher = str(pkg.get("Publisher") or "").strip()
                if not name:
                    continue
                self.stats.appx_packages += 1
                raw_names = [name]
                if pfn:
                    raw_names.append(pfn)
                # Ej: "SpotifyAB.SpotifyMusic" -> ["SpotifyAB", "SpotifyMusic"]
                for part in name.split("."):
                    if len(part) >= 3:
                        raw_names.append(part)
                if publisher:
                    m = re.search(r"CN=([^,]+)", publisher)
                    if m and not _GUID_RE.match(m.group(1).strip()):
                        raw_names.append(m.group(1).strip())
                self._add_record("Microsoft Store (Appx)", name, raw_names)
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
            return

    def _scan_running_processes(self) -> None:
        seen_names: Set[str] = set()
        appdata_root = os.path.normcase(os.path.abspath(os.path.join(os.environ.get("USERPROFILE", ""), "AppData")))

        if psutil is not None:
            for proc in psutil.process_iter(["name", "exe"]):
                try:
                    pname = proc.info.get("name") or ""
                    pexe = proc.info.get("exe") or ""
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue
                if not pname:
                    continue
                stem = Path(pname).stem
                raw_names = [stem]
                appdata_refs: List[str] = []
                if pexe:
                    raw_names.extend(_extract_path_segments(pexe))
                    norm_exe = os.path.normcase(os.path.abspath(pexe))
                    if norm_exe.startswith(appdata_root + os.sep):
                        appdata_refs.append(os.path.dirname(pexe))
                        self._active_appdata_paths.setdefault(norm_exe, []).append(pname)
                low = stem.lower()
                if low not in seen_names:
                    seen_names.add(low)
                    self.stats.running_processes += 1
                    self._add_record("Proceso activo", pname, raw_names, appdata_refs)
        else:
            # Fallback sin psutil usando tasklist
            try:
                out = subprocess.check_output(
                    ["tasklist", "/FO", "CSV", "/NH"],
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=8,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                for line in out.splitlines():
                    if not line.strip():
                        continue
                    first = line.split('","', 1)[0].strip('"')
                    stem = Path(first).stem
                    if stem and stem.lower() not in seen_names:
                        seen_names.add(stem.lower())
                        self.stats.running_processes += 1
                        self._add_record("Proceso activo", first, [stem])
            except (OSError, subprocess.SubprocessError):
                pass

    def _scan_start_menu(self) -> None:
        start_roots = [
            os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), r"Microsoft\Windows\Start Menu\Programs"),
            os.path.join(os.environ.get("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs"),
        ]
        for root in start_roots:
            if not root or not os.path.isdir(root):
                continue
            try:
                for dirpath, dirnames, filenames in os.walk(root):
                    rel = os.path.relpath(dirpath, root)
                    depth = 0 if rel == "." else rel.count(os.sep) + 1
                    if depth > 2:
                        dirnames[:] = []
                        continue
                    for d in dirnames:
                        self.stats.start_menu_items += 1
                        self._add_record("Menú Inicio", d, [d])
                    for f in filenames:
                        if f.lower().endswith(".lnk"):
                            stem = Path(f).stem
                            if "uninstall" in stem.lower() or "desinstalar" in stem.lower():
                                continue
                            self.stats.start_menu_items += 1
                            self._add_record("Menú Inicio", stem, [stem])
            except OSError:
                continue

    def _scan_path_executables(self) -> None:
        path_env = os.environ.get("PATH", "")
        seen: Set[str] = set()
        for raw_dir in path_env.split(os.pathsep):
            d = raw_dir.strip().strip('"')
            if not d or not os.path.isdir(d):
                continue
            low_d = d.lower()
            if "\\windows\\system32" in low_d or "\\windows\\syswow64" in low_d:
                continue
            try:
                with os.scandir(d) as it:
                    for entry in it:
                        if not entry.is_file(follow_symlinks=False):
                            continue
                        ext = os.path.splitext(entry.name)[1].lower()
                        if ext in {".exe", ".cmd", ".bat"}:
                            stem = Path(entry.name).stem
                            low_s = stem.lower()
                            if len(low_s) >= 2 and low_s not in seen:
                                seen.add(low_s)
                                self.stats.path_executables += 1
                                self._add_record("Herramienta en PATH", entry.name, [stem])
            except OSError:
                continue

    def match_folder(self, folder_name: str, folder_path: str) -> Tuple[str, List[str], List[EvidenceItem]]:
        """
        Intenta asociar una carpeta de AppData con programas instalados o procesos activos.
        Retorna (nivel_coincidencia, programas_encontrados, evidencias) donde nivel_coincidencia es:
          - "strong": coincidencia exacta, ruta directa, proceso activo dentro o alias confirmado
          - "weak": coincidencia parcial por token
          - "none": sin coincidencia
        """
        evidences: List[EvidenceItem] = []
        matched_programs: List[str] = []
        seen_evidence: Set[Tuple[str, str]] = set()
        seen_progs: Set[str] = set()

        def add_hit(rec: SourceRecord, note: Optional[str] = None) -> None:
            detail = f"{rec.display}" if not note else f"{rec.display} ({note})"
            ev_key = (rec.source, detail)
            if ev_key not in seen_evidence:
                seen_evidence.add(ev_key)
                evidences.append(EvidenceItem(source=rec.source, detail=detail))
            if rec.display not in seen_progs:
                seen_progs.add(rec.display)
                matched_programs.append(rec.display)

        norm_folder_path = os.path.normcase(os.path.abspath(folder_path))
        strong = False

        # 1. ¿Hay algún proceso ejecutándose directamente desde esta carpeta de AppData?
        for exe_path, pnames in self._active_appdata_paths.items():
            if exe_path == norm_folder_path or exe_path.startswith(norm_folder_path + os.sep):
                strong = True
                for pn in sorted(set(pnames)):
                    ev_key = ("Proceso activo", f"{pn} se ejecuta desde esta carpeta")
                    if ev_key not in seen_evidence:
                        seen_evidence.add(ev_key)
                        evidences.append(EvidenceItem("Proceso activo", f"{pn} se ejecuta desde esta carpeta"))
                    if pn not in seen_progs:
                        seen_progs.add(pn)
                        matched_programs.append(pn)

        # 2. ¿Alguna entrada del Registro apunta explícitamente a esta carpeta de AppData?
        for rec in self.records:
            for ref in rec.appdata_paths:
                if ref == norm_folder_path or ref.startswith(norm_folder_path + os.sep) or norm_folder_path.startswith(ref + os.sep):
                    strong = True
                    add_hit(rec, "ruta referenciada en AppData")
                    break

        # 3. Coincidencia exacta por clave normalizada
        folder_key = normalize_key(folder_name)
        if len(folder_key) >= 2 and folder_key in self._key_index:
            strong = True
            for rec in self._key_index[folder_key][:6]:
                add_hit(rec)

        # 4. Alias conocidos (solo cuentan si el programa destino está realmente instalado)
        alias_targets = KNOWN_FOLDER_ALIASES.get(folder_name.strip().lower(), [])
        for target in alias_targets:
            t_key = normalize_key(target)
            if t_key in self._key_index:
                strong = True
                for rec in self._key_index[t_key][:4]:
                    add_hit(rec, f"alias '{target}'")
            else:
                t_tokens = tokenize(target)
                if t_tokens:
                    for tk in t_tokens:
                        if tk in self._token_index:
                            # Verificar que el registro contenga todos los tokens del alias
                            for rec in self._token_index[tk]:
                                if t_tokens.issubset(rec.tokens):
                                    strong = True
                                    add_hit(rec, f"alias '{target}'")
                                    break

        if strong:
            return "strong", matched_programs[:8], evidences[:10]

        # 5. Coincidencia por tokens significativos
        f_tokens = tokenize(folder_name)
        if f_tokens:
            candidate_scores: Dict[int, Tuple[int, SourceRecord]] = {}
            for tok in f_tokens:
                for rec in self._token_index.get(tok, []):
                    rid = id(rec)
                    prev_score, _ = candidate_scores.get(rid, (0, rec))
                    candidate_scores[rid] = (prev_score + 1, rec)

            ranked = sorted(candidate_scores.values(), key=lambda x: x[0], reverse=True)
            for score, rec in ranked[:6]:
                # Si la carpeta tiene 1 token distintivo (>=4 chars) y coincide exactamente con un token
                # de Registro / Program Files / Proceso activo / Appx
                if len(f_tokens) == 1:
                    only_tok = next(iter(f_tokens))
                    if len(only_tok) >= 4 and rec.source in {
                        "Registro de Windows",
                        "Program Files",
                        "Local\\Programs",
                        "Proceso activo",
                        "Microsoft Store (Appx)",
                    }:
                        add_hit(rec, f"coincidencia por nombre '{only_tok}'")
                        # Considerar fuerte si el token es suficientemente específico (>= 5 chars)
                        if len(only_tok) >= 5:
                            strong = True
                elif score >= 2 or score == len(f_tokens):
                    add_hit(rec, "coincidencia múltiple")
                    strong = True
                elif score == 1:
                    # Coincidencia parcial débil
                    add_hit(rec, "coincidencia parcial")

        if strong:
            return "strong", matched_programs[:8], evidences[:10]
        if evidences:
            return "weak", matched_programs[:6], evidences[:8]
        return "none", [], []
