from __future__ import annotations

import os
import stat
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Dict, List, Optional, Tuple

from .detectors import InstalledSoftwareIndex
from .models import (
    Category,
    ChildEntry,
    EvidenceItem,
    FolderReport,
    ScanSummary,
    format_age,
)
from .protected_rules import WhitelistManager

FILE_ATTRIBUTE_REPARSE_POINT = 0x0400

ProgressCallback = Callable[[str, int, int, str], None]


def is_reparse_or_symlink(entry: os.DirEntry) -> bool:
    """Detecta enlaces simbólicos o junctions de NTFS en Windows para no seguirlos."""
    try:
        if entry.is_symlink():
            return True
        st = entry.stat(follow_symlinks=False)
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT:
            return True
        return stat.S_ISLNK(st.st_mode)
    except OSError:
        return False


def is_path_reparse(path: str) -> bool:
    try:
        st = os.lstat(path)
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT:
            return True
        return stat.S_ISLNK(st.st_mode)
    except OSError:
        return False


def get_appdata_roots() -> Dict[str, str]:
    """Devuelve las rutas de Local, LocalLow y Roaming del usuario actual de Windows."""
    userprofile = os.environ.get("USERPROFILE") or os.path.expanduser("~")
    appdata_base = os.path.join(userprofile, "AppData")
    local = os.environ.get("LOCALAPPDATA") or os.path.join(appdata_base, "Local")
    roaming = os.environ.get("APPDATA") or os.path.join(appdata_base, "Roaming")
    locallow = os.path.join(appdata_base, "LocalLow")
    return {
        "Local": local,
        "LocalLow": locallow,
        "Roaming": roaming,
    }


def _measure_directory(
    root_path: str, cancel_event: threading.Event
) -> Tuple[int, int, int, float, int]:
    """
    Calcula recursivamente tamaño total, archivos, subcarpetas, fecha más reciente
    y número de errores de acceso. Nunca sigue junctions ni symlinks.
    """
    total_size = 0
    file_count = 0
    dir_count = 0
    access_errors = 0
    latest_mtime = 0.0

    try:
        root_stat = os.lstat(root_path)
        latest_mtime = root_stat.st_mtime
    except OSError:
        access_errors += 1
        return 0, 0, 0, 0.0, access_errors

    stack = [root_path]
    while stack:
        if cancel_event.is_set():
            break
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    if cancel_event.is_set():
                        break
                    try:
                        if is_reparse_or_symlink(entry):
                            continue
                        st = entry.stat(follow_symlinks=False)
                        if st.st_mtime > latest_mtime:
                            latest_mtime = st.st_mtime
                        if entry.is_file(follow_symlinks=False):
                            total_size += st.st_size
                            file_count += 1
                        elif entry.is_dir(follow_symlinks=False):
                            dir_count += 1
                            stack.append(entry.path)
                    except OSError:
                        access_errors += 1
        except OSError:
            access_errors += 1

    return total_size, file_count, dir_count, latest_mtime, access_errors


def classify_folder(
    name: str,
    path: str,
    scope: str,
    size_bytes: int,
    file_count: int,
    dir_count: int,
    last_modified: float,
    access_errors: int,
    is_junction: bool,
    index: InstalledSoftwareIndex,
    whitelist: WhitelistManager,
    recent_days_threshold: int = 30,
    now_ts: Optional[float] = None,
) -> FolderReport:
    """Clasifica una carpeta de AppData usando lista blanca, reglas de sistema, detección avanzada y actividad."""
    now = now_ts if now_ts is not None else time.time()
    days_since = int(max(0, (now - last_modified) // 86400)) if last_modified > 0 else 9999

    evidences: List[EvidenceItem] = []
    matched_programs: List[str] = []

    # 1. Punto de unión / Junction de Windows
    if is_junction:
        evidences.append(
            EvidenceItem(
                "Sistema (Junction NTFS)",
                "Enlace simbólico/punto de unión administrado por Windows. No debe eliminarse.",
            )
        )
        return FolderReport(
            name=name,
            path=path,
            scope=scope,
            size_bytes=size_bytes,
            file_count=file_count,
            dir_count=dir_count,
            last_modified=last_modified,
            days_since_activity=days_since,
            category=Category.SYSTEM_PROTECTED,
            confidence="Alta",
            matched_programs=[],
            evidences=evidences,
            recommendation="No tocar: punto de unión de compatibilidad de Windows.",
            access_errors=access_errors,
            is_junction=True,
        )

    # 2. Lista blanca personalizada del usuario (máxima prioridad sobre apps/residuos)
    wl_match = whitelist.match_user_whitelist(name, path, scope)
    if wl_match is not None:
        note = wl_match.note or "Protegida manualmente por el usuario."
        evidences.append(EvidenceItem("Lista blanca (Usuario)", note))
        return FolderReport(
            name=name,
            path=path,
            scope=scope,
            size_bytes=size_bytes,
            file_count=file_count,
            dir_count=dir_count,
            last_modified=last_modified,
            days_since_activity=days_since,
            category=Category.USER_WHITELISTED,
            confidence="Alta",
            matched_programs=[],
            evidences=evidences,
            recommendation=f"Protegida en tu lista blanca: {note}",
            access_errors=access_errors,
            is_junction=False,
        )

    # 3. Carpetas críticas del sistema operativo Windows y controladores base
    sys_reason = whitelist.match_system_protected(name)
    if sys_reason is not None:
        evidences.append(EvidenceItem("Regla de Sistema Windows", sys_reason))
        return FolderReport(
            name=name,
            path=path,
            scope=scope,
            size_bytes=size_bytes,
            file_count=file_count,
            dir_count=dir_count,
            last_modified=last_modified,
            days_since_activity=days_since,
            category=Category.SYSTEM_PROTECTED,
            confidence="Alta",
            matched_programs=[],
            evidences=evidences,
            recommendation="No eliminar: carpeta necesaria para Windows o controladores del sistema.",
            access_errors=access_errors,
            is_junction=False,
        )

    # 4. Detección avanzada de programas instalados, Store, procesos activos, Menú Inicio y PATH
    match_level, matched_programs, det_evidences = index.match_folder(name, path)
    evidences.extend(det_evidences)

    if match_level == "strong":
        return FolderReport(
            name=name,
            path=path,
            scope=scope,
            size_bytes=size_bytes,
            file_count=file_count,
            dir_count=dir_count,
            last_modified=last_modified,
            days_since_activity=days_since,
            category=Category.INSTALLED_APP,
            confidence="Alta",
            matched_programs=matched_programs,
            evidences=evidences,
            recommendation="Conservar: corresponde a un programa instalado o activo actualmente.",
            access_errors=access_errors,
            is_junction=False,
        )

    # 5. Coincidencia parcial o carpeta compartida conocida -> Revisar manualmente
    shared_hint = whitelist.match_shared_hint(name)
    if shared_hint:
        evidences.append(EvidenceItem("Carpeta compartida", shared_hint))

    if match_level == "weak":
        return FolderReport(
            name=name,
            path=path,
            scope=scope,
            size_bytes=size_bytes,
            file_count=file_count,
            dir_count=dir_count,
            last_modified=last_modified,
            days_since_activity=days_since,
            category=Category.NEEDS_REVIEW,
            confidence="Media",
            matched_programs=matched_programs,
            evidences=evidences,
            recommendation="Revisar manualmente: coincide parcialmente con un programa instalado.",
            access_errors=access_errors,
            is_junction=False,
        )

    # 6. Sin coincidencia: comprobar actividad reciente (posible app portable o herramienta no registrada)
    if shared_hint:
        return FolderReport(
            name=name,
            path=path,
            scope=scope,
            size_bytes=size_bytes,
            file_count=file_count,
            dir_count=dir_count,
            last_modified=last_modified,
            days_since_activity=days_since,
            category=Category.NEEDS_REVIEW,
            confidence="Media",
            matched_programs=[],
            evidences=evidences,
            recommendation="Revisar manualmente: carpeta compartida por múltiples productos o caché.",
            access_errors=access_errors,
            is_junction=False,
        )

    if days_since <= recent_days_threshold and file_count > 0:
        evidences.append(
            EvidenceItem(
                "Actividad reciente",
                f"Modificada recientemente ({format_age(days_since)}). Podría pertenecer a una app portable o herramienta en uso.",
            )
        )
        return FolderReport(
            name=name,
            path=path,
            scope=scope,
            size_bytes=size_bytes,
            file_count=file_count,
            dir_count=dir_count,
            last_modified=last_modified,
            days_since_activity=days_since,
            category=Category.NEEDS_REVIEW,
            confidence="Media",
            matched_programs=[],
            evidences=evidences,
            recommendation="Revisar antes de tocar: no figura como instalada, pero tiene actividad reciente.",
            access_errors=access_errors,
            is_junction=False,
        )

    # 7. Posible residuo de programa desinstalado
    if file_count == 0 and size_bytes == 0:
        evidences.append(
            EvidenceItem(
                "Carpeta vacía",
                "No contiene archivos y no coincide con ningún programa instalado.",
            )
        )
        confidence = "Alta"
        recommendation = "Posible residuo vacío: sin archivos ni programa instalado asociado."
    else:
        evidences.append(
            EvidenceItem(
                "Sin coincidencias",
                f"No aparece en Registro, Program Files, Microsoft Store, Menú Inicio, PATH ni procesos activos. Última actividad: {format_age(days_since)}.",
            )
        )
        confidence = "Alta" if days_since >= max(90, recent_days_threshold) else "Media"
        recommendation = (
            "Posible residuo de programa desinstalado. Verifica su contenido en el Explorador antes de borrarla manualmente."
        )

    return FolderReport(
        name=name,
        path=path,
        scope=scope,
        size_bytes=size_bytes,
        file_count=file_count,
        dir_count=dir_count,
        last_modified=last_modified,
        days_since_activity=days_since,
        category=Category.LIKELY_ORPHAN,
        confidence=confidence,
        matched_programs=[],
        evidences=evidences,
        recommendation=recommendation,
        access_errors=access_errors,
        is_junction=False,
    )


def reclassify_all(
    reports: List[FolderReport],
    index: InstalledSoftwareIndex,
    whitelist: WhitelistManager,
    recent_days_threshold: int = 30,
) -> List[FolderReport]:
    """Reclasifica en memoria los resultados ya escaneados (al cambiar lista blanca o umbral de días)."""
    now = time.time()
    return [
        classify_folder(
            name=r.name,
            path=r.path,
            scope=r.scope,
            size_bytes=r.size_bytes,
            file_count=r.file_count,
            dir_count=r.dir_count,
            last_modified=r.last_modified,
            access_errors=r.access_errors,
            is_junction=r.is_junction,
            index=index,
            whitelist=whitelist,
            recent_days_threshold=recent_days_threshold,
            now_ts=now,
        )
        for r in reports
    ]


class AppDataScanner:
    """Escáner de solo lectura para analizar carpetas de AppData."""

    def __init__(self, whitelist: WhitelistManager) -> None:
        self.whitelist = whitelist
        self.last_index: Optional[InstalledSoftwareIndex] = None

    def scan(
        self,
        scopes: List[str],
        recent_days_threshold: int = 30,
        cancel_event: Optional[threading.Event] = None,
        progress_cb: Optional[ProgressCallback] = None,
        max_workers: int = 6,
    ) -> ScanSummary:
        cancel = cancel_event or threading.Event()
        started_at = time.time()

        if progress_cb:
            progress_cb("Descubriendo programas instalados, Microsoft Store y procesos activos...", 0, 1, "index")

        index = InstalledSoftwareIndex()
        stats = index.build()
        self.last_index = index

        if cancel.is_set():
            return ScanSummary(
                scanned_scopes=scopes,
                started_at=started_at,
                finished_at=time.time(),
                discovery_stats=stats,
                folders=[],
                cancelled=True,
            )

        roots = get_appdata_roots()
        targets: List[Tuple[str, str, str, bool]] = []  # (scope, name, path, is_junction)

        for scope in scopes:
            root_dir = roots.get(scope)
            if not root_dir or not os.path.isdir(root_dir):
                continue
            try:
                with os.scandir(root_dir) as it:
                    for entry in it:
                        try:
                            junc = is_reparse_or_symlink(entry)
                            if junc or entry.is_dir(follow_symlinks=False):
                                targets.append((scope, entry.name, entry.path, junc))
                        except OSError:
                            continue
            except OSError:
                continue

        total = len(targets)
        if progress_cb:
            progress_cb(f"Analizando {total} carpetas en AppData...", 0, max(1, total), "scan")

        reports: List[FolderReport] = []
        now_ts = time.time()

        def worker(item: Tuple[str, str, str, bool]) -> FolderReport:
            scope, name, path, junc = item
            if junc:
                try:
                    mtime = os.lstat(path).st_mtime
                except OSError:
                    mtime = 0.0
                return classify_folder(
                    name=name,
                    path=path,
                    scope=scope,
                    size_bytes=0,
                    file_count=0,
                    dir_count=0,
                    last_modified=mtime,
                    access_errors=0,
                    is_junction=True,
                    index=index,
                    whitelist=self.whitelist,
                    recent_days_threshold=recent_days_threshold,
                    now_ts=now_ts,
                )

            size_b, files_n, dirs_n, latest_m, errs = _measure_directory(path, cancel)
            return classify_folder(
                name=name,
                path=path,
                scope=scope,
                size_bytes=size_b,
                file_count=files_n,
                dir_count=dirs_n,
                last_modified=latest_m,
                access_errors=errs,
                is_junction=False,
                index=index,
                whitelist=self.whitelist,
                recent_days_threshold=recent_days_threshold,
                now_ts=now_ts,
            )

        completed = 0
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = {pool.submit(worker, t): t for t in targets}
            for fut in as_completed(futures):
                scope, name, _, _ = futures[fut]
                completed += 1
                try:
                    rep = fut.result()
                    reports.append(rep)
                except Exception:
                    pass
                if progress_cb:
                    progress_cb(f"{scope}\\{name}", completed, max(1, total), "scan")
                if cancel.is_set():
                    break

        reports.sort(key=lambda r: (r.category.sort_order, -r.size_bytes, r.name.lower()))

        return ScanSummary(
            scanned_scopes=scopes,
            started_at=started_at,
            finished_at=time.time(),
            discovery_stats=stats,
            folders=reports,
            cancelled=cancel.is_set(),
        )


def list_top_children(folder_path: str, limit: int = 15, max_files_per_child: int = 5000) -> List[ChildEntry]:
    """Devuelve los elementos hijos más pesados dentro de una carpeta (solo lectura)."""
    if not folder_path or not os.path.isdir(folder_path) or is_path_reparse(folder_path):
        return []

    children: List[ChildEntry] = []
    try:
        with os.scandir(folder_path) as it:
            for entry in it:
                try:
                    if is_reparse_or_symlink(entry):
                        continue
                    st = entry.stat(follow_symlinks=False)
                    if entry.is_file(follow_symlinks=False):
                        children.append(
                            ChildEntry(
                                name=entry.name,
                                is_dir=False,
                                size_bytes=st.st_size,
                                last_modified=st.st_mtime,
                            )
                        )
                    elif entry.is_dir(follow_symlinks=False):
                        size_b = 0
                        latest = st.st_mtime
                        count = 0
                        stack = [entry.path]
                        while stack and count < max_files_per_child:
                            curr = stack.pop()
                            try:
                                with os.scandir(curr) as sub_it:
                                    for sub in sub_it:
                                        if count >= max_files_per_child:
                                            break
                                        try:
                                            if is_reparse_or_symlink(sub):
                                                continue
                                            sst = sub.stat(follow_symlinks=False)
                                            if sst.st_mtime > latest:
                                                latest = sst.st_mtime
                                            if sub.is_file(follow_symlinks=False):
                                                size_b += sst.st_size
                                                count += 1
                                            elif sub.is_dir(follow_symlinks=False):
                                                stack.append(sub.path)
                                        except OSError:
                                            continue
                            except OSError:
                                continue
                        children.append(
                            ChildEntry(
                                name=entry.name,
                                is_dir=True,
                                size_bytes=size_b,
                                last_modified=latest,
                            )
                        )
                except OSError:
                    continue
    except OSError:
        return []

    children.sort(key=lambda c: (-c.size_bytes, c.name.lower()))
    return children[:limit]
