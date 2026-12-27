from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import List, Optional


class Category(str, Enum):
    LIKELY_ORPHAN = "likely_orphan"
    NEEDS_REVIEW = "needs_review"
    INSTALLED_APP = "installed_app"
    SYSTEM_PROTECTED = "system_protected"
    USER_WHITELISTED = "user_whitelisted"

    @property
    def label(self) -> str:
        return {
            Category.LIKELY_ORPHAN: "Posible residuo",
            Category.NEEDS_REVIEW: "Revisar manualmente",
            Category.INSTALLED_APP: "Programa instalado",
            Category.SYSTEM_PROTECTED: "Protegida (Sistema)",
            Category.USER_WHITELISTED: "Lista blanca (Usuario)",
        }[self]

    @property
    def sort_order(self) -> int:
        return {
            Category.LIKELY_ORPHAN: 0,
            Category.NEEDS_REVIEW: 1,
            Category.INSTALLED_APP: 2,
            Category.USER_WHITELISTED: 3,
            Category.SYSTEM_PROTECTED: 4,
        }[self]


@dataclass(frozen=True)
class EvidenceItem:
    source: str
    detail: str


@dataclass
class ChildEntry:
    name: str
    is_dir: bool
    size_bytes: int
    last_modified: float


@dataclass
class FolderReport:
    name: str
    path: str
    scope: str  # Local, LocalLow, Roaming
    size_bytes: int
    file_count: int
    dir_count: int
    last_modified: float
    days_since_activity: int
    category: Category
    confidence: str  # Alta, Media, Baja
    matched_programs: List[str] = field(default_factory=list)
    evidences: List[EvidenceItem] = field(default_factory=list)
    recommendation: str = ""
    access_errors: int = 0
    is_junction: bool = False

    @property
    def last_modified_str(self) -> str:
        if not self.last_modified:
            return "Desconocida"
        try:
            return datetime.fromtimestamp(self.last_modified).strftime("%Y-%m-%d %H:%M")
        except (OSError, OverflowError, ValueError):
            return "Desconocida"

    @property
    def primary_reason(self) -> str:
        if self.matched_programs:
            shown = self.matched_programs[:2]
            suffix = f" (+{len(self.matched_programs) - 2})" if len(self.matched_programs) > 2 else ""
            return ", ".join(shown) + suffix
        if self.evidences:
            return self.evidences[0].detail
        return self.recommendation


@dataclass
class DiscoveryStats:
    registry_entries: int = 0
    program_dirs: int = 0
    appx_packages: int = 0
    running_processes: int = 0
    start_menu_items: int = 0
    path_executables: int = 0


@dataclass
class ScanSummary:
    scanned_scopes: List[str]
    started_at: float
    finished_at: float
    discovery_stats: DiscoveryStats
    folders: List[FolderReport]
    cancelled: bool = False

    @property
    def duration_seconds(self) -> float:
        return max(0.0, self.finished_at - self.started_at)


def format_size(num_bytes: int) -> str:
    if num_bytes < 0:
        return "0 B"
    if num_bytes == 0:
        return "0 B"
    units = ["B", "KB", "MB", "GB", "TB"]
    value = float(num_bytes)
    for unit in units:
        if value < 1024.0 or unit == units[-1]:
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{num_bytes} B"


def format_age(days: int) -> str:
    if days < 0:
        return "Hoy"
    if days == 0:
        return "Hoy"
    if days == 1:
        return "Hace 1 día"
    if days < 30:
        return f"Hace {days} días"
    months = days // 30
    if months < 12:
        return f"Hace {months} {'mes' if months == 1 else 'meses'}"
    years = days // 365
    rem_months = (days % 365) // 30
    if rem_months > 0:
        return f"Hace {years} {'año' if years == 1 else 'años'} y {rem_months} m"
    return f"Hace {years} {'año' if years == 1 else 'años'}"
