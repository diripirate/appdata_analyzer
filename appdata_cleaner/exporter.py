from __future__ import annotations

import csv
import html
import json
from datetime import datetime
from pathlib import Path
from typing import List

from .models import Category, FolderReport, ScanSummary, format_age, format_size


def export_csv(summary: ScanSummary, reports: List[FolderReport], dest_path: Path) -> None:
    """Exporta los resultados filtrados o completos a CSV compatible con Excel (UTF-8 BOM)."""
    with dest_path.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow(
            [
                "Carpeta",
                "Ubicación",
                "Estado",
                "Confianza",
                "Tamaño (bytes)",
                "Tamaño",
                "Archivos",
                "Subcarpetas",
                "Última actividad",
                "Antigüedad",
                "Programas coincidentes",
                "Evidencias",
                "Recomendación",
                "Ruta completa",
            ]
        )
        for r in reports:
            ev_str = " | ".join(f"[{e.source}] {e.detail}" for e in r.evidences)
            writer.writerow(
                [
                    r.name,
                    r.scope,
                    r.category.label,
                    r.confidence,
                    r.size_bytes,
                    format_size(r.size_bytes),
                    r.file_count,
                    r.dir_count,
                    r.last_modified_str,
                    format_age(r.days_since_activity),
                    "; ".join(r.matched_programs),
                    ev_str,
                    r.recommendation,
                    r.path,
                ]
            )


def export_json(summary: ScanSummary, reports: List[FolderReport], dest_path: Path) -> None:
    """Exporta los resultados del escaneo en formato JSON estructurado."""
    payload = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "mode": "read_only_analysis",
        "scanned_scopes": summary.scanned_scopes,
        "duration_seconds": round(summary.duration_seconds, 2),
        "discovery_stats": {
            "registry_entries": summary.discovery_stats.registry_entries,
            "program_dirs": summary.discovery_stats.program_dirs,
            "appx_packages": summary.discovery_stats.appx_packages,
            "running_processes": summary.discovery_stats.running_processes,
            "start_menu_items": summary.discovery_stats.start_menu_items,
            "path_executables": summary.discovery_stats.path_executables,
        },
        "total_folders_exported": len(reports),
        "total_size_bytes": sum(r.size_bytes for r in reports),
        "folders": [
            {
                "name": r.name,
                "scope": r.scope,
                "path": r.path,
                "category": r.category.value,
                "category_label": r.category.label,
                "confidence": r.confidence,
                "size_bytes": r.size_bytes,
                "size_human": format_size(r.size_bytes),
                "file_count": r.file_count,
                "dir_count": r.dir_count,
                "last_modified": r.last_modified_str,
                "days_since_activity": r.days_since_activity,
                "matched_programs": r.matched_programs,
                "evidences": [{"source": e.source, "detail": e.detail} for e in r.evidences],
                "recommendation": r.recommendation,
                "access_errors": r.access_errors,
            }
            for r in reports
        ],
    }
    dest_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")


def export_html(summary: ScanSummary, reports: List[FolderReport], dest_path: Path) -> None:
    """Exporta un informe HTML visual e interactivo (solo lectura)."""
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    total_size = sum(r.size_bytes for r in reports)
    orphans = [r for r in reports if r.category == Category.LIKELY_ORPHAN]
    reviews = [r for r in reports if r.category == Category.NEEDS_REVIEW]
    installed = [r for r in reports if r.category == Category.INSTALLED_APP]
    protected = [
        r for r in reports if r.category in (Category.SYSTEM_PROTECTED, Category.USER_WHITELISTED)
    ]

    badge_class = {
        Category.LIKELY_ORPHAN: "badge-orphan",
        Category.NEEDS_REVIEW: "badge-review",
        Category.INSTALLED_APP: "badge-installed",
        Category.SYSTEM_PROTECTED: "badge-system",
        Category.USER_WHITELISTED: "badge-whitelist",
    }

    rows_html = []
    for r in reports:
        ev_items = "".join(
            f"<li><strong>{html.escape(e.source)}:</strong> {html.escape(e.detail)}</li>"
            for e in r.evidences[:4]
        )
        rows_html.append(
            f"""
            <tr data-cat="{html.escape(r.category.value)}">
                <td><strong>{html.escape(r.name)}</strong><div class="subpath">{html.escape(r.path)}</div></td>
                <td>{html.escape(r.scope)}</td>
                <td><span class="badge {badge_class[r.category]}">{html.escape(r.category.label)}</span></td>
                <td>{html.escape(r.confidence)}</td>
                <td class="num" data-bytes="{r.size_bytes}">{html.escape(format_size(r.size_bytes))}</td>
                <td>{html.escape(r.last_modified_str)}<div class="subpath">{html.escape(format_age(r.days_since_activity))}</div></td>
                <td class="num">{r.file_count:,}</td>
                <td><ul class="ev">{ev_items}</ul></td>
            </tr>
            """
        )

    doc = f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<title>Informe de análisis AppData - {html.escape(now_str)}</title>
<style>
  body {{ font-family: 'Segoe UI', system-ui, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 28px; }}
  h1 {{ margin: 0 0 6px 0; font-size: 24px; color: #f8fafc; }}
  .meta {{ color: #94a3b8; font-size: 13px; margin-bottom: 22px; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 14px; margin-bottom: 22px; }}
  .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 14px 16px; }}
  .card .label {{ font-size: 12px; color: #94a3b8; text-transform: uppercase; letter-spacing: .04em; }}
  .card .val {{ font-size: 22px; font-weight: 700; margin-top: 6px; }}
  .card .sub {{ font-size: 12px; color: #cbd5e1; margin-top: 2px; }}
  .toolbar {{ display: flex; gap: 10px; margin-bottom: 14px; flex-wrap: wrap; }}
  input, select {{ background: #1e293b; color: #f8fafc; border: 1px solid #334155; border-radius: 8px; padding: 8px 12px; font-size: 13px; }}
  table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 10px; overflow: hidden; font-size: 13px; }}
  th, td {{ padding: 10px 12px; border-bottom: 1px solid #334155; text-align: left; vertical-align: top; }}
  th {{ background: #0b1220; color: #94a3b8; font-weight: 600; position: sticky; top: 0; }}
  tr:hover {{ background: #263449; }}
  .num {{ text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }}
  .subpath {{ font-size: 11px; color: #94a3b8; margin-top: 3px; word-break: break-all; }}
  .badge {{ display: inline-block; padding: 3px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; white-space: nowrap; }}
  .badge-orphan {{ background: rgba(245, 158, 11, .18); color: #fbbf24; border: 1px solid rgba(245, 158, 11, .4); }}
  .badge-review {{ background: rgba(56, 189, 248, .18); color: #38bdf8; border: 1px solid rgba(56, 189, 248, .4); }}
  .badge-installed {{ background: rgba(16, 185, 129, .18); color: #34d399; border: 1px solid rgba(16, 185, 129, .4); }}
  .badge-system {{ background: rgba(148, 163, 184, .18); color: #cbd5e1; border: 1px solid rgba(148, 163, 184, .35); }}
  .badge-whitelist {{ background: rgba(167, 139, 250, .18); color: #c4b5fd; border: 1px solid rgba(167, 139, 250, .4); }}
  ul.ev {{ margin: 0; padding-left: 16px; color: #cbd5e1; font-size: 12px; }}
  ul.ev li {{ margin-bottom: 2px; }}
</style>
</head>
<body>
  <h1>Informe de análisis AppData (Solo lectura)</h1>
  <div class="meta">
    Generado: {html.escape(now_str)} · Ubicaciones: {html.escape(', '.join(summary.scanned_scopes))} · Duración: {summary.duration_seconds:.1f}s ·
    Fuentes: {summary.discovery_stats.registry_entries} Registro, {summary.discovery_stats.program_dirs} Program Files, {summary.discovery_stats.appx_packages} Store/Appx, {summary.discovery_stats.running_processes} Procesos activos
  </div>

  <div class="cards">
    <div class="card"><div class="label">Total carpetas</div><div class="val">{len(reports)}</div><div class="sub">{format_size(total_size)}</div></div>
    <div class="card"><div class="label">Posibles residuos</div><div class="val" style="color:#fbbf24">{len(orphans)}</div><div class="sub">{format_size(sum(r.size_bytes for r in orphans))}</div></div>
    <div class="card"><div class="label">Revisar manualmente</div><div class="val" style="color:#38bdf8">{len(reviews)}</div><div class="sub">{format_size(sum(r.size_bytes for r in reviews))}</div></div>
    <div class="card"><div class="label">Programas instalados</div><div class="val" style="color:#34d399">{len(installed)}</div><div class="sub">{format_size(sum(r.size_bytes for r in installed))}</div></div>
    <div class="card"><div class="label">Protegidas</div><div class="val" style="color:#c4b5fd">{len(protected)}</div><div class="sub">{format_size(sum(r.size_bytes for r in protected))}</div></div>
  </div>

  <div class="toolbar">
    <input id="q" type="search" placeholder="Buscar por nombre, ruta o evidencia..." oninput="filterRows()" style="min-width:280px">
    <select id="cat" onchange="filterRows()">
      <option value="">Todas las categorías</option>
      <option value="likely_orphan">Posible residuo</option>
      <option value="needs_review">Revisar manualmente</option>
      <option value="installed_app">Programa instalado</option>
      <option value="user_whitelisted">Lista blanca (Usuario)</option>
      <option value="system_protected">Protegida (Sistema)</option>
    </select>
  </div>

  <table>
    <thead>
      <tr>
        <th>Carpeta</th>
        <th>Ubicación</th>
        <th>Estado</th>
        <th>Confianza</th>
        <th class="num">Tamaño</th>
        <th>Última actividad</th>
        <th class="num">Archivos</th>
        <th>Evidencias</th>
      </tr>
    </thead>
    <tbody id="tbody">
      {''.join(rows_html)}
    </tbody>
  </table>

<script>
function filterRows() {{
  const q = document.getElementById('q').value.toLowerCase();
  const cat = document.getElementById('cat').value;
  const rows = document.querySelectorAll('#tbody tr');
  for (const r of rows) {{
    const matchCat = !cat || r.dataset.cat === cat;
    const matchQ = !q || r.innerText.toLowerCase().includes(q);
    r.style.display = (matchCat && matchQ) ? '' : 'none';
  }}
}}
</script>
</body>
</html>
"""
    dest_path.write_text(doc, encoding="utf-8")
