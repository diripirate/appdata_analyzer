from __future__ import annotations

import ctypes
import os
import queue
import subprocess
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Dict, List, Optional, Tuple

from . import __version__
from .exporter import export_csv, export_html, export_json
from .models import Category, ChildEntry, FolderReport, ScanSummary, format_age, format_size
from .protected_rules import WhitelistEntry, WhitelistManager
from .scanner import AppDataScanner, list_top_children, reclassify_all


# Paleta moderna oscura (estilo Windows 11 / Slate)
COLORS = {
    "bg": "#0f172a",
    "surface": "#1e293b",
    "surface_alt": "#162033",
    "surface_hover": "#273549",
    "border": "#334155",
    "text": "#f8fafc",
    "text_muted": "#94a3b8",
    "accent": "#6366f1",
    "accent_hover": "#4f46e5",
    "danger": "#ef4444",
    "danger_hover": "#dc2626",
    "orphan": "#fbbf24",
    "orphan_bg": "#2b2416",
    "review": "#38bdf8",
    "review_bg": "#15283a",
    "installed": "#34d399",
    "installed_bg": "#142c28",
    "system": "#94a3b8",
    "system_bg": "#1b2434",
    "whitelist": "#c4b5fd",
    "whitelist_bg": "#241d3a",
    "readonly_bg": "#132a2e",
    "readonly_fg": "#2dd4bf",
}


def enable_windows_dpi_awareness() -> None:
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def open_in_explorer(path: str) -> None:
    if not path or not os.path.exists(path):
        messagebox.showwarning("Ruta no encontrada", f"La carpeta ya no existe:\n{path}")
        return
    try:
        os.startfile(path)
    except OSError:
        subprocess.Popen(["explorer", path])


class WhitelistDialog(tk.Toplevel):
    """Ventana modal para editar la lista blanca del usuario y consultar reglas del sistema."""

    def __init__(self, parent: tk.Tk, whitelist: WhitelistManager, on_change) -> None:
        super().__init__(parent)
        self.whitelist = whitelist
        self.on_change = on_change

        self.title("Gestor de Lista Blanca y Carpetas Protegidas")
        self.geometry("820x560")
        self.minsize(700, 480)
        self.configure(bg=COLORS["bg"])
        self.transient(parent)
        self.grab_set()

        self._build_ui()
        self._refresh_user_list()
        self._refresh_system_list()

    def _build_ui(self) -> None:
        header = tk.Frame(self, bg=COLORS["bg"], padx=16, pady=12)
        header.pack(fill="x")
        tk.Label(
            header,
            text="Lista Blanca y Protección del Sistema",
            bg=COLORS["bg"],
            fg=COLORS["text"],
            font=("Segoe UI", 14, "bold"),
        ).pack(anchor="w")
        tk.Label(
            header,
            text=f"Archivo de excepciones: {self.whitelist.config_path}",
            bg=COLORS["bg"],
            fg=COLORS["text_muted"],
            font=("Segoe UI", 9),
        ).pack(anchor="w", pady=(2, 0))

        notebook = ttk.Notebook(self)
        notebook.pack(fill="both", expand=True, padx=16, pady=(0, 12))

        # Pestaña 1: Excepciones del usuario
        user_tab = tk.Frame(notebook, bg=COLORS["surface"], padx=12, pady=12)
        notebook.add(user_tab, text="  Excepciones del usuario (Editable)  ")

        cols = ("kind", "value", "scope", "note")
        tree_wrap = tk.Frame(user_tab, bg=COLORS["surface"])
        tree_wrap.pack(fill="both", expand=True)

        self.user_tree = ttk.Treeview(tree_wrap, columns=cols, show="headings", height=10)
        self.user_tree.heading("kind", text="Tipo")
        self.user_tree.heading("value", text="Nombre o Ruta")
        self.user_tree.heading("scope", text="Ubicación")
        self.user_tree.heading("note", text="Motivo / Nota")
        self.user_tree.column("kind", width=85, anchor="center")
        self.user_tree.column("value", width=250, anchor="w")
        self.user_tree.column("scope", width=95, anchor="center")
        self.user_tree.column("note", width=280, anchor="w")

        yscroll = ttk.Scrollbar(tree_wrap, orient="vertical", command=self.user_tree.yview)
        self.user_tree.configure(yscrollcommand=yscroll.set)
        self.user_tree.pack(side="left", fill="both", expand=True)
        yscroll.pack(side="right", fill="y")

        # Formulario para añadir regla
        form = tk.Frame(user_tab, bg=COLORS["surface_alt"], padx=10, pady=10, highlightbackground=COLORS["border"], highlightthickness=1)
        form.pack(fill="x", pady=(10, 0))

        tk.Label(form, text="Añadir carpeta protegida:", bg=COLORS["surface_alt"], fg=COLORS["text"], font=("Segoe UI", 9, "bold")).grid(
            row=0, column=0, columnspan=5, sticky="w", pady=(0, 6)
        )

        tk.Label(form, text="Nombre/Ruta:", bg=COLORS["surface_alt"], fg=COLORS["text_muted"], font=("Segoe UI", 9)).grid(row=1, column=0, sticky="w")
        self.val_var = tk.StringVar()
        self.val_entry = ttk.Entry(form, textvariable=self.val_var, width=28)
        self.val_entry.grid(row=1, column=1, sticky="ew", padx=(6, 10))

        tk.Label(form, text="Ubicación:", bg=COLORS["surface_alt"], fg=COLORS["text_muted"], font=("Segoe UI", 9)).grid(row=1, column=2, sticky="w")
        self.scope_var = tk.StringVar(value="ALL")
        self.scope_combo = ttk.Combobox(
            form,
            textvariable=self.scope_var,
            values=["ALL", "Local", "LocalLow", "Roaming"],
            state="readonly",
            width=11,
        )
        self.scope_combo.grid(row=1, column=3, sticky="w", padx=(6, 10))

        tk.Label(form, text="Nota:", bg=COLORS["surface_alt"], fg=COLORS["text_muted"], font=("Segoe UI", 9)).grid(row=2, column=0, sticky="w", pady=(8, 0))
        self.note_var = tk.StringVar()
        self.note_entry = ttk.Entry(form, textvariable=self.note_var, width=42)
        self.note_entry.grid(row=2, column=1, columnspan=3, sticky="ew", padx=(6, 10), pady=(8, 0))

        form.columnconfigure(1, weight=1)

        btn_row = tk.Frame(user_tab, bg=COLORS["surface"])
        btn_row.pack(fill="x", pady=(10, 0))

        self._make_btn(btn_row, "Añadir por nombre", self._add_by_name, primary=True).pack(side="left")
        self._make_btn(btn_row, "Elegir carpeta...", self._add_by_browse).pack(side="left", padx=(8, 0))
        self._make_btn(btn_row, "Eliminar seleccionada", self._remove_selected, danger=True).pack(side="right")

        # Pestaña 2: Reglas del sistema (solo consulta)
        sys_tab = tk.Frame(notebook, bg=COLORS["surface"], padx=12, pady=12)
        notebook.add(sys_tab, text="  Protegidas de Windows (Sistema)  ")

        search_bar = tk.Frame(sys_tab, bg=COLORS["surface"])
        search_bar.pack(fill="x", pady=(0, 8))
        tk.Label(search_bar, text="Filtrar reglas del sistema:", bg=COLORS["surface"], fg=COLORS["text_muted"], font=("Segoe UI", 9)).pack(side="left")
        self.sys_search_var = tk.StringVar()
        self.sys_search_var.trace_add("write", lambda *_: self._refresh_system_list())
        ttk.Entry(search_bar, textvariable=self.sys_search_var, width=32).pack(side="left", padx=(8, 0))

        sys_wrap = tk.Frame(sys_tab, bg=COLORS["surface"])
        sys_wrap.pack(fill="both", expand=True)
        self.sys_tree = ttk.Treeview(sys_wrap, columns=("name", "reason"), show="headings")
        self.sys_tree.heading("name", text="Carpeta protegida")
        self.sys_tree.heading("reason", text="Motivo de protección")
        self.sys_tree.column("name", width=200, anchor="w")
        self.sys_tree.column("reason", width=520, anchor="w")
        sy = ttk.Scrollbar(sys_wrap, orient="vertical", command=self.sys_tree.yview)
        self.sys_tree.configure(yscrollcommand=sy.set)
        self.sys_tree.pack(side="left", fill="both", expand=True)
        sy.pack(side="right", fill="y")

        footer = tk.Frame(self, bg=COLORS["bg"], padx=16)
        footer.pack(fill="x", pady=(0, 12))
        self._make_btn(footer, "Cerrar", self.destroy).pack(side="right")

    @staticmethod
    def _make_btn(parent, text: str, cmd, primary: bool = False, danger: bool = False) -> tk.Button:
        bg = COLORS["accent"] if primary else (COLORS["danger"] if danger else COLORS["surface_hover"])
        abg = COLORS["accent_hover"] if primary else (COLORS["danger_hover"] if danger else COLORS["border"])
        return tk.Button(
            parent,
            text=text,
            command=cmd,
            bg=bg,
            fg=COLORS["text"],
            activebackground=abg,
            activeforeground=COLORS["text"],
            relief="flat",
            bd=0,
            padx=12,
            pady=6,
            cursor="hand2",
            font=("Segoe UI", 9, "bold" if primary else "normal"),
        )

    def _refresh_user_list(self) -> None:
        self.user_tree.delete(*self.user_tree.get_children())
        for idx, entry in enumerate(self.whitelist.entries):
            kind_label = "Ruta exacta" if entry.kind == "path" else "Nombre"
            self.user_tree.insert(
                "",
                "end",
                iid=str(idx),
                values=(kind_label, entry.value, entry.scope, entry.note),
            )

    def _refresh_system_list(self) -> None:
        q = self.sys_search_var.get().strip().lower()
        self.sys_tree.delete(*self.sys_tree.get_children())
        for name, reason in self.whitelist.get_system_rules():
            if not q or q in name.lower() or q in reason.lower():
                self.sys_tree.insert("", "end", values=(name, reason))

    def _add_by_name(self) -> None:
        val = self.val_var.get().strip()
        if not val:
            messagebox.showinfo("Dato requerido", "Introduce el nombre de la carpeta que deseas proteger.", parent=self)
            return
        kind = "path" if ("\\" in val or "/" in val) else "name"
        self.whitelist.add_entry(
            WhitelistEntry(
                kind=kind,
                value=val,
                scope=self.scope_var.get(),
                note=self.note_var.get().strip() or "Protegida manualmente por el usuario.",
            )
        )
        self.val_var.set("")
        self.note_var.set("")
        self._refresh_user_list()
        self.on_change()

    def _add_by_browse(self) -> None:
        initial = os.path.join(os.environ.get("USERPROFILE", ""), "AppData")
        folder = filedialog.askdirectory(parent=self, initialdir=initial, title="Seleccionar carpeta para proteger")
        if not folder:
            return
        note = self.note_var.get().strip() or "Carpeta protegida manualmente."
        self.whitelist.add_entry(
            WhitelistEntry(kind="path", value=os.path.normpath(folder), scope="ALL", note=note)
        )
        self.note_var.set("")
        self._refresh_user_list()
        self.on_change()

    def _remove_selected(self) -> None:
        sel = self.user_tree.selection()
        if not sel:
            return
        indices = sorted((int(i) for i in sel), reverse=True)
        for idx in indices:
            self.whitelist.remove_at(idx)
        self._refresh_user_list()
        self.on_change()


class AppDataInspectorApp(tk.Tk):
    """Aplicación de escritorio para analizar la carpeta AppData en modo solo lectura."""

    def __init__(self) -> None:
        super().__init__()
        self.title(f"AppData Inspector v{__version__} — Analizador de residuos (Solo lectura)")
        self.geometry("1360x820")
        self.minsize(1060, 680)
        self.configure(bg=COLORS["bg"])
        self._apply_window_icon()

        self.whitelist = WhitelistManager()
        self.scanner = AppDataScanner(self.whitelist)
        self.summary: Optional[ScanSummary] = None
        self.all_reports: List[FolderReport] = []
        self.filtered_reports: List[FolderReport] = []
        self.report_by_iid: Dict[str, FolderReport] = {}
        self.selected_report: Optional[FolderReport] = None

        self._scan_thread: Optional[threading.Thread] = None
        self._cancel_event = threading.Event()
        self._ui_queue: queue.Queue = queue.Queue()
        self._child_req_id = 0

        self.sort_col = "size"
        self.sort_reverse = True

        self._configure_styles()
        self._build_layout()
        self._poll_queue()

    def _apply_window_icon(self) -> None:
        try:
            if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
                ico_path = Path(sys._MEIPASS) / "assets" / "app.ico"
            else:
                ico_path = Path(__file__).resolve().parent.parent / "assets" / "app.ico"
            if ico_path.exists():
                self.iconbitmap(default=str(ico_path))
        except Exception:
            pass

    def _configure_styles(self) -> None:
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure(".", background=COLORS["bg"], foreground=COLORS["text"], font=("Segoe UI", 9))
        style.configure("TFrame", background=COLORS["bg"])
        style.configure("Surface.TFrame", background=COLORS["surface"])

        style.configure(
            "Treeview",
            background=COLORS["surface"],
            foreground=COLORS["text"],
            fieldbackground=COLORS["surface"],
            bordercolor=COLORS["border"],
            borderwidth=0,
            rowheight=28,
            font=("Segoe UI", 9),
        )
        style.map(
            "Treeview",
            background=[("selected", "#312e81")],
            foreground=[("selected", "#ffffff")],
        )
        style.configure(
            "Treeview.Heading",
            background=COLORS["surface_alt"],
            foreground=COLORS["text_muted"],
            bordercolor=COLORS["border"],
            relief="flat",
            padding=(8, 6),
            font=("Segoe UI", 9, "bold"),
        )
        style.map(
            "Treeview.Heading",
            background=[("active", COLORS["surface_hover"])],
            foreground=[("active", COLORS["text"])],
        )

        style.configure(
            "TEntry",
            fieldbackground=COLORS["surface_alt"],
            foreground=COLORS["text"],
            insertcolor=COLORS["text"],
            bordercolor=COLORS["border"],
            lightcolor=COLORS["border"],
            darkcolor=COLORS["border"],
            padding=5,
        )
        style.configure(
            "TCombobox",
            fieldbackground=COLORS["surface_alt"],
            background=COLORS["surface_hover"],
            foreground=COLORS["text"],
            arrowcolor=COLORS["text_muted"],
            bordercolor=COLORS["border"],
            padding=4,
        )
        style.map(
            "TCombobox",
            fieldbackground=[("readonly", COLORS["surface_alt"])],
            foreground=[("readonly", COLORS["text"])],
            selectbackground=[("readonly", COLORS["surface_alt"])],
            selectforeground=[("readonly", COLORS["text"])],
        )
        style.configure(
            "TSpinbox",
            fieldbackground=COLORS["surface_alt"],
            background=COLORS["surface_hover"],
            foreground=COLORS["text"],
            arrowcolor=COLORS["text_muted"],
            bordercolor=COLORS["border"],
            padding=4,
        )
        style.configure(
            "Horizontal.TProgressbar",
            troughcolor=COLORS["surface_alt"],
            background=COLORS["accent"],
            bordercolor=COLORS["border"],
            lightcolor=COLORS["accent"],
            darkcolor=COLORS["accent"],
            thickness=8,
        )
        style.configure(
            "TNotebook",
            background=COLORS["bg"],
            bordercolor=COLORS["border"],
            tabmargins=[0, 0, 0, 0],
        )
        style.configure(
            "TNotebook.Tab",
            background=COLORS["surface_alt"],
            foreground=COLORS["text_muted"],
            padding=[12, 6],
            font=("Segoe UI", 9, "bold"),
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", COLORS["surface"])],
            foreground=[("selected", COLORS["text"])],
        )
        style.configure(
            "Vertical.TScrollbar",
            background=COLORS["surface_hover"],
            troughcolor=COLORS["surface_alt"],
            bordercolor=COLORS["surface_alt"],
            arrowcolor=COLORS["text_muted"],
        )

    def _make_button(self, parent, text: str, command, variant: str = "secondary") -> tk.Button:
        palette = {
            "primary": (COLORS["accent"], COLORS["accent_hover"], COLORS["text"], "bold"),
            "danger": (COLORS["danger"], COLORS["danger_hover"], COLORS["text"], "bold"),
            "secondary": (COLORS["surface_hover"], COLORS["border"], COLORS["text"], "normal"),
            "subtle": (COLORS["surface_alt"], COLORS["surface_hover"], COLORS["text"], "normal"),
        }
        bg, abg, fg, weight = palette[variant]
        return tk.Button(
            parent,
            text=text,
            command=command,
            bg=bg,
            fg=fg,
            activebackground=abg,
            activeforeground=fg,
            disabledforeground="#64748b",
            relief="flat",
            bd=0,
            padx=13,
            pady=6,
            cursor="hand2",
            font=("Segoe UI", 9, weight),
        )

    def _build_layout(self) -> None:
        # 1. Barra superior (Título + Controles de escaneo)
        top = tk.Frame(self, bg=COLORS["surface_alt"], padx=18, pady=12, highlightbackground=COLORS["border"], highlightthickness=1)
        top.pack(fill="x")

        title_row = tk.Frame(top, bg=COLORS["surface_alt"])
        title_row.pack(fill="x")

        left_title = tk.Frame(title_row, bg=COLORS["surface_alt"])
        left_title.pack(side="left")

        tk.Label(
            left_title,
            text="AppData Inspector",
            bg=COLORS["surface_alt"],
            fg=COLORS["text"],
            font=("Segoe UI", 16, "bold"),
        ).pack(side="left")

        tk.Label(
            left_title,
            text="  Solo lectura · Sin borrado automático  ",
            bg=COLORS["readonly_bg"],
            fg=COLORS["readonly_fg"],
            font=("Segoe UI", 8, "bold"),
            padx=4,
            pady=3,
        ).pack(side="left", padx=(12, 0))

        right_actions = tk.Frame(title_row, bg=COLORS["surface_alt"])
        right_actions.pack(side="right")

        self.btn_whitelist = self._make_button(right_actions, "Lista blanca", self._open_whitelist_dialog, "secondary")
        self.btn_whitelist.pack(side="left", padx=(0, 8))

        self.btn_export = self._make_button(right_actions, "Exportar informe", self._export_report, "secondary")
        self.btn_export.configure(state="disabled")
        self.btn_export.pack(side="left", padx=(0, 8))

        self.btn_scan = self._make_button(right_actions, "Iniciar escaneo", self._toggle_scan, "primary")
        self.btn_scan.pack(side="left")

        # Segunda fila superior: opciones de alcance y umbral de actividad reciente
        opts_row = tk.Frame(top, bg=COLORS["surface_alt"])
        opts_row.pack(fill="x", pady=(10, 0))

        tk.Label(
            opts_row,
            text="Carpetas a analizar:",
            bg=COLORS["surface_alt"],
            fg=COLORS["text_muted"],
            font=("Segoe UI", 9),
        ).pack(side="left")

        self.scope_vars = {
            "Local": tk.BooleanVar(value=True),
            "LocalLow": tk.BooleanVar(value=True),
            "Roaming": tk.BooleanVar(value=True),
        }
        for scope_name, var in self.scope_vars.items():
            cb = tk.Checkbutton(
                opts_row,
                text=scope_name,
                variable=var,
                bg=COLORS["surface_alt"],
                fg=COLORS["text"],
                selectcolor=COLORS["bg"],
                activebackground=COLORS["surface_alt"],
                activeforeground=COLORS["text"],
                font=("Segoe UI", 9),
                cursor="hand2",
            )
            cb.pack(side="left", padx=(10, 0))

        tk.Label(
            opts_row,
            text="   |   Actividad reciente (días):",
            bg=COLORS["surface_alt"],
            fg=COLORS["text_muted"],
            font=("Segoe UI", 9),
        ).pack(side="left", padx=(10, 6))

        self.recent_days_var = tk.IntVar(value=30)
        self.recent_spin = ttk.Spinbox(
            opts_row,
            from_=1,
            to=3650,
            textvariable=self.recent_days_var,
            width=6,
            command=self._on_reclassify_needed,
        )
        self.recent_spin.pack(side="left")
        self.recent_spin.bind("<Return>", lambda _e: self._on_reclassify_needed())
        self.recent_spin.bind("<FocusOut>", lambda _e: self._on_reclassify_needed())

        tk.Label(
            opts_row,
            text="(carpetas sin coincidencia pero modificadas en este plazo pasan a 'Revisar manualmente')",
            bg=COLORS["surface_alt"],
            fg=COLORS["text_muted"],
            font=("Segoe UI", 8),
        ).pack(side="left", padx=(8, 0))

        # 2. Tarjetas KPI clickeables
        kpi_wrap = tk.Frame(self, bg=COLORS["bg"], padx=18, pady=12)
        kpi_wrap.pack(fill="x")

        self.kpi_cards: Dict[str, Tuple[tk.Label, tk.Label]] = {}
        card_defs = [
            ("ALL", "Total analizado", COLORS["text"]),
            (Category.LIKELY_ORPHAN.value, "Posibles residuos", COLORS["orphan"]),
            (Category.NEEDS_REVIEW.value, "Revisar manualmente", COLORS["review"]),
            (Category.INSTALLED_APP.value, "Programas instalados", COLORS["installed"]),
            ("PROTECTED", "Protegidas (Sistema + Lista blanca)", COLORS["whitelist"]),
        ]
        for idx, (key, title, accent_color) in enumerate(card_defs):
            card = tk.Frame(
                kpi_wrap,
                bg=COLORS["surface"],
                padx=14,
                pady=10,
                highlightbackground=COLORS["border"],
                highlightthickness=1,
                cursor="hand2",
            )
            card.grid(row=0, column=idx, sticky="nsew", padx=(0 if idx == 0 else 10, 0))
            kpi_wrap.columnconfigure(idx, weight=1)

            lbl_t = tk.Label(card, text=title, bg=COLORS["surface"], fg=COLORS["text_muted"], font=("Segoe UI", 8, "bold"), cursor="hand2")
            lbl_t.pack(anchor="w")
            lbl_v = tk.Label(card, text="—", bg=COLORS["surface"], fg=accent_color, font=("Segoe UI", 16, "bold"), cursor="hand2")
            lbl_v.pack(anchor="w", pady=(3, 0))
            lbl_s = tk.Label(card, text="0 B", bg=COLORS["surface"], fg=COLORS["text_muted"], font=("Segoe UI", 9), cursor="hand2")
            lbl_s.pack(anchor="w")

            for widget in (card, lbl_t, lbl_v, lbl_s):
                widget.bind("<Button-1>", lambda _e, k=key: self._on_kpi_click(k))

            self.kpi_cards[key] = (lbl_v, lbl_s)

        # 3. Barra de búsqueda y filtros
        filt = tk.Frame(self, bg=COLORS["bg"], padx=18)
        filt.pack(fill="x", pady=(0, 10))

        tk.Label(filt, text="Buscar:", bg=COLORS["bg"], fg=COLORS["text_muted"]).pack(side="left")
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_: self._apply_filters())
        ttk.Entry(filt, textvariable=self.search_var, width=30).pack(side="left", padx=(6, 14))

        tk.Label(filt, text="Estado:", bg=COLORS["bg"], fg=COLORS["text_muted"]).pack(side="left")
        self.cat_filter_var = tk.StringVar(value="Todas")
        self.cat_combo = ttk.Combobox(
            filt,
            textvariable=self.cat_filter_var,
            state="readonly",
            width=22,
            values=[
                "Todas",
                "Posible residuo",
                "Revisar manualmente",
                "Programa instalado",
                "Lista blanca (Usuario)",
                "Protegida (Sistema)",
                "Protegidas (Sistema + Lista blanca)",
            ],
        )
        self.cat_combo.pack(side="left", padx=(6, 14))
        self.cat_combo.bind("<<ComboboxSelected>>", lambda _e: self._apply_filters())

        tk.Label(filt, text="Ubicación:", bg=COLORS["bg"], fg=COLORS["text_muted"]).pack(side="left")
        self.scope_filter_var = tk.StringVar(value="Todas")
        self.scope_filter_combo = ttk.Combobox(
            filt,
            textvariable=self.scope_filter_var,
            state="readonly",
            width=11,
            values=["Todas", "Local", "LocalLow", "Roaming"],
        )
        self.scope_filter_combo.pack(side="left", padx=(6, 14))
        self.scope_filter_combo.bind("<<ComboboxSelected>>", lambda _e: self._apply_filters())

        tk.Label(filt, text="Tamaño:", bg=COLORS["bg"], fg=COLORS["text_muted"]).pack(side="left")
        self.size_filter_var = tk.StringVar(value="Cualquier tamaño")
        self.size_combo = ttk.Combobox(
            filt,
            textvariable=self.size_filter_var,
            state="readonly",
            width=16,
            values=["Cualquier tamaño", "> 1 MB", "> 10 MB", "> 100 MB", "Solo vacías (0 B)"],
        )
        self.size_combo.pack(side="left", padx=(6, 14))
        self.size_combo.bind("<<ComboboxSelected>>", lambda _e: self._apply_filters())

        self._make_button(filt, "Limpiar filtros", self._reset_filters, "subtle").pack(side="left")

        self.filtered_count_lbl = tk.Label(filt, text="", bg=COLORS["bg"], fg=COLORS["text_muted"], font=("Segoe UI", 9))
        self.filtered_count_lbl.pack(side="right")

        # 4. Área principal dividida: Tabla (izq) + Inspector de carpeta (der)
        paned = tk.PanedWindow(
            self,
            orient="horizontal",
            bg=COLORS["bg"],
            sashwidth=6,
            sashrelief="flat",
            bd=0,
        )
        paned.pack(fill="both", expand=True, padx=18, pady=(0, 10))

        # Panel izquierdo: Treeview
        table_frame = tk.Frame(paned, bg=COLORS["surface"], highlightbackground=COLORS["border"], highlightthickness=1)
        paned.add(table_frame, stretch="always", minsize=620)

        self.columns = [
            ("name", "Carpeta", 190, "w"),
            ("scope", "Ubicación", 82, "center"),
            ("category", "Estado", 150, "w"),
            ("confidence", "Confianza", 76, "center"),
            ("size", "Tamaño", 96, "e"),
            ("activity", "Última actividad", 125, "center"),
            ("files", "Archivos", 75, "e"),
            ("reason", "Coincidencia / Motivo", 260, "w"),
        ]
        self.tree = ttk.Treeview(
            table_frame,
            columns=[c[0] for c in self.columns],
            show="headings",
            selectmode="browse",
        )
        for cid, label, width, anchor in self.columns:
            self.tree.heading(cid, text=label, command=lambda col=cid: self._sort_by(col))
            self.tree.column(cid, width=width, minwidth=60, anchor=anchor)

        self.tree.tag_configure(Category.LIKELY_ORPHAN.value, foreground=COLORS["orphan"], background=COLORS["orphan_bg"])
        self.tree.tag_configure(Category.NEEDS_REVIEW.value, foreground=COLORS["review"], background=COLORS["review_bg"])
        self.tree.tag_configure(Category.INSTALLED_APP.value, foreground=COLORS["installed"], background=COLORS["installed_bg"])
        self.tree.tag_configure(Category.SYSTEM_PROTECTED.value, foreground=COLORS["system"], background=COLORS["system_bg"])
        self.tree.tag_configure(Category.USER_WHITELISTED.value, foreground=COLORS["whitelist"], background=COLORS["whitelist_bg"])

        y_scroll = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        x_scroll = ttk.Scrollbar(table_frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=y_scroll.set, xscrollcommand=x_scroll.set)

        self.tree.grid(row=0, column=0, sticky="nsew")
        y_scroll.grid(row=0, column=1, sticky="ns")
        x_scroll.grid(row=1, column=0, sticky="ew")
        table_frame.rowconfigure(0, weight=1)
        table_frame.columnconfigure(0, weight=1)

        self.tree.bind("<<TreeviewSelect>>", self._on_select_row)
        self.tree.bind("<Double-1>", self._on_double_click_row)
        self.tree.bind("<Button-3>", self._on_right_click_row)

        # Menú contextual clic derecho
        self.ctx_menu = tk.Menu(self, tearoff=0, bg=COLORS["surface_alt"], fg=COLORS["text"], activebackground=COLORS["accent"], activeforeground=COLORS["text"])
        self.ctx_menu.add_command(label="Abrir carpeta en el Explorador", command=self._ctx_open_explorer)
        self.ctx_menu.add_command(label="Copiar ruta completa", command=self._ctx_copy_path)
        self.ctx_menu.add_separator()
        self.ctx_menu.add_command(label="Añadir / Quitar de Lista blanca", command=self._ctx_toggle_whitelist)

        # Panel derecho: Inspector de carpeta
        detail_frame = tk.Frame(paned, bg=COLORS["surface"], padx=14, pady=12, highlightbackground=COLORS["border"], highlightthickness=1)
        paned.add(detail_frame, stretch="never", minsize=340, width=390)

        tk.Label(detail_frame, text="INSPECTOR DE CARPETA", bg=COLORS["surface"], fg=COLORS["text_muted"], font=("Segoe UI", 8, "bold")).pack(anchor="w")

        self.det_name = tk.Label(
            detail_frame,
            text="Selecciona una carpeta",
            bg=COLORS["surface"],
            fg=COLORS["text"],
            font=("Segoe UI", 13, "bold"),
            wraplength=350,
            justify="left",
        )
        self.det_name.pack(anchor="w", pady=(4, 2))

        self.det_badge = tk.Label(
            detail_frame,
            text="Pulsa 'Iniciar escaneo' para analizar AppData",
            bg=COLORS["surface_alt"],
            fg=COLORS["text_muted"],
            font=("Segoe UI", 9, "bold"),
            padx=8,
            pady=3,
        )
        self.det_badge.pack(anchor="w", pady=(2, 8))

        self.det_path = tk.Label(
            detail_frame,
            text="",
            bg=COLORS["surface"],
            fg=COLORS["text_muted"],
            font=("Segoe UI", 8),
            wraplength=355,
            justify="left",
        )
        self.det_path.pack(anchor="w", pady=(0, 8))

        self.det_rec = tk.Label(
            detail_frame,
            text="Esta herramienta funciona exclusivamente en modo solo lectura: analiza, clasifica y te permite abrir carpetas en el Explorador o exportar informes sin borrar ningún archivo automáticamente.",
            bg=COLORS["surface_alt"],
            fg=COLORS["text"],
            font=("Segoe UI", 9),
            wraplength=345,
            justify="left",
            padx=10,
            pady=8,
        )
        self.det_rec.pack(fill="x", pady=(0, 10))

        # Cuadrícula de métricas
        metrics = tk.Frame(detail_frame, bg=COLORS["surface"])
        metrics.pack(fill="x", pady=(0, 10))
        self.metric_labels: Dict[str, tk.Label] = {}
        metric_defs = [("size", "Tamaño"), ("files", "Archivos"), ("dirs", "Subcarpetas"), ("age", "Actividad")]
        for i, (mkey, mlabel) in enumerate(metric_defs):
            box = tk.Frame(metrics, bg=COLORS["surface_alt"], padx=8, pady=6)
            box.grid(row=i // 2, column=i % 2, sticky="ew", padx=(0 if i % 2 == 0 else 6, 0), pady=(0 if i < 2 else 6, 0))
            metrics.columnconfigure(i % 2, weight=1)
            tk.Label(box, text=mlabel, bg=COLORS["surface_alt"], fg=COLORS["text_muted"], font=("Segoe UI", 8)).pack(anchor="w")
            val_lbl = tk.Label(box, text="—", bg=COLORS["surface_alt"], fg=COLORS["text"], font=("Segoe UI", 10, "bold"))
            val_lbl.pack(anchor="w")
            self.metric_labels[mkey] = val_lbl

        # Evidencias
        tk.Label(detail_frame, text="Evidencias de clasificación:", bg=COLORS["surface"], fg=COLORS["text_muted"], font=("Segoe UI", 8, "bold")).pack(anchor="w")
        self.ev_text = tk.Text(
            detail_frame,
            height=6,
            bg=COLORS["surface_alt"],
            fg=COLORS["text"],
            relief="flat",
            font=("Segoe UI", 8),
            wrap="word",
            padx=8,
            pady=6,
            state="disabled",
        )
        self.ev_text.pack(fill="x", pady=(4, 10))

        # Elementos más pesados dentro
        tk.Label(detail_frame, text="Contenido más pesado (top 15):", bg=COLORS["surface"], fg=COLORS["text_muted"], font=("Segoe UI", 8, "bold")).pack(anchor="w")
        child_wrap = tk.Frame(detail_frame, bg=COLORS["surface_alt"])
        child_wrap.pack(fill="both", expand=True, pady=(4, 10))

        self.child_tree = ttk.Treeview(child_wrap, columns=("item", "size"), show="headings", height=6)
        self.child_tree.heading("item", text="Elemento")
        self.child_tree.heading("size", text="Tamaño")
        self.child_tree.column("item", width=230, anchor="w")
        self.child_tree.column("size", width=90, anchor="e")
        cy = ttk.Scrollbar(child_wrap, orient="vertical", command=self.child_tree.yview)
        self.child_tree.configure(yscrollcommand=cy.set)
        self.child_tree.pack(side="left", fill="both", expand=True)
        cy.pack(side="right", fill="y")

        # Botones de acción no destructivos
        det_btns = tk.Frame(detail_frame, bg=COLORS["surface"])
        det_btns.pack(fill="x")

        self.btn_open_dir = self._make_button(det_btns, "Abrir en Explorador", self._ctx_open_explorer, "primary")
        self.btn_open_dir.configure(state="disabled")
        self.btn_open_dir.pack(side="left", fill="x", expand=True)

        self.btn_toggle_wl = self._make_button(det_btns, "Proteger en Lista blanca", self._ctx_toggle_whitelist, "secondary")
        self.btn_toggle_wl.configure(state="disabled")
        self.btn_toggle_wl.pack(side="left", padx=(6, 0))

        self.btn_copy_path = self._make_button(det_btns, "Copiar", self._ctx_copy_path, "subtle")
        self.btn_copy_path.configure(state="disabled")
        self.btn_copy_path.pack(side="left", padx=(6, 0))

        # 5. Barra inferior de estado y progreso
        bottom = tk.Frame(self, bg=COLORS["surface_alt"], padx=18, pady=8, highlightbackground=COLORS["border"], highlightthickness=1)
        bottom.pack(fill="x")

        self.status_lbl = tk.Label(
            bottom,
            text="Listo para escanear AppData (Local, LocalLow y Roaming).",
            bg=COLORS["surface_alt"],
            fg=COLORS["text_muted"],
            font=("Segoe UI", 9),
        )
        self.status_lbl.pack(side="left")

        self.progress = ttk.Progressbar(bottom, mode="determinate", length=260)
        self.progress.pack(side="right")

        self._update_heading_arrows()

    # ---------------------- Escaneo en segundo plano ----------------------

    def _toggle_scan(self) -> None:
        if self._scan_thread and self._scan_thread.is_alive():
            self._cancel_event.set()
            self.status_lbl.configure(text="Cancelando escaneo...")
            return

        selected_scopes = [k for k, v in self.scope_vars.items() if v.get()]
        if not selected_scopes:
            messagebox.showwarning("Sin ubicaciones", "Marca al menos una ubicación (Local, LocalLow o Roaming).")
            return

        try:
            recent_days = max(1, int(self.recent_days_var.get()))
        except (ValueError, tk.TclError):
            recent_days = 30
            self.recent_days_var.set(30)

        self._cancel_event.clear()
        self.btn_scan.configure(text="Cancelar", bg=COLORS["danger"], activebackground=COLORS["danger_hover"])
        self.btn_export.configure(state="disabled")
        self.progress.configure(mode="indeterminate")
        self.progress.start(12)
        self.status_lbl.configure(text="Iniciando descubrimiento de programas instalados...")

        def run() -> None:
            def on_progress(msg: str, done: int, total: int, phase: str) -> None:
                self._ui_queue.put(("progress", msg, done, total, phase))

            try:
                summary = self.scanner.scan(
                    scopes=selected_scopes,
                    recent_days_threshold=recent_days,
                    cancel_event=self._cancel_event,
                    progress_cb=on_progress,
                )
                self._ui_queue.put(("done", summary))
            except Exception as exc:
                self._ui_queue.put(("error", str(exc)))

        self._scan_thread = threading.Thread(target=run, daemon=True)
        self._scan_thread.start()

    def _poll_queue(self) -> None:
        try:
            while True:
                item = self._ui_queue.get_nowait()
                kind = item[0]
                if kind == "progress":
                    _, msg, done, total, phase = item
                    if phase == "index":
                        self.status_lbl.configure(text=msg)
                    else:
                        if str(self.progress.cget("mode")) != "determinate":
                            self.progress.stop()
                            self.progress.configure(mode="determinate")
                        self.progress.configure(maximum=max(1, total), value=done)
                        self.status_lbl.configure(text=f"Analizando ({done}/{total}): {msg}")
                elif kind == "done":
                    _, summary = item
                    self._on_scan_finished(summary)
                elif kind == "error":
                    _, err_msg = item
                    self._reset_scan_ui()
                    self.status_lbl.configure(text=f"Error durante el escaneo: {err_msg}")
                    messagebox.showerror("Error en el escaneo", err_msg)
                elif kind == "children":
                    _, req_id, children = item
                    if req_id == self._child_req_id:
                        self._populate_children(children)
        except queue.Empty:
            pass
        self.after(80, self._poll_queue)

    def _reset_scan_ui(self) -> None:
        self.progress.stop()
        self.progress.configure(mode="determinate", value=0)
        self.btn_scan.configure(text="Iniciar escaneo", bg=COLORS["accent"], activebackground=COLORS["accent_hover"])

    def _on_scan_finished(self, summary: ScanSummary) -> None:
        self._reset_scan_ui()
        self.summary = summary
        self.all_reports = list(summary.folders)
        self.btn_export.configure(state="normal" if self.all_reports else "disabled")

        st = summary.discovery_stats
        state_word = "Escaneo cancelado" if summary.cancelled else "Escaneo completado"
        self.status_lbl.configure(
            text=(
                f"{state_word} en {summary.duration_seconds:.1f}s · {len(self.all_reports)} carpetas · "
                f"Fuentes: {st.registry_entries} Registro, {st.program_dirs} Program Files, "
                f"{st.appx_packages} Store/Appx, {st.running_processes} procesos activos"
            )
        )
        self._update_kpis()
        self._apply_filters()

    # ---------------------- Reclasificación y filtros ----------------------

    def _on_reclassify_needed(self) -> None:
        if not self.all_reports or self.scanner.last_index is None:
            return
        try:
            recent_days = max(1, int(self.recent_days_var.get()))
        except (ValueError, tk.TclError):
            return
        prev_path = self.selected_report.path if self.selected_report else None
        self.all_reports = reclassify_all(
            self.all_reports,
            self.scanner.last_index,
            self.whitelist,
            recent_days_threshold=recent_days,
        )
        if self.summary is not None:
            self.summary.folders = self.all_reports
        self._update_kpis()
        self._apply_filters(preserve_path=prev_path)

    def _update_kpis(self) -> None:
        total_n = len(self.all_reports)
        total_b = sum(r.size_bytes for r in self.all_reports)
        self.kpi_cards["ALL"][0].configure(text=str(total_n))
        self.kpi_cards["ALL"][1].configure(text=format_size(total_b))

        for cat in (Category.LIKELY_ORPHAN, Category.NEEDS_REVIEW, Category.INSTALLED_APP):
            subset = [r for r in self.all_reports if r.category == cat]
            self.kpi_cards[cat.value][0].configure(text=str(len(subset)))
            self.kpi_cards[cat.value][1].configure(text=format_size(sum(r.size_bytes for r in subset)))

        prot = [
            r for r in self.all_reports if r.category in (Category.SYSTEM_PROTECTED, Category.USER_WHITELISTED)
        ]
        self.kpi_cards["PROTECTED"][0].configure(text=str(len(prot)))
        self.kpi_cards["PROTECTED"][1].configure(text=format_size(sum(r.size_bytes for r in prot)))

    def _on_kpi_click(self, key: str) -> None:
        mapping = {
            "ALL": "Todas",
            Category.LIKELY_ORPHAN.value: "Posible residuo",
            Category.NEEDS_REVIEW.value: "Revisar manualmente",
            Category.INSTALLED_APP.value: "Programa instalado",
            "PROTECTED": "Protegidas (Sistema + Lista blanca)",
        }
        self.cat_filter_var.set(mapping.get(key, "Todas"))
        self._apply_filters()

    def _reset_filters(self) -> None:
        self.search_var.set("")
        self.cat_filter_var.set("Todas")
        self.scope_filter_var.set("Todas")
        self.size_filter_var.set("Cualquier tamaño")
        self._apply_filters()

    def _apply_filters(self, preserve_path: Optional[str] = None) -> None:
        q = self.search_var.get().strip().lower()
        cat_f = self.cat_filter_var.get()
        scope_f = self.scope_filter_var.get()
        size_f = self.size_filter_var.get()

        result: List[FolderReport] = []
        for r in self.all_reports:
            if scope_f != "Todas" and r.scope != scope_f:
                continue

            if cat_f == "Protegidas (Sistema + Lista blanca)":
                if r.category not in (Category.SYSTEM_PROTECTED, Category.USER_WHITELISTED):
                    continue
            elif cat_f != "Todas" and r.category.label != cat_f:
                continue

            if size_f == "> 1 MB" and r.size_bytes <= 1024 * 1024:
                continue
            elif size_f == "> 10 MB" and r.size_bytes <= 10 * 1024 * 1024:
                continue
            elif size_f == "> 100 MB" and r.size_bytes <= 100 * 1024 * 1024:
                continue
            elif size_f == "Solo vacías (0 B)" and (r.size_bytes > 0 or r.file_count > 0):
                continue

            if q:
                haystack = " ".join(
                    [
                        r.name,
                        r.path,
                        r.scope,
                        r.category.label,
                        " ".join(r.matched_programs),
                        " ".join(f"{e.source} {e.detail}" for e in r.evidences),
                    ]
                ).lower()
                if q not in haystack:
                    continue

            result.append(r)

        self.filtered_reports = self._sort_list(result)
        self._render_table(preserve_path=preserve_path)

    def _sort_list(self, items: List[FolderReport]) -> List[FolderReport]:
        key_funcs = {
            "name": lambda r: r.name.lower(),
            "scope": lambda r: (r.scope, r.name.lower()),
            "category": lambda r: (r.category.sort_order, -r.size_bytes),
            "confidence": lambda r: {"Alta": 0, "Media": 1, "Baja": 2}.get(r.confidence, 3),
            "size": lambda r: r.size_bytes,
            "activity": lambda r: r.last_modified,
            "files": lambda r: r.file_count,
            "reason": lambda r: r.primary_reason.lower(),
        }
        fn = key_funcs.get(self.sort_col, lambda r: r.size_bytes)
        return sorted(items, key=fn, reverse=self.sort_reverse)

    def _sort_by(self, col: str) -> None:
        if self.sort_col == col:
            self.sort_reverse = not self.sort_reverse
        else:
            self.sort_col = col
            self.sort_reverse = col in {"size", "files", "activity"}
        self._update_heading_arrows()
        self.filtered_reports = self._sort_list(self.filtered_reports)
        self._render_table()

    def _update_heading_arrows(self) -> None:
        for cid, label, _, _ in self.columns:
            arrow = ""
            if cid == self.sort_col:
                arrow = " ▼" if self.sort_reverse else " ▲"
            self.tree.heading(cid, text=label + arrow)

    def _render_table(self, preserve_path: Optional[str] = None) -> None:
        self.tree.delete(*self.tree.get_children())
        self.report_by_iid.clear()
        select_iid = None

        for idx, r in enumerate(self.filtered_reports):
            iid = f"row_{idx}"
            self.report_by_iid[iid] = r
            self.tree.insert(
                "",
                "end",
                iid=iid,
                tags=(r.category.value,),
                values=(
                    r.name,
                    r.scope,
                    r.category.label,
                    r.confidence,
                    format_size(r.size_bytes),
                    format_age(r.days_since_activity),
                    f"{r.file_count:,}",
                    r.primary_reason,
                ),
            )
            if preserve_path and r.path == preserve_path:
                select_iid = iid

        shown_size = sum(r.size_bytes for r in self.filtered_reports)
        self.filtered_count_lbl.configure(
            text=f"Mostrando {len(self.filtered_reports)} de {len(self.all_reports)} carpetas ({format_size(shown_size)})"
        )

        if select_iid:
            self.tree.selection_set(select_iid)
            self.tree.see(select_iid)
            self._show_details(self.report_by_iid[select_iid])

    # ---------------------- Panel de detalles e inspección ----------------------

    def _on_select_row(self, _event=None) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        report = self.report_by_iid.get(sel[0])
        if report:
            self._show_details(report)

    def _on_double_click_row(self, _event=None) -> None:
        if self.selected_report:
            open_in_explorer(self.selected_report.path)

    def _on_right_click_row(self, event) -> None:
        row_id = self.tree.identify_row(event.y)
        if row_id:
            self.tree.selection_set(row_id)
            report = self.report_by_iid.get(row_id)
            if report:
                self._show_details(report)
                is_wl = self.whitelist.match_user_whitelist(report.name, report.path, report.scope) is not None
                self.ctx_menu.entryconfigure(
                    3,
                    label="Quitar de Lista blanca" if is_wl else "Proteger en Lista blanca",
                )
                self.ctx_menu.tk_popup(event.x_root, event.y_root)

    def _show_details(self, r: FolderReport) -> None:
        self.selected_report = r
        self.det_name.configure(text=r.name)
        self.det_path.configure(text=r.path)

        badge_palette = {
            Category.LIKELY_ORPHAN: (COLORS["orphan_bg"], COLORS["orphan"]),
            Category.NEEDS_REVIEW: (COLORS["review_bg"], COLORS["review"]),
            Category.INSTALLED_APP: (COLORS["installed_bg"], COLORS["installed"]),
            Category.SYSTEM_PROTECTED: (COLORS["system_bg"], COLORS["system"]),
            Category.USER_WHITELISTED: (COLORS["whitelist_bg"], COLORS["whitelist"]),
        }
        bg_c, fg_c = badge_palette[r.category]
        self.det_badge.configure(
            text=f" {r.category.label} · {r.scope} · Confianza {r.confidence} ",
            bg=bg_c,
            fg=fg_c,
        )
        self.det_rec.configure(text=r.recommendation)

        self.metric_labels["size"].configure(text=format_size(r.size_bytes))
        self.metric_labels["files"].configure(text=f"{r.file_count:,}")
        self.metric_labels["dirs"].configure(text=f"{r.dir_count:,}")
        self.metric_labels["age"].configure(text=f"{format_age(r.days_since_activity)}\n({r.last_modified_str})")

        self.ev_text.configure(state="normal")
        self.ev_text.delete("1.0", "end")
        if r.evidences:
            for ev in r.evidences:
                self.ev_text.insert("end", f"• [{ev.source}] {ev.detail}\n")
        else:
            self.ev_text.insert("end", "Sin evidencias adicionales.\n")
        if r.access_errors > 0:
            self.ev_text.insert("end", f"\nNota: {r.access_errors} elementos no pudieron leerse por permisos de Windows.\n")
        self.ev_text.configure(state="disabled")

        self.btn_open_dir.configure(state="normal")
        self.btn_copy_path.configure(state="normal")
        self.btn_toggle_wl.configure(state="normal")

        is_wl = self.whitelist.match_user_whitelist(r.name, r.path, r.scope) is not None
        self.btn_toggle_wl.configure(text="Quitar de Lista blanca" if is_wl else "Proteger en Lista blanca")

        # Cargar contenido interno en hilo secundario para no bloquear UI
        self._child_req_id += 1
        req_id = self._child_req_id
        self.child_tree.delete(*self.child_tree.get_children())
        self.child_tree.insert("", "end", values=("Calculando contenido...", ""))

        def load_children(path: str, rid: int) -> None:
            items = list_top_children(path, limit=15)
            self._ui_queue.put(("children", rid, items))

        threading.Thread(target=load_children, args=(r.path, req_id), daemon=True).start()

    def _populate_children(self, children: List[ChildEntry]) -> None:
        self.child_tree.delete(*self.child_tree.get_children())
        if not children:
            self.child_tree.insert("", "end", values=("(Carpeta vacía o acceso restringido)", "0 B"))
            return
        for c in children:
            prefix = "📁 " if c.is_dir else "📄 "
            self.child_tree.insert("", "end", values=(prefix + c.name, format_size(c.size_bytes)))

    # ---------------------- Acciones no destructivas ----------------------

    def _ctx_open_explorer(self) -> None:
        if self.selected_report:
            open_in_explorer(self.selected_report.path)

    def _ctx_copy_path(self) -> None:
        if self.selected_report:
            self.clipboard_clear()
            self.clipboard_append(self.selected_report.path)
            self.status_lbl.configure(text=f"Ruta copiada al portapapeles: {self.selected_report.path}")

    def _ctx_toggle_whitelist(self) -> None:
        r = self.selected_report
        if not r:
            return
        existing = self.whitelist.match_user_whitelist(r.name, r.path, r.scope)
        if existing is not None:
            self.whitelist.remove_matching(r.name, r.path, r.scope)
            self.status_lbl.configure(text=f"'{r.name}' eliminada de tu lista blanca.")
        else:
            self.whitelist.add_entry(
                WhitelistEntry(
                    kind="name",
                    value=r.name,
                    scope=r.scope,
                    note="Añadida desde el inspector de AppData.",
                )
            )
            self.status_lbl.configure(text=f"'{r.name}' ({r.scope}) añadida a tu lista blanca.")
        self._on_reclassify_needed()

    def _open_whitelist_dialog(self) -> None:
        WhitelistDialog(self, self.whitelist, on_change=self._on_reclassify_needed)

    def _export_report(self) -> None:
        if not self.summary or not self.all_reports:
            return

        # Preguntar si exportar solo la vista filtrada cuando hay filtros activos
        reports_to_export = self.all_reports
        if len(self.filtered_reports) != len(self.all_reports):
            only_filtered = messagebox.askyesnocancel(
                "Alcance del informe",
                f"Actualmente hay filtros activos ({len(self.filtered_reports)} de {len(self.all_reports)} carpetas visibles).\n\n"
                "• Sí: Exportar solo las carpetas visibles filtradas\n"
                "• No: Exportar todas las carpetas analizadas",
            )
            if only_filtered is None:
                return
            if only_filtered:
                reports_to_export = self.filtered_reports

        file_path = filedialog.asksaveasfilename(
            title="Guardar informe de análisis AppData",
            defaultextension=".html",
            initialfile="informe_appdata.html",
            filetypes=[
                ("Informe HTML interactivo", "*.html"),
                ("Archivo CSV (Excel)", "*.csv"),
                ("Datos JSON", "*.json"),
            ],
        )
        if not file_path:
            return

        dest = Path(file_path)
        ext = dest.suffix.lower()
        try:
            if ext == ".csv":
                export_csv(self.summary, reports_to_export, dest)
            elif ext == ".json":
                export_json(self.summary, reports_to_export, dest)
            else:
                export_html(self.summary, reports_to_export, dest)
            self.status_lbl.configure(text=f"Informe exportado correctamente: {dest}")
            if ext == ".html" and messagebox.askyesno("Informe guardado", f"Informe guardado en:\n{dest}\n\n¿Deseas abrirlo ahora en el navegador?"):
                os.startfile(str(dest))
        except OSError as exc:
            messagebox.showerror("Error al exportar", f"No se pudo guardar el informe:\n{exc}")


def launch_app() -> None:
    enable_windows_dpi_awareness()
    app = AppDataInspectorApp()
    app.mainloop()
