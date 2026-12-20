"""Desktop GUI for IOC Phantom — v10.4 dashboard layout."""

from __future__ import annotations

import logging
import os
import queue
import subprocess
import sys
import threading
import traceback
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

import customtkinter as ctk

from ioc_hunter_ai_combined import (
    APP_NAME,
    APP_VERSION,
    CACHE_PATH,
    CONFIG_PATH,
    LOG,
    REPORTS_DIR,
    PCloudCredentialsNeeded,
    check_keys,
    classify_input,
    client_brief,
    explain_encoded_command,
    find_config,
    get_pcloud_credentials,
    load_config,
    parse_pcloud_code,
    run_lookup,
    save_local_config_fields,
    save_pcloud_credentials,
)
from ioc_phantom.batch import (
    BATCH_CAP,
    combined_brief,
    format_batch_csv,
    format_batch_markdown,
    parse_batch_text,
    pending_row,
    row_from_result,
)
from ioc_phantom.budgets import budget_status
from ioc_phantom.config_merge import FIELD_TO_CFG
from ioc_phantom.history import history_list
from ioc_phantom.iocs import parse_ioc_row


def _ui_font(prefer: tuple[str, ...], fallback: str) -> str:
    """Pick the first installed family so Linux/macOS still get a readable UI."""
    try:
        from tkinter import font as tkfont
        available = {name.lower() for name in tkfont.families()}
        for name in prefer:
            if name.lower() in available:
                return name
    except Exception:
        pass
    return fallback

# Spectral dark theme — charcoal + cyan accent
UI = {
    "bg": "#0b1016",
    "panel": "#121923",
    "panel_hi": "#1a2533",
    "select": "#1d3340",
    "border": "#243041",
    "text": "#e8eef6",
    "muted": "#8b9bb0",
    "accent": "#5eead4",
    "accent_dim": "#2dd4bf",
    "accent_fg": "#042f2e",
}

# band -> (badge bg, text color)
BAND_COLORS = {
    "HIGH": ("#4c1d24", "#fda4af"),
    "MEDIUM": ("#4a2c10", "#fdba74"),
    "LOW": ("#12341f", "#86efac"),
    "UNKNOWN": ("#1a2533", "#cbd5e1"),
}

NO_KEYS_MSG = (
    "No API keys found. Either put a config.json next to the app (see CONFIG.md),\n"
    "or enter a password-protected pCloud link that holds the same JSON."
)

# source state -> (dot color, metric text color)
LIGHT = {
    "ok": ("#4ade80", UI["text"]),
    "miss": ("#facc15", UI["muted"]),
    "error": ("#f87171", "#fca5a5"),
}

# Sources whose row click copies a client-ready snippet
COPYABLE = {"VirusTotal", "AbuseIPDB"}

ABUSE_FIELDS = {
    "confidence": "Abuse Confidence",
    "reports": "Total Reports",
    "country": "Country",
    "isp": "ISP",
    "usage": "Usage Type",
    "domain": "Domain",
}


def _strip_heading(text: str, headings: tuple[str, ...]) -> str:
    body = (text or "").strip()
    lower = body.lower()
    for heading in headings:
        if lower.startswith(heading.lower()):
            return body[len(heading) :].lstrip(":\n ")
    return body


def _strip_ioc_label(text: str) -> str:
    return _strip_heading((text or "").strip(), ("IOCs (defanged)", "IOCs"))


def _source_state(result: dict) -> str:
    if result.get("error"):
        return "error"
    if result.get("found"):
        return "ok"
    return "miss"


def _int(value) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def source_metric(result: dict) -> str:
    """Short headline number for the source list."""
    state = _source_state(result)
    if state == "error":
        return "error"
    source = str(result.get("source") or "")
    engines = _int(result.get("engines"))
    if engines is not None and engines > 0:
        return f"{_int(result.get('malicious')) or 0}/{engines}"
    score = _int(result.get("abuse_score"))
    if score is not None and source == "AbuseIPDB":
        return f"{score}/100"
    if state == "miss":
        return "not found"
    if source == "URLScan":
        mal = _int(result.get("malicious_scans")) or 0
        return f"{mal} malicious" if mal else f"{_int(result.get('scans')) or 0} scans"
    if source == "Pulsedive":
        return str(result.get("risk") or "found")[:18]
    if source == "IPinfo":
        return str(result.get("asn") or "found")[:18]
    if source.startswith("URLhaus") and _int(result.get("url_count")) is not None:
        n = _int(result.get("url_count")) or 0
        return f"{n} download URLs"
    if source == "Shodan" and result.get("org"):
        return str(result.get("org"))[:18]
    for key in ("classification", "verdict"):
        val = str(result.get(key) or "").strip()
        if val:
            return val[:18]
    pulses = result.get("pulses")
    if isinstance(pulses, int):
        return f"{pulses} pulses"
    if isinstance(pulses, list):
        return f"{len(pulses)} pulses"
    family = str(result.get("family") or "").strip()
    return family[:18] if family else "found"


def _md_cell(value: str) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ").strip()


def copy_snippet(result: dict, indicator: str = "") -> str:
    """Client-ready text for VirusTotal / AbuseIPDB. '' when there is nothing to copy."""
    source = str(result.get("source") or "")
    state = _source_state(result)
    if source == "VirusTotal":
        if state == "error":
            return ""
        engines = _int(result.get("engines"))
        if engines is not None:
            return f"VT Score: {_int(result.get('malicious')) or 0}/{engines}"
        if state == "miss":
            return "VT Score: not found"
        return ""
    if source == "AbuseIPDB":
        if result.get("error"):
            return ""
        rows: list[tuple[str, str]] = []
        if indicator:
            rows.append(("IP Address", indicator))
        for line in result.get("lines") or []:
            key, sep, val = str(line).partition(":")
            if not sep:
                continue
            field = key.strip().lower()
            # Verbose recent-report headers and dated lines stay in the details
            # pane. Copy keeps the original field table only.
            if field not in ABUSE_FIELDS:
                continue
            rows.append((ABUSE_FIELDS[field], val.strip()))
        if not rows:
            return ""
        out = ["| Field | Value |", "|---|---|"]
        out += [f"| {_md_cell(k)} | {_md_cell(v)} |" for k, v in rows]
        return "\n".join(out)
    return ""


STATUS_RE = __import__("re").compile(r"^\[(?:\+|!|\*)\]")


class GuiStatusHandler(logging.Handler):
    def __init__(self, q: queue.Queue[str]) -> None:
        super().__init__(level=logging.INFO)
        self.q = q
        self.setFormatter(logging.Formatter("%(message)s"))

    def emit(self, record: logging.LogRecord) -> None:
        try:
            msg = self.format(record).strip()
            if msg:
                # Full stream for the Log tab; progress flag for the footer.
                self.q.put_nowait((msg, bool(STATUS_RE.match(msg))))
        except Exception:
            pass


class CmdDecoderDialog(ctk.CTkToplevel):
    """Paste Base64 / PowerShell -EncodedCommand; get one-paragraph explain + danger score."""

    def __init__(self, master: "PhantomApp") -> None:
        super().__init__(master)
        self.master_app = master
        self.title(f"{APP_NAME} — CMD Decoder")
        self.geometry("780x620")
        self.minsize(640, 520)
        self.configure(fg_color=UI["bg"])
        self.transient(master)
        self.grab_set()
        self._busy = False
        self._result_q: queue.Queue = queue.Queue()
        self._last = None

        sans = master._sans
        mono = master._mono
        pad = {"padx": 16, "pady": 8}

        ctk.CTkLabel(
            self,
            text="Paste a Base64 / PowerShell -EncodedCommand blob (or plain cmd). Never executes.",
            font=master._small,
            text_color=UI["muted"],
            wraplength=720,
            justify="left",
            anchor="w",
        ).pack(fill="x", **pad)

        self.input = ctk.CTkTextbox(
            self, height=120, font=mono, fg_color=UI["panel"], border_color=UI["border"],
            border_width=1, text_color=UI["text"], wrap="word",
        )
        self.input.pack(fill="x", padx=16, pady=(0, 8))

        row = ctk.CTkFrame(self, fg_color="transparent")
        row.pack(fill="x", padx=16, pady=(0, 8))
        self.decode_btn = ctk.CTkButton(
            row, text="Decode", width=100, height=32, command=self._decode,
            fg_color=UI["accent_dim"], hover_color=UI["accent"], text_color=UI["accent_fg"],
            font=master._sans_bold,
        )
        self.decode_btn.pack(side="left")
        self.paste_btn = ctk.CTkButton(
            row, text="Paste", width=80, height=32, command=self._paste,
            fg_color=UI["panel_hi"], hover_color=UI["border"], text_color=UI["text"],
            border_width=1, border_color=UI["border"], font=sans,
        )
        self.paste_btn.pack(side="left", padx=(8, 0))
        self.copy_btn = ctk.CTkButton(
            row, text="Copy result", width=100, height=32, command=self._copy,
            fg_color=UI["panel_hi"], hover_color=UI["border"], text_color=UI["text"],
            border_width=1, border_color=UI["border"], font=sans, state="disabled",
        )
        self.copy_btn.pack(side="right")

        score_row = ctk.CTkFrame(self, fg_color="transparent")
        score_row.pack(fill="x", padx=16, pady=(4, 4))
        ctk.CTkLabel(score_row, text="DANGER", font=master._cap, text_color=UI["muted"]).pack(side="left")
        self.score_lbl = ctk.CTkLabel(score_row, text="—", font=master._family, text_color=UI["text"])
        self.score_lbl.pack(side="left", padx=(10, 8))
        self.band_lbl = ctk.CTkLabel(
            score_row, text="  —  ", font=master._sans_bold, corner_radius=6,
            fg_color=BAND_COLORS["UNKNOWN"][0], text_color=BAND_COLORS["UNKNOWN"][1], height=26,
        )
        self.band_lbl.pack(side="left")
        self.src_lbl = ctk.CTkLabel(score_row, text="", font=master._small, text_color=UI["muted"])
        self.src_lbl.pack(side="right")

        ctk.CTkLabel(self, text="DECODED COMMAND", font=master._cap, text_color=UI["muted"],
                     anchor="w").pack(fill="x", padx=16, pady=(8, 2))
        self.decoded = ctk.CTkTextbox(
            self, height=140, font=mono, fg_color=UI["panel"], border_color=UI["border"],
            border_width=1, text_color=UI["text"], wrap="word",
        )
        self.decoded.pack(fill="both", expand=True, padx=16, pady=(0, 8))
        self.decoded.configure(state="disabled")

        ctk.CTkLabel(self, text="EXPLANATION", font=master._cap, text_color=UI["muted"],
                     anchor="w").pack(fill="x", padx=16, pady=(4, 2))
        self.explain = ctk.CTkTextbox(
            self, height=110, font=master._body, fg_color=UI["panel"], border_color=UI["border"],
            border_width=1, text_color=UI["text"], wrap="word",
        )
        self.explain.pack(fill="both", expand=True, padx=16, pady=(0, 16))
        self.explain.configure(state="disabled")

        self.after(120, self._poll)
        self.protocol("WM_DELETE_WINDOW", self._close)

    def _write(self, box: ctk.CTkTextbox, text: str) -> None:
        box.configure(state="normal")
        box.delete("1.0", "end")
        if text:
            box.insert("1.0", text)
        box.configure(state="disabled")

    def _paste(self) -> None:
        try:
            clip = self.clipboard_get()
        except Exception:
            return
        self.input.delete("1.0", "end")
        self.input.insert("1.0", clip.strip())

    def _copy(self) -> None:
        if not self._last:
            return
        a = self._last
        text = (
            f"Danger: {a.score}/100 ({a.band})\n"
            f"Source: {a.source}\n\n"
            f"Decoded:\n{a.decoded}\n\n"
            f"Explanation:\n{a.explanation}\n"
        )
        self.clipboard_clear()
        self.clipboard_append(text)
        self.master_app._set_status("Copied decoder result")

    def _decode(self) -> None:
        if self._busy:
            return
        raw = self.input.get("1.0", "end").strip()
        if not raw:
            self.master_app._set_status("Paste a Base64 command first")
            return
        self._busy = True
        self.decode_btn.configure(state="disabled", text="…")
        cfg = self.master_app.cfg or {}
        threading.Thread(target=self._run, args=(raw, cfg), daemon=True).start()

    def _run(self, raw: str, cfg: dict) -> None:
        try:
            result = explain_encoded_command(raw, cfg)
            self._result_q.put(("ok", result))
        except Exception as exc:
            self._result_q.put(("err", str(exc)))

    def _apply(self, result) -> None:
        self._last = result
        if result.error:
            self._write(self.decoded, "")
            self._write(self.explain, result.error)
            self.score_lbl.configure(text="—")
            self.band_lbl.configure(text="  —  ", fg_color=BAND_COLORS["UNKNOWN"][0],
                                    text_color=BAND_COLORS["UNKNOWN"][1])
            self.src_lbl.configure(text="")
            self.copy_btn.configure(state="disabled")
            return
        self._write(self.decoded, result.decoded)
        self._write(self.explain, result.explanation)
        band = (result.band or "LOW").upper()
        if band not in BAND_COLORS:
            band = "UNKNOWN"
        bg, fg = BAND_COLORS[band]
        self.score_lbl.configure(text=f"{result.score}/100", text_color=fg)
        self.band_lbl.configure(text=f"  {band}  ", fg_color=bg, text_color=fg)
        self.src_lbl.configure(text=f"explain: {result.source}")
        self.copy_btn.configure(state="normal")

    def _poll(self) -> None:
        try:
            while True:
                kind, payload = self._result_q.get_nowait()
                self._busy = False
                self.decode_btn.configure(state="normal", text="Decode")
                if kind == "ok":
                    self._apply(payload)
                else:
                    self._write(self.explain, str(payload))
        except queue.Empty:
            pass
        if self.winfo_exists():
            self.after(120, self._poll)

    def _close(self) -> None:
        try:
            self.grab_release()
        except Exception:
            pass
        self.destroy()


class BatchHuntDialog(ctk.CTkToplevel):
    """Paste many IOCs, hunt them one by one, keep a results table."""

    def __init__(self, master: "PhantomApp", initial: str = "") -> None:
        super().__init__(master)
        self.master_app = master
        self.title(f"{APP_NAME} — Batch hunt")
        self.geometry("1180x720")
        self.minsize(980, 600)
        self.configure(fg_color=UI["bg"])
        self.transient(master)
        self._busy = False
        self._stop = False
        self._close_when_done = False
        self._q: queue.Queue = queue.Queue()
        self._rows: list[dict] = []
        self._results: list[dict | None] = []
        self._skipped: list[dict] = []
        self._painting = False

        sans = master._sans
        mono = master._mono

        ctk.CTkLabel(
            self,
            text=f"One IOC per line (defanged OK). Max {BATCH_CAP} per run. Hunts stay sequential so VT limits hold. Click a finished row to open it on the main dashboard.",
            font=master._small, text_color=UI["muted"], wraplength=880, justify="left", anchor="w",
        ).pack(fill="x", padx=16, pady=(12, 6))

        self.input = ctk.CTkTextbox(
            self, height=120, font=mono, fg_color=UI["panel"], border_color=UI["border"],
            border_width=1, text_color=UI["text"], wrap="none",
        )
        self.input.pack(fill="x", padx=16, pady=(0, 8))
        if initial:
            self.input.insert("1.0", initial)

        row = ctk.CTkFrame(self, fg_color="transparent")
        row.pack(fill="x", padx=16, pady=(0, 8))
        self.hunt_btn = ctk.CTkButton(
            row, text="Hunt batch", width=110, height=32, command=self._start,
            fg_color=UI["accent_dim"], hover_color=UI["accent"], text_color=UI["accent_fg"],
            font=master._sans_bold,
        )
        self.hunt_btn.pack(side="left")
        self.paste_btn = ctk.CTkButton(
            row, text="Paste", width=80, height=32, command=self._paste,
            fg_color=UI["panel_hi"], hover_color=UI["border"], text_color=UI["text"],
            border_width=1, border_color=UI["border"], font=sans,
        )
        self.paste_btn.pack(side="left", padx=(8, 0))
        self.stop_btn = ctk.CTkButton(
            row, text="Stop", width=80, height=32, command=self._request_stop, state="disabled",
            fg_color=UI["panel_hi"], hover_color=UI["border"], text_color=UI["text"],
            border_width=1, border_color=UI["border"], font=sans,
        )
        self.stop_btn.pack(side="left", padx=(8, 0))
        self.export_btn = ctk.CTkButton(
            row, text="Export", width=80, height=32, command=self._export, state="disabled",
            fg_color=UI["panel_hi"], hover_color=UI["border"], text_color=UI["text"],
            border_width=1, border_color=UI["border"], font=sans,
        )
        self.export_btn.pack(side="right")
        self.brief_btn = ctk.CTkButton(
            row, text="Copy brief", width=100, height=32, command=self._copy_brief, state="disabled",
            fg_color=UI["panel_hi"], hover_color=UI["border"], text_color=UI["text"],
            border_width=1, border_color=UI["border"], font=sans,
        )
        self.brief_btn.pack(side="right", padx=(0, 8))

        self.note = ctk.CTkLabel(self, text="", font=master._small, text_color=UI["muted"], anchor="w")
        self.note.pack(fill="x", padx=16, pady=(0, 4))

        table_wrap = ctk.CTkFrame(self, fg_color=UI["panel"], corner_radius=8, border_width=1, border_color=UI["border"])
        table_wrap.pack(fill="both", expand=True, padx=16, pady=(0, 16))
        table_wrap.grid_columnconfigure(0, weight=1)
        table_wrap.grid_rowconfigure(0, weight=1)

        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure(
            "Batch.Treeview",
            background=UI["panel"],
            fieldbackground=UI["panel"],
            foreground=UI["text"],
            rowheight=26,
            borderwidth=0,
            font=("Consolas", 11),
        )
        style.configure(
            "Batch.Treeview.Heading",
            background=UI["panel_hi"],
            foreground=UI["muted"],
            relief="flat",
            font=("Segoe UI", 10, "bold"),
        )
        style.map("Batch.Treeview", background=[("selected", UI["select"])], foreground=[("selected", UI["text"])])

        cols = ("indicator", "kind", "score", "band", "family", "status")
        self.tree = ttk.Treeview(
            table_wrap, columns=cols, show="headings", style="Batch.Treeview", selectmode="browse",
        )
        headings = (
            ("indicator", "Indicator", 520),
            ("kind", "Kind", 80),
            ("score", "Score", 70),
            ("band", "Band", 90),
            ("family", "Family", 220),
            ("status", "Status", 90),
        )
        for key, title, width in headings:
            self.tree.heading(key, text=title, anchor="w")
            stretch = key in {"indicator", "family"}
            self.tree.column(key, width=width, minwidth=width if key != "indicator" else 280, anchor="w", stretch=stretch)
        yscroll = ttk.Scrollbar(table_wrap, orient="vertical", command=self.tree.yview)
        xscroll = ttk.Scrollbar(table_wrap, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=yscroll.set, xscrollcommand=xscroll.set)
        self.tree.grid(row=0, column=0, sticky="nsew", padx=(6, 0), pady=(6, 0))
        yscroll.grid(row=0, column=1, sticky="ns", pady=(6, 0), padx=(0, 6))
        xscroll.grid(row=1, column=0, sticky="ew", padx=(6, 0), pady=(0, 6))
        self.tree.bind("<<TreeviewSelect>>", self._on_tree_select)
        self.tree.tag_configure("HIGH", foreground=BAND_COLORS["HIGH"][1])
        self.tree.tag_configure("MEDIUM", foreground=BAND_COLORS["MEDIUM"][1])
        self.tree.tag_configure("LOW", foreground=BAND_COLORS["LOW"][1])
        self.tree.tag_configure("UNKNOWN", foreground=BAND_COLORS["UNKNOWN"][1])

        self.after(120, self._poll)
        self.protocol("WM_DELETE_WINDOW", self._close)

    def _paste(self) -> None:
        try:
            clip = self.clipboard_get()
        except Exception:
            return
        self.input.delete("1.0", "end")
        self.input.insert("1.0", clip.strip())

    def _set_running(self, running: bool) -> None:
        self._busy = running
        self.hunt_btn.configure(state="disabled" if running else "normal")
        self.paste_btn.configure(state="disabled" if running else "normal")
        self.input.configure(state="disabled" if running else "normal")
        self.stop_btn.configure(state="normal" if running else "disabled")
        ready = (not running) and any(r.get("status") == "done" for r in self._rows)
        self.export_btn.configure(state="normal" if ready or (self._rows and not running) else "disabled")
        self.brief_btn.configure(state="normal" if ready else "disabled")

    def _start(self) -> None:
        if self._busy:
            return
        if self.master_app.cfg is None:
            self.note.configure(text="Keys are not loaded yet.")
            return
        if self.master_app.busy:
            self.note.configure(text="Main hunt is still running. Wait, then start the batch.")
            return
        parsed = parse_batch_text(self.input.get("1.0", "end"))
        items = parsed["items"]
        self._skipped = parsed["skipped"]
        notes = []
        if parsed["truncated"]:
            notes.append(f"Capped at {BATCH_CAP}; {parsed['truncated']} extra IOC(s) not queued.")
        if self._skipped:
            notes.append(f"Skipped {len(self._skipped)} invalid line(s).")
        if not items:
            self.note.configure(text="No valid IOCs to hunt." + ((" " + " ".join(notes)) if notes else ""))
            return
        self.note.configure(text=" ".join(notes) if notes else f"Hunting {len(items)} IOC(s)…")
        self._rows = [pending_row(it, "queued") for it in items]
        self._results = [None] * len(items)
        self._paint_table()
        self._stop = False
        self._set_running(True)
        self.master_app._set_busy(True)
        fresh_all = bool(self.master_app.skip_cache.get())
        cfg = self.master_app.cfg or {}
        threading.Thread(target=self._run, args=(items, cfg, fresh_all), daemon=True).start()

    def _request_stop(self) -> None:
        self._stop = True
        self.note.configure(text="Stopping after the current hunt…")
        self.stop_btn.configure(state="disabled")

    def _run(self, items: list[dict], cfg: dict, fresh_all: bool) -> None:
        for i, item in enumerate(items):
            if self._stop:
                self._q.put(("skip_rest", i))
                break
            self._q.put(("running", i))
            try:
                result = run_lookup(item["value"], item["kind"], cfg, fresh_all or bool(item.get("fresh")))
                self._q.put(("done", (i, result)))
            except Exception as exc:
                LOG.exception("batch hunt failed")
                self._q.put(("fail", (i, str(exc))))
        self._q.put(("finished", None))

    def _score_cell(self, row: dict) -> str:
        score = row.get("score")
        if score not in ("", None):
            return str(score)
        if row.get("status") == "done":
            return "n/a"
        return ""

    def _paint_table(self) -> None:
        selected = self.tree.selection()
        self._painting = True
        self.tree.delete(*self.tree.get_children())
        for i, row in enumerate(self._rows):
            band = str(row.get("band") or "").upper()
            tag = band if band in BAND_COLORS else ""
            self.tree.insert(
                "",
                "end",
                iid=str(i),
                values=(
                    str(row.get("indicator") or ""),
                    str(row.get("kind") or ""),
                    self._score_cell(row),
                    str(row.get("band") or ""),
                    str(row.get("family") or ""),
                    str(row.get("status") or ""),
                ),
                tags=(tag,) if tag else (),
            )
        if selected and selected[0] in self.tree.get_children():
            self.tree.selection_set(selected[0])
        self._painting = False

    def _on_tree_select(self, _event=None) -> None:
        if self._painting:
            return
        sel = self.tree.selection()
        if not sel:
            return
        try:
            idx = int(sel[0])
        except ValueError:
            return
        self._open_row(idx)

    def _open_row(self, idx: int) -> None:
        if idx < 0 or idx >= len(self._results):
            return
        result = self._results[idx]
        if not isinstance(result, dict):
            return
        self.master_app._apply_lookup(result)
        self.master_app.entry.delete(0, "end")
        self.master_app.entry.insert(0, str(result.get("indicator") or ""))
        self.master_app._set_status(f"Opened batch result: {result.get('indicator')}")

    def _copy_brief(self) -> None:
        finished = [r for r in self._results if isinstance(r, dict)]
        text = combined_brief(self._rows, finished)
        self.clipboard_clear()
        self.clipboard_append(text)
        self.master_app._set_status("Copied batch brief")

    def _export_rows(self) -> list[dict]:
        rows = []
        for i, row in enumerate(self._rows):
            item = dict(row)
            result = self._results[i] if i < len(self._results) else None
            if isinstance(result, dict):
                item.update(row_from_result(result, status=str(row.get("status") or "done")))
            rows.append(item)
        return rows

    def _export(self) -> None:
        if not self._rows:
            return
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = filedialog.asksaveasfilename(
            parent=self,
            title="Save batch export",
            defaultextension=".csv",
            initialdir=str(REPORTS_DIR),
            initialfile=f"batch_{stamp}.csv",
            filetypes=[
                ("CSV (Excel)", "*.csv"),
                ("Markdown", "*.md"),
                ("All files", "*.*"),
            ],
        )
        if not path:
            self.note.configure(text="Export cancelled.")
            return
        dest = Path(path)
        rows = self._export_rows()
        try:
            if dest.suffix.lower() == ".md":
                dest.write_text(format_batch_markdown(rows, self._skipped), encoding="utf-8")
            else:
                dest.write_text(format_batch_csv(rows), encoding="utf-8")
        except OSError as exc:
            self.note.configure(text=f"Export failed: {exc}")
            return
        self.note.configure(text=f"Exported {dest.name}")
        self.master_app._set_status(f"Batch exported: {dest}")

    def _poll(self) -> None:
        try:
            while True:
                kind, payload = self._q.get_nowait()
                if kind == "running":
                    i = int(payload)
                    if 0 <= i < len(self._rows):
                        self._rows[i]["status"] = "hunting"
                        self._paint_table()
                        self.note.configure(text=f"Hunting {i + 1}/{len(self._rows)}: {self._rows[i]['indicator']}")
                elif kind == "done":
                    i, result = payload
                    self._results[i] = result
                    self._rows[i] = row_from_result(result, status="done")
                    self._paint_table()
                    if isinstance(result, dict):
                        self.master_app._apply_lookup(result)
                elif kind == "fail":
                    i, err = payload
                    self._rows[i]["status"] = "error"
                    self._rows[i]["error"] = err
                    self._paint_table()
                elif kind == "skip_rest":
                    start = int(payload)
                    for j in range(start, len(self._rows)):
                        if self._rows[j]["status"] in {"queued", "hunting"}:
                            self._rows[j]["status"] = "stopped"
                    self._paint_table()
                elif kind == "finished":
                    self._set_running(False)
                    self.master_app._set_busy(False)
                    done = sum(1 for r in self._rows if r.get("status") == "done")
                    self.note.configure(text=f"Batch finished: {done}/{len(self._rows)} hunted.")
                    self.export_btn.configure(state="normal" if self._rows else "disabled")
                    self.brief_btn.configure(state="normal" if done else "disabled")
                    if self._close_when_done:
                        self.destroy()
                        return
        except queue.Empty:
            pass
        if self.winfo_exists():
            self.after(120, self._poll)

    def _close(self) -> None:
        if self._busy:
            self._close_when_done = True
            self._request_stop()
            return
        self.destroy()


class KeysDialog(ctk.CTkToplevel):
    """pCloud link + local config.json editor. on_save_pcloud(code, password); on_save_local(updates)."""

    def __init__(self, master, message: str, on_save_pcloud, on_save_local, prefill_code: str = "",
                 local_values: dict | None = None, disabled: list | None = None,
                 budget_lines: str = "", key_sources: str = "") -> None:
        super().__init__(master)
        self.title(f"{APP_NAME} — Keys")
        try:
            master.update_idletasks()
            x = master.winfo_rootx() + max(0, (master.winfo_width() - 560) // 2)
            y = master.winfo_rooty() + max(0, (master.winfo_height() - 560) // 3)
            self.geometry(f"560x560+{x}+{y}")
        except Exception:
            self.geometry("560x560")
        self.resizable(True, True)
        self.configure(fg_color=UI["bg"])
        self.transient(master)
        self.on_save_pcloud = on_save_pcloud
        self.on_save_local = on_save_local
        sans = ctk.CTkFont(family="Segoe UI", size=13)
        cap = ctk.CTkFont(family="Segoe UI", size=11, weight="bold")
        self._entries: dict[str, ctk.CTkEntry] = {}

        ctk.CTkLabel(
            self, text="API keys (pCloud + local overlay)", font=ctk.CTkFont(family="Segoe UI", size=15, weight="bold"),
            text_color=UI["text"], anchor="w",
        ).pack(fill="x", padx=20, pady=(14, 2))
        self.msg = ctk.CTkLabel(self, text=message, font=sans, text_color=UI["muted"], anchor="w", wraplength=520, justify="left")
        self.msg.pack(fill="x", padx=20, pady=(0, 6))
        if key_sources:
            ctk.CTkLabel(self, text=key_sources, font=ctk.CTkFont(family="Segoe UI", size=11),
                         text_color=UI["accent"], anchor="w", wraplength=520, justify="left").pack(fill="x", padx=20, pady=(0, 6))

        tabs = ctk.CTkTabview(self, fg_color=UI["panel"], border_color=UI["border"], border_width=1)
        tabs.pack(fill="both", expand=True, padx=16, pady=(0, 8))
        t_cloud = tabs.add("pCloud")
        t_local = tabs.add("Local config")
        t_src = tabs.add("Sources")

        ctk.CTkLabel(t_cloud, text="SHARE LINK OR CODE", font=cap, text_color=UI["muted"], anchor="w").pack(fill="x", padx=8, pady=(8, 0))
        self.code = ctk.CTkEntry(t_cloud, height=34, font=sans, fg_color=UI["bg"], border_color=UI["border"])
        self.code.pack(fill="x", padx=8, pady=(2, 8))
        if prefill_code:
            self.code.insert(0, prefill_code)
        ctk.CTkLabel(t_cloud, text="LINK PASSWORD", font=cap, text_color=UI["muted"], anchor="w").pack(fill="x", padx=8)
        self.pwd = ctk.CTkEntry(t_cloud, height=34, font=sans, show="•", fg_color=UI["bg"], border_color=UI["border"])
        self.pwd.pack(fill="x", padx=8, pady=(2, 8))
        ctk.CTkLabel(t_cloud, text="pCloud is the shared baseline. Non-empty local fields override it.",
                     font=ctk.CTkFont(family="Segoe UI", size=11), text_color=UI["muted"],
                     wraplength=480, justify="left", anchor="w").pack(fill="x", padx=8, pady=(0, 8))
        ctk.CTkButton(t_cloud, text="Save pCloud and reload", height=34, command=self._save_pcloud,
                      fg_color=UI["accent_dim"], hover_color=UI["accent"], text_color=UI["accent_fg"]).pack(
            anchor="e", padx=8, pady=(0, 8))

        scroll = ctk.CTkScrollableFrame(t_local, fg_color=UI["panel"])
        scroll.pack(fill="both", expand=True, padx=4, pady=4)
        local_values = local_values or {}
        for field, cfg_key in FIELD_TO_CFG.items():
            ctk.CTkLabel(scroll, text=field, font=cap, text_color=UI["muted"], anchor="w").pack(fill="x", padx=4, pady=(6, 0))
            ent = ctk.CTkEntry(scroll, height=30, font=sans, fg_color=UI["bg"], border_color=UI["border"], show="•")
            ent.pack(fill="x", padx=4, pady=(0, 2))
            if local_values.get(field) or local_values.get(cfg_key):
                ent.insert(0, local_values.get(field) or local_values.get(cfg_key) or "")
            self._entries[field] = ent
        ctk.CTkButton(t_local, text="Save local overrides and reload", height=34, command=self._save_local,
                      fg_color=UI["accent_dim"], hover_color=UI["accent"], text_color=UI["accent_fg"]).pack(
            anchor="e", padx=8, pady=8)

        ctk.CTkLabel(t_src, text="Disable sources (comma-separated names). Example: Shodan, Pulsedive",
                     font=cap, text_color=UI["muted"], anchor="w", wraplength=480, justify="left").pack(
            fill="x", padx=8, pady=(10, 4))
        self.disabled = ctk.CTkEntry(t_src, height=34, font=sans, fg_color=UI["bg"], border_color=UI["border"])
        self.disabled.pack(fill="x", padx=8, pady=(0, 8))
        if disabled:
            self.disabled.insert(0, ", ".join(disabled))
        ctk.CTkLabel(t_src, text="Daily budgets (UTC)", font=cap, text_color=UI["muted"], anchor="w").pack(
            fill="x", padx=8, pady=(8, 2))
        bud = ctk.CTkTextbox(t_src, height=160, font=ctk.CTkFont(family="Consolas", size=12),
                             fg_color=UI["bg"], border_color=UI["border"], border_width=1)
        bud.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        bud.insert("1.0", budget_lines or "(no budget data yet)")
        bud.configure(state="disabled")
        ctk.CTkButton(t_src, text="Save source list and reload", height=34, command=self._save_sources,
                      fg_color=UI["accent_dim"], hover_color=UI["accent"], text_color=UI["accent_fg"]).pack(
            anchor="e", padx=8, pady=(0, 8))

        row = ctk.CTkFrame(self, fg_color="transparent")
        row.pack(fill="x", padx=20, pady=(0, 12))
        ctk.CTkButton(row, text="Close", width=80, height=32, command=self.destroy, fg_color=UI["panel_hi"],
                      hover_color=UI["border"], text_color=UI["text"], font=sans).pack(side="right")
        self.after(150, self._grab)

    def _grab(self) -> None:
        try:
            self.lift()
            self.grab_set()
            self.code.focus_set()
        except Exception:
            pass

    def _save_pcloud(self) -> None:
        raw = self.code.get().strip()
        code = parse_pcloud_code(raw)
        if not code:
            self.msg.configure(text="Could not read a pCloud code from that link.", text_color="#fca5a5")
            return
        password = self.pwd.get()
        self.destroy()
        self.on_save_pcloud(code, password)

    def _save_local(self) -> None:
        updates = {field: ent.get().strip() for field, ent in self._entries.items()}
        self.destroy()
        self.on_save_local(updates)

    def _save_sources(self) -> None:
        raw = self.disabled.get().strip()
        disabled = [p.strip() for p in raw.split(",") if p.strip()]
        self.destroy()
        self.on_save_local({"disabled_sources": disabled})


class PhantomApp(ctk.CTk):
    def __init__(self) -> None:
        super().__init__()
        self.title(f"{APP_NAME} v{APP_VERSION}")
        self.geometry("1200x900")
        self.minsize(980, 720)
        self.configure(fg_color=UI["bg"])

        self.cfg: dict | None = None
        self.busy = False
        self.booting = False
        self.report_path: Path | None = None
        self.last_value: str | None = None
        self.last_kind: str | None = None
        self._all_sources_text = ""
        self._source_results: dict[str, dict] = {}
        self._source_blocks: dict[str, str] = {}
        self._rows: dict[str, dict] = {}
        self._selected: str | None = None
        self._dialog: KeysDialog | None = None
        self._decoder: CmdDecoderDialog | None = None
        self._batch: BatchHuntDialog | None = None
        self._hunt_queue: list[tuple[str, str, bool]] = []
        self._history: list[str] = []
        self._last_result: dict | None = None
        self._ioc_rows: list[tuple[str, str, str]] = []  # kind, value, display line

        self.status_q: queue.Queue[tuple[str, bool]] = queue.Queue()
        self.result_q: queue.Queue[tuple[str, object]] = queue.Queue()
        self._log_handler = GuiStatusHandler(self.status_q)
        LOG.addHandler(self._log_handler)

        self._build()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(80, self._poll)
        self._start_boot()

    # ------------------------------------------------------------ layout

    def _build(self) -> None:
        sans = _ui_font(("Segoe UI", "Inter", "Noto Sans", "DejaVu Sans", "Helvetica"), "TkDefaultFont")
        mono = _ui_font(("Consolas", "Cascadia Mono", "JetBrains Mono", "DejaVu Sans Mono", "Menlo"), "TkFixedFont")
        self._sans = ctk.CTkFont(family=sans, size=13)
        self._sans_bold = ctk.CTkFont(family=sans, size=13, weight="bold")
        self._body = ctk.CTkFont(family=sans, size=14)
        self._mono = ctk.CTkFont(family=mono, size=13)
        self._mono_bold = ctk.CTkFont(family=mono, size=13, weight="bold")
        self._cap = ctk.CTkFont(family=sans, size=11, weight="bold")
        self._small = ctk.CTkFont(family=sans, size=11)
        self._title = ctk.CTkFont(family=sans, size=20, weight="bold")
        self._score = ctk.CTkFont(family=sans, size=32, weight="bold")
        self._family = ctk.CTkFont(family=sans, size=17, weight="bold")

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(3, weight=3)
        self.grid_rowconfigure(4, weight=2)

        # ── header + search
        top = ctk.CTkFrame(self, fg_color=UI["panel"], corner_radius=0)
        top.grid(row=0, column=0, sticky="ew")
        bar = ctk.CTkFrame(top, fg_color="transparent")
        bar.pack(fill="x", padx=18, pady=(12, 10))

        ctk.CTkLabel(bar, text=APP_NAME, font=self._title,
                     text_color=UI["accent"]).pack(side="left")
        ctk.CTkLabel(bar, text=f"v{APP_VERSION}", font=self._small, text_color=UI["muted"]).pack(
            side="left", padx=(6, 18), pady=(6, 0))

        self.history = ctk.CTkOptionMenu(
            bar, values=["Recent"], command=self._pick_history, width=120, height=38,
            fg_color=UI["panel_hi"], button_color=UI["border"], button_hover_color=UI["select"],
            text_color=UI["muted"], font=self._small, dropdown_fg_color=UI["panel"],
            dropdown_hover_color=UI["select"], dropdown_text_color=UI["text"],
        )
        self.history.pack(side="left", padx=(0, 8))
        self.history.configure(state="disabled")

        self.entry = ctk.CTkEntry(
            bar, placeholder_text="Paste hash / IP / domain / URL (defanged OK)", height=38, font=self._mono,
            fg_color=UI["bg"], border_color=UI["border"], text_color=UI["text"], placeholder_text_color=UI["muted"],
        )
        self.entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        self.entry.bind("<Return>", lambda _e: self._hunt())

        self.paste_btn = self._ghost_btn(bar, "Paste & Hunt", self._paste_and_hunt, width=110, height=38)
        self.paste_btn.pack(side="left", padx=(0, 8))

        self.skip_cache = ctk.CTkCheckBox(
            bar, text="Fresh", width=64, font=self._sans, text_color=UI["muted"], fg_color=UI["accent_dim"],
            hover_color=UI["accent"], border_color=UI["border"], checkbox_width=18, checkbox_height=18,
        )
        self.skip_cache.pack(side="left", padx=(2, 8))

        self.hunt_btn = ctk.CTkButton(
            bar, text="Hunt", width=90, height=38, command=self._hunt, state="disabled",
            fg_color=UI["accent_dim"], hover_color=UI["accent"], text_color=UI["accent_fg"], font=self._sans_bold,
        )
        self.hunt_btn.pack(side="left", padx=(0, 6))
        self.rescan_btn = self._ghost_btn(bar, "Rescan", self._rescan, width=76, height=38)
        self.rescan_btn.configure(state="disabled")
        self.rescan_btn.pack(side="left", padx=(0, 6))
        self.decode_btn = self._ghost_btn(bar, "Decode", self._open_decoder, width=72, height=38)
        self.decode_btn.pack(side="left", padx=(0, 6))
        self.batch_btn = self._ghost_btn(bar, "Batch", self._open_batch, width=64, height=38)
        self.batch_btn.pack(side="left", padx=(0, 6))
        self.keys_btn = self._ghost_btn(bar, "Keys", self._open_pcloud_dialog, width=56, height=38)
        self.keys_btn.pack(side="left")

        self.progress = ctk.CTkProgressBar(top, height=3, corner_radius=0, fg_color=UI["panel"],
                                           progress_color=UI["accent"], mode="indeterminate")
        self.progress.pack(fill="x", side="bottom")
        self.progress.set(0)

        # ── verdict strip
        verdict = self._panel(self)
        verdict.grid(row=1, column=0, sticky="ew", padx=18, pady=(14, 8))
        verdict.grid_columnconfigure(2, weight=1)

        score_col = ctk.CTkFrame(verdict, fg_color="transparent")
        score_col.grid(row=0, column=0, sticky="w", padx=(18, 22), pady=10)
        ctk.CTkLabel(score_col, text="RISK SCORE", font=self._cap, text_color=UI["muted"], anchor="w").pack(anchor="w")
        srow = ctk.CTkFrame(score_col, fg_color="transparent")
        srow.pack(anchor="w")
        self.score_value = ctk.CTkLabel(srow, text="—", font=self._score,
                                        text_color=UI["text"])
        self.score_value.pack(side="left")
        self.score_max = ctk.CTkLabel(srow, text="", font=self._body, text_color=UI["muted"])
        self.score_max.pack(side="left", padx=(2, 0), pady=(10, 0))

        self.band_badge = ctk.CTkLabel(verdict, text="  —  ", font=self._sans_bold, corner_radius=6,
                                       fg_color=BAND_COLORS["UNKNOWN"][0], text_color=BAND_COLORS["UNKNOWN"][1],
                                       height=28)
        self.band_badge.grid(row=0, column=1, sticky="w", padx=(0, 22))

        fam_col = ctk.CTkFrame(verdict, fg_color="transparent")
        fam_col.grid(row=0, column=2, sticky="ew", padx=(0, 18), pady=10)
        ctk.CTkLabel(fam_col, text="FAMILY / ROLE", font=self._cap, text_color=UI["muted"], anchor="w").pack(fill="x")
        self.family_value = ctk.CTkLabel(fam_col, text="No indicator scanned yet", font=self._family,
                                         text_color=UI["text"], anchor="w", justify="left", wraplength=640)
        self.family_value.pack(fill="x")
        self.reasons = ctk.CTkLabel(fam_col, text="", font=self._small, text_color=UI["muted"], anchor="w",
                                    justify="left", wraplength=640)
        self.reasons.pack(fill="x", pady=(2, 0))

        self.gap_banner = ctk.CTkLabel(
            self, text="", font=self._small, text_color="#fca5a5", anchor="w", justify="left", wraplength=1100,
        )
        self.gap_banner.grid(row=2, column=0, sticky="ew", padx=18, pady=(0, 4))

        # ── middle: summary + action | sources
        mid = ctk.CTkFrame(self, fg_color="transparent")
        mid.grid(row=3, column=0, sticky="nsew", padx=18, pady=0)
        mid.grid_columnconfigure(0, weight=3, uniform="mid")
        mid.grid_columnconfigure(1, weight=2, uniform="mid")
        mid.grid_rowconfigure(0, weight=3)
        mid.grid_rowconfigure(1, weight=2)

        sum_panel = self._panel(mid)
        sum_panel.grid(row=0, column=0, sticky="nsew", padx=(0, 8), pady=(0, 8))
        sum_head = ctk.CTkFrame(sum_panel, fg_color="transparent")
        sum_head.pack(fill="x", padx=14, pady=(10, 2))
        ctk.CTkLabel(sum_head, text="AI ANALYST SUMMARY", font=self._cap, text_color=UI["muted"], anchor="w").pack(
            side="left")
        self.copy_summary_btn = self._ghost_btn(sum_head, "Copy", self._copy_summary, width=64, height=24)
        self.copy_summary_btn.pack(side="right")
        self.summary_box = self._textbox(sum_panel, self._body, wrap="word", bg=UI["panel"], border=0)
        self.summary_box.pack(fill="both", expand=True, padx=8, pady=(0, 8))

        act_panel = self._panel(mid)
        act_panel.grid(row=1, column=0, sticky="nsew", padx=(0, 8), pady=(0, 8))
        act_panel.grid_columnconfigure(1, weight=1)
        act_panel.grid_rowconfigure(1, weight=1)
        self.action_bar = ctk.CTkFrame(act_panel, width=4, corner_radius=2, fg_color=UI["border"])
        self.action_bar.grid(row=0, column=0, rowspan=2, sticky="ns", padx=(8, 0), pady=10)
        act_head = ctk.CTkFrame(act_panel, fg_color="transparent")
        act_head.grid(row=0, column=1, sticky="ew", padx=12, pady=(10, 2))
        ctk.CTkLabel(act_head, text="RECOMMENDED ACTION", font=self._cap, text_color=UI["muted"], anchor="w").pack(
            side="left")
        self.copy_action_btn = self._ghost_btn(act_head, "Copy", self._copy_action, width=64, height=24)
        self.copy_action_btn.pack(side="right")
        self.action_box = self._textbox(act_panel, self._body, wrap="word", bg=UI["panel"], border=0)
        self.action_box.grid(row=1, column=1, sticky="nsew", padx=(4, 8), pady=(0, 8))

        src_panel = self._panel(mid)
        src_panel.grid(row=0, column=1, rowspan=2, sticky="nsew", padx=(8, 0), pady=(0, 8))
        head = ctk.CTkFrame(src_panel, fg_color="transparent")
        head.pack(fill="x", padx=14, pady=(10, 0))
        ctk.CTkLabel(head, text="SOURCES", font=self._cap, text_color=UI["muted"]).pack(side="left")
        ctk.CTkLabel(head, text="click for details  ·  use copy on VT / AbuseIPDB rows", font=self._small,
                     text_color=UI["muted"]).pack(side="right")
        legend = ctk.CTkFrame(src_panel, fg_color="transparent")
        legend.pack(fill="x", padx=14, pady=(2, 4))
        for state, label in (("ok", "found"), ("miss", "not found"), ("error", "error")):
            ctk.CTkLabel(legend, text="●", font=self._small, text_color=LIGHT[state][0]).pack(side="left")
            ctk.CTkLabel(legend, text=f" {label}   ", font=self._small, text_color=UI["muted"]).pack(side="left")
        self.sources_list = ctk.CTkScrollableFrame(src_panel, fg_color=UI["panel"], corner_radius=0)
        self.sources_list.pack(fill="both", expand=True, padx=6, pady=(0, 8))
        self.sources_empty = ctk.CTkLabel(self.sources_list, text="Results show up here after a hunt.",
                                          font=self._sans, text_color=UI["muted"])
        self.sources_empty.pack(pady=20)

        # ── bottom tabs
        self.tabs = ctk.CTkTabview(
            self, fg_color=UI["panel"], segmented_button_fg_color=UI["bg"],
            segmented_button_selected_color=UI["select"], segmented_button_selected_hover_color=UI["select"],
            segmented_button_unselected_color=UI["bg"], segmented_button_unselected_hover_color=UI["panel_hi"],
            text_color=UI["text"], border_width=1, border_color=UI["border"], corner_radius=10, height=200,
        )
        self.tabs.grid(row=4, column=0, sticky="nsew", padx=18, pady=(0, 6))
        t_src = self.tabs.add("Source details")
        t_ioc = self.tabs.add("Related IOCs")
        t_log = self.tabs.add("Log")

        src_bar = ctk.CTkFrame(t_src, fg_color="transparent")
        src_bar.pack(fill="x", pady=(0, 4))
        self.details_title = ctk.CTkLabel(src_bar, text="All sources", font=self._sans_bold, text_color=UI["text"])
        self.details_title.pack(side="left")
        self.all_btn = self._ghost_btn(src_bar, "Show all sources", self._show_all, width=130, height=26)
        self.all_btn.pack(side="right")
        self.sources_box = self._textbox(t_src, self._mono, wrap="word")
        self.sources_box.pack(fill="both", expand=True)

        ioc_bar = ctk.CTkFrame(t_ioc, fg_color="transparent")
        ioc_bar.pack(fill="x", pady=(0, 4))
        ctk.CTkLabel(
            ioc_bar,
            text="Defanged · click a row to Hunt it · most-corroborated first",
            font=self._small,
            text_color=UI["muted"],
        ).pack(side="left")
        self._ghost_btn(ioc_bar, "Copy IOCs", self._copy_iocs, width=96, height=26).pack(side="right")
        self.iocs_list = ctk.CTkScrollableFrame(t_ioc, fg_color=UI["bg"], corner_radius=0)
        self.iocs_list.pack(fill="both", expand=True)
        self.iocs_empty = ctk.CTkLabel(
            self.iocs_list, text="Related IOCs appear here after a hunt. Click a row to hunt it.",
            font=self._sans, text_color=UI["muted"],
        )
        self.iocs_empty.pack(pady=16)
        # Keep a hidden text buffer for Copy IOCs compatibility
        self.iocs_box = self._textbox(t_ioc, self._mono, wrap="none")
        self.iocs_box.pack_forget()

        self.log_box = self._textbox(t_log, ctk.CTkFont(family="Consolas", size=12), wrap="word", fg=UI["muted"])
        self.log_box.pack(fill="both", expand=True)

        # ── footer
        foot = ctk.CTkFrame(self, fg_color="transparent")
        foot.grid(row=5, column=0, sticky="ew", padx=18, pady=(2, 12))
        self.status = ctk.CTkLabel(foot, text="Loading keys...", anchor="w", font=self._sans, text_color=UI["muted"])
        self.status.pack(side="left", fill="x", expand=True)
        self.open_btn = self._ghost_btn(foot, "Open report", self._open_report, width=120, height=30)
        self.open_btn.configure(state="disabled")
        self.open_btn.pack(side="right", padx=(8, 0))
        self.brief_btn = self._ghost_btn(foot, "Copy brief", self._copy_brief, width=100, height=30)
        self.brief_btn.configure(state="disabled")
        self.brief_btn.pack(side="right", padx=(8, 0))
        self.folder_btn = self._ghost_btn(foot, "Reports folder", self._open_reports_folder, width=130, height=30)
        self.folder_btn.pack(side="right")

        self.entry.focus_set()
        self._load_history()

    def _panel(self, parent) -> ctk.CTkFrame:
        return ctk.CTkFrame(parent, fg_color=UI["panel"], corner_radius=10, border_width=1, border_color=UI["border"])

    def _caption(self, parent, text: str) -> None:
        ctk.CTkLabel(parent, text=text, font=self._cap, text_color=UI["muted"], anchor="w").pack(
            fill="x", padx=14, pady=(10, 2))

    def _ghost_btn(self, parent, text: str, command, width: int, height: int) -> ctk.CTkButton:
        return ctk.CTkButton(
            parent, text=text, width=width, height=height, command=command, fg_color=UI["panel_hi"],
            hover_color=UI["border"], text_color=UI["text"], border_width=1, border_color=UI["border"], font=self._sans,
        )

    def _textbox(self, parent, font, wrap: str, bg: str | None = None, border: int = 1, fg: str | None = None):
        box = ctk.CTkTextbox(parent, wrap=wrap, font=font, fg_color=bg or UI["bg"], border_color=UI["border"],
                             border_width=border, text_color=fg or UI["text"])
        box.configure(state="disabled")
        return box

    # ------------------------------------------------------------ helpers

    def _write_box(self, box: ctk.CTkTextbox, text: str) -> None:
        box.configure(state="normal")
        box.delete("1.0", "end")
        if text:
            box.insert("1.0", text)
        box.configure(state="disabled")

    def _append_log(self, text: str) -> None:
        line = text.rstrip()
        if not line:
            return
        self.log_box.configure(state="normal")
        self.log_box.insert("end", line + "\n")
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def _set_status(self, text: str) -> None:
        line = " ".join(text.split())
        if len(line) > 180:
            line = line[:177] + "..."
        self.status.configure(text=line or "Ready")

    def _clipboard(self, text: str) -> None:
        self.clipboard_clear()
        self.clipboard_append(text)
        self.update_idletasks()

    def _paint_verdict(self, band: str, score, family: str, role: str = "") -> None:
        key = (band or "UNKNOWN").upper()
        if key not in BAND_COLORS:
            key = "UNKNOWN"
        bg, fg = BAND_COLORS[key]
        self.score_value.configure(text=str(score) if score is not None else "—",
                                   text_color=fg if score is not None else UI["text"])
        self.score_max.configure(text="/100" if score is not None else "")
        self.band_badge.configure(text=f"  {key}  ", fg_color=bg, text_color=fg)
        text = family.strip() if family else "unknown"
        if role and role.lower() not in text.lower():
            text = f"{text}  ·  {role}"
        self.family_value.configure(text=text)
        self.action_bar.configure(fg_color=fg if key != "UNKNOWN" else UI["border"])

    # ------------------------------------------------------------ sources list

    def _clear_sources(self) -> None:
        for child in self.sources_list.winfo_children():
            child.destroy()
        self._rows.clear()
        self._source_results = {}
        self._source_blocks = {}
        self._selected = None
        self._all_sources_text = ""
        self.sources_empty = ctk.CTkLabel(self.sources_list, text="Results show up here after a hunt.",
                                          font=self._sans, text_color=UI["muted"])
        self.sources_empty.pack(pady=20)

    def _paint_sources(self, results: list[dict], blocks: list[str]) -> None:
        self._clear_sources()
        self.sources_empty.destroy()
        for r, block in zip(results, blocks):
            name = str(r.get("source") or "source")
            if name in self._rows:  # same source twice (e.g. two OTX sections)
                name = f"{name} ({sum(1 for n in self._rows if n.startswith(name)) + 1})"
            self._source_results[name] = r
            self._source_blocks[name] = block
            self._add_row(name, r)

    def _add_row(self, name: str, r: dict) -> None:
        state = _source_state(r)
        # Context-only VT/AbuseIPDB (ok response, no malice) still show a green-ish metric via engines/score.
        if state == "miss" and (
            (_int(r.get("engines")) or 0) > 0 or (r.get("source") == "AbuseIPDB" and r.get("abuse_score") is not None)
        ):
            state_for_color = "miss"
        else:
            state_for_color = state
        dot_color, metric_color = LIGHT[state_for_color]
        base_name = str(r.get("source") or name)
        snippet = copy_snippet(r, self.last_value or "")
        copyable = base_name in COPYABLE and bool(snippet)

        row = ctk.CTkFrame(self.sources_list, fg_color="transparent", corner_radius=6, height=36)
        row.pack(fill="x", pady=1)
        row.grid_columnconfigure(1, weight=1)
        dot = ctk.CTkLabel(row, text="●", font=self._sans, text_color=dot_color, width=16)
        dot.grid(row=0, column=0, padx=(8, 6), pady=6)
        lbl = ctk.CTkLabel(row, text=name, font=self._sans, text_color=UI["text"], anchor="w")
        lbl.grid(row=0, column=1, sticky="ew")
        metric = ctk.CTkLabel(row, text=source_metric(r), font=self._mono_bold if state == "ok" else self._mono,
                              text_color=metric_color, anchor="e")
        metric.grid(row=0, column=2, sticky="e", padx=(6, 6))
        if copyable:
            icon = self._ghost_btn(row, "copy", lambda n=name: self._copy_source(n), width=48, height=24)
            icon.grid(row=0, column=3, padx=(0, 8))
        else:
            icon = ctk.CTkLabel(row, text="", font=self._small, text_color=UI["accent_dim"], width=48)
            icon.grid(row=0, column=3, padx=(0, 8))

        self._rows[name] = {"frame": row, "icon": icon, "copyable": copyable}
        for w in (row, dot, lbl, metric):
            w.bind("<Button-1>", lambda _e, n=name: self._on_source_click(n))
            w.bind("<Enter>", lambda _e, n=name: self._hover(n, True))
            w.bind("<Leave>", lambda _e, n=name: self._hover(n, False))
            try:
                w.configure(cursor="hand2")
            except Exception:
                pass

    def _hover(self, name: str, inside: bool) -> None:
        row = self._rows.get(name)
        if not row or name == self._selected:
            return
        row["frame"].configure(fg_color=UI["panel_hi"] if inside else "transparent")

    def _select(self, name: str | None) -> None:
        for n, row in self._rows.items():
            row["frame"].configure(fg_color=UI["select"] if n == name else "transparent")
        self._selected = name

    def _on_source_click(self, name: str) -> None:
        self._select(name)
        block = self._source_blocks.get(name) or f"## {name}\n(no details)"
        self.details_title.configure(text=name)
        self._write_box(self.sources_box, block)
        self.tabs.set("Source details")

    def _copy_source(self, name: str) -> None:
        self._on_source_click(name)
        snippet = copy_snippet(self._source_results.get(name) or {}, self.last_value or "")
        if not snippet:
            self._set_status(f"Nothing to copy for {name}")
            return
        self._clipboard(snippet)
        first = snippet.splitlines()[0] if "\n" not in snippet else f"{name} table ({len(snippet.splitlines()) - 2} rows)"
        self._set_status(f"Copied: {first}")
        row = self._rows.get(name) or {}
        icon = row.get("icon")
        if icon is not None and hasattr(icon, "configure"):
            try:
                icon.configure(text="copied")
                self.after(1500, lambda: icon.winfo_exists() and icon.configure(text="copy"))
            except Exception:
                pass

    def _show_all(self) -> None:
        self._select(None)
        self.details_title.configure(text="All sources")
        self._write_box(self.sources_box, self._all_sources_text)

    # ------------------------------------------------------------ actions

    def _clear_result(self) -> None:
        self._paint_verdict("UNKNOWN", None, "—")
        self.reasons.configure(text="")
        self.gap_banner.configure(text="")
        self._write_box(self.summary_box, "")
        self._write_box(self.action_box, "")
        self._write_box(self.iocs_box, "")
        self._clear_ioc_rows()
        self._write_box(self.sources_box, "")
        self.details_title.configure(text="All sources")
        self._clear_sources()

    def _set_busy(self, busy: bool) -> None:
        self.busy = busy
        state = "disabled" if busy else "normal"
        ready = (not busy) and self.cfg is not None
        self.hunt_btn.configure(state="normal" if ready else "disabled")
        self.paste_btn.configure(state=state)
        self.entry.configure(state=state)
        self.skip_cache.configure(state=state)
        self.keys_btn.configure(state=state)
        self.decode_btn.configure(state=state)
        self.batch_btn.configure(state=state)
        can_rescan = ready and bool(self.last_value)
        self.rescan_btn.configure(state="normal" if can_rescan else "disabled")
        if busy:
            self.progress.start()
        else:
            self.progress.stop()
            self.progress.set(0)

    def _paste_and_hunt(self) -> None:
        if self.busy:
            return
        try:
            clip = self.clipboard_get().strip()
        except Exception:
            self._set_status("Clipboard is empty")
            return
        if not clip:
            self._set_status("Clipboard is empty")
            return
        lines = [ln.strip() for ln in clip.splitlines() if ln.strip()]
        if len(lines) > 1:
            self._open_batch(clip)
            return
        self.entry.delete(0, "end")
        self.entry.insert(0, lines[0] if lines else clip)
        self._hunt()

    def _copy_iocs(self) -> None:
        text = self.iocs_box.get("1.0", "end").strip()
        if not text or text.startswith("none beyond"):
            self._set_status("No related IOCs to copy")
            return
        self._clipboard(text)
        self._set_status(f"Copied {len(text.splitlines())} IOC lines")

    def _clear_ioc_rows(self) -> None:
        for child in self.iocs_list.winfo_children():
            child.destroy()
        self._ioc_rows = []
        self.iocs_empty = ctk.CTkLabel(
            self.iocs_list, text="Related IOCs appear here after a hunt. Click a row to hunt it.",
            font=self._sans, text_color=UI["muted"],
        )
        self.iocs_empty.pack(pady=16)

    def _paint_ioc_rows(self, iocs_text: str) -> None:
        self._clear_ioc_rows()
        lines = [ln for ln in iocs_text.splitlines() if ln.strip()]
        if not lines or (len(lines) == 1 and lines[0].lower().startswith("none beyond")):
            return
        try:
            self.iocs_empty.destroy()
        except Exception:
            pass
        for line in lines:
            parsed = parse_ioc_row(line)
            if not parsed:
                # Non-huntable / header — show as muted label
                ctk.CTkLabel(
                    self.iocs_list, text=line, font=self._mono, text_color=UI["muted"], anchor="w",
                ).pack(fill="x", padx=6, pady=1)
                continue
            kind, value = parsed
            self._ioc_rows.append((kind, value, line))
            row = ctk.CTkFrame(self.iocs_list, fg_color=UI["panel"], corner_radius=6, height=28)
            row.pack(fill="x", padx=4, pady=2)
            row.pack_propagate(False)
            kind_lbl = ctk.CTkLabel(
                row, text=kind, width=64, font=self._cap, text_color=UI["accent"], anchor="w",
            )
            kind_lbl.pack(side="left", padx=(10, 6), pady=4)
            val_lbl = ctk.CTkLabel(
                row, text=line.split(None, 1)[-1] if " " in line else line,
                font=self._mono, text_color=UI["text"], anchor="w",
            )
            val_lbl.pack(side="left", fill="x", expand=True, pady=4)
            hunt_lbl = ctk.CTkLabel(row, text="Hunt →", font=self._small, text_color=UI["muted"])
            hunt_lbl.pack(side="right", padx=10)

            def _bind(widget, k=kind, v=value):
                widget.bind("<Button-1>", lambda _e, kk=k, vv=v: self._hunt_related(kk, vv))

            for w in (row, kind_lbl, val_lbl, hunt_lbl):
                _bind(w)
                try:
                    w.configure(cursor="hand2")
                except Exception:
                    pass

    def _hunt_related(self, kind: str, value: str) -> None:
        if self.busy or self.cfg is None:
            self._set_status("Busy or keys not loaded — try again in a moment")
            return
        self.entry.delete(0, "end")
        self.entry.insert(0, value)
        self.tabs.set("Source details")
        self._set_status(f"Hunting related {kind}: {value}")
        self._start_lookup(value, kind, bool(self.skip_cache.get()))

    def _open_decoder(self) -> None:
        if self._decoder is not None and self._decoder.winfo_exists():
            self._decoder.lift()
            return
        self._decoder = CmdDecoderDialog(self)

    def _open_batch(self, initial: str = "") -> None:
        if self._batch is not None and self._batch.winfo_exists():
            self._batch.lift()
            if initial:
                self._batch.input.delete("1.0", "end")
                self._batch.input.insert("1.0", initial)
            return
        self._batch = BatchHuntDialog(self, initial=initial)

    def _copy_box(self, box: ctk.CTkTextbox, empty_msg: str, ok_msg: str) -> None:
        body = box.get("1.0", "end").strip()
        if not body:
            self._set_status(empty_msg)
            return
        self._clipboard(body)
        self._set_status(ok_msg)

    def _copy_summary(self) -> None:
        self._copy_box(self.summary_box, "Nothing to copy yet", "Copied AI summary")

    def _copy_action(self) -> None:
        self._copy_box(self.action_box, "Nothing to copy yet", "Copied recommended action")

    def _copy_brief(self) -> None:
        if not self._last_result:
            self._set_status("Nothing to copy yet")
            return
        text = str(self._last_result.get("brief") or client_brief(self._last_result))
        if not text.strip():
            self._set_status("Nothing to copy yet")
            return
        self._clipboard(text)
        self._set_status("Copied client brief")

    def _load_history(self) -> None:
        try:
            rows = history_list(CACHE_PATH, 15)
        except Exception:
            rows = []
        self._history = [ind for ind, _kind in rows]
        if self._history:
            self.history.configure(values=self._history, state="normal")
            self.history.set(self._history[0])

    def _remember(self, value: str) -> None:
        if value in self._history:
            self._history.remove(value)
        self._history.insert(0, value)
        self._history = self._history[:15]
        self.history.configure(values=self._history, state="normal")
        self.history.set(value)

    def _pick_history(self, choice: str) -> None:
        if not choice or choice == "Recent" or self.busy:
            return
        self.entry.delete(0, "end")
        self.entry.insert(0, choice)
        self._hunt()

    # ------------------------------------------------------------ keys / boot

    def _start_boot(self) -> None:
        if self.booting:
            return
        self.booting = True
        self.cfg = None
        self.hunt_btn.configure(state="disabled")
        self.rescan_btn.configure(state="disabled")
        self.progress.start()
        self._set_status("Loading keys...")
        threading.Thread(target=self._boot, daemon=True).start()

    def _boot(self) -> None:
        try:
            cfg = load_config(interactive=False)
            try:
                check_keys(cfg)
            except Exception as exc:
                LOG.warning("API check skipped: %s", exc)
            self.result_q.put(("boot_ok", cfg))
        except PCloudCredentialsNeeded as exc:
            self.result_q.put(("boot_creds", exc))
        except Exception as exc:
            self.result_q.put(("boot_err", str(exc)))

    def _open_pcloud_dialog(self, message: str = "") -> None:
        if self.busy:
            return
        if self._dialog is not None and self._dialog.winfo_exists():
            self._dialog.lift()
            return
        code, _pwd = get_pcloud_credentials()
        msg = message or (
            "pCloud is the shared baseline; non-empty local fields override it."
            if code else NO_KEYS_MSG
        )
        local_values: dict = {}
        path = find_config()
        if path and path.is_file():
            try:
                import json
                data = json.loads(path.read_text(encoding="utf-8-sig"))
                if isinstance(data, dict):
                    local_values = data
            except Exception:
                pass
        disabled = list((self.cfg or {}).get("disabled_sources") or local_values.get("disabled_sources") or [])
        try:
            budgets = budget_status(CACHE_PATH)
            budget_lines = "\n".join(f"{k}: {v}" for k, v in budgets.items())
        except Exception:
            budget_lines = ""
        src = str((self.cfg or {}).get("path") or "")
        self._dialog = KeysDialog(
            self, msg, self._save_pcloud, self._save_local_keys,
            prefill_code=code, local_values=local_values, disabled=disabled,
            budget_lines=budget_lines, key_sources=f"Active key source: {src}" if src else "",
        )

    def _save_pcloud(self, code: str, password: str) -> None:
        if not save_pcloud_credentials(code, password):
            os.environ["IOC_PCLOUD_CODE"] = code  # this run only
            os.environ["IOC_PCLOUD_PASSWORD"] = password
            self._append_log("[!] Credential Manager unavailable - pCloud link kept for this session only")
            messagebox.showwarning(
                APP_NAME,
                "The pCloud link could not be saved to Windows Credential Manager.\n\n"
                "It will work until you close the app, but you'll be asked again next time.\n\n"
                "Fix: install the keyring package and restart:\n    pip install keyring\n\n"
                "(The built EXE already includes it.)",
            )
        self._start_boot()

    def _save_local_keys(self, updates: dict) -> None:
        try:
            path = save_local_config_fields(updates)
            self._append_log(f"[+] local config saved: {path}")
        except OSError as exc:
            messagebox.showerror(APP_NAME, f"Could not save config.json:\n{exc}")
            return
        self._start_boot()

    # ------------------------------------------------------------ lookup

    def _start_lookup(self, value: str, kind: str, fresh: bool) -> None:
        self.last_value = value
        self.last_kind = kind
        self._set_busy(True)
        self.open_btn.configure(state="disabled")
        self.report_path = None
        self._clear_result()
        self._paint_verdict("UNKNOWN", None, "Querying intel sources...")
        self.reasons.configure(text=f"{kind}: {value}")
        self._set_status(f"{'Rescanning' if fresh else 'Querying'} sources for {kind}: {value}")
        threading.Thread(target=self._run_lookup, args=(value, kind, fresh), daemon=True).start()

    def _hunt(self) -> None:
        if self.busy:
            return
        if self.cfg is None:
            self._set_status("Still loading keys...")
            return
        raw = self.entry.get().strip()
        if not raw:
            self._set_status("Paste a hash, IP, domain or URL")
            return
        fresh = bool(self.skip_cache.get())
        queued: list[tuple[str, str, bool]] = []
        for line in [ln.strip() for ln in raw.splitlines() if ln.strip()]:
            item_fresh = fresh
            if line.startswith("!"):
                item_fresh = True
                line = line[1:].strip()
            kind, value = classify_input(line)
            if kind is None:
                if not queued:
                    self._clear_result()
                    self._paint_verdict("UNKNOWN", None, "Invalid input")
                    self._write_box(self.summary_box, value or "invalid input")
                    self._set_status(value or "invalid input")
                    return
                self._append_log(f"[!] skipped invalid: {line} ({value})")
                continue
            queued.append((value, kind, item_fresh))
        if not queued:
            self._set_status("No valid indicators to hunt")
            return
        self.entry.delete(0, "end")
        self.entry.insert(0, queued[0][0])
        self._hunt_queue = queued[1:]
        if self._hunt_queue:
            self._set_status(f"Batch: 1/{len(queued)} — {len(self._hunt_queue)} queued")
        self._start_lookup(queued[0][0], queued[0][1], queued[0][2])


    def _rescan(self) -> None:
        if self.busy or not self.last_value or not self.last_kind or self.cfg is None:
            return
        self.entry.delete(0, "end")
        self.entry.insert(0, self.last_value)
        self._start_lookup(self.last_value, self.last_kind, True)

    def _run_lookup(self, value: str, kind: str, fresh: bool) -> None:
        try:
            result = run_lookup(value, kind, self.cfg or {}, fresh)
            self.result_q.put(("lookup", result))
        except Exception as exc:
            LOG.exception("lookup failed")
            self.result_q.put(("lookup_err", f"{exc}\n{traceback.format_exc()}"))

    def _apply_lookup(self, result: dict) -> None:
        self._paint_verdict(str(result.get("band") or "UNKNOWN"), result.get("score"),
                            str(result.get("family") or ""), str(result.get("role") or ""))
        reasons = result.get("reasons") or []
        self.reasons.configure(text="  ·  ".join(str(r) for r in reasons) if reasons else "No detections reported")

        gap = str(result.get("gap") or "").strip()
        failed = "Failed/skipped:" in gap
        self.gap_banner.configure(
            text=gap.replace("\n", "  |  ") if gap else "",
            text_color="#fca5a5" if failed else UI["muted"],
        )

        summary = _strip_heading(
            str(result.get("summary") or ""),
            (
                "SUMMARY (LLM unavailable - raw source notes)",
                "SUMMARY (LLM unavailable — raw source notes)",
                "## Summary (LLM unavailable — raw source notes)",
                "## Summary (LLM unavailable - raw source notes)",
                "## Summary",
                "SUMMARY",
            ),
        )
        action = _strip_heading(
            str(result.get("action") or ""),
            ("## Recommended action", "RECOMMENDED ACTION"),
        )
        iocs = _strip_ioc_label(str(result.get("iocs") or "")) or "none beyond the queried indicator"
        self._write_box(self.summary_box, summary)
        self._write_box(self.action_box, action)
        self._write_box(self.iocs_box, iocs)
        self._paint_ioc_rows(iocs)
        n_iocs = 0 if iocs.startswith("none beyond") else len([l for l in iocs.splitlines() if l.strip()])
        try:
            self.tabs._segmented_button._buttons_dict["Related IOCs"].configure(
                text=f"Related IOCs ({n_iocs})" if n_iocs else "Related IOCs")
        except Exception:
            pass

        results = list(result.get("results") or [])
        blocks = list(result.get("blocks") or [])
        if len(blocks) < len(results):
            blocks = blocks + [f"## {r.get('source')}" for r in results[len(blocks):]]
        self._paint_sources(results, blocks)
        parts = [str(result.get("header") or ""), str(result.get("gap") or ""), "\n\n".join(blocks)]
        self._all_sources_text = "\n\n".join(p for p in parts if p)
        self._show_all()

        indicator = str(result.get("indicator") or self.last_value or "")
        if indicator:
            self._remember(indicator)

        self._last_result = result
        self.brief_btn.configure(state="normal")
        path = result.get("report_path")
        self.report_path = Path(path) if path else None
        self.open_btn.configure(state="normal" if self.report_path else "disabled")
        if self._hunt_queue:
            left = len(self._hunt_queue)
            self._set_status(f"Batch item done — {left} remaining")
        elif self.report_path:
            self._set_status(f"Report saved: {self.report_path}")
        elif result.get("code"):
            self._set_status("Lookup finished but the report was not saved")
        else:
            self._set_status("Lookup finished")


    def _open_path(self, path: Path, missing: str) -> None:
        if not path.exists():
            messagebox.showinfo(APP_NAME, missing)
            return
        try:
            if sys.platform == "win32":
                os.startfile(str(path))  # type: ignore[attr-defined]
            elif sys.platform == "darwin":
                subprocess.Popen(["open", str(path)])
            else:
                subprocess.Popen(["xdg-open", str(path)])
        except OSError as exc:
            messagebox.showerror(APP_NAME, f"Could not open:\n{exc}")

    def _open_report(self) -> None:
        if not self.report_path or not self.report_path.is_file():
            messagebox.showinfo(APP_NAME, "No report file yet.")
            return
        self._open_path(self.report_path, "No report file yet.")

    def _open_reports_folder(self) -> None:
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        self._open_path(REPORTS_DIR, f"Reports folder missing:\n{REPORTS_DIR}")


    # ------------------------------------------------------------ queue pump

    def _poll(self) -> None:
        try:
            while True:
                item = self.status_q.get_nowait()
                if isinstance(item, tuple):
                    msg, is_progress = item
                else:
                    msg, is_progress = item, True
                self._append_log(msg)
                if is_progress:
                    self._set_status(msg)
        except queue.Empty:
            pass
        try:
            while True:
                kind, payload = self.result_q.get_nowait()
                if kind in ("boot_ok", "boot_creds", "boot_err"):
                    self.booting = False
                    self.progress.stop()
                    self.progress.set(0)
                if kind == "boot_ok":
                    self.cfg = payload if isinstance(payload, dict) else None
                    self._set_busy(False)
                    self._set_status("Ready — paste an indicator and click Hunt")
                elif kind == "boot_creds":
                    exc = payload
                    msg = getattr(exc, "message", str(exc))
                    if getattr(exc, "reason", "") == "rejected":
                        msg = f"pCloud did not accept the stored link / password.\n{msg}"
                    else:
                        msg = NO_KEYS_MSG
                    self._set_status("No API keys yet — add config.json and restart, or click Keys for a pCloud link")
                    self._open_pcloud_dialog(msg)
                elif kind == "boot_err":
                    self._set_status(str(payload))
                    self._append_log(str(payload))
                    messagebox.showerror(APP_NAME, f"Could not load API keys:\n{payload}")
                elif kind == "lookup":
                    if isinstance(payload, dict):
                        self._apply_lookup(payload)
                    self._set_busy(False)
                    if self._hunt_queue and self.cfg is not None:
                        value, kind2, fresh = self._hunt_queue.pop(0)
                        self.entry.delete(0, "end")
                        self.entry.insert(0, value)
                        self.after(50, lambda v=value, k=kind2, f=fresh: self._start_lookup(v, k, f))
                elif kind == "lookup_err":
                    self._paint_verdict("UNKNOWN", None, "Lookup failed")
                    self._write_box(self.summary_box, str(payload))
                    self._set_status("Lookup failed — see Log tab")
                    self._set_busy(False)
                    self._hunt_queue.clear()
        except queue.Empty:
            pass
        self.after(120, self._poll)


    def _on_close(self) -> None:
        LOG.removeHandler(self._log_handler)
        self.destroy()


def launch_gui() -> int:
    ctk.set_appearance_mode("dark")
    ctk.set_default_color_theme("dark-blue")
    app = PhantomApp()
    app.mainloop()
    return 0
