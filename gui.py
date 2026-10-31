"""Desktop GUI for IOC Phantom."""

from __future__ import annotations

import logging
import os
import queue
import sys
import threading
import traceback
from pathlib import Path
from tkinter import messagebox

import customtkinter as ctk

from ioc_hunter_ai_combined import (
    APP_NAME,
    APP_VERSION,
    LOG,
    classify_input,
    check_keys,
    load_config,
    run_lookup,
)

# Spectral dark theme — charcoal + cyan accent
UI = {
    "bg": "#0b1016",
    "panel": "#121923",
    "panel_hi": "#182231",
    "border": "#243041",
    "text": "#e8eef6",
    "muted": "#8b9bb0",
    "accent": "#5eead4",
    "accent_dim": "#2dd4bf",
    "accent_fg": "#042f2e",
}

BAND_COLORS = {
    "HIGH": ("#3f1218", "#fda4af"),
    "MEDIUM": ("#3b2410", "#fdba74"),
    "LOW": ("#10291c", "#86efac"),
    "UNKNOWN": ("#182231", "#cbd5e1"),
}

LIGHT = {
    "ok": ("#14532d", "#86efac", "found"),
    "miss": ("#713f12", "#fde68a", "not found"),
    "error": ("#7f1d1d", "#fecaca", "error"),
    "idle": ("#182231", "#94a3b8", "—"),
}


def _strip_heading(text: str, headings: tuple[str, ...]) -> str:
    body = (text or "").strip()
    lower = body.lower()
    for heading in headings:
        if lower.startswith(heading.lower()):
            return body[len(heading) :].lstrip(":\n ")
    return body


def _strip_ioc_label(text: str) -> str:
    body = (text or "").strip()
    return _strip_heading(body, ("IOCs (defanged)", "IOCs"))


def _source_state(result: dict) -> str:
    if result.get("error"):
        return "error"
    if result.get("found"):
        return "ok"
    return "miss"


class GuiStatusHandler(logging.Handler):
    def __init__(self, q: queue.Queue[str]) -> None:
        super().__init__(level=logging.INFO)
        self.q = q
        self.setFormatter(logging.Formatter("%(message)s"))

    def emit(self, record: logging.LogRecord) -> None:
        try:
            msg = self.format(record).strip()
            if msg:
                self.q.put_nowait(msg)
        except Exception:
            pass


class PhantomApp(ctk.CTk):
    def __init__(self) -> None:
        super().__init__()
        self.title(f"{APP_NAME} v{APP_VERSION}")
        self.geometry("1180x900")
        self.minsize(920, 700)
        self.configure(fg_color=UI["bg"])

        self.cfg: dict | None = None
        self.busy = False
        self.report_path: Path | None = None
        self.last_value: str | None = None
        self.last_kind: str | None = None
        self._source_results: list[dict] = []
        self._source_blocks: dict[str, str] = {}
        self._light_btns: dict[str, ctk.CTkButton] = {}
        self.status_q: queue.Queue[str] = queue.Queue()
        self.result_q: queue.Queue[tuple[str, object]] = queue.Queue()
        self._log_handler = GuiStatusHandler(self.status_q)
        LOG.addHandler(self._log_handler)

        self._build()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(80, self._poll)
        threading.Thread(target=self._boot, daemon=True).start()

    def _build(self) -> None:
        mono = ctk.CTkFont(family="Consolas", size=13)
        title_font = ctk.CTkFont(size=26, weight="bold")
        sub_font = ctk.CTkFont(size=12)
        card_font = ctk.CTkFont(size=18, weight="bold")
        self._cap_font = ctk.CTkFont(size=11)
        self._mono = mono

        brand = ctk.CTkFrame(self, fg_color="transparent")
        brand.pack(fill="x", padx=16, pady=(16, 2))
        ctk.CTkLabel(
            brand,
            text=APP_NAME,
            font=title_font,
            text_color=UI["accent"],
            anchor="w",
        ).pack(side="left")
        ctk.CTkLabel(
            brand,
            text=f"v{APP_VERSION}  ·  threat intel triage",
            font=sub_font,
            text_color=UI["muted"],
            anchor="w",
        ).pack(side="left", padx=(12, 0), pady=(8, 0))

        row = ctk.CTkFrame(self, fg_color="transparent")
        row.pack(fill="x", padx=12, pady=8)
        self.entry = ctk.CTkEntry(
            row,
            placeholder_text="Paste hash / IPv4 / domain / URL (defanged OK)",
            height=40,
            fg_color=UI["panel"],
            border_color=UI["border"],
            text_color=UI["text"],
            placeholder_text_color=UI["muted"],
        )
        self.entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        self.entry.bind("<Return>", lambda _e: self._hunt())
        self.skip_cache = ctk.CTkCheckBox(
            row,
            text="Skip cache",
            text_color=UI["muted"],
            fg_color=UI["accent_dim"],
            hover_color=UI["accent"],
            border_color=UI["border"],
        )
        self.skip_cache.pack(side="left", padx=6)
        self.hunt_btn = ctk.CTkButton(
            row,
            text="Hunt",
            width=100,
            height=40,
            command=self._hunt,
            state="disabled",
            fg_color=UI["accent_dim"],
            hover_color=UI["accent"],
            text_color=UI["accent_fg"],
            font=ctk.CTkFont(size=14, weight="bold"),
        )
        self.hunt_btn.pack(side="left", padx=(0, 6))
        self.rescan_btn = ctk.CTkButton(
            row,
            text="Rescan",
            width=100,
            height=40,
            command=self._rescan,
            state="disabled",
            fg_color=UI["panel_hi"],
            hover_color=UI["border"],
            text_color=UI["text"],
            border_width=1,
            border_color=UI["border"],
            font=ctk.CTkFont(size=14, weight="bold"),
        )
        self.rescan_btn.pack(side="left")

        cards = ctk.CTkFrame(self, fg_color="transparent")
        cards.pack(fill="x", padx=12, pady=(4, 2))
        for col in range(3):
            cards.grid_columnconfigure(col, weight=1, uniform="cards")

        self.score_value, self.score_card = self._make_card(cards, "SCORE", "—", card_font, self._cap_font)
        self.band_value, self.band_card = self._make_card(cards, "BAND", "—", card_font, self._cap_font)
        self.family_value, self.family_card = self._make_card(cards, "FAMILY", "—", card_font, self._cap_font)
        self.score_card.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        self.band_card.grid(row=0, column=1, sticky="nsew", padx=6)
        self.family_card.grid(row=0, column=2, sticky="nsew", padx=(6, 0))

        self.reasons = ctk.CTkLabel(self, text="", anchor="w", font=self._cap_font, text_color=UI["muted"])
        self.reasons.pack(fill="x", padx=16, pady=(2, 6))

        # Split: SUMMARY | RELATED IOCs
        split = ctk.CTkFrame(self, fg_color="transparent")
        split.pack(fill="both", expand=True, padx=12, pady=4)
        split.grid_columnconfigure(0, weight=1, uniform="split")
        split.grid_columnconfigure(1, weight=1, uniform="split")
        split.grid_rowconfigure(0, weight=1)

        self.summary_box = self._labeled_text(split, "SUMMARY", mono)
        self.iocs_box = self._labeled_text(split, "RELATED IOCs", mono)
        self.summary_box.master.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        self.iocs_box.master.grid(row=0, column=1, sticky="nsew", padx=(6, 0))

        action_wrap = ctk.CTkFrame(self, fg_color="transparent")
        action_wrap.pack(fill="x", padx=12, pady=4)
        action_wrap.grid_columnconfigure(0, weight=1)
        action_wrap.grid_rowconfigure(1, weight=1)
        ctk.CTkLabel(
            action_wrap, text="RECOMMENDED ACTION", font=self._cap_font, text_color=UI["muted"], anchor="w"
        ).grid(row=0, column=0, sticky="w", pady=(0, 2))
        self.action_box = ctk.CTkTextbox(
            action_wrap,
            wrap="word",
            font=mono,
            height=90,
            fg_color=UI["panel"],
            border_color=UI["border"],
            border_width=1,
            text_color=UI["text"],
        )
        self.action_box.grid(row=1, column=0, sticky="ew")
        self.action_box.configure(state="disabled")

        # Traffic-light sources
        sources = ctk.CTkFrame(self, fg_color="transparent")
        sources.pack(fill="x", padx=12, pady=(6, 4))
        head = ctk.CTkFrame(sources, fg_color="transparent")
        head.pack(fill="x")
        ctk.CTkLabel(head, text="SOURCES", font=self._cap_font, text_color=UI["muted"], anchor="w").pack(
            side="left"
        )
        ctk.CTkLabel(
            head,
            text="green = found   ·   yellow = not found   ·   red = error",
            font=self._cap_font,
            text_color=UI["muted"],
            anchor="e",
        ).pack(side="right")
        self.lights_row = ctk.CTkFrame(sources, fg_color="transparent")
        self.lights_row.pack(fill="x", pady=(6, 4))

        self.sources_box = ctk.CTkTextbox(
            sources,
            wrap="word",
            font=mono,
            height=120,
            fg_color=UI["panel"],
            border_color=UI["border"],
            border_width=1,
            text_color=UI["text"],
        )
        self.sources_box.pack(fill="x")
        self.sources_box.configure(state="disabled")

        log_wrap = ctk.CTkFrame(self, fg_color="transparent")
        log_wrap.pack(fill="x", padx=12, pady=(4, 0))
        ctk.CTkLabel(log_wrap, text="LOG", font=self._cap_font, text_color=UI["muted"], anchor="w").pack(
            anchor="w"
        )
        self.log_box = ctk.CTkTextbox(
            log_wrap,
            wrap="word",
            font=mono,
            height=100,
            fg_color=UI["panel"],
            border_color=UI["border"],
            border_width=1,
            text_color=UI["muted"],
        )
        self.log_box.pack(fill="x")
        self.log_box.configure(state="disabled")

        foot = ctk.CTkFrame(self, fg_color="transparent")
        foot.pack(fill="x", padx=12, pady=(6, 14))
        self.status = ctk.CTkLabel(foot, text="Loading keys...", anchor="w", text_color=UI["muted"])
        self.status.pack(side="left", fill="x", expand=True)
        self.open_btn = ctk.CTkButton(
            foot,
            text="Open report",
            width=120,
            command=self._open_report,
            state="disabled",
            fg_color=UI["panel_hi"],
            hover_color=UI["border"],
            text_color=UI["text"],
            border_width=1,
            border_color=UI["border"],
        )
        self.open_btn.pack(side="right")

        self.entry.focus_set()

    def _make_card(self, parent, title: str, value: str, value_font, cap_font):
        card = ctk.CTkFrame(
            parent,
            corner_radius=10,
            fg_color=BAND_COLORS["UNKNOWN"][0],
            border_width=1,
            border_color=UI["border"],
        )
        ctk.CTkLabel(card, text=title, font=cap_font, text_color=UI["muted"], anchor="w").pack(
            fill="x", padx=12, pady=(10, 0)
        )
        label = ctk.CTkLabel(
            card,
            text=value,
            font=value_font,
            text_color=BAND_COLORS["UNKNOWN"][1],
            anchor="w",
            wraplength=300,
            justify="left",
        )
        label.pack(fill="x", padx=12, pady=(2, 12))
        return label, card

    def _labeled_text(self, parent, title: str, font) -> ctk.CTkTextbox:
        frame = ctk.CTkFrame(parent, fg_color="transparent")
        frame.grid_rowconfigure(1, weight=1)
        frame.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(frame, text=title, font=ctk.CTkFont(size=11), text_color=UI["muted"], anchor="w").grid(
            row=0, column=0, sticky="w", pady=(0, 2)
        )
        box = ctk.CTkTextbox(
            frame,
            wrap="word",
            font=font,
            fg_color=UI["panel"],
            border_color=UI["border"],
            border_width=1,
            text_color=UI["text"],
        )
        box.grid(row=1, column=0, sticky="nsew")
        box.configure(state="disabled")
        return box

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

    def _paint_cards(self, band: str, score, family: str) -> None:
        key = (band or "UNKNOWN").upper()
        if key not in BAND_COLORS:
            key = "UNKNOWN"
        bg, fg = BAND_COLORS[key]
        score_text = f"{score}/100" if score is not None else "—"
        family_text = family.strip() if family else "unknown"
        for card in (self.score_card, self.band_card, self.family_card):
            card.configure(fg_color=bg)
        self.score_value.configure(text=score_text, text_color=fg)
        self.band_value.configure(text=key, text_color=fg)
        self.family_value.configure(text=family_text, text_color=fg)

    def _clear_lights(self) -> None:
        for child in self.lights_row.winfo_children():
            child.destroy()
        self._light_btns.clear()
        self._source_results = []
        self._source_blocks = {}

    def _paint_lights(self, results: list[dict], blocks: list[str]) -> None:
        self._clear_lights()
        self._source_results = list(results)
        for r, block in zip(results, blocks):
            name = str(r.get("source") or "source")
            self._source_blocks[name] = block
            state = _source_state(r)
            bg, fg, label = LIGHT[state]
            btn = ctk.CTkButton(
                self.lights_row,
                text=f"  {name}  ·  {label}  ",
                width=1,
                height=32,
                corner_radius=16,
                fg_color=bg,
                hover_color=bg,
                text_color=fg,
                border_width=1,
                border_color=UI["border"],
                font=self._cap_font,
                command=lambda n=name: self._show_source(n),
            )
            btn.pack(side="left", padx=(0, 6), pady=2)
            self._light_btns[name] = btn

    def _show_source(self, name: str) -> None:
        block = self._source_blocks.get(name) or f"## {name}\n(no details)"
        self._write_box(self.sources_box, block)

    def _show_all_sources(self, header: str, gap: str, blocks: list[str]) -> None:
        parts = [header, gap, "\n\n".join(blocks)]
        self._write_box(self.sources_box, "\n\n".join(p for p in parts if p))

    def _clear_result(self) -> None:
        self._paint_cards("UNKNOWN", None, "—")
        self.reasons.configure(text="")
        self._write_box(self.summary_box, "")
        self._write_box(self.action_box, "")
        self._write_box(self.iocs_box, "")
        self._write_box(self.sources_box, "")
        self._clear_lights()

    def _set_busy(self, busy: bool) -> None:
        self.busy = busy
        self.hunt_btn.configure(state="disabled" if busy else "normal")
        self.entry.configure(state="disabled" if busy else "normal")
        self.skip_cache.configure(state="disabled" if busy else "normal")
        can_rescan = (not busy) and bool(self.last_value) and self.cfg is not None
        self.rescan_btn.configure(state="normal" if can_rescan else "disabled")

    def _boot(self) -> None:
        try:
            cfg = load_config(interactive=False)
            try:
                check_keys(cfg)
            except Exception as exc:
                LOG.warning("API check skipped: %s", exc)
            self.result_q.put(("boot_ok", cfg))
        except Exception as exc:
            self.result_q.put(("boot_err", str(exc)))

    def _start_lookup(self, value: str, kind: str, fresh: bool) -> None:
        self.last_value = value
        self.last_kind = kind
        self._set_busy(True)
        self.open_btn.configure(state="disabled")
        self.report_path = None
        self._clear_result()
        self._paint_cards("UNKNOWN", None, "querying...")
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
            self._set_status("Paste a hash, IPv4, domain or URL")
            return
        fresh = bool(self.skip_cache.get())
        if raw.startswith("!"):
            fresh = True
            raw = raw[1:].strip()
        kind, value = classify_input(raw)
        if kind is None:
            self._paint_cards("UNKNOWN", None, "—")
            self._write_box(self.summary_box, value or "invalid input")
            self._write_box(self.action_box, "")
            self._write_box(self.iocs_box, "")
            self._clear_lights()
            self._write_box(self.sources_box, "")
            self._set_status(value or "invalid input")
            return
        self._start_lookup(value, kind, fresh)

    def _rescan(self) -> None:
        if self.busy or not self.last_value or not self.last_kind:
            return
        if self.cfg is None:
            self._set_status("Still loading keys...")
            return
        self.entry.delete(0, "end")
        self.entry.insert(0, self.last_value)
        self.skip_cache.select()
        self._start_lookup(self.last_value, self.last_kind, True)

    def _run_lookup(self, value: str, kind: str, fresh: bool) -> None:
        try:
            result = run_lookup(value, kind, self.cfg or {}, fresh)
            self.result_q.put(("lookup", result))
        except Exception as exc:
            LOG.exception("lookup failed")
            self.result_q.put(("lookup_err", f"{exc}\n{traceback.format_exc()}"))

    def _apply_lookup(self, result: dict) -> None:
        band = str(result.get("band") or "UNKNOWN")
        family = str(result.get("family") or "")
        self._paint_cards(band, result.get("score"), family)
        reasons = result.get("reasons") or []
        role = str(result.get("role") or "")
        extra = []
        if role:
            extra.append(f"Role: {role}")
        if reasons:
            extra.append(" · ".join(str(r) for r in reasons))
        self.reasons.configure(text="  ".join(extra))

        summary = _strip_heading(
            str(result.get("summary") or ""),
            ("SUMMARY (LLM unavailable - raw source notes)", "SUMMARY"),
        )
        action = _strip_heading(str(result.get("action") or ""), ("RECOMMENDED ACTION",))
        iocs = _strip_ioc_label(str(result.get("iocs") or "")) or "none beyond the queried indicator"
        self._write_box(self.summary_box, summary)
        self._write_box(self.action_box, action)
        self._write_box(self.iocs_box, iocs)

        results = list(result.get("results") or [])
        blocks = list(result.get("blocks") or [])
        if len(blocks) < len(results):
            blocks = blocks + [f"## {r.get('source')}" for r in results[len(blocks) :]]
        self._paint_lights(results, blocks)
        self._show_all_sources(
            str(result.get("header") or ""),
            str(result.get("gap") or ""),
            blocks,
        )

        path = result.get("report_path")
        self.report_path = Path(path) if path else None
        self.open_btn.configure(state="normal" if self.report_path else "disabled")
        if self.report_path:
            self._set_status(f"Report saved: {self.report_path}")
        elif result.get("code"):
            self._set_status("Lookup finished but the report was not saved")
        else:
            self._set_status("Lookup finished")

    def _open_report(self) -> None:
        if not self.report_path or not self.report_path.is_file():
            messagebox.showinfo(APP_NAME, "No report file yet.")
            return
        try:
            if sys.platform == "win32":
                os.startfile(str(self.report_path))  # type: ignore[attr-defined]
            else:
                os.system(f'xdg-open "{self.report_path}"')
        except OSError as exc:
            messagebox.showerror(APP_NAME, f"Could not open report:\n{exc}")

    def _poll(self) -> None:
        try:
            while True:
                msg = self.status_q.get_nowait()
                self._append_log(msg)
                self._set_status(msg)
        except queue.Empty:
            pass
        try:
            while True:
                kind, payload = self.result_q.get_nowait()
                if kind == "boot_ok":
                    self.cfg = payload if isinstance(payload, dict) else None
                    self.hunt_btn.configure(state="normal")
                    self._set_status("Ready — paste an indicator and click Hunt")
                elif kind == "boot_err":
                    self._set_status(str(payload))
                    self._append_log(str(payload))
                    messagebox.showerror(APP_NAME, f"Could not load API keys:\n{payload}")
                elif kind == "lookup":
                    if isinstance(payload, dict):
                        self._apply_lookup(payload)
                    self._set_busy(False)
                elif kind == "lookup_err":
                    self._paint_cards("UNKNOWN", None, "—")
                    self._write_box(self.summary_box, str(payload))
                    self._write_box(self.action_box, "")
                    self._write_box(self.iocs_box, "")
                    self._clear_lights()
                    self._set_status("Lookup failed — see log")
                    self._set_busy(False)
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
