import json
import os
import queue
import sqlite3
import tempfile
import threading
import tkinter as tk
import webbrowser
from datetime import datetime
from pathlib import Path
from tkinter import filedialog
from urllib.parse import urlsplit

import customtkinter as ctk

from core.checks import Checker
from core.email_auth import mail_fields
from core.phone_blocklist import edit_personal

ROOT = Path(__file__).resolve().parents[1]
KINDS = {"URL": "url", "Email": "email", "Phone / SMS": "phone", "Message": "message"}
FIELDS = {
    "URL": {"url": "URL to check"},
    "Email": {
        "sender": "Sender address",
        "display_name": "Display name (optional)",
        "subject": "Subject (optional)",
        "reply_to": "Reply-to (optional)",
        "body": "Email body",
        "headers": "Paste headers (optional)",
    },
    "Phone / SMS": {"number": "Sender number or SMS ID", "message": "SMS text"},
    "Message": {"text": "Message to check"},
}
TEXT_FIELDS = {"body", "message", "text", "headers"}
PASTE_FIELD = {
    "URL": "url",
    "Email": "body",
    "Phone / SMS": "message",
    "Message": "text",
}
EXAMPLES = {
    "URL": (
        {"url": "https://example.test/notes"},
        {"url": "http://192.0.2.8/report.exe"},
    ),
    "Email": (
        {"sender": "desk@example.test", "body": "Class starts at nine tomorrow."},
        {
            "sender": "desk@example.test",
            "display_name": "HDFC",
            "subject": "Urgent",
            "body": "Enter your OTP at http://192.0.2.8/notes.",
        },
    ),
    "Phone / SMS": (
        {"number": "56767", "message": "Class starts at nine tomorrow."},
        {
            "number": "56767",
            "message": "HDFC KYC blocked. Act now. Enter your OTP at http://192.0.2.8/notes.",
        },
    ),
    "Message": (
        {"text": "Class starts at nine tomorrow."},
        {"text": "HDFC notice. Act now. Enter your OTP at http://192.0.2.8/notes."},
    ),
}
SURFACE = ("#f6f7f4", "#282b29")
BASE = ("#e8ebe7", "#1e211f")
TEXT = ("#202821", "#edf1eb")
MUTED = ("#465348", "#bcc5bc")
BUTTON = ("#d8ded8", "#3b423d")
HOVER = ("#c5cec5", "#4b554e")
ACCENT = ("#275b38", "#b3dbb9")
ON_ACCENT = ("#ffffff", "#14291a")
BANDS = {
    "Low": ("#4a545e", "#c4cbd2"),  # not green: few signs is not the same as safe
    "Medium": ("#795009", "#efc479"),
    "High": ("#9b2e29", "#ffaaa0"),
}


def preview_for(kind, values):
    text = values[next(iter(FIELDS[kind]))].strip()
    if kind == "Message" and len(text) <= 60:
        words = text.rsplit(maxsplit=1)
        return (words[0] if len(words) == 2 else "") + "…"
    return text[:60]


def read_history(path):
    try:
        rows = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError):
        return []
    if not isinstance(rows, list):
        return []
    clean = []
    for row in rows:
        if (
            isinstance(row, dict)
            and row.get("kind") in tuple(FIELDS)
            and row.get("band") in tuple(BANDS)
            and type(row.get("score")) is int
            and 0 <= row["score"] <= 100
            and isinstance(row.get("preview"), str)
            and isinstance(row.get("time"), str)
        ):
            clean.append(
                {
                    "kind": row["kind"],
                    "score": row["score"],
                    "band": row["band"],
                    "preview": row["preview"][:60],
                    "time": row["time"][:19],
                }
            )
        if len(clean) == 50:
            break
    return clean


def write_history(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=path.parent, delete=False, mode="w", encoding="utf-8"
        ) as f:
            tmp = Path(f.name)
            json.dump(rows[:50], f, ensure_ascii=False)
        tmp.replace(path)
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)


class App(ctk.CTk):
    def __init__(self, history_path=None, checker=None):
        ctk.set_appearance_mode("Dark")
        super().__init__(fg_color=BASE)
        self.title("Phishing Checker v1.1")
        self.geometry("760x620")
        self.minsize(640, 520)
        self.font = ctk.CTkFont(family="Segoe UI", size=14)
        self.bold = ctk.CTkFont(family="Segoe UI", size=14, weight="bold")
        self.settings = json.loads((ROOT / "settings.json").read_text(encoding="utf-8"))
        data_dir = Path(os.getenv("LOCALAPPDATA") or Path.home() / ".local" / "share")
        self.history_path = (
            history_path or data_dir / "PhishingChecker" / "history.json"
        )
        self.history = read_history(self.history_path)
        self.checker = checker or Checker(personal=True)
        self.checker.start()
        self.completed = queue.Queue()
        self.slots = threading.BoundedSemaphore(4)
        self.pending = {}
        self.after(75, self.poll_results)
        self.forms = {}
        self.results = {}
        self.snapshots = {}
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)
        self.tray_ready = False
        self.icon_image = tk.PhotoImage(
            master=self, file=str(ROOT / "desktop" / "checker.png")
        )
        self.after(250, lambda: self.iconphoto(True, self.icon_image))

        head = ctk.CTkFrame(self, fg_color="transparent")
        head.grid(row=0, column=0, sticky="ew", padx=16, pady=(10, 0))
        self.label(head, "Phishing Checker", size=24, bold=True).pack(side="left")
        self.mode = ctk.CTkSegmentedButton(
            head,
            values=["Dark", "Light"],
            command=self.switch_mode,
            font=self.font,
            fg_color=BUTTON,
            selected_color=ACCENT,
            selected_hover_color=ACCENT,
            unselected_color=BUTTON,
            unselected_hover_color=HOVER,
            text_color=("black", "white"),
        )
        self.mode.pack(side="right")
        self.mode.set("Dark")

        self.tabs = ctk.CTkTabview(
            self,
            command=self.tab_changed,
            fg_color=SURFACE,
            segmented_button_selected_color=("#41674a", "#456c50"),
            segmented_button_selected_hover_color=("#385b40", "#527c5f"),
            segmented_button_unselected_color=("#525d55", "#3c443e"),
            segmented_button_unselected_hover_color=("#455048", "#4c554d"),
            text_color="white",
            corner_radius=6,
        )
        self.tabs._segmented_button.configure(font=self.font)
        self.tabs.grid(row=1, column=0, sticky="nsew", padx=14, pady=(0, 4))
        for kind in FIELDS:
            self.build_tab(kind)

        recent = ctk.CTkFrame(self, fg_color=SURFACE, corner_radius=6)
        recent.grid(row=2, column=0, sticky="ew", padx=14, pady=(2, 10))
        recent.grid_columnconfigure(0, weight=1)
        self.label(recent, "Recent checks", bold=True).grid(
            row=0, column=0, sticky="w", padx=12
        )
        self.button(recent, "Clear History", self.clear_history).grid(
            row=0, column=1, padx=8, pady=4
        )
        self.history_box = tk.Listbox(
            recent,
            height=2,
            font=("Segoe UI", 11),
            relief="flat",
            borderwidth=0,
            highlightthickness=1,
            activestyle="none",
            exportselection=False,
        )
        self.history_box.grid(
            row=1, column=0, columnspan=2, sticky="ew", padx=(10, 18), pady=(0, 6)
        )
        scroll = ctk.CTkScrollbar(
            recent, command=self.history_box.yview, width=12, height=1
        )
        scroll.grid(row=1, column=2, sticky="ns", padx=(0, 3))
        self.history_box.configure(yscrollcommand=scroll.set)
        self.history_box.bind("<ButtonRelease-1>", self.recall_selected)
        self.history_box.bind("<Return>", self.recall_selected)
        self.switch_mode("Dark")
        self.render_history()
        self.setup_tray()
        self.protocol("WM_DELETE_WINDOW", self.quit_app)
        self.after(120, self.tab_changed)

    def label(self, parent, text, size=14, bold=False, **kwargs):
        font = self.bold if bold else self.font
        if size != 14:
            font = ctk.CTkFont(
                family="Segoe UI", size=size, weight="bold" if bold else "normal"
            )
        return ctk.CTkLabel(
            parent,
            text=text,
            font=font,
            text_color=TEXT,
            anchor="w",
            justify="left",
            **kwargs,
        )

    def button(self, parent, text, command, primary=False):
        return ctk.CTkButton(
            parent,
            text=text,
            command=command,
            height=32,
            width=64,
            corner_radius=4,
            font=self.font,
            fg_color=ACCENT if primary else BUTTON,
            text_color=ON_ACCENT if primary else TEXT,
            hover_color=ACCENT if primary else HOVER,
        )

    def build_tab(self, kind):
        tab = self.tabs.add(kind)
        frame = ctk.CTkScrollableFrame(tab, fg_color="transparent")
        frame.pack(fill="both", expand=True)
        entries = {}
        for field, caption in FIELDS[kind].items():
            self.label(frame, caption, bold=True).pack(fill="x", padx=5, pady=(5, 1))
            if field in TEXT_FIELDS:
                widget = ctk.CTkTextbox(frame, font=self.font, height=74, wrap="word")
                widget.bind("<<Modified>>", lambda e, k=kind: self.text_changed(k, e))
                widget.bind("<Control-Return>", lambda e, k=kind: self.check_key(k))
            else:
                var = tk.StringVar(self)
                widget = ctk.CTkEntry(
                    frame, font=self.font, textvariable=var, height=34
                )
                var.trace_add("write", lambda *args, k=kind: self.input_changed(k))
                widget.bind("<Return>", lambda e, k=kind: self.check_key(k))
            widget.pack(fill="x", padx=5, pady=(0, 3))
            entries[field] = widget

        actions = ctk.CTkFrame(frame, fg_color="transparent")
        actions.pack(fill="x", padx=5, pady=(6, 2))
        self.button(actions, "Check", lambda: self.run_check(kind), True).pack(
            side="left"
        )
        self.button(actions, "Paste from Clipboard", lambda: self.paste(kind)).pack(
            side="left", padx=6
        )
        self.button(actions, "Clear", lambda: self.clear(kind)).pack(side="left")
        if kind == "Email":
            self.button(actions, "Upload .eml", self.import_mail).pack(
                side="left", padx=6
            )
        if kind == "Phone / SMS":
            controls = ctk.CTkFrame(frame, fg_color="transparent")
            controls.pack(fill="x", padx=5)
            self.button(
                controls, "Add to blocklist", lambda: self.change_blocklist(True)
            ).pack(side="left")
            self.button(
                controls, "Remove from my list", lambda: self.change_blocklist(False)
            ).pack(side="left", padx=6)
        status = self.label(frame, "")
        status.pack(fill="x", padx=5)
        panel = ctk.CTkFrame(frame, fg_color=BASE, corner_radius=5)
        panel.pack(fill="x", padx=5, pady=3)
        score = self.label(panel, "No check yet", size=26, bold=True)
        score.pack(fill="x", padx=12, pady=(6, 2))
        bar = ctk.CTkProgressBar(panel, height=6, progress_color=ACCENT)
        bar.pack(fill="x", padx=12, pady=(0, 6))
        self.label(panel, "What to do next", bold=True).pack(fill="x", padx=12)
        advice = self.label(panel, "")
        advice.pack(fill="x", padx=12)
        reasons = self.label(panel, "")
        reasons.pack(fill="x", padx=12, pady=(3, 4))
        panel.bind("<Configure>", lambda e: self.wrap_labels(e.width, advice, reasons))
        feedback = ctk.CTkFrame(panel, fg_color="transparent")
        feedback.pack(fill="x", padx=12, pady=(0, 10))
        copy = self.button(feedback, "Copy Result", lambda: self.copy_result(kind))
        copy.pack(side="left", padx=(0, 10))
        self.label(feedback, "Was this correct?").pack(side="left")
        yes = self.button(feedback, "Yes", lambda: self.feedback(kind, "form"))
        no = self.button(feedback, "No", lambda: self.feedback(kind, "issues"))
        yes.pack(side="left", padx=4)
        no.pack(side="left")
        note = self.label(panel, "")
        examples = ctk.CTkFrame(frame, fg_color="transparent")
        examples.pack(fill="x", padx=5, pady=5)
        for i, title in enumerate(("Try a normal example", "Try a suspicious example")):
            self.button(examples, title, lambda n=i: self.example(kind, n)).pack(
                side="left", padx=(0, 6)
            )
        self.forms[kind] = {
            "entries": entries,
            "frame": frame,
            "panel": panel,
            "status": status,
            "score": score,
            "bar": bar,
            "advice": advice,
            "reasons": reasons,
            "note": note,
            "buttons": (copy, yes, no),
        }
        self.reset_result(kind)

    @staticmethod
    def wrap_labels(width, *labels):
        for label in labels:
            label.configure(
                wraplength=max(100, label._reverse_widget_scaling(width) - 32)
            )

    def switch_mode(self, mode):
        ctk.set_appearance_mode(mode)
        i = int(mode == "Dark")
        self.history_box.configure(
            bg=SURFACE[i],
            fg=TEXT[i],
            selectbackground=ACCENT[i],
            selectforeground=ON_ACCENT[i],
            highlightbackground=BUTTON[i],
        )
        self.mode.configure(
            selected_color=("#41674a", "#456c50"),
            selected_hover_color=("#385b40", "#527c5f"),
            text_color="white",
            unselected_color=("#525d55", "#3c443e"),
        )

    def tab_changed(self):
        kind = self.tabs.get()
        form = self.forms[kind]
        form["frame"]._parent_canvas.yview_moveto(0)
        next(iter(form["entries"].values())).focus_set()

    def values(self, kind):
        return {
            key: (w.get("1.0", "end-1c") if key in TEXT_FIELDS else w.get())
            for key, w in self.forms[kind]["entries"].items()
        }

    def set_value(self, kind, key, value):
        field = self.forms[kind]["entries"][key]
        start = "1.0" if key in TEXT_FIELDS else 0
        field.delete(start, "end")
        field.insert(start, value)

    def reset_result(self, kind):
        f = self.forms[kind]
        self.results.pop(kind, None)
        self.pending.pop(kind, None)
        self.snapshots.pop(kind, None)
        f["score"].configure(text="No check yet", text_color=TEXT)
        f["bar"].set(0)
        f["advice"].configure(text="Paste an input and select Check.")
        f["reasons"].configure(text="")
        f["status"].configure(text="")
        f["note"].pack_forget()
        for button in f["buttons"]:
            button.configure(state="disabled")

    def input_changed(self, kind):
        if kind in self.pending and self.values(kind) != self.pending[kind][1]:
            self.reset_result(kind)
        if kind in self.results and self.values(kind) != self.snapshots[kind]:
            self.reset_result(kind)

    def text_changed(self, kind, event):
        if event.widget.edit_modified():
            event.widget.edit_modified(False)
            self.input_changed(kind)

    def clear(self, kind):
        for field in FIELDS[kind]:
            self.set_value(kind, field, "")
        self.reset_result(kind)
        self.tab_changed()

    def example(self, kind, index):
        self.clear(kind)
        for field, value in EXAMPLES[kind][index].items():
            self.set_value(kind, field, value)
        self.run_check(kind)

    def paste(self, kind):
        try:
            text = self.clipboard_get()
        except tk.TclError:
            text = ""
        if not text.strip():
            self.forms[kind]["status"].configure(
                text="The clipboard has no text to paste."
            )
            return False
        self.set_value(kind, PASTE_FIELD[kind], text)
        self.reset_result(kind)
        self.forms[kind]["status"].configure(text="Pasted. Select Check when ready.")
        return True

    def check_key(self, kind):
        self.run_check(kind)
        return "break"

    def run_check(self, kind):
        fields = self.values(kind)
        if kind in self.pending and fields == self.pending[kind][1]:
            return
        self.reset_result(kind)
        if not self.slots.acquire(blocking=False):
            self.forms[kind]["status"].configure(
                text="Other checks are running. Try again shortly."
            )
            return
        token = object()
        self.pending[kind] = (token, fields)
        self.forms[kind]["status"].configure(text="Checking…")

        def work():
            try:
                result = self.checker.check(KINDS[kind], fields)
            except (ValueError, OSError, RuntimeError, sqlite3.Error):
                result = {
                    "is_valid": False,
                    "reasons": ["Could not finish this check. Try again."],
                }
            finally:
                self.slots.release()
            self.completed.put((kind, token, fields, result))

        threading.Thread(target=work, daemon=True).start()

    def poll_results(self):
        while True:
            try:
                kind, token, fields, result = self.completed.get_nowait()
            except queue.Empty:
                break
            if self.pending.get(kind) == (token, fields) and fields == self.values(
                kind
            ):
                self.pending.pop(kind)
                self.display_result(kind, fields, result)
        self.after(75, self.poll_results)

    def import_mail(self):
        path = filedialog.askopenfilename(
            parent=self, filetypes=[("Email message", "*.eml")]
        )
        if not path:
            return
        try:
            with open(path, "rb") as stream:
                raw = stream.read(2_000_001)
            if len(raw) > 2_000_000:
                raise ValueError()
            fields = mail_fields(raw)
        except (OSError, ValueError, UnicodeError, TypeError, IndexError):
            self.forms["Email"]["status"].configure(
                text="Could not read this email. Choose an .eml file under 2 MB."
            )
            return
        self.clear("Email")
        for key, value in fields.items():
            self.set_value("Email", key, value)
        self.forms["Email"]["status"].configure(
            text="Email loaded. Select Check when ready."
        )

    def change_blocklist(self, add):
        kind = "Phone / SMS"
        self.reset_result(kind)
        try:
            edit_personal(self.checker.personal, self.values(kind)["number"], add)
            text = "Added to your list." if add else "Removed from your list."
        except ValueError as error:
            text = str(error)
        except (sqlite3.Error, OSError):
            text = "Could not update your list."
        self.forms[kind]["status"].configure(text=text)

    def display_result(self, kind, fields, r):
        f = self.forms[kind]
        f["status"].configure(text="")
        if not r["is_valid"]:
            f["status"].configure(text=r["reasons"][0])
            return
        self.results[kind] = {k: r[k] for k in ("score", "band", "reasons", "info")}
        self.snapshots[kind] = fields
        band = r["band"]
        f["score"].configure(
            text=f'{r["score"]} / 100    {band}', text_color=BANDS[band]
        )
        f["bar"].configure(progress_color=BANDS[band])
        f["bar"].set(r["score"] / 100)
        advice = [self.settings["advice"][band], self.settings["advice_hi"][band]]
        if band != "Low":
            advice += ["", self.settings["help"], self.settings["help_hi"]]
        f["advice"].configure(text="\n".join(advice))
        lines = ["- " + reason for reason in r["reasons"]]
        if r["info"]:
            lines.extend(["", "Check details", *r["info"]])
        f["reasons"].configure(text="\n".join(lines))
        for button in f["buttons"]:
            button.configure(state="normal")
        row = {
            "kind": kind,
            "preview": (
                r["sender"][:60] if kind == "Email" else preview_for(kind, fields)
            ),
            "score": r["score"],
            "band": band,
            "time": datetime.now().strftime("%Y-%m-%d %H:%M"),
        }
        self.save_rows([row, *read_history(self.history_path)][:50], kind)
        self.update_idletasks()
        f["frame"]._parent_canvas.yview_moveto(
            f["panel"].winfo_y() / max(1, f["frame"].winfo_height())
        )

    def copy_result(self, kind):
        self.input_changed(kind)
        if kind not in self.results:
            return
        r = self.results[kind]
        lines = [f'{kind}: {r["score"]}/100 ({r["band"]})', *r["reasons"]]
        try:
            self.clipboard_clear()
            self.clipboard_append("\n".join(lines))
            self.result_note(kind, "Result copied.")
        except tk.TclError:
            self.result_note(kind, "The clipboard is unavailable.")

    def result_note(self, kind, text):
        note = self.forms[kind]["note"]
        note.configure(
            text=text,
            wraplength=max(
                200,
                note._reverse_widget_scaling(self.forms[kind]["panel"].winfo_width())
                - 32,
            ),
        )
        note.pack(fill="x", padx=12, pady=(0, 8))

    def feedback(self, kind, choice):
        self.input_changed(kind)
        if kind not in self.results:
            return
        links = self.settings["feedback"]
        for url in (links[choice], links["issues" if choice == "form" else "form"]):
            try:
                valid = urlsplit(url).scheme == "https" and bool(urlsplit(url).hostname)
            except ValueError:
                valid = False
            if valid:
                self.result_note(kind, "Thank you. Opening the feedback page.")
                try:
                    opened = webbrowser.open_new_tab(url)
                except (OSError, webbrowser.Error):
                    opened = False
                if not opened:
                    self.result_note(
                        kind,
                        "Thank you. Your browser could not open the feedback page.",
                    )
                return
        self.result_note(kind, "Thank you. The feedback links have not been added yet.")

    def render_history(self):
        self.history_box.delete(0, "end")
        for row in self.history[:10]:
            text = " ".join(row["preview"].split())
            self.history_box.insert(
                "end",
                f'{row["time"]}   {row["kind"]}   {row["score"]} {row["band"]}   {text}',
            )

    def save_rows(self, rows, kind):
        try:
            write_history(self.history_path, rows)
        except OSError:
            self.forms[kind]["status"].configure(
                text="Could not save the history change."
            )
            return
        self.history = rows
        self.render_history()

    def clear_history(self):
        self.save_rows([], self.tabs.get())

    def recall_selected(self, event=None):
        selection = self.history_box.curselection()
        if selection:
            row = self.history[selection[0]]
            kind = row["kind"]
            self.tabs.set(kind)
            self.clear(kind)
            self.set_value(kind, next(iter(FIELDS[kind])), row["preview"])
            self.forms[kind]["status"].configure(
                text="Preview restored. Select Check to check it."
            )

    def setup_tray(self):
        self.tray_menu = tk.Menu(self, tearoff=False)
        self.tray_menu.add_command(label="Show", command=self.show_window)
        self.tray_menu.add_command(
            label="Check Clipboard", command=self.check_clipboard
        )
        self.tray_menu.add_command(label="Quit", command=self.quit_app)
        try:
            self.tk.call(
                "tk",
                "systray",
                "create",
                "-image",
                str(self.icon_image),
                "-text",
                "Phishing Checker",
                "-button1",
                self.register(self.show_window),
                "-button3",
                self.register(self.popup_tray),
            )
            self.tray_ready = True
            header = self.mode.master
            self.button(header, "Hide to tray", self.withdraw).pack(
                side="right", padx=8
            )
        except tk.TclError:
            self.tray_ready = False

    def popup_tray(self):
        try:
            self.tray_menu.tk_popup(self.winfo_pointerx(), self.winfo_pointery())
        finally:
            self.tray_menu.grab_release()

    def show_window(self):
        self.deiconify()
        self.lift()
        self.focus_force()

    def check_clipboard(self):
        self.show_window()
        self.tabs.set("URL")
        self.tab_changed()
        if self.paste("URL"):
            self.run_check("URL")

    def quit_app(self):
        self.checker.stop.set()
        if self.tray_ready:
            try:
                self.tk.call("tk", "systray", "destroy")
            except tk.TclError:
                pass
        self.destroy()
