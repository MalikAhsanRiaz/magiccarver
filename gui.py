"""MagicCarver GUI — data recovery for everyone. Double-click friendly.

Pick a disk image / memory-card image / any file, choose where to save,
press Recover. Photos, videos, documents, audio and archives are carved
by magic bytes. No commands needed.
"""
import os
import tkinter as tk
import webbrowser
from tkinter import filedialog, messagebox, ttk

from carver import __version__, carve, save_recovered, sha256, write_reports


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(f"MagicCarver {__version__} — Data Recovery")
        self.geometry("640x480")
        self.configure(bg="#0a0a0f")
        style = ttk.Style(self)
        style.theme_use("clam")

        tk.Label(self, text="🔪 MagicCarver", font=("Segoe UI", 24, "bold"),
                 fg="#ff2e4d", bg="#0a0a0f").pack(pady=(18, 2))
        tk.Label(self, text="Deleted photos, videos & files recovery — "
                            "magic bytes carving",
                 fg="#cccccc", bg="#0a0a0f").pack()

        self.src = tk.StringVar()
        self.dst = tk.StringVar(value=os.path.join(os.getcwd(), "recovered"))
        self._row("Disk image / file:", self.src, self._pick_file)
        self._row("Save recovered to:", self.dst, self._pick_dir)

        tk.Button(self, text="▶  RECOVER FILES", font=("Segoe UI", 14, "bold"),
                  bg="#c1121f", fg="white", activebackground="#ff2e4d",
                  command=self.recover).pack(pady=16, ipadx=30, ipady=8)
        self.report_path = None
        self.report_btn = tk.Button(
            self, text="📄  Open forensic report (report.html)",
            state="disabled", command=self.open_report)
        self.report_btn.pack(pady=(0, 10))

        self.log = tk.Text(self, height=12, bg="#12121a", fg="#e8e8ee",
                           insertbackground="white")
        self.log.pack(fill="both", expand=True, padx=16, pady=(0, 16))
        self.say("Tip: pehle 'make-demo' se practice karein, ya apni USB/"
                 "memory card ki image (.img) select karein.")
        self.say("Note: hamesha image par kaam karein, asal drive par nahi.")

    def _row(self, label, var, cmd):
        frame = tk.Frame(self, bg="#0a0a0f")
        frame.pack(fill="x", padx=16, pady=6)
        tk.Label(frame, text=label, fg="#eeeeee", bg="#0a0a0f",
                 width=18, anchor="w").pack(side="left")
        tk.Entry(frame, textvariable=var).pack(side="left", fill="x",
                                               expand=True)
        tk.Button(frame, text="Browse…", command=cmd).pack(side="left", padx=6)

    def _pick_file(self):
        path = filedialog.askopenfilename(
            title="Disk image ya file select karein",
            filetypes=[("Disk images", "*.img *.dd *.raw *.bin"),
                       ("All files", "*.*")])
        if path:
            self.src.set(path)

    def _pick_dir(self):
        path = filedialog.askdirectory(title="Recovered files kahan save hon?")
        if path:
            self.dst.set(path)

    def say(self, text):
        self.log.insert("end", text + "\n")
        self.log.see("end")
        self.update_idletasks()

    def recover(self):
        src, dst = self.src.get().strip(), self.dst.get().strip()
        if not src or not os.path.isfile(src):
            messagebox.showerror("MagicCarver", "Pehle disk image/file select karein.")
            return
        try:
            with open(src, "rb") as fh:
                image = fh.read()
        except OSError as exc:
            messagebox.showerror("MagicCarver", f"File nahi khuli: {exc}")
            return
        self.say(f"\nScanning {src} ({len(image):,} bytes)")
        self.say(f"SHA-256: {sha256(image)}")
        last = [-1]
        def progress(pct):
            if pct >= last[0] + 10:
                last[0] = pct
                self.say(f"Scanning... {pct}%")
        found = carve(image, progress=progress if len(image) > 1024 * 1024 else None)
        try:
            saved, duplicates = save_recovered(found, dst)
            _, html_path = write_reports(found, src, image, dst)
        except OSError as exc:
            messagebox.showerror(
                "MagicCarver", f"Recovered files save nahi huin: {exc}")
            return
        for f in found:
            status = "VALID" if f["valid"] else "false positive?"
            if f.get("duplicate"):
                status += f" (duplicate of {f['duplicate_of']}, skipped)"
            where = f.get("saved_path") or "—"
            self.say(f"{where}  {f['type']}  {f['size']:,} bytes  {status}")
        self.report_path = html_path
        self.report_btn.configure(state="normal")
        self.say(f"\n✅ {saved} file(s) recovered into category folders -> {dst}")
        if duplicates:
            self.say(f"Duplicates skipped: {duplicates}")
        self.say(f"📄 Forensic report: {html_path} (button above se kholein)")
        messagebox.showinfo(
            "MagicCarver",
            f"{saved} file(s) recovered into category folders!\n{dst}\n\n"
            f"Report: {html_path}")

    def open_report(self):
        if self.report_path and os.path.isfile(self.report_path):
            webbrowser.open("file://" + os.path.abspath(self.report_path))


if __name__ == "__main__":
    App().mainloop()
