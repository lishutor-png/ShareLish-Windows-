"""Modern Tkinter GUI for ShareLish Windows Desktop Companion."""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk
from typing import List, Optional, Tuple

from .discovery import DiscoveredPeer, ShareLishDiscoveryService, get_local_ipv4_addresses
from .engine import SessionCallbacks, ShareLishEngine, TransferProgressEvent
from .protocol import TransferManifest
from .security import (
    DeviceIdentity,
    TrustedPeerStore,
    format_short_fingerprint,
    load_or_create_identity,
    save_display_name,
)
from .storage import format_bytes, get_default_download_dir


# ShareLish Brand Palette (matches Android app)
COLOR_PRIMARY = "#0095D9"
COLOR_PRIMARY_DARK = "#0078B2"
COLOR_PRIMARY_SOFT = "#EAF6FC"
COLOR_BG = "#F6F9FC"
COLOR_CARD = "#FFFFFF"
COLOR_BORDER = "#D6E4EF"
COLOR_TEXT = "#183344"
COLOR_MUTED = "#5A7184"
COLOR_SUCCESS = "#15803D"
COLOR_ERROR = "#B91C1C"


class ShareLishWindow(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("ShareLish untuk Windows")
        self.geometry("760x640")
        self.minsize(640, 520)
        self.configure(bg=COLOR_BG)

        self.identity: DeviceIdentity = load_or_create_identity()
        self.trust_store = TrustedPeerStore()
        self.download_dir: Path = get_default_download_dir()
        self.peers: List[DiscoveredPeer] = []

        self._receive_enabled = tk.BooleanVar(value=True)
        self._status_var = tk.StringVar(value="Menyiapkan layanan lokal...")
        self._network_var = tk.StringVar(value="Memeriksa jaringan Wi-Fi...")
        self._device_name_var = tk.StringVar(value=self.identity.display_name)
        self._folder_var = tk.StringVar(value=str(self.download_dir))
        self._progress_text_var = tk.StringVar(value="")

        callbacks = SessionCallbacks(
            on_status=self._threadsafe_status,
            on_progress=self._threadsafe_progress,
            on_history_add=self._threadsafe_history_add,
            ask_incoming_connection=self._ask_incoming_connection_sync,
            ask_outgoing_sas_match=self._ask_outgoing_sas_sync,
            ask_incoming_files=self._ask_incoming_files_sync,
        )
        self.engine = ShareLishEngine(self.identity, self.trust_store, self.download_dir, callbacks)
        self.discovery = ShareLishDiscoveryService(
            own_device_id=self.identity.device_id,
            on_peers_changed=self._threadsafe_peers_changed,
        )

        self._setup_styles()
        self._build_ui()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(150, self._start_services)

    def _setup_styles(self) -> None:
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("TProgressbar", troughcolor=COLOR_PRIMARY_SOFT, background=COLOR_PRIMARY, thickness=12)

    def _build_ui(self) -> None:
        # Header Bar
        header = tk.Frame(self, bg=COLOR_PRIMARY, padx=20, pady=14)
        header.pack(fill=tk.X)

        left = tk.Frame(header, bg=COLOR_PRIMARY)
        left.pack(side=tk.LEFT, fill=tk.Y)
        tk.Label(
            left,
            text="ShareLish PC",
            font=("Segoe UI", 18, "bold"),
            fg="white",
            bg=COLOR_PRIMARY,
        ).pack(anchor="w")
        tk.Label(
            left,
            text="Connect. Select. Share.  •  Wi-Fi Lokal Aman (mTLS)",
            font=("Segoe UI", 9),
            fg="#EAF6FC",
            bg=COLOR_PRIMARY,
        ).pack(anchor="w")

        right = tk.Frame(header, bg=COLOR_PRIMARY)
        right.pack(side=tk.RIGHT)
        tk.Button(
            right,
            text="Perangkat Tepercaya",
            font=("Segoe UI", 9, "bold"),
            bg="white",
            fg=COLOR_PRIMARY_DARK,
            activebackground=COLOR_PRIMARY_SOFT,
            relief=tk.FLAT,
            padx=12,
            pady=6,
            cursor="hand2",
            command=self._open_trusted_dialog,
        ).pack(side=tk.RIGHT, padx=(8, 0))

        # Body container
        body = tk.Frame(self, bg=COLOR_BG, padx=18, pady=14)
        body.pack(fill=tk.BOTH, expand=True)

        # Card 1: PC Identity & Receive Mode
        id_card = self._make_card(body)
        id_card.pack(fill=tk.X, pady=(0, 12))

        id_top = tk.Frame(id_card, bg=COLOR_CARD)
        id_top.pack(fill=tk.X)
        info_col = tk.Frame(id_top, bg=COLOR_CARD)
        info_col.pack(side=tk.LEFT, fill=tk.X, expand=True)

        name_row = tk.Frame(info_col, bg=COLOR_CARD)
        name_row.pack(anchor="w")
        tk.Label(name_row, text="Komputer Ini:", font=("Segoe UI", 9), fg=COLOR_MUTED, bg=COLOR_CARD).pack(side=tk.LEFT)
        tk.Label(
            name_row,
            textvariable=self._device_name_var,
            font=("Segoe UI", 12, "bold"),
            fg=COLOR_TEXT,
            bg=COLOR_CARD,
        ).pack(side=tk.LEFT, padx=(6, 8))
        tk.Button(
            name_row,
            text="Ubah Nama",
            font=("Segoe UI", 8, "bold"),
            bg=COLOR_PRIMARY_SOFT,
            fg=COLOR_PRIMARY_DARK,
            relief=tk.FLAT,
            padx=8,
            pady=2,
            cursor="hand2",
            command=self._rename_pc,
        ).pack(side=tk.LEFT)

        tk.Label(
            info_col,
            textvariable=self._network_var,
            font=("Segoe UI", 9),
            fg=COLOR_MUTED,
            bg=COLOR_CARD,
        ).pack(anchor="w", pady=(3, 0))

        toggle_col = tk.Frame(id_top, bg=COLOR_CARD)
        toggle_col.pack(side=tk.RIGHT)
        self._receive_chk = tk.Checkbutton(
            toggle_col,
            text="Mode Terima Aktif",
            variable=self._receive_enabled,
            font=("Segoe UI", 10, "bold"),
            fg=COLOR_PRIMARY_DARK,
            bg=COLOR_CARD,
            activebackground=COLOR_CARD,
            selectcolor=COLOR_PRIMARY_SOFT,
            cursor="hand2",
            command=self._toggle_receive_mode,
        )
        self._receive_chk.pack(anchor="e")

        # Download folder row
        folder_row = tk.Frame(id_card, bg=COLOR_PRIMARY_SOFT, padx=10, pady=8)
        folder_row.pack(fill=tk.X, pady=(10, 0))
        tk.Label(folder_row, text="Folder Simpan:", font=("Segoe UI", 9, "bold"), fg=COLOR_TEXT, bg=COLOR_PRIMARY_SOFT).pack(side=tk.LEFT)
        tk.Label(
            folder_row,
            textvariable=self._folder_var,
            font=("Segoe UI", 9),
            fg=COLOR_MUTED,
            bg=COLOR_PRIMARY_SOFT,
            anchor="w",
        ).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=8)
        tk.Button(
            folder_row,
            text="Ubah",
            font=("Segoe UI", 8, "bold"),
            bg="white",
            fg=COLOR_TEXT,
            relief=tk.FLAT,
            padx=8,
            pady=3,
            cursor="hand2",
            command=self._choose_folder,
        ).pack(side=tk.LEFT, padx=(0, 6))
        tk.Button(
            folder_row,
            text="Buka Folder",
            font=("Segoe UI", 8, "bold"),
            bg=COLOR_PRIMARY,
            fg="white",
            relief=tk.FLAT,
            padx=10,
            pady=3,
            cursor="hand2",
            command=self._open_download_folder,
        ).pack(side=tk.LEFT)

        # Card 2: Nearby Android Devices
        dev_card = self._make_card(body)
        dev_card.pack(fill=tk.BOTH, expand=True, pady=(0, 12))

        dev_hdr = tk.Frame(dev_card, bg=COLOR_CARD)
        dev_hdr.pack(fill=tk.X, pady=(0, 8))
        tk.Label(
            dev_hdr,
            text="Perangkat ShareLish di Wi-Fi yang Sama",
            font=("Segoe UI", 11, "bold"),
            fg=COLOR_TEXT,
            bg=COLOR_CARD,
        ).pack(side=tk.LEFT)
        tk.Button(
            dev_hdr,
            text="Muat Ulang",
            font=("Segoe UI", 9, "bold"),
            bg=COLOR_PRIMARY_SOFT,
            fg=COLOR_PRIMARY_DARK,
            relief=tk.FLAT,
            padx=10,
            pady=4,
            cursor="hand2",
            command=self._refresh_discovery,
        ).pack(side=tk.RIGHT)

        list_wrap = tk.Frame(dev_card, bg=COLOR_CARD)
        list_wrap.pack(fill=tk.BOTH, expand=True)
        self._peers_listbox = tk.Listbox(
            list_wrap,
            font=("Segoe UI", 10),
            fg=COLOR_TEXT,
            bg="#FAFDFE",
            selectbackground=COLOR_PRIMARY_SOFT,
            selectforeground=COLOR_PRIMARY_DARK,
            relief=tk.SOLID,
            bd=1,
            highlightthickness=0,
            activestyle="none",
        )
        self._peers_listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll = ttk.Scrollbar(list_wrap, orient=tk.VERTICAL, command=self._peers_listbox.yview)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self._peers_listbox.config(yscrollcommand=scroll.set)

        btn_row = tk.Frame(dev_card, bg=COLOR_CARD)
        btn_row.pack(fill=tk.X, pady=(10, 0))
        tk.Label(
            btn_row,
            text="Pilih perangkat HP lalu klik Kirim File, atau kirim langsung dari HP ke PC ini.",
            font=("Segoe UI", 8),
            fg=COLOR_MUTED,
            bg=COLOR_CARD,
        ).pack(side=tk.LEFT)
        tk.Button(
            btn_row,
            text="Kirim File ke HP",
            font=("Segoe UI", 10, "bold"),
            bg=COLOR_PRIMARY,
            fg="white",
            activebackground=COLOR_PRIMARY_DARK,
            activeforeground="white",
            relief=tk.FLAT,
            padx=16,
            pady=7,
            cursor="hand2",
            command=self._send_files_to_selected,
        ).pack(side=tk.RIGHT)

        # Progress Card (shown when active)
        self._progress_frame = self._make_card(body)
        prog_top = tk.Frame(self._progress_frame, bg=COLOR_CARD)
        prog_top.pack(fill=tk.X)
        tk.Label(
            prog_top,
            textvariable=self._progress_text_var,
            font=("Segoe UI", 9, "bold"),
            fg=COLOR_TEXT,
            bg=COLOR_CARD,
        ).pack(side=tk.LEFT)
        tk.Button(
            prog_top,
            text="Batalkan",
            font=("Segoe UI", 8, "bold"),
            bg="#FEE2E2",
            fg=COLOR_ERROR,
            relief=tk.FLAT,
            padx=10,
            pady=3,
            cursor="hand2",
            command=self.engine.cancel_active_transfer,
        ).pack(side=tk.RIGHT)
        self._progress_bar = ttk.Progressbar(self._progress_frame, mode="determinate", maximum=100)
        self._progress_bar.pack(fill=tk.X, pady=(8, 0))

        # Card 3: History
        self._hist_card = self._make_card(body)
        self._hist_card.pack(fill=tk.X)
        tk.Label(
            self._hist_card,
            text="Riwayat Transfer Sesi Ini",
            font=("Segoe UI", 10, "bold"),
            fg=COLOR_TEXT,
            bg=COLOR_CARD,
        ).pack(anchor="w", pady=(0, 6))
        self._history_listbox = tk.Listbox(
            self._hist_card,
            height=4,
            font=("Segoe UI", 9),
            fg=COLOR_TEXT,
            bg="#FAFDFE",
            relief=tk.SOLID,
            bd=1,
            highlightthickness=0,
        )
        self._history_listbox.pack(fill=tk.X)

        # Status Bar
        status_bar = tk.Frame(self, bg=COLOR_PRIMARY_SOFT, padx=18, pady=8, relief=tk.SOLID, bd=0)
        status_bar.pack(fill=tk.X, side=tk.BOTTOM)
        tk.Label(
            status_bar,
            textvariable=self._status_var,
            font=("Segoe UI", 9),
            fg=COLOR_TEXT,
            bg=COLOR_PRIMARY_SOFT,
            anchor="w",
        ).pack(fill=tk.X)

        self._render_peers()

    def _make_card(self, parent: tk.Widget) -> tk.Frame:
        return tk.Frame(
            parent,
            bg=COLOR_CARD,
            padx=14,
            pady=12,
            highlightbackground=COLOR_BORDER,
            highlightthickness=1,
        )

    def _start_services(self) -> None:
        try:
            port = self.engine.start_server(0) if self._receive_enabled.get() else 0
            ips = self.discovery.start(self.identity.display_name, port)
            if ips:
                self._network_var.set(f"Terhubung di jaringan lokal • Fingerprint: {format_short_fingerprint(self.identity.fingerprint_sha256)}")
            else:
                self._network_var.set("Tidak terdeteksi koneksi Wi-Fi lokal. Pastikan PC terhubung ke Wi-Fi.")
            if self._receive_enabled.get():
                self._status_var.set("Siap menerima file dari HP Android (Mode Terima aktif).")
            else:
                self._status_var.set("Mode Terima nonaktif. Anda masih bisa mencari dan mengirim file ke HP.")
        except Exception as exc:
            self._status_var.set(f"Gagal memulai layanan lokal: {exc}")

    def _toggle_receive_mode(self) -> None:
        self._start_services()

    def _refresh_discovery(self) -> None:
        self._status_var.set("Memindai perangkat ShareLish di Wi-Fi lokal...")
        threading.Thread(target=self._start_services_worker, daemon=True).start()

    def _start_services_worker(self) -> None:
        try:
            port = self.engine.bound_port if self._receive_enabled.get() else 0
            if self._receive_enabled.get() and port <= 0:
                port = self.engine.start_server(0)
            ips = self.discovery.refresh(self.identity.display_name, port)
            if ips:
                self.after(0, lambda: self._network_var.set(
                    f"Terhubung di jaringan lokal • Fingerprint: {format_short_fingerprint(self.identity.fingerprint_sha256)}"
                ))
            self._threadsafe_status("Pemindaian selesai. Menunggu perangkat ShareLish...")
        except Exception as exc:
            self._threadsafe_status(f"Gagal memuat ulang: {exc}")

    def _rename_pc(self) -> None:
        new_name = simpledialog.askstring(
            "Ubah Nama Komputer",
            "Nama yang ditampilkan ke HP Android di Wi-Fi yang sama:",
            initialvalue=self.identity.display_name,
            parent=self,
        )
        if not new_name:
            return
        cleaned = new_name.strip()[:40]
        if not cleaned:
            return
        save_display_name(cleaned)
        self.identity.display_name = cleaned
        self._device_name_var.set(cleaned)
        self._refresh_discovery()

    def _choose_folder(self) -> None:
        chosen = filedialog.askdirectory(initialdir=str(self.download_dir), title="Pilih Folder Penyimpanan ShareLish")
        if not chosen:
            return
        self.download_dir = Path(chosen)
        self.download_dir.mkdir(parents=True, exist_ok=True)
        self.engine.download_dir = self.download_dir
        self._folder_var.set(str(self.download_dir))

    def _open_download_folder(self) -> None:
        self.download_dir.mkdir(parents=True, exist_ok=True)
        if sys.platform.startswith("win"):
            os.startfile(str(self.download_dir))  # type: ignore[attr-defined]
        elif sys.platform == "darwin":
            subprocess.Popen(["open", str(self.download_dir)])
        else:
            subprocess.Popen(["xdg-open", str(self.download_dir)])

    def _send_files_to_selected(self) -> None:
        sel = self._peers_listbox.curselection()
        if not sel or sel[0] >= len(self.peers):
            messagebox.showinfo(
                "Pilih Perangkat",
                "Pilih dulu perangkat HP Android di daftar. Pastikan Mode Terima aktif di HP tersebut.",
                parent=self,
            )
            return
        peer = self.peers[sel[0]]
        picked = filedialog.askopenfilenames(title=f"Pilih file untuk dikirim ke {peer.display_name}")
        if not picked:
            return
        paths = [Path(p) for p in picked if Path(p).is_file()]
        if not paths:
            return
        threading.Thread(
            target=self.engine.send_files_to_peer,
            args=(peer.host_address, peer.port, peer.device_id, peer.display_name, paths),
            daemon=True,
        ).start()

    def _open_trusted_dialog(self) -> None:
        win = tk.Toplevel(self)
        win.title("Perangkat Tepercaya")
        win.geometry("500x360")
        win.configure(bg=COLOR_CARD)
        win.transient(self)
        win.grab_set()

        tk.Label(
            win,
            text="Daftar perangkat yang telah terverifikasi kode keamanan 6 digit.",
            font=("Segoe UI", 9),
            fg=COLOR_MUTED,
            bg=COLOR_CARD,
        ).pack(anchor="w", padx=14, pady=(12, 6))

        lb = tk.Listbox(win, font=("Segoe UI", 9), fg=COLOR_TEXT, bg="#FAFDFE")
        lb.pack(fill=tk.BOTH, expand=True, padx=14, pady=6)

        records = self.trust_store.list_all()

        def refresh_list():
            nonlocal records
            records = self.trust_store.list_all()
            lb.delete(0, tk.END)
            if not records:
                lb.insert(tk.END, "Belum ada perangkat tepercaya.")
            else:
                for rec in records:
                    fp = format_short_fingerprint(rec.get("fingerprint_sha256", ""))
                    lb.insert(tk.END, f"{rec.get('display_name', 'Perangkat')}  •  {fp}")

        refresh_list()

        btns = tk.Frame(win, bg=COLOR_CARD)
        btns.pack(fill=tk.X, padx=14, pady=12)

        def revoke_selected():
            idx = lb.curselection()
            if not idx or not records or idx[0] >= len(records):
                return
            rec = records[idx[0]]
            if messagebox.askyesno("Cabut Kepercayaan", f"Cabut kepercayaan untuk {rec.get('display_name')}?", parent=win):
                self.trust_store.revoke(rec["peer_device_id"])
                refresh_list()

        def clear_all():
            if records and messagebox.askyesno("Hapus Semua", "Hapus semua perangkat tepercaya?", parent=win):
                self.trust_store.clear_all()
                refresh_list()

        tk.Button(btns, text="Cabut Terpilih", bg="#FEE2E2", fg=COLOR_ERROR, relief=tk.FLAT, padx=10, pady=5, command=revoke_selected).pack(side=tk.LEFT)
        tk.Button(btns, text="Hapus Semua", bg=COLOR_PRIMARY_SOFT, fg=COLOR_TEXT, relief=tk.FLAT, padx=10, pady=5, command=clear_all).pack(side=tk.LEFT, padx=8)
        tk.Button(btns, text="Tutup", bg=COLOR_PRIMARY, fg="white", relief=tk.FLAT, padx=14, pady=5, command=win.destroy).pack(side=tk.RIGHT)

    def _render_peers(self) -> None:
        self._peers_listbox.delete(0, tk.END)
        if not self.peers:
            self._peers_listbox.insert(
                tk.END,
                "Belum ada perangkat terdeteksi. Buka ShareLish di HP (Wi-Fi sama) dan aktifkan Mode Terima.",
            )
            return
        for p in self.peers:
            trusted_tag = " [Tepercaya]" if self.trust_store.get_record(p.device_id) else ""
            self._peers_listbox.insert(tk.END, f"{p.display_name}{trusted_tag}  •  Siap menerima")

    # ---- Thread-safe UI updaters ----
    def _threadsafe_status(self, text: str) -> None:
        self.after(0, lambda: self._status_var.set(text))

    def _threadsafe_peers_changed(self, peers: List[DiscoveredPeer]) -> None:
        def apply():
            self.peers = peers
            self._render_peers()

        self.after(0, apply)

    def _threadsafe_progress(self, event: Optional[TransferProgressEvent]) -> None:
        def apply():
            if event is None:
                self._progress_frame.pack_forget()
                self._progress_bar["value"] = 0
                return
            if not self._progress_frame.winfo_ismapped():
                self._progress_frame.pack(fill=tk.X, pady=(0, 12), before=self._hist_card)
            pct = (event.bytes_transferred * 99.0 / event.total_bytes) if event.total_bytes > 0 else 0.0
            self._progress_bar["value"] = min(99.0, max(0.0, pct))
            self._progress_text_var.set(
                f"{event.status_text} ({event.file_index}/{event.total_files}) • "
                f"{int(pct)}% • {event.speed_mb_s:.2f} MB/s"
            )

        self.after(0, apply)

    def _threadsafe_history_add(self, direction: str, peer: str, summary: str, total_bytes: int, status: str) -> None:
        def apply():
            arrow = "↑ Kirim ke" if direction == "SEND" else "↓ Terima dari"
            ts = time.strftime("%H:%M")
            self._history_listbox.insert(0, f"[{ts}] {arrow} {peer}: {summary} ({format_bytes(total_bytes)}) — {status}")

        self.after(0, apply)

    # ---- Synchronous thread-safe dialogs invoked from network thread ----
    def _run_on_ui_sync(self, fn):
        done = threading.Event()
        result_box = []

        def wrapper():
            try:
                result_box.append(fn())
            finally:
                done.set()

        self.after(0, wrapper)
        done.wait(timeout=60.0)
        return result_box[0] if result_box else None

    def _ask_incoming_connection_sync(
        self,
        peer_name: str,
        peer_fp_short: str,
        sas_code: Optional[str],
        is_fp_changed: bool,
        old_fp_short: Optional[str],
    ) -> bool:
        def dialog():
            if sas_code:
                warn = ""
                if is_fp_changed:
                    warn = f"\n\nPERINGATAN: Sertifikat berubah!\nLama: {old_fp_short}\nBaru: {peer_fp_short}"
                msg = (
                    f"{peer_name} ingin terhubung ke komputer ini.\n\n"
                    f"Kode Verifikasi 6 Digit:\n\n"
                    f"        {sas_code}\n\n"
                    f"Pastikan kode di layar HP sama persis!{warn}\n\n"
                    f"Fingerprint: {peer_fp_short}"
                )
                return bool(messagebox.askyesno("Verifikasi Koneksi Baru", msg, parent=self))
            return bool(
                messagebox.askyesno(
                    "Permintaan Koneksi Masuk",
                    f"Terima koneksi aman dari {peer_name}?\n(Perangkat tepercaya • {peer_fp_short})",
                    parent=self,
                )
            )

        return bool(self._run_on_ui_sync(dialog))

    def _ask_outgoing_sas_sync(
        self,
        peer_name: str,
        peer_fp_short: str,
        sas_code: str,
        is_fp_changed: bool,
        old_fp_short: Optional[str],
    ) -> bool:
        def dialog():
            warn = ""
            if is_fp_changed:
                warn = f"\n\nPERINGATAN: Sertifikat {peer_name} berubah!\nLama: {old_fp_short}\nBaru: {peer_fp_short}"
            msg = (
                f"Bandingkan kode 6 digit ini dengan layar {peer_name}:\n\n"
                f"        {sas_code}\n\n"
                f"Apakah kodenya COCOK?{warn}"
            )
            return bool(messagebox.askyesno("Verifikasi Kode Keamanan", msg, parent=self))

        return bool(self._run_on_ui_sync(dialog))

    def _ask_incoming_files_sync(self, peer_name: str, manifest: TransferManifest) -> Tuple[bool, str]:
        def dialog():
            win = tk.Toplevel(self)
            win.title("Daftar File Masuk")
            win.geometry("460x360")
            win.configure(bg=COLOR_CARD)
            win.transient(self)
            win.grab_set()

            tk.Label(
                win,
                text=f"{peer_name} ingin mengirim {manifest.file_count} file ({format_bytes(manifest.total_bytes)})",
                font=("Segoe UI", 10, "bold"),
                fg=COLOR_TEXT,
                bg=COLOR_CARD,
                wraplength=420,
                justify=tk.LEFT,
            ).pack(anchor="w", padx=14, pady=(12, 8))

            lb = tk.Listbox(win, font=("Segoe UI", 9), fg=COLOR_TEXT, bg="#FAFDFE")
            lb.pack(fill=tk.BOTH, expand=True, padx=14)
            for f in manifest.files:
                lb.insert(tk.END, f"{f.file_name}  ({format_bytes(f.size_bytes)})")

            policy_var = tk.StringVar(value="AUTO_RENAME")
            pol_row = tk.Frame(win, bg=COLOR_CARD)
            pol_row.pack(fill=tk.X, padx=14, pady=(8, 0))
            tk.Label(pol_row, text="Jika nama sudah ada:", font=("Segoe UI", 9), fg=COLOR_MUTED, bg=COLOR_CARD).pack(side=tk.LEFT)
            ttk.Combobox(
                pol_row,
                textvariable=policy_var,
                values=["AUTO_RENAME", "SKIP", "OVERWRITE_EXPLICIT"],
                state="readonly",
                width=20,
            ).pack(side=tk.LEFT, padx=8)

            decision = {"approved": False, "policy": "AUTO_RENAME"}

            def approve():
                decision["approved"] = True
                decision["policy"] = policy_var.get()
                win.destroy()

            def reject():
                decision["approved"] = False
                win.destroy()

            btns = tk.Frame(win, bg=COLOR_CARD)
            btns.pack(fill=tk.X, padx=14, pady=12)
            tk.Button(btns, text="Tolak", bg="#FEE2E2", fg=COLOR_ERROR, relief=tk.FLAT, padx=14, pady=6, command=reject).pack(side=tk.LEFT)
            tk.Button(btns, text="Terima File", bg=COLOR_PRIMARY, fg="white", relief=tk.FLAT, padx=16, pady=6, command=approve).pack(side=tk.RIGHT)

            win.wait_window()
            return decision["approved"], decision["policy"]

        res = self._run_on_ui_sync(dialog)
        return res if res is not None else (False, "AUTO_RENAME")

    def _on_close(self) -> None:
        try:
            self.discovery.stop()
        except Exception:
            pass
        try:
            self.engine.stop_server()
        except Exception:
            pass
        self.destroy()


def run_app() -> None:
    app = ShareLishWindow()
    app.mainloop()
