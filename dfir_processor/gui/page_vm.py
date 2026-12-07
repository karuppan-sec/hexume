"""Virtual Machine: boot the evidence disk image in Hyper-V via Arsenal Image Mounter.

The image is mounted read-only by AIM with a write overlay in the case folder,
so the running VM can change "its" disk while the evidence stays untouched.
One click; Windows asks once for administrator permission per launch / stop.
"""

from __future__ import annotations

import os
import time
from pathlib import Path

from PySide6.QtCore import QTimer, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (QComboBox, QGridLayout, QPlainTextEdit, QPushButton, QScrollArea, QSpinBox,
                               QVBoxLayout, QWidget)

from ..core.vm import (AimSetup, VmLauncher, aim_driver_installed, hyperv_available, provider_for, vm_name_for)
from . import theme
from .widgets import Card, PageHeader, StatusLabel, hbox, label
from .workers import Task

BYPASS_OFF = "Don't bypass - sign in with the real password"
BYPASS_ALL = "All local accounts"

LAUNCHING = {"driver", "mounting", "mounted", "creating", "bypass"}
STATE_TEXT = {"driver": "Installing the AIM driver…", "mounting": "Mounting the image…",
              "mounted": "Image mounted, creating the VM…", "creating": "Creating the VM…",
              "bypass": "Clearing the logon password…",
              "running": "Running", "stopping": "Shutting down…", "stopped": "Stopped"}


def _ram_mb() -> int:
    if os.name != "nt":
        return 8192
    import ctypes

    class MEMORYSTATUSEX(ctypes.Structure):
        _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
    m = MEMORYSTATUSEX()
    m.dwLength = ctypes.sizeof(m)
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))
    return int(m.ullTotalPhys // (1024 * 1024))


class VmPage(QWidget):
    def __init__(self, state, parent=None):
        super().__init__(parent)
        self.state = state
        self._task: Task | None = None
        self._local = ""          # "launching" / "stopping" until the elevated script reports
        self._mark = ""           # status "time" when the action started
        self._since = 0.0

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        inner = QWidget()
        lay = QVBoxLayout(inner)
        lay.setContentsMargins(36, 30, 36, 30)
        lay.setSpacing(16)
        lay.addWidget(PageHeader("Virtual Machine", "Boot the imaged computer in an isolated Hyper-V virtual "
                                                    "machine. The evidence is never written to."))

        # -- launch card ---------------------------------------------------------
        card = Card()
        ram = _ram_mb()
        self.memory = QSpinBox()
        self.memory.setRange(1024, max(2048, ram - 2048))
        self.memory.setSingleStep(1024)
        self.memory.setSuffix(" MB")
        self.memory.setValue(min(4096, self.memory.maximum()))
        self.cpus = QSpinBox()
        self.cpus.setRange(1, max(1, os.cpu_count() or 2))
        self.cpus.setValue(min(2, self.cpus.maximum()))
        self.launch_btn = QPushButton("Launch VM")
        self.launch_btn.setObjectName("primary")
        self.console_btn = QPushButton("Open Console")
        self.stop_btn = QPushButton("Shut Down && Remove")
        self.stop_btn.setObjectName("destructive")
        self.status = StatusLabel()
        card.add(hbox(label("Memory", "secondary"), self.memory, label("Processors", "secondary"), self.cpus, None,
                      self.status, self.console_btn, self.stop_btn, self.launch_btn, spacing=10))
        self.bypass_accounts = QComboBox()
        self.bypass_accounts.setEditable(True)
        self.bypass_accounts.setInsertPolicy(QComboBox.NoInsert)
        self.bypass_accounts.setMinimumWidth(360)
        self.bypass_accounts.lineEdit().setPlaceholderText("pick an account, or type names comma-separated")
        self.bypass_accounts.setToolTip(
            "Before the VM boots, clear the password of the chosen local account(s) in the write overlay so you can "
            "sign in with a blank password at the VM console - and enable, unlock and un-expire that account. Pick "
            f"“{BYPASS_ALL}”, choose a name, or type names comma-separated; leave it on "
            f"“{BYPASS_OFF}” to sign in normally. The evidence image is never changed.")
        self._fill_bypass_accounts()
        card.add(hbox(label("Bypass Windows logon", "secondary"), self.bypass_accounts, spacing=10))
        self.detail = label("", "tertiary", wrap=True)
        card.add(self.detail)
        lay.addWidget(card)

        # -- requirements -----------------------------------------------------------
        req = Card("Requirements")
        self.req_grid = QGridLayout()
        self.req_grid.setHorizontalSpacing(14)
        self.req_grid.setVerticalSpacing(8)
        self.req_grid.setColumnStretch(1, 1)
        self.req_rows = []
        for r in range(4):
            mark, text = label(""), label("", "secondary", wrap=True)
            self.req_grid.addWidget(mark, r, 0)
            self.req_grid.addWidget(text, r, 1)
            self.req_rows.append((mark, text))
        req.add(self.req_grid)
        lay.addWidget(req)

        # -- how it works ----------------------------------------------------------
        info = Card("How the evidence is protected")
        for title, text in (
            ("Write overlay", "Arsenal Image Mounter opens the image read-only. Everything the running system "
                              "writes goes to a differencing file in the case folder (vm\\), which is kept after "
                              "shutdown so its changes can be examined."),
            ("Isolated", "The VM has no network adapter, checkpoints are off, and it is removed again on shut "
                         "down. Nothing it does can reach the network."),
            ("Logon", "Signing in needs the password of an account on the imaged system. Set <b>Bypass Windows "
                      "logon</b> to an account - or <i>All local accounts</i> - to clear its password in the overlay "
                      "first (and enable it, unlock it, and clear a forced password change), so you can sign in with a "
                      "blank password at the VM console. Starting a bypass boot resets the overlay to the image as "
                      "acquired. The evidence image is not changed - every edit lands in the overlay."),
            ("Bypass limits", "Only local, password accounts signing in at the console are covered: Microsoft / Entra "
                              "(Azure AD), Windows Hello / PIN, and BitLocker-locked images are not, and a blank "
                              "password is refused for Remote Desktop. Clearing a password also breaks that account's "
                              "encrypted data (EFS files, saved Credential Manager and browser passwords) once it is "
                              "used - again only inside the booted overlay, never the evidence."),
            ("First boot", "Windows may detect new hardware or check the disk on first boot. That is expected; "
                           "it only changes the overlay."),
        ):
            info.add(label(f"<b>{title}</b><br><span style='color:{theme.SECONDARY}'>{text}</span>", wrap=True))
        lay.addWidget(info)

        self.logs = logs = Card("Activity")
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setMinimumHeight(120)
        self.log.setMaximumHeight(220)
        self.log.setStyleSheet("font-family: Consolas, 'Cascadia Mono'; font-size: 9pt;")
        self.folder_btn = QPushButton("Open VM Folder")
        self.folder_btn.setObjectName("link")
        logs.add(self.log)
        logs.add(hbox(self.folder_btn, None))
        lay.addWidget(logs)
        lay.addStretch()
        scroll.setWidget(inner)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(scroll)

        self.timer = QTimer(self, interval=1000)
        self.timer.timeout.connect(self.refresh)
        self.launch_btn.clicked.connect(self.launch)
        self.stop_btn.clicked.connect(self.stop)
        self.console_btn.clicked.connect(self.open_console)
        self.folder_btn.clicked.connect(self._open_folder)
        state.caseChanged.connect(self.refresh)
        state.caseChanged.connect(self._fill_bypass_accounts)
        if hasattr(state, "dataChanged"):
            state.dataChanged.connect(self._fill_bypass_accounts)
        self.refresh()

    # ---------------------------------------------------------------------------
    def _aim(self) -> AimSetup:
        return AimSetup.discover(self.state.aim_folder)

    def _launcher(self) -> VmLauncher | None:
        case = self.state.case
        return VmLauncher(case.root, self._aim()) if case else None

    def _vm_name(self) -> str:
        i = self.state.case.info
        return vm_name_for(i.case_number, i.evidence_number or Path(i.image_path).stem)

    def _image(self) -> Path:
        return Path(self.state.case.info.image_path)

    def _local_accounts(self) -> list[str]:
        """Local account names found in the case, for the bypass picker (same source as Mimir's user list)."""
        case = self.state.case
        if not case:
            return []
        try:
            from ..core import mimir
            return [u["user"] for u in mimir.users(case) if not u["system"] and u["user"]]
        except Exception:
            return []

    def _fill_bypass_accounts(self):
        cur = self.bypass_accounts.currentText() if self.bypass_accounts.count() else BYPASS_OFF
        self.bypass_accounts.blockSignals(True)
        self.bypass_accounts.clear()
        self.bypass_accounts.addItems([BYPASS_OFF, BYPASS_ALL] + self._local_accounts())
        self.bypass_accounts.setCurrentText(cur or BYPASS_OFF)
        self.bypass_accounts.blockSignals(False)

    def _req(self, row: int, ok: bool | None, title: str, text: str):
        color = theme.SUCCESS if ok else (theme.WARNING if ok is None else theme.DANGER)
        mark = "●" if ok else ("◐" if ok is None else "○")
        m, t = self.req_rows[row]
        m.setText(f"<span style='color:{color}'>{mark}</span>&nbsp; <b>{title}</b>")
        t.setText(text)

    def refresh(self):
        case = self.state.case
        aim = self._aim()
        hv = hyperv_available()
        drv = aim_driver_installed()
        image = self._image() if case else None
        provider = provider_for(image) if image else None
        exists = bool(image and image.exists())

        self._req(0, hv, "Hyper-V", "Available on this PC." if hv else
                  "Not enabled. Turn on Hyper-V in Windows Features and restart.")
        self._req(1, bool(aim.cli), "Arsenal Image Mounter",
                  f"{aim.cli.parent}" if aim.cli else "Not found. Download the free Arsenal Image Mounter "
                  "command-line tools and choose their folder in Settings.")
        self._req(2, True if drv else (None if aim.driver_dir else False), "Disk driver",
                  "Installed." if drv else ("Installed with the first launch. Windows asks for permission."
                                            if aim.driver_dir else "Not installed and no driver files were found."))
        if not case:
            ev_ok, ev_text = False, "Open a case first."
        elif provider is None:
            ev_ok, ev_text = False, (f"{image.name} is not a disk image. Only full disk images (E01, raw, VHD(X), "
                                     "VMDK…) can be booted; collections and folders cannot.")
        elif not exists:
            ev_ok, ev_text = False, f"The image is not available at {image}."
        elif provider == "LibEwf" and not aim.ewf:
            ev_ok, ev_text = False, ("libewf.dll was not found in the AIM folder. Use a current Arsenal "
                                     "Image Mounter download (3.13 or newer), which includes it.")
        else:
            ev_ok, ev_text = True, f"{image.name} - mounted with the {provider} provider."
        self._req(3, ev_ok, "Evidence", ev_text)

        st = self._launcher().status() if case else {}
        remote = st.get("state", "")
        fresh = st.get("time", "") != self._mark
        if self._local and fresh and remote in (LAUNCHING | {"running", "failed"} if self._local == "launching"
                                                else {"stopped", "failed"}):
            self._local = ""
        if self._local and self._task is None and not fresh and time.monotonic() - self._since > 90:
            self._local = ""
            st = {"state": "failed", "message": "The elevated script did not report back. See the files in the "
                                                "case's vm folder."}
            remote = "failed"
        shown = self._local or remote
        running = shown == "running"
        busy = shown in LAUNCHING or self._local != "" or self._task is not None
        can = case is not None and hv and bool(aim.cli) and ev_ok and (drv or bool(aim.driver_dir))

        if shown == "failed":
            self.status.set("failed", "Failed")
        elif shown in ("launching",):
            self.status.set("running", "Waiting for permission…")
        elif shown:
            self.status.set("done" if running else ("running" if busy else ""), STATE_TEXT.get(shown, shown))
        else:
            self.status.set("", "")
        msg = st.get("message", "") if shown not in ("", "launching") else ""
        if st.get("bypass") and running:
            msg = f"{msg}  ·  Logon bypass: {st['bypass']}".lstrip(" ·")
        self.detail.setText(msg)
        self.detail.setVisible(bool(self.detail.text()))
        self.launch_btn.setVisible(not running and not busy)
        self.launch_btn.setEnabled(bool(can))
        self.console_btn.setVisible(running)
        self.stop_btn.setVisible(running or shown == "mounted" or bool(shown == "failed" and st.get("device")))
        self.memory.setEnabled(not running and not busy)
        self.cpus.setEnabled(not running and not busy)
        self.bypass_accounts.setEnabled(not running and not busy)
        self.folder_btn.setVisible(bool(case and (case.root / "vm").exists()))
        text = self._launcher().log_text() if case else ""
        self.logs.setVisible(bool(text))
        if text != self.log.toPlainText():
            self.log.setPlainText(text)
            self.log.verticalScrollBar().setValue(self.log.verticalScrollBar().maximum())
        if busy:
            self.timer.start()
        else:
            self.timer.stop()

    # ---------------------------------------------------------------------------
    def _run(self, kind: str, fn):
        self._local = kind
        self._mark = self._launcher().status().get("time", "")
        self._since = time.monotonic()
        self._task = Task(lambda _t: fn(), self)
        self._task.succeeded.connect(self._done)
        self._task.failed.connect(lambda e: self._done((False, e)))
        self._task.start()
        self.refresh()

    def _done(self, result):
        self._task = None
        ok, message = result
        if not ok:
            self._local = ""
            self.status.set("failed", message[:90])
            self.status.setToolTip(message)
            if self.state.case:
                self.state.case.log(f"VM: {message}")
        self.refresh()

    def launch(self):
        launcher = self._launcher()
        if not launcher:
            return
        name, image = self._vm_name(), self._image()
        choice = self.bypass_accounts.currentText().strip()
        bypass = choice not in ("", BYPASS_OFF)
        accts = "" if choice == BYPASS_ALL else (choice if bypass else "")
        self.state.case.log(f"VM LAUNCH '{name}' from {image} (AIM write overlay, no network) "
                            f"{self.memory.value()} MB, {self.cpus.value()} CPU"
                            + (f"; bypass logon [{accts or 'all local accounts'}]" if bypass else ""))
        self._run("launching", lambda: launcher.launch(image, name, self.memory.value(), self.cpus.value(),
                                                       bypass_logon=bypass, bypass_accounts=accts))

    def stop(self):
        launcher = self._launcher()
        if not launcher:
            return
        name, image = self._vm_name(), self._image()
        self.state.case.log(f"VM STOP '{name}' (turn off, remove VM, dismount image)")
        self._run("stopping", lambda: launcher.stop(image, name))

    def open_console(self):
        launcher = self._launcher()
        if launcher:
            ok, message = launcher.open_console(self._vm_name())
            if not ok:
                self.status.set("failed", message[:90])

    def _open_folder(self):
        if self.state.case:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.state.case.root / "vm")))
