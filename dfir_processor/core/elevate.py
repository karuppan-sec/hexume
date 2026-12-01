"""Run a program elevated (UAC prompt) on Windows."""

from __future__ import annotations


def run_elevated(program: str, parameters: str | list, wait: bool = True, show: bool = False) -> tuple[bool, int | str]:
    """ShellExecuteEx with the "runas" verb. `parameters` may be a list; it is
    quoted with the Windows C-runtime rules (what powershell -File and msiexec use).

    Returns (True, exit_code) when waited for, (True, 0) when started without
    waiting, or (False, message) when it could not be started (e.g. UAC declined).
    """
    import ctypes
    import subprocess
    from ctypes import wintypes

    if not isinstance(parameters, str):
        parameters = subprocess.list2cmdline([str(p) for p in parameters])

    class SHELLEXECUTEINFOW(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.DWORD), ("fMask", ctypes.c_ulong), ("hwnd", wintypes.HWND),
                    ("lpVerb", wintypes.LPCWSTR), ("lpFile", wintypes.LPCWSTR), ("lpParameters", wintypes.LPCWSTR),
                    ("lpDirectory", wintypes.LPCWSTR), ("nShow", ctypes.c_int), ("hInstApp", wintypes.HINSTANCE),
                    ("lpIDList", ctypes.c_void_p), ("lpClass", wintypes.LPCWSTR), ("hkeyClass", wintypes.HKEY),
                    ("dwHotKey", wintypes.DWORD), ("hIconOrMonitor", wintypes.HANDLE), ("hProcess", wintypes.HANDLE)]

    SEE_MASK_NOCLOSEPROCESS = 0x40
    info = SHELLEXECUTEINFOW()
    info.cbSize = ctypes.sizeof(info)
    info.fMask = SEE_MASK_NOCLOSEPROCESS
    info.lpVerb = "runas"
    info.lpFile = program
    info.lpParameters = parameters
    info.nShow = 1 if show else 0
    shell32, kernel32 = ctypes.windll.shell32, ctypes.windll.kernel32
    if not shell32.ShellExecuteExW(ctypes.byref(info)):
        err = ctypes.GetLastError()
        return False, "Permission was not granted (UAC declined)" if err == 1223 else f"Could not start (error {err})"
    if not wait:
        kernel32.CloseHandle(info.hProcess)
        return True, 0
    kernel32.WaitForSingleObject(info.hProcess, 0xFFFFFFFF)
    code = wintypes.DWORD()
    kernel32.GetExitCodeProcess(info.hProcess, ctypes.byref(code))
    kernel32.CloseHandle(info.hProcess)
    return True, int(code.value)

