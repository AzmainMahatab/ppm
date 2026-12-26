# /// script
# requires-python = ">=3.12"
# dependencies = ["psutil", "pillow"]
# ///
"""Runs installed applications through `ppm run` and reports what each leaves on the host.

    uv run tools/probes/app_footprint.py <portable-root> <out-dir> <app-id>[=<arg>|<arg>...] ...

For every application: whether it opens a window, which processes of its tree carry the engine,
a screenshot of its own windows, and its exit code. After all have ended: every file under the
host profile and ProgramData, and every HKCU key, written since the run began.

The host scan compares write times, so it cannot tell who wrote an entry: other programs running
at the same time appear in it too, and deletions do not. Close other programs for a clean result
and read the paths before blaming an application. Not scanned: `ProgramData\\Microsoft` (written by
Windows components, minutes to walk), uv's cache (this script's own runner), and anything deeper
than three levels inside Documents, Downloads and the other user folders.
"""

import ctypes
import json
import logging
import os
import subprocess
import sys
import time
import winreg
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from ctypes import wintypes
from dataclasses import asdict, dataclass, field
from itertools import repeat
from pathlib import Path

import psutil
from PIL import Image

log = logging.getLogger("app_footprint")

# Why: bounded by the desktop rather than the CPU; more windows at once only slow each start.
APPS_AT_ONCE = 4
# Why: the slowest start measured (a browser's first profile) shows its window within 15 s.
WINDOW_DEADLINE_S = 30.0
# Why: applications write their first-run state in the seconds after the window appears.
SETTLE_S = 8.0
CLOSE_DEADLINE_S = 8.0
CONSOLE_DEADLINE_S = 60.0
# Why: a registry key's time stamp is in 100 ns ticks since 1601; this is 1970 on that scale.
UNIX_EPOCH_TICKS = 116_444_736_000_000_000
# Why: beyond this the walk waits on the disk; each process holds about 30 MB.
SCAN_PROCESSES = 8
# Why: applications create their own folder near the top; users keep whole trees below it.
USER_FOLDER_DEPTH = 3
WM_CLOSE = 0x0010
PW_RENDERFULLCONTENT = 2
ENGINE_NAMES = {"redirector64.dll", "redirector32.dll"}

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
LIST_MODULES_ALL = 0x03
# Why: browsers load about 300 modules; the engine is loaded among the first in any case.
MODULE_CAPACITY = 2048

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
psapi = ctypes.WinDLL("psapi", use_last_error=True)
psapi.EnumProcessModulesEx.argtypes = [
    wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
]  # fmt: skip
psapi.GetModuleBaseNameW.argtypes = [
    wintypes.HANDLE, wintypes.HMODULE, wintypes.LPWSTR, wintypes.DWORD,
]  # fmt: skip
user32 = ctypes.WinDLL("user32", use_last_error=True)
gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)
for function, result in (
    (user32.GetDC, wintypes.HDC),
    (gdi32.CreateCompatibleDC, wintypes.HDC),
    (gdi32.CreateCompatibleBitmap, wintypes.HBITMAP),
    (gdi32.SelectObject, wintypes.HGDIOBJ),
):
    function.restype = result
user32.GetDC.argtypes = [wintypes.HWND]
user32.ReleaseDC.argtypes = [wintypes.HWND, wintypes.HDC]
user32.PrintWindow.argtypes = [wintypes.HWND, wintypes.HDC, wintypes.UINT]
gdi32.CreateCompatibleDC.argtypes = [wintypes.HDC]
gdi32.CreateCompatibleBitmap.argtypes = [wintypes.HDC, ctypes.c_int, ctypes.c_int]
gdi32.SelectObject.argtypes = [wintypes.HDC, wintypes.HGDIOBJ]
gdi32.DeleteObject.argtypes = [wintypes.HGDIOBJ]
gdi32.DeleteDC.argtypes = [wintypes.HDC]
gdi32.GetDIBits.argtypes = [
    wintypes.HDC, wintypes.HBITMAP, wintypes.UINT, wintypes.UINT,
    ctypes.c_void_p, ctypes.c_void_p, wintypes.UINT,
]  # fmt: skip


class BitmapInfoHeader(ctypes.Structure):
    _fields_ = [
        ("size", wintypes.DWORD), ("width", wintypes.LONG), ("height", wintypes.LONG),
        ("planes", wintypes.WORD), ("bit_count", wintypes.WORD), ("compression", wintypes.DWORD),
        ("image_size", wintypes.DWORD), ("x_ppm", wintypes.LONG), ("y_ppm", wintypes.LONG),
        ("used", wintypes.DWORD), ("important", wintypes.DWORD),
    ]  # fmt: skip


@dataclass
class Window:
    handle: int
    pid: int
    title: str
    width: int
    height: int


@dataclass
class AppResult:
    app: str
    windows: list[str] = field(default_factory=list)
    screenshots: list[str] = field(default_factory=list)
    injected: list[str] = field(default_factory=list)
    not_injected: list[str] = field(default_factory=list)
    unreadable: list[str] = field(default_factory=list)
    exit_code: int | None = None
    ended: str = ""
    seconds: float = 0.0
    output: str = ""


def visible_windows(pids: set[int]) -> list[Window]:
    found: list[Window] = []

    @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    def visit(handle, _):
        pid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(handle, ctypes.byref(pid))
        if pid.value in pids and user32.IsWindowVisible(handle):
            title = ctypes.create_unicode_buffer(512)
            user32.GetWindowTextW(handle, title, len(title))
            rect = wintypes.RECT()
            user32.GetWindowRect(handle, ctypes.byref(rect))
            width, height = rect.right - rect.left, rect.bottom - rect.top
            if title.value and width > 1 and height > 1:
                found.append(Window(handle, pid.value, title.value, width, height))
        return True

    user32.EnumWindows(visit, 0)
    return found


def capture(window: Window, path: Path) -> None:
    """Saves the window's own content, whatever covers it on the desktop."""
    screen = user32.GetDC(None)
    memory = gdi32.CreateCompatibleDC(screen)
    bitmap = gdi32.CreateCompatibleBitmap(screen, window.width, window.height)
    try:
        gdi32.SelectObject(memory, bitmap)
        user32.PrintWindow(window.handle, memory, PW_RENDERFULLCONTENT)
        header = BitmapInfoHeader(
            ctypes.sizeof(BitmapInfoHeader), window.width, -window.height, 1, 32, 0, 0, 0, 0, 0, 0
        )
        pixels = ctypes.create_string_buffer(window.width * window.height * 4)
        gdi32.GetDIBits(memory, bitmap, 0, window.height, pixels, ctypes.byref(header), 0)
        Image.frombuffer(
            "RGB", (window.width, window.height), pixels, "raw", "BGRX", 0, 1
        ).save(path)
    finally:
        gdi32.DeleteDC(memory)
        gdi32.DeleteObject(bitmap)
        user32.ReleaseDC(None, screen)


class AppTree:
    """The processes of one application: those its `ppm run` started, remembered after their parents
    end, and those running from its folder.

    The folder finds what the parents miss: Firefox's first process ends as soon as it has started
    the browser, which can happen between two looks.
    """

    def __init__(self, launcher: subprocess.Popen, folder: Path):
        self.known: dict[int, psutil.Process] = {}
        self.folder = folder
        try:
            self.roots = [psutil.Process(launcher.pid)]
        except psutil.NoSuchProcess:
            # A console command can end before it is looked up; it then left no tree to follow.
            self.roots = []

    def refresh(self) -> list[psutil.Process]:
        for parent in [*self.roots, *self.known.values()]:
            try:
                self.known |= {child.pid: child for child in parent.children(recursive=True)}
            except psutil.NoSuchProcess:
                continue
        for process in psutil.process_iter(["exe"]):
            executable = process.info["exe"]
            if executable and Path(executable).is_relative_to(self.folder):
                self.known[process.pid] = process
        return [process for process in self.known.values() if process.is_running()]

    def end(self) -> None:
        for process in self.refresh():
            try:
                process.kill()
            except psutil.NoSuchProcess:
                continue


def record_injection(processes: list[psutil.Process], result: AppResult) -> None:
    for process in processes:
        try:
            label = f"{process.name()} {process_role(process)}".strip()
            modules = loaded_modules(process.pid)
        except psutil.NoSuchProcess:
            continue
        except (psutil.AccessDenied, OSError):
            result.unreadable.append(label)
            continue
        (result.injected if modules & ENGINE_NAMES else result.not_injected).append(label)


def loaded_modules(pid: int) -> set[str]:
    """The lower-case file names of the modules loaded in a process, 32-bit ones included."""
    handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        modules = (wintypes.HMODULE * MODULE_CAPACITY)()
        needed = wintypes.DWORD()
        if not psapi.EnumProcessModulesEx(
            handle, modules, ctypes.sizeof(modules), ctypes.byref(needed), LIST_MODULES_ALL
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        count = min(needed.value // ctypes.sizeof(wintypes.HMODULE), MODULE_CAPACITY)
        name = ctypes.create_unicode_buffer(260)
        names = set()
        for module in modules[:count]:
            psapi.GetModuleBaseNameW(handle, wintypes.HMODULE(module), name, len(name))
            names.add(name.value.lower())
        return names
    finally:
        kernel32.CloseHandle(handle)


def process_role(process: psutil.Process) -> str:
    """Ex: a Chromium helper's `--type=renderer` -> `renderer`; a main process -> ``"""
    for argument in process.cmdline():
        if argument.startswith("--type="):
            return argument.removeprefix("--type=")
    return ""


def app_folder(root: Path, app: str) -> Path:
    # The user's own entry counts before the catalog's.
    lists = [root / ".ppm" / name for name in ("apps.json", "catalog.json")]
    entries = [json.loads(path.read_text(encoding="utf-8"))["apps"] for path in lists if path.is_file()]
    target = next(apps[app]["target_dir"] for apps in entries if app in apps)
    installed = [folder for folder in (root / "Apps").glob(f"*/{target}") if folder.is_dir()]
    if len(installed) != 1:
        raise RuntimeError(f"{app}: expected one installed folder, found {installed}")
    return installed[0]


def run_app(ppm: Path, root: Path, out: Path, spec: str) -> AppResult:
    app, _, raw_arguments = spec.partition("=")
    arguments = raw_arguments.split("|") if raw_arguments else []
    result = AppResult(app)
    started = time.monotonic()
    log.info("%s: start", app)
    output = out / f"{app}.txt"
    with output.open("wb") as sink:
        launcher = subprocess.Popen(
            [ppm, "run", app, *arguments], cwd=root, stdout=sink, stderr=subprocess.STDOUT
        )
        tree = AppTree(launcher, app_folder(root, app))
        if arguments:
            await_console(launcher, tree, result)
        else:
            exercise_window(launcher, tree, out, result)
    result.exit_code = launcher.wait()
    result.output = output.read_text(encoding="utf-8", errors="replace")[-6000:]
    result.seconds = round(time.monotonic() - started, 1)
    log.info("%s: %s after %.1f s", app, result.ended, result.seconds)
    return result


def await_console(launcher: subprocess.Popen, tree: AppTree, result: AppResult) -> None:
    deadline = time.monotonic() + CONSOLE_DEADLINE_S
    while launcher.poll() is None and time.monotonic() < deadline:
        tree.refresh()
        time.sleep(0.1)
    result.ended = "exited" if launcher.poll() is not None else "killed: still running"
    tree.end()


def exercise_window(launcher: subprocess.Popen, tree: AppTree, out: Path, result: AppResult) -> None:
    deadline = time.monotonic() + WINDOW_DEADLINE_S
    while time.monotonic() < deadline:
        ended = launcher.poll() is not None
        processes = tree.refresh()
        if visible_windows({process.pid for process in processes}) or (ended and not processes):
            break
        time.sleep(0.25)
    time.sleep(SETTLE_S)

    processes = tree.refresh()
    record_injection(processes, result)
    windows = visible_windows({process.pid for process in processes})
    for index, window in enumerate(windows):
        shot = out / f"{result.app}-{index}.png"
        capture(window, shot)
        result.windows.append(window.title)
        result.screenshots.append(shot.name)
    if not processes:
        result.ended = "ended by itself"
        return

    for window in windows:
        user32.PostMessageW(wintypes.HWND(window.handle), WM_CLOSE, 0, 0)
    deadline = time.monotonic() + CLOSE_DEADLINE_S
    while tree.refresh() and time.monotonic() < deadline:
        time.sleep(0.25)
    left = tree.refresh()
    result.ended = f"killed: {len(left)} processes stayed after close" if left else "closed"
    tree.end()


def host_folders(since: float) -> list[tuple[Path, int]]:
    """The folders applications write to and how deep to scan each, split to run in parallel.

    Folders of the profile that are neither AppData nor a user folder (tool caches, source trees)
    are scanned only when they are new: an application creates its own there, and walking the
    existing ones takes minutes.
    """
    profile = Path(os.environ["USERPROFILE"])
    data = profile / "AppData"
    shared = Path(os.environ["PROGRAMDATA"])
    not_scanned = {data / "Local" / "uv", shared / "Microsoft"}
    whole = [
        *(entry for area in ("Local", "LocalLow", "Roaming") for entry in children(data / area)),
        *(entry for entry in children(profile) if entry.is_file() or entry.stat().st_birthtime >= since),
        *children(shared),
        *children(Path(os.environ["PUBLIC"])),
    ]
    return [
        *((folder, sys.maxsize) for folder in whole if folder not in not_scanned),
        *((folder, USER_FOLDER_DEPTH) for folder in user_folders()),
    ]


def user_folders() -> list[Path]:
    """Documents, Downloads, Pictures and the like, wherever the user moved them."""
    path = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as key:
        values = [winreg.EnumValue(key, index)[1] for index in range(winreg.QueryInfoKey(key)[1])]
    folders = {Path(os.path.expandvars(value)) for value in values if isinstance(value, str)}
    return sorted(folder for folder in folders if folder.is_dir() and "AppData" not in folder.parts)


def children(folder: Path) -> list[Path]:
    try:
        return [entry for entry in folder.iterdir() if not entry.is_junction() and not entry.is_symlink()]
    except PermissionError:
        return []


def files_written_since(folder: Path, depth: int, since: float, skip: Path) -> list[str]:
    found: list[str] = []
    pending = [(str(folder), depth)]
    if folder.is_file():
        stat = folder.stat()
        return [str(folder)] if max(stat.st_mtime, stat.st_birthtime) >= since else []
    while pending:
        current, levels = pending.pop()
        if Path(current) == skip:
            continue
        try:
            entries = list(os.scandir(current))
        except (PermissionError, FileNotFoundError, NotADirectoryError):
            continue
        for entry in entries:
            try:
                stat = entry.stat(follow_symlinks=False)
                is_folder = entry.is_dir(follow_symlinks=False) and not entry.is_junction()
            except (PermissionError, FileNotFoundError):
                continue
            created = max(stat.st_mtime, stat.st_birthtime) >= since
            if is_folder:
                if levels > 1:
                    pending.append((entry.path, levels - 1))
                if stat.st_birthtime >= since:
                    found.append(entry.path + "\\")
            elif created:
                found.append(entry.path)
    return found


def keys_written_since(path: str, since: float) -> list[str]:
    found: list[str] = []
    pending = [path]
    ticks = int(since * 10_000_000) + UNIX_EPOCH_TICKS
    while pending:
        current = pending.pop()
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, current) as key:
                subkeys, _, written = winreg.QueryInfoKey(key)
                names = [winreg.EnumKey(key, index) for index in range(subkeys)]
        except OSError:
            continue
        if written >= ticks:
            found.append(f"HKCU\\{current}")
        pending.extend(f"{current}\\{name}" for name in names)
    return found


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    root, out = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
    specs = sys.argv[3:]
    out.mkdir(parents=True, exist_ok=True)

    since = time.time()
    with ThreadPoolExecutor(APPS_AT_ONCE) as pool:
        results = list(pool.map(lambda spec: run_app(root / "ppm.exe", root, out, spec), specs))

    log.info("scanning the host")
    folders = host_folders(since)
    # Why processes: the walk is Python work between short system calls, so threads share one core.
    with ProcessPoolExecutor(SCAN_PROCESSES) as pool:
        scans = pool.map(files_written_since, *zip(*folders, strict=True), repeat(since), repeat(root))
        keys = [*keys_written_since("Software", since), *keys_written_since("Environment", since)]
        files = {path for paths in scans for path in paths}
    log.info("scan done: %d files, %d keys", len(files), len(keys))
    report = {
        "apps": [asdict(result) for result in results],
        "host_files": sorted(files),
        "host_keys": sorted(keys),
    }
    (out / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
