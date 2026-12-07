"""Local Windows Downloads organizer. Uses only Python's standard library."""
import argparse
import ctypes
from ctypes import wintypes
import csv
from datetime import datetime
import logging
from logging.handlers import RotatingFileHandler
import msvcrt
import os
from pathlib import Path
import sqlite3
import stat
import time
from contextlib import contextmanager, closing

RULES = {
    "Photos": ".jpg .jpeg .png .webp .heic .heif .avif .gif .tif .tiff .bmp .dng .raw",
    "PDFs": ".pdf",
    "Notes": ".txt .md .rtf .odt .docx .doc .rst .tex",
    "Archives": ".zip .7z .rar .tar .gz .xz .bz2 .zst .tgz .tbz2 .txz",
    "Spreadsheets": ".csv .tsv .xlsx .ods",
    "Presentations": ".pptx .odp",
    "Videos": ".mp4 .mov .mkv .webm .avi .m4v .mpg .mpeg .wmv .mts .m2ts .3gp",
    "Media": ".mp3 .wav .flac .aac .m4a .ogg .opus",
    "Installers": ".exe .msi .msix .appx .msixbundle .appxbundle .deb .rpm .apk .dmg .pkg .appimage",
    "Disk Images": ".iso",
    "Project Files": ".py .ps1 .ipynb .js .ts .html .css .sh .sql .json .yaml .yml .toml .xml .c .cpp .rs .go .java .pcap .pcapng .har",
    "VirtualBox": ".vbox-extpack .vdi .vbox .ova .ovf .vmdk .vhd .vhdx .qcow2 .sav",
}
REVIEW = {"Disk Images", "VirtualBox"}
BY_SUFFIX = {ext: group for group, extensions in RULES.items() for ext in extensions.split()}
PARTIAL = {".part", ".crdownload", ".download", ".tmp", ".opdownload", ".partial"}
UNSAFE = (stat.FILE_ATTRIBUTE_HIDDEN | stat.FILE_ATTRIBUTE_SYSTEM
          | stat.FILE_ATTRIBUTE_REPARSE_POINT | stat.FILE_ATTRIBUTE_OFFLINE)
CREATE_FILE = ctypes.WinDLL("kernel32", use_last_error=True).CreateFileW
CREATE_FILE.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
CREATE_FILE.restype = wintypes.HANDLE
CLOSE_HANDLE = ctypes.WinDLL("kernel32").CloseHandle
CLOSE_HANDLE.argtypes = [wintypes.HANDLE]
INVALID_HANDLE = ctypes.c_void_p(-1).value


def detect_suffix(path):
    with path.open("rb") as source:
        header = source.read(32)
    for magic, suffix in (
        (b"\x89PNG\r\n\x1a\n", ".png"), (b"\xff\xd8\xff", ".jpg"),
        (b"GIF87a", ".gif"), (b"GIF89a", ".gif"), (b"%PDF-", ".pdf"),
        (b"II*\x00", ".tif"), (b"MM\x00*", ".tif"),
    ):
        if header.startswith(magic):
            return suffix
    if header.startswith(b"RIFF"):
        return {b"WEBP": ".webp", b"AVI ": ".avi", b"WAVE": ".wav"}.get(header[8:12], "")
    if header[4:8] == b"ftyp":
        return {
            b"avif": ".avif", b"avis": ".avif", b"heic": ".heic", b"heix": ".heic",
            b"mp41": ".mp4", b"mp42": ".mp4", b"qt  ": ".mov", b"M4V ": ".m4v",
        }.get(header[8:12], "")
    return ""


def classify(path, info):
    name = path.name.casefold()
    if not stat.S_ISREG(info.st_mode) or info.st_file_attributes & UNSAFE or info.st_nlink != 1:
        return None, "Excluded: directory, special file or link", path.name
    if name.startswith((".", "~", "ntuser.")) or path.suffix.casefold() in PARTIAL or name in {"logs.txt", "debug.log"}:
        return None, "Excluded: temporary or application file", path.name
    original_suffix = path.suffix.casefold()
    suffix = original_suffix
    if not suffix:
        try:
            suffix = detect_suffix(path)
        except OSError:
            return None, "Review: file could not be read", path.name
    group = BY_SUFFIX.get(suffix)
    target_name = path.name if original_suffix else path.name + suffix
    if not group:
        return None, "Review: unknown file type", target_name
    if group in REVIEW:
        return group, "Review only", target_name
    reason = "Eligible" if original_suffix else f"Eligible: detected {suffix}"
    return group, reason, target_name


def fingerprint(info):
    return f"{info.st_dev}:{info.st_ino}:{info.st_size}:{info.st_mtime_ns}"


def folder(path):
    if not path.is_dir() or path.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError(f"Expected a local directory: {path}")
    if path.resolve() != path:
        raise ValueError(f"Redirected path: {path}")


def entries(inbox):
    for path in sorted(inbox.iterdir()):
        try:
            yield path, path.lstat()
        except FileNotFoundError:
            continue


def collision(directory, source):
    target = directory / source.name
    number = 2
    while os.path.lexists(target):
        target = directory / f"{source.stem} ({number}){source.suffix}"
        number += 1
    return target


@contextmanager
def locked_state(state):
    with (state / "organizer.lock").open("a+b") as lock:
        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        try:
            with closing(sqlite3.connect(state / "manifest.sqlite3")) as db:
                db.executescript("""
                    CREATE TABLE IF NOT EXISTS held (name TEXT, signature TEXT,
                        PRIMARY KEY(name, signature));
                    CREATE TABLE IF NOT EXISTS initialized (flag INTEGER PRIMARY KEY);
                    CREATE TABLE IF NOT EXISTS source_baselines (path TEXT PRIMARY KEY);
                    CREATE TABLE IF NOT EXISTS moves (id INTEGER PRIMARY KEY,
                        source TEXT, target TEXT, signature TEXT, date TEXT, status TEXT);
                """)
                yield db
        finally:
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)


def ready_rename(source, target, signature):
    # Allow our rename while denying concurrent read/write handles.
    handle = CREATE_FILE(str(source), 0x80000000, 4, None, 3, 0x00200000, None)
    if handle == INVALID_HANDLE:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        info = source.lstat()
        if fingerprint(info) != signature or info.st_file_attributes & UNSAFE:
            raise OSError("Source changed during completion check")
        # On Windows os.rename fails if the destination already exists.
        source.rename(target)
    finally:
        CLOSE_HANDLE(handle)


def record_move(db, source, target, signature):
    with db:
        cursor = db.execute(
            "INSERT INTO moves(source,target,signature,date,status) VALUES (?,?,?,?,'pending')",
            (str(source), str(target), signature, datetime.now().astimezone().isoformat()),
        )
    try:
        ready_rename(source, target, signature)
    except OSError:
        with db:
            db.execute("UPDATE moves SET status='failed' WHERE id=?", (cursor.lastrowid,))
        raise
    with db:
        db.execute("UPDATE moves SET status='moved' WHERE id=?", (cursor.lastrowid,))
    logging.info("Moved [%s] %s -> %s", cursor.lastrowid, source, target)


def hold_key(path, primary):
    if path.parent == primary:
        return path.name.casefold()
    return str(path).casefold()


def migrate_download_baseline(args, db):
    old_names = {row[0] for row in db.execute("SELECT name FROM held WHERE signature='baseline'")}
    if not old_names:
        return
    validate_source(args, args.inbox)
    with db:
        db.executemany("INSERT OR IGNORE INTO held VALUES (?, ?)",
                       ((hold_key(path, args.inbox), fingerprint(info))
                        for path, info in entries(args.inbox)
                        if path.name.casefold() in old_names and stat.S_ISREG(info.st_mode)))
        db.execute("DELETE FROM held WHERE signature='baseline'")


def enroll_source(args, source, db):
    key = str(source).casefold()
    if db.execute("SELECT 1 FROM source_baselines WHERE path=?", (key,)).fetchone():
        return
    with db:
        if os.path.lexists(source):
            validate_source(args, source)
            db.executemany("INSERT OR IGNORE INTO held VALUES (?, ?)",
                           ((hold_key(path, args.inbox), fingerprint(info))
                            for path, info in entries(source) if stat.S_ISREG(info.st_mode)))
        db.execute("INSERT INTO source_baselines VALUES (?)", (key,))


def validate_source(args, source):
    folder(source)
    if source.stat().st_dev != args.library.stat().st_dev:
        raise ValueError(f"Source must be on the library drive: {source}")


def scan_source(args, source, db, observed):
    folder(source)
    current = list(entries(source))
    present = {path.name.casefold() for path, _ in current}
    observed = {path: data for path, data in observed.items()
                if path.parent != source or path.name.casefold() in present}
    for path, info in current:
        group, _, target_name = classify(path, info)
        if source in args.capture and group not in {"Photos", "Videos"}:
            continue
        if not group or group in REVIEW:
            continue
        signature = fingerprint(info)
        if db.execute("SELECT 1 FROM held WHERE name=? AND signature=?",
                      (hold_key(path, args.inbox), signature)).fetchone():
            continue
        now = time.monotonic()
        previous = observed.get(path)
        if (not previous or previous[0] != signature
                or any(path.name.casefold() + ext in present for ext in PARTIAL)):
            observed[path] = (signature, now)
            continue
        settle = args.settle * (2 if group.split("/")[0] == "Installers" else 1)
        if now - previous[1] < settle or time.time_ns() - info.st_mtime_ns < settle * 10**9:
            continue
        try:
            directory = args.library
            for component in group.split("/"):
                directory /= component
                directory.mkdir(exist_ok=True)
                folder(directory)
            target = collision(directory, Path(target_name))
            if args.dry_run:
                logging.info("Would move %s -> %s", path, target)
                observed[path] = (signature, float("inf"))
            else:
                record_move(db, path, target, signature)
                observed.pop(path, None)
        except OSError as error:
            logging.warning("Will retry %s: %s", path, error)
            observed[path] = (signature, now)

    return observed


def watch(args, state):
    observed = {}
    while True:
        try:
            with locked_state(state) as db:
                if not db.execute("SELECT flag FROM initialized").fetchone():
                    raise SystemExit("Run baseline before watch.")
                if (state / "PAUSED").exists():
                    observed.clear()
                else:
                    folder(args.library)
                    migrate_download_baseline(args, db)
                    for source in args.sources:
                        try:
                            if source != args.inbox:
                                enroll_source(args, source, db)
                            if os.path.lexists(source):
                                validate_source(args, source)
                                observed = scan_source(args, source, db, observed)
                        except (OSError, ValueError) as error:
                            logging.warning("Ignoring source %s: %s", source, error)
        except (OSError, sqlite3.Error, ValueError) as error:
            logging.warning("Scan paused: %s", error)
        time.sleep(args.interval)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inbox", type=Path, default=Path.home() / "Downloads")
    parser.add_argument("--library", type=Path, default=Path(__file__).resolve().parent / "Files")
    parser.add_argument("--capture", action="append", type=Path, default=[],
                        help="Also watch this existing photo or video save location.")
    parser.add_argument("--interval", type=float, default=5)
    parser.add_argument("--settle", type=float, default=60)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--csv", type=Path)
    parser.add_argument("command", choices=["preview", "baseline", "watch", "history", "undo", "pause", "resume"])
    parser.add_argument("move_id", type=int, nargs="?")
    args = parser.parse_args()
    args.inbox, args.library = map(Path.absolute, (args.inbox, args.library))
    args.transfer = args.library.parent / "Kali Transfer"
    args.capture = [path.absolute() for path in args.capture]
    if args.inbox == Path.home() / "Downloads":
        pictures, videos = (Path.home() / name for name in ("Pictures", "Videos"))
        args.capture.extend((pictures, videos, pictures / "Camera Roll", videos / "Camera Roll",
                             pictures / "EMEET STUDIO", videos / "EMEET STUDIO",
                             pictures / "Screenshots", videos / "Screen Recordings"))
    args.sources = list(dict.fromkeys((args.inbox, args.transfer, *args.capture)))
    if args.interval <= 0 or args.settle <= 0:
        parser.error("Intervals must be positive.")
    if any(args.library == source or args.library in source.parents or source in args.library.parents
           for source in args.sources):
        parser.error("Choose separate inbox and library directories.")
    if args.command == "preview":
        folder(args.inbox)
        rows = []
        for source in args.sources:
            if not os.path.lexists(source):
                continue
            folder(source)
            for path, info in entries(source):
                group, reason, target_name = classify(path, info)
                if source in args.capture and group not in {"Photos", "Videos"}:
                    continue
                target = str(args.library / group / target_name) if group else ""
                rows.append((str(path), info.st_size, target, reason))
        if args.csv:
            with args.csv.open("x", encoding="utf-8-sig", newline="") as output:
                writer = csv.writer(output)
                writer.writerow(("Source", "Bytes", "Proposed path", "Decision"))
                writer.writerows(rows)
        else:
            for row in rows:
                print(*row, sep=" | ")
        return
    folder(args.inbox)
    args.library.mkdir(exist_ok=True)
    folder(args.library)
    if args.inbox.stat().st_dev != args.library.stat().st_dev:
        parser.error("Inbox and library must be on the same drive.")
    state = args.library / ".organizer"
    state.mkdir(exist_ok=True)
    folder(state)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
                        handlers=[RotatingFileHandler(state / "watcher.log", maxBytes=1_000_000,
                                                      backupCount=3, encoding="utf-8")])
    if args.command == "watch":
        watch(args, state)
        return
    with locked_state(state) as db, db:
        if args.command == "baseline":
            if db.execute("SELECT flag FROM initialized").fetchone():
                raise SystemExit("Baseline already recorded.")
            db.executemany("INSERT OR IGNORE INTO held VALUES (?, ?)",
                           ((path.name.casefold(), fingerprint(info)) for path, info in entries(args.inbox)
                            if stat.S_ISREG(info.st_mode)))
            db.execute("INSERT INTO initialized VALUES (1)")
        elif args.command == "pause":
            (state / "PAUSED").touch()
        elif args.command == "resume":
            (state / "PAUSED").unlink(missing_ok=True)
        elif args.command == "history":
            for row in db.execute("SELECT id,status,date,source,target FROM moves ORDER BY id DESC"):
                print(*row, sep=" | ")
        elif args.command == "undo":
            if args.move_id is None or not (state / "PAUSED").exists():
                parser.error("Pause the watcher and supply a move ID before undo.")
            row = db.execute("SELECT source,target,signature FROM moves WHERE id=? AND status IN ('moved','pending')",
                             (args.move_id,)).fetchone()
            if not row:
                raise SystemExit("No recorded move with that ID.")
            source, target = map(Path, row[:2])
            signature = row[2]
            if source.parent not in args.sources or args.library not in target.parents:
                raise SystemExit("Recorded paths do not match these folders.")
            folder(source.parent)
            for parent in target.parents:
                if parent == args.library:
                    break
                folder(parent)
            if os.path.lexists(source) or not target.exists() or fingerprint(target.lstat()) != signature:
                raise SystemExit("Undo refused: destination changed or original name is occupied.")
            if args.dry_run:
                print(f"Would restore {target} -> {source}")
                return
            # Hold this identity before restoring so a restart cannot re-sort it.
            db.execute("INSERT OR IGNORE INTO held VALUES (?, ?)", (hold_key(source, args.inbox), signature))
            db.commit()
            ready_rename(target, source, signature)
            db.execute("UPDATE moves SET status='undone' WHERE id=?", (args.move_id,))
            logging.info("Restored [%s] %s", args.move_id, source)


if __name__ == "__main__":
    main()






