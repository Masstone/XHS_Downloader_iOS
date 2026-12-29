#!/usr/bin/env python3
"""Package an unsigned .app as an IPA without losing Unicode or Unix modes."""

from __future__ import annotations

import argparse
import datetime as dt
import os
import plistlib
import shutil
import stat
import sys
import zipfile
from pathlib import Path, PurePosixPath


def zip_timestamp(mtime: float) -> tuple[int, int, int, int, int, int]:
    value = dt.datetime.fromtimestamp(mtime)
    if value.year < 1980:
        value = value.replace(year=1980, month=1, day=1, hour=0, minute=0, second=0)
    return value.year, value.month, value.day, value.hour, value.minute, value.second


def add_entry(archive: zipfile.ZipFile, source: Path, archive_name: str) -> None:
    metadata = os.lstat(source)
    is_directory = stat.S_ISDIR(metadata.st_mode)
    name = archive_name.rstrip("/") + ("/" if is_directory else "")
    info = zipfile.ZipInfo(name, date_time=zip_timestamp(metadata.st_mtime))
    info.create_system = 3
    info.external_attr = (metadata.st_mode & 0xFFFF) << 16

    if is_directory:
        info.external_attr |= 0x10
        info.compress_type = zipfile.ZIP_STORED
        archive.writestr(info, b"")
    elif stat.S_ISLNK(metadata.st_mode):
        info.compress_type = zipfile.ZIP_STORED
        archive.writestr(info, os.readlink(source).encode("utf-8"))
    elif stat.S_ISREG(metadata.st_mode):
        info.compress_type = zipfile.ZIP_DEFLATED
        with source.open("rb") as input_file, archive.open(info, "w") as output_file:
            shutil.copyfileobj(input_file, output_file, length=1024 * 1024)
    else:
        raise ValueError(f"Unsupported file type: {source}")


def package(app: Path, output: Path) -> None:
    if not app.is_dir() or app.suffix.lower() != ".app":
        raise ValueError(f"Expected an .app directory, got: {app}")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.unlink(missing_ok=True)
    entries = [app, *sorted(app.rglob("*"), key=lambda item: item.as_posix())]
    with zipfile.ZipFile(output, "w", allowZip64=True) as archive:
        add_entry(archive, app.parent, "Payload")
        for entry in entries:
            relative = entry.relative_to(app.parent).as_posix()
            add_entry(archive, entry, f"Payload/{relative}")


def safe_member(name: str) -> bool:
    path = PurePosixPath(name)
    return not path.is_absolute() and ".." not in path.parts


def verify_bundle(archive: zipfile.ZipFile, info_path: str) -> tuple[str, str]:
    properties = plistlib.loads(archive.read(info_path))
    executable = properties.get("CFBundleExecutable")
    identifier = properties.get("CFBundleIdentifier", "unknown")
    if not isinstance(executable, str) or not executable:
        raise ValueError(f"Missing CFBundleExecutable in {info_path}")
    executable_path = str(PurePosixPath(info_path).parent / executable)
    try:
        executable_info = archive.getinfo(executable_path)
    except KeyError as error:
        raise ValueError(f"Missing bundle executable: {executable_path}") from error
    mode = executable_info.external_attr >> 16
    if mode & 0o111 == 0:
        raise ValueError(f"Bundle executable is not executable: {executable_path}")
    return str(identifier), executable_path


def verify(ipa: Path) -> None:
    if not ipa.is_file() or ipa.stat().st_size == 0:
        raise ValueError(f"IPA is missing or empty: {ipa}")
    with zipfile.ZipFile(ipa) as archive:
        corrupt = archive.testzip()
        if corrupt:
            raise ValueError(f"Corrupt ZIP entry: {corrupt}")
        infos = archive.infolist()
        if any(not safe_member(info.filename) for info in infos):
            raise ValueError("IPA contains an unsafe path")
        names = {info.filename for info in infos}
        app_plists = sorted(
            name for name in names
            if name.startswith("Payload/") and name.count("/") == 2
            and name.endswith(".app/Info.plist")
        )
        if len(app_plists) != 1:
            raise ValueError(f"Expected one main app, found {len(app_plists)}")
        for info in infos:
            try:
                info.filename.encode("ascii")
            except UnicodeEncodeError:
                if info.flag_bits & 0x800 == 0:
                    raise ValueError(f"Unicode ZIP entry lacks UTF-8 flag: {info.filename}")
        bundles = app_plists + sorted(
            name for name in names
            if name.startswith(str(PurePosixPath(app_plists[0]).parent) + "/")
            and name.endswith(".appex/Info.plist")
        )
        print(f"Verified ZIP integrity and UTF-8 flags: {ipa}")
        for bundle in bundles:
            identifier, executable = verify_bundle(archive, bundle)
            print(f"Verified bundle {identifier}: {executable}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--app", type=Path, help="Unsigned .app directory to package")
    parser.add_argument("--output", type=Path, help="Destination .ipa path")
    parser.add_argument("--verify", type=Path, help="Verify an existing .ipa instead of packaging")
    arguments = parser.parse_args()
    try:
        if arguments.verify:
            if arguments.app or arguments.output:
                parser.error("--verify cannot be combined with --app or --output")
            verify(arguments.verify.resolve())
        else:
            if not arguments.app or not arguments.output:
                parser.error("--app and --output are required when packaging")
            output = arguments.output.resolve()
            package(arguments.app.resolve(), output)
            verify(output)
    except (OSError, ValueError, zipfile.BadZipFile, plistlib.InvalidFileException) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
