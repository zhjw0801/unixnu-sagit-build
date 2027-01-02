"""Shared compile-record handling for the Sagit RAM-root archives."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile

TREE = Path(__file__).resolve().parents[1]
RECORD = TREE / (
    "build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/"
    "iokit/DEVELOPMENT/IOPlatformExpert.cpo.json"
)
STORAGE_HEADERS = TREE / "build/storage-abi/include"
XNU = TREE / ".cache/xnu-work"


def compile_record():
    return json.loads(RECORD.read_text().strip().rstrip(","))


def compile_object(record, source, output, *, includes=(), flags=(), language=None):
    arguments = iter(record["arguments"][1:])
    compiler = record["arguments"][0]
    command = [compiler] if language is None else [compiler, "-x", language]
    for directory in includes:
        command.extend(["-I", str(directory)])

    for value in arguments:
        if value in ("-o", "-MF", "-MT", "-MQ", "-MJ"):
            next(arguments)
        elif language is not None and value == "-x":
            next(arguments)
        elif value in ("-M", "-MM", "-MD", "-MMD", "-MP", "-MG"):
            continue
        elif value == "-Xclang":
            option = next(arguments)
            if not option.startswith("-W"):
                command.extend([value, option])
        elif value == record["file"] or value.startswith("-W"):
            continue
        elif value.startswith("-std=") and any(flag.startswith("-std=") for flag in flags):
            continue
        elif language is not None and value in ("--driver-mode=g++", "-xc", "-xc++"):
            continue
        elif language == "c" and value in (
            "-fapple-kext", "-fno-rtti", "-fno-threadsafe-statics", "-fno-use-cxa-atexit",
        ):
            continue
        else:
            command.append(value)

    output.unlink(missing_ok=True)
    command.extend([*flags, str(source), "-o", str(output)])
    proc = subprocess.run(command, cwd=record["directory"], check=False)
    if proc.returncode != 0:
        raise ValueError(f"{source.name}: clang failed (rc={proc.returncode})")
    if (TREE / "scripts/kernel_target.py").is_file():
        from kernel_target import check_object

        check_object(output.read_bytes(), source.name)


def create_archive(archive, objects):
    # ar rcs updates an existing archive in place. Create a fresh one so a
    # member from an older recipe cannot survive a rebuild.
    with tempfile.TemporaryDirectory(dir=archive.parent) as temporary:
        candidate = Path(temporary) / archive.name
        subprocess.run(["xcrun", "ar", "rcs", candidate, *objects], check=True)
        candidate.replace(archive)
    print(f"{archive}: {len(objects)} objects")


def run_builder(main):
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        sys.exit(f"{Path(sys.argv[0]).name}: {error}")
