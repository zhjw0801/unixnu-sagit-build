#!/usr/bin/env python3
"""Build an offline 20H392 Wave 2 static prelink without changing trust policy."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tomllib

KC_SHA256 = "ae36144edbd1aebce562b662ed0c19053c95026d0950eeab5c9e695fe72e2f71"
SLIDE = -0x1000000
AMFI = "com.apple.driver.AppleMobileFileIntegrity"
AMFI_SLID = 0xFFFFFFF0046F8320

class BuildError(RuntimeError):
    """The build inputs or resulting prelink do not match the profile."""

def need(condition: bool, message: str) -> None:
    if not condition:
        raise BuildError(message)

def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()

def load_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8").rstrip(",\n"))
    except json.JSONDecodeError as error:
        raise BuildError(f"invalid JSON in {path}: {error}") from error

def run(command: list[str], cwd: Path, env: dict[str, str]) -> None:
    print("+ " + shlex.join(command), flush=True)
    subprocess.run(command, cwd=cwd, env=env, check=True)

def prelink(emit: Path, native: Path, kernelcache: Path, roots: list[str], slide: int,
            bundle: str, early: int, output: Path, cwd: Path, env: dict[str, str]) -> Path:
    output.parent.mkdir(parents=True, exist_ok=True)
    # XnuPrelink takes a stock VA and records the relocated VA in the plan.
    command = [sys.executable, "-B", str(emit), "--kernel", str(native), "--prelinked", str(kernelcache),
               f"--slide={slide}", "--early-security-init", f"{bundle}={early - slide:#x}",
               "--output", str(output)]
    for root in roots:
        command.extend(("--root", root))
    run(command, cwd, env)
    return output.with_suffix(".json")

def verify_plan(path: Path, kernel: Path, native: Path, components: set[str],
                bundle: str, early: int, slide: int) -> dict:
    plan = load_json(path)
    need(plan.get("original_sha256") == KC_SHA256, f"wrong stock kernelcache in {path}")
    need(plan.get("candidate_sha256") == sha256(kernel), f"candidate SHA-256 mismatch: {path}")
    need(plan.get("native_sha256") == sha256(native), f"native SHA-256 mismatch: {path}")
    found = plan.get("components")
    need(isinstance(found, list) and len(found) == len(set(found)) == 17 and set(found) == components,
         f"{path} must contain exactly 17 expected components")
    need(plan.get("slide") == slide, f"unexpected slide in {path}")
    need(plan.get("early_security_initializers") == {bundle: early}, f"unexpected early security pins: {path}")
    return plan

def storage_glue(script: Path, kernel: Path, plan: Path, check: Path, output: Path,
                 tree: Path, cwd: Path, env: dict[str, str], final: bool = False) -> None:
    command = [sys.executable, "-B", str(script), "--asm-subset", "all16", "--kernel", str(kernel),
               "--plan", str(plan), "--out-dir", str(output), "--fail-on-missing-early-init"]
    if final:
        command.append("--fail-on-source-storage")
    else:
        command.extend(("--build-archive", "--check-object", str(check)))
    glue_env = dict(env, PYTHONPATH=str(tree / "scripts"))
    run(command, cwd, glue_env)

def trust_startup(record_path: Path, output: Path, env: dict[str, str]) -> None:
    record = load_json(record_path)
    args = record.get("arguments")
    need(isinstance(args, list) and all(isinstance(x, str) for x in args), f"bad compiler args: {record_path}")
    switches = [i for i, value in enumerate(args) if value.startswith("XNU_NATIVE_TRUST_CACHE=")]
    need(len(switches) == 1, "expected one trust cache mode in the startup command")
    args[switches[0]] = "XNU_NATIVE_TRUST_CACHE=1"
    positions = [i for i, value in enumerate(args) if value == "-o"]
    need(len(positions) == 1 and args[positions[0] + 1] == "startup.o", "unexpected startup -o")
    args[positions[0] + 1] = str(output)
    cwd = Path(record["directory"])
    run(args, cwd, env)
    nm = subprocess.run(["xcrun", "nm", "-u", str(output)], cwd=cwd, env=env,
                        capture_output=True, text=True, check=True)
    (output.parent / "trust-startup.nm-u.txt").write_text(nm.stdout, encoding="utf-8")
    symbols = {line.split()[-1] for line in nm.stdout.splitlines() if line.strip()}
    required = {"_trust_cache_runtime_init", "_load_static_trust_cache"}
    need(required <= symbols, f"trust startup lacks symbols: {sorted(required - symbols)}")

def archive_name(entry: str) -> str:
    path = entry.removeprefix("-Wl,-force_load,")
    return Path(path).name if path.endswith(".a") else ""

def link_native(tree: Path, record: Path, startup: Path, bindings: Path, output: Path,
                env: dict[str, str]) -> None:
    build = tree / "build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837"
    flags = shlex.split((build / ".LDFLAGS").read_bytes().rstrip(b"\0\r\n").decode())
    archive_file = build / "mach.development.bcm2837.link/mach.development.bcm2837.linkarchives"
    archives = shlex.split(archive_file.read_text(encoding="utf-8"))
    names = [archive_name(item) for item in archives]
    for name in ("libSourceStorage.a", "libRamBlock.a", "libSagitIOHID.a", "libSagitHIDParser.a"):
        need(names.count(name) == 1, f"original link must contain one {name}")
    maps = [i for i, item in enumerate(archives) if item.startswith("-Wl,-map,")]
    need(len(maps) <= 1, "original link must contain at most one -map")
    archives[names.index("libSourceStorage.a")] = f"-Wl,-force_load,{bindings}"
    map_path = output.parent / "kernel-link.map"
    if maps:
        archives[maps[0]] = f"-Wl,-map,{map_path}"
    else:
        archives.append(f"-Wl,-map,{map_path}")
    names = [archive_name(item) for item in archives]
    need(names.count("libSourceStorage.a") == 0 and names.count("libSagitStorageBindings.a") == 1,
         "libSourceStorage.a replacement is not exact")
    for name in ("libRamBlock.a", "libSagitIOHID.a", "libSagitHIDParser.a"):
        need(names.count(name) == 1, f"replacement link lost {name}")
    entries = (build / "link.filelist").read_text(encoding="utf-8").splitlines()
    old_startup = str((record.parent / "startup.o").resolve())
    need(entries.count(old_startup) == 1, "original filelist must contain startup.o once")
    entries[entries.index(old_startup)] = str(startup)
    filelist = output.parent / "kernel.filelist"
    filelist.write_text("\n".join(entries) + "\n", encoding="utf-8")
    trailing = ["version.o", "lastkerneldataconst.o", "lastkernelconstructor.o"]
    for name in trailing:
        need((build / name).is_file(), f"missing linker object: {build / name}")
    run(flags + ["-filelist", str(filelist), *trailing, "-o", str(output), *archives], build, env)
    need(map_path.is_file(), "linker did not create output-local map")

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tree", required=True, type=Path, help="20H392 macOS source artifact tree")
    parser.add_argument("--wave2", required=True, type=Path, help="worktree-stage3-wave2 directory")
    parser.add_argument("--kernelcache", required=True, type=Path, help="original 20H392 kernelcache")
    parser.add_argument("--output-dir", required=True, type=Path, help="new directory for all outputs")
    args = parser.parse_args()
    tree, wave2, kernelcache = args.tree.resolve(), args.wave2.resolve(), args.kernelcache.resolve()
    output, repo = args.output_dir.resolve(), Path(__file__).resolve().parent.parent
    need(tree.is_dir() and wave2.is_dir() and kernelcache.is_file(), "tree, wave2, or kernelcache is invalid")
    need(not output.exists(), f"output directory already exists: {output}")
    for forbidden in (tree, wave2, repo):
        need(not output.is_relative_to(forbidden), f"output directory may not be inside {forbidden}")
    output.mkdir(parents=True, exist_ok=False)
    temporary = output / "tmp"
    temporary.mkdir()
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", UNIXNU_XNU_ARCH="arm64", UNIXNU_IOS_VERSION="16.0", TMPDIR=str(temporary))

    config = tomllib.loads((wave2 / "docs/stage3-20h392-waves.toml").read_text(encoding="utf-8"))
    roots = [name for wave in ("wave1", "wave2") for name in config["waves"][wave]["required_roots"]]
    transitive = [name for wave in ("wave1", "wave2") for name in config["waves"][wave]["expected_transitive"]]
    need(len(roots) == len(set(roots)) == 14, "Wave 1+2 need exactly 14 unique roots")
    need(len(transitive) == len(set(transitive)) == 3, "Wave 1+2 need exactly three transitives")
    components = set(roots + transitive)
    need(len(components) == 17, "expected component set must contain 17 modules")
    slide = int(config["meta"]["slide"])
    need(slide == SLIDE, "20H392 slide must be -0x1000000")
    need(config["meta"]["kernelcache_sha256"] == KC_SHA256, "profile has wrong 20H392 SHA-256")
    kernel_sha = sha256(kernelcache)
    need(kernel_sha == KC_SHA256, "kernelcache SHA-256 does not match 20H392")
    bundle = config["security"]["early_security_init_bundle"]
    need(bundle == AMFI, "early security initializer is not AMFI")
    early = int(config["security"]["early_security_init_candidate_unslid"], 0) + slide
    need(early == AMFI_SLID, "AMFI early initializer has unexpected slid address")

    build = tree / "build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837"
    emit = tree / "kits/XnuPrelink/emit_prelink.py"
    native = build / "mach.development.bcm2837.unstripped.noctf"
    record = build / "osfmk/DEVELOPMENT/startup.o.json"
    ram_block = tree / "build/ram-block/libRamBlock.a"
    glue_script = wave2 / "scripts/build-stage3-storage-glue.py"
    aes_script = wave2 / "scripts/extract-20h392-aes-bindings.py"
    for path in (emit, native, record, ram_block, glue_script, aes_script):
        need(path.is_file(), f"required input is missing: {path}")

    diagnostic = output / "diagnostic/kernel.macho"
    diagnostic_plan = prelink(emit, native, kernelcache, roots, slide, bundle, early, diagnostic, tree, env)
    verify_plan(diagnostic_plan, diagnostic, native, components, bundle, early, slide)
    glue = output / "glue"
    storage_glue(glue_script, diagnostic, diagnostic_plan, ram_block, glue, tree, wave2, env)
    bindings = glue / "libSagitStorageBindings.a"
    need(bindings.is_file(), "storage glue did not create libSagitStorageBindings.a")

    startup, native_output = output / "trust-startup.o", output / "kernel.native"
    trust_startup(record, startup, env)
    link_native(tree, record, startup, bindings, native_output, env)
    kernel = output / "kernel.macho"
    plan_path = prelink(emit, native_output, kernelcache, roots, slide, bundle, early, kernel, tree, env)
    plan = verify_plan(plan_path, kernel, native_output, components, bundle, early, slide)

    final_glue = output / "final-glue"
    storage_glue(glue_script, kernel, plan_path, ram_block, final_glue, tree, wave2, env, final=True)
    need((glue / "original-bindings.S").read_bytes() == (final_glue / "original-bindings.S").read_bytes(),
         "final original-bindings.S differs from bootstrap assembly")
    aes_json = output / "aes-bindings.json"
    run([sys.executable, "-B", str(aes_script), "--kernel", str(kernel), "--plan", str(plan_path),
         "--json-out", str(aes_json)], wave2, env)
    need(aes_json.is_file(), "AES extraction did not write static JSON")
    result = {
        "status": "static-prelink-complete", "runtime_qualified": False,
        "authorization_qualified": False, "bootable": False, "kernelcache_sha256": kernel_sha,
        "diagnostic_candidate_sha256": load_json(diagnostic_plan)["candidate_sha256"],
        "native_sha256": sha256(native_output), "candidate_sha256": sha256(kernel),
        "plan_sha256": sha256(plan_path), "component_count": len(plan["components"]),
        "components": sorted(plan["components"]),
        "early_security_initializers": {bundle: f"{early:#x}"},
        "storage_glue_byte_identical": True,
        "storage_glue_original_bindings_sha256": sha256(final_glue / "original-bindings.S"),
        "aes_static_report": str(aes_json), "aes_runtime_audit_performed": False,
    }
    (output / "build-result.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"STATIC PRELINK COMPLETE: {kernel} (runtime qualification not performed)")
    return 0

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, BuildError, KeyError, subprocess.CalledProcessError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        raise SystemExit(1)
