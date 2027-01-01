#!/usr/bin/env python3
"""Materialize and verify an isolated CI-equivalent staging directory.

The staging directory contains a copy of the current build worktree plus the
three sibling trees used by build-v140.sh:

  <build-repo-basename>/   copy of the build worktree
  unixnu-src/              source tree
  unixnu-sagit/            device tree
  unixnu-sagit-donor/      donor tree

Inputs are read-only. VCS metadata, agent state, reports, artifacts, top-level
build outputs, and caches are excluded from copies. Symlinks and file modes are
preserved. A deterministic staging-manifest.json records provenance and hashes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import shutil
import subprocess

TOOL_NAME = "prepare-ci-staging.py"
TOOL_VERSION = "1.0.0"
MANIFEST_NAME = "staging-manifest.json"
MANIFEST_VERSION = 1

DEFAULT_BUILD_REPO = pathlib.Path(__file__).resolve().parents[1]

SIBLING_TREES = (
    ("source", "unixnu-src", "unixnu-src", "--source"),
    ("device", "ilertnost-unixnu-sagit", "unixnu-sagit", "--device"),
    ("donor", "xiahaor-unixnu-sagit", "unixnu-sagit-donor", "--donor"),
)
REQUIRED_STAGED_NAMES = frozenset(name for _, _, name, _ in SIBLING_TREES)

EXCLUDED_ANYWHERE = frozenset({
    ".git",
    ".dot",
    ".DS_Store",
    "artifacts",
    "reports",
})
EXCLUDED_DIRECTORY_CACHES = frozenset({
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".cache",
    ".tox",
    ".venv",
    "node_modules",
})
EXCLUDED_ROOT_BUILD_OUTPUTS = frozenset({
    "build",
    "out",
    "dist",
    ".build",
    "DerivedData",
})
EXCLUDED_FILE_SUFFIXES = (".pyc", ".pyo")


class StagingError(Exception):
    """Actionable staging or verification failure."""


def _run_git(tree: pathlib.Path, args: list[str]) -> str | None:
    try:
        proc = subprocess.run(
            ["git", "--no-optional-locks", "-C", str(tree), *args],
            capture_output=True,
            text=True,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout


def collect_git_metadata(tree: pathlib.Path) -> tuple[str | None, bool | None]:
    if not (tree / ".git").exists():
        return None, None
    head_output = _run_git(tree, ["rev-parse", "HEAD"])
    status_output = _run_git(tree, ["status", "--porcelain"])
    head = None if head_output is None else (head_output.strip() or None)
    dirty = None if status_output is None else bool(status_output.strip())
    return head, dirty


def _should_exclude(entry: pathlib.Path, tree_root: pathlib.Path) -> bool:
    name = entry.name
    if name in EXCLUDED_ANYWHERE:
        return True
    is_link = entry.is_symlink()
    if not is_link and name in EXCLUDED_DIRECTORY_CACHES:
        return True
    if entry.parent == tree_root and name in EXCLUDED_ROOT_BUILD_OUTPUTS:
        return True
    if not is_link and name.endswith(EXCLUDED_FILE_SUFFIXES):
        return True
    return False


def hash_regular_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def copy_regular_file(src: pathlib.Path, dst: pathlib.Path) -> tuple[str, int, int]:
    mode = src.stat().st_mode & 0o7777
    digest = hashlib.sha256()
    size = 0
    with src.open("rb") as src_handle, dst.open("wb") as dst_handle:
        while True:
            chunk = src_handle.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            digest.update(chunk)
            dst_handle.write(chunk)
    shutil.copystat(src, dst)
    return digest.hexdigest(), size, mode


def copy_tree(src_root: pathlib.Path, dst_root: pathlib.Path, staged_name: str) -> list[dict]:
    files: list[dict] = []

    def walk(src_dir: pathlib.Path, dst_dir: pathlib.Path, rel_prefix: str) -> None:
        entries = sorted(src_dir.iterdir(), key=lambda entry: entry.name)
        for entry in entries:
            if _should_exclude(entry, src_root):
                continue
            rel_path = entry.name if not rel_prefix else f"{rel_prefix}/{entry.name}"
            dst_entry = dst_dir / entry.name
            if entry.is_symlink():
                dst_entry.symlink_to(entry.readlink())
                try:
                    shutil.copystat(entry, dst_entry, follow_symlinks=False)
                except (OSError, NotImplementedError):
                    pass
            elif entry.is_dir():
                dst_entry.mkdir()
                walk(entry, dst_entry, rel_path)
                shutil.copystat(entry, dst_entry)
            elif entry.is_file():
                digest, size, mode = copy_regular_file(entry, dst_entry)
                files.append({
                    "path": f"{staged_name}/{rel_path}",
                    "sha256": digest,
                    "size": size,
                    "mode": f"{mode:04o}",
                })

    dst_root.mkdir()
    walk(src_root, dst_root, "")
    shutil.copystat(src_root, dst_root)
    return files


def _validate_input_tree(label: str, path: pathlib.Path) -> pathlib.Path:
    resolved = path.expanduser().resolve()
    if not resolved.exists():
        raise StagingError(
            f"{label} input does not exist: {resolved} "
            f"(pass --{label} or --project-root)"
        )
    if not resolved.is_dir():
        raise StagingError(f"{label} input is not a directory: {resolved}")
    return resolved


def _resolve_tree_argument(value: str | None, default: pathlib.Path, label: str) -> pathlib.Path:
    if value is None:
        return _validate_input_tree(label, default)
    return _validate_input_tree(label, pathlib.Path(value))


def _iter_regular_files(root: pathlib.Path):
    stack = [root]
    while stack:
        directory = stack.pop()
        for entry in sorted(directory.iterdir(), key=lambda item: item.name):
            if entry.is_symlink():
                continue
            if entry.is_dir():
                stack.append(entry)
            elif entry.is_file():
                yield entry


def _resolve_destination(value: str) -> tuple[pathlib.Path, pathlib.Path]:
    dest = pathlib.Path(value).expanduser()
    if not dest.is_absolute():
        dest = pathlib.Path.cwd() / dest
    return dest, dest.resolve()


def prepare_staging(args: argparse.Namespace) -> tuple[pathlib.Path, int, int]:
    build_default = DEFAULT_BUILD_REPO
    if args.build_repo is not None:
        build_repo = _validate_input_tree("build-repo", pathlib.Path(args.build_repo))
    else:
        build_repo = _validate_input_tree("build-repo", build_default)

    if args.project_root is not None:
        project_root = pathlib.Path(args.project_root).expanduser().resolve()
    else:
        project_root = build_repo.parent

    tree_specs: list[tuple[str, str, pathlib.Path]] = [("build", build_repo.name, build_repo)]
    for role, default_dirname, staged_name, flag in SIBLING_TREES:
        value = getattr(args, role)
        if value is None:
            tree_path = _validate_input_tree(role, project_root / default_dirname)
        else:
            tree_path = _validate_input_tree(role, pathlib.Path(value))
        tree_specs.append((role, staged_name, tree_path))

    seen_sources: dict[pathlib.Path, str] = {}
    for role, _, tree_path in tree_specs:
        if tree_path in seen_sources:
            raise StagingError(
                f"{seen_sources[tree_path]} and {role} inputs resolve to the same tree: {tree_path}"
            )
        seen_sources[tree_path] = role

    staged_names = [name for _, name, _ in tree_specs]
    if any(not name or name in {".", ".."} or "/" in name or "\\" in name for name in staged_names):
        raise StagingError(f"invalid staged tree name derived from inputs: {staged_names}")
    if len(set(staged_names)) != len(staged_names):
        raise StagingError(
            f"staged tree names collide: {', '.join(staged_names)}; "
            "choose distinct input paths or rename the build worktree"
        )

    dest, dest_effective = _resolve_destination(args.dest)
    if dest_effective.parent == dest_effective:
        raise StagingError(f"refusing destination at filesystem root: {dest_effective}")
    for role, _, tree_path in tree_specs:
        if dest_effective == tree_path or tree_path in dest_effective.parents:
            raise StagingError(
                f"destination {dest} is inside input tree '{role}' ({tree_path}); "
                "choose a destination outside all input trees"
            )
        if dest_effective in tree_path.parents:
            raise StagingError(
                f"destination {dest} contains input tree '{role}' ({tree_path}); "
                "choose a separate destination directory"
            )

    if dest.exists() or dest.is_symlink():
        if not args.force:
            raise StagingError(
                f"destination already exists: {dest}; pass --force to replace it"
            )
        if dest.is_symlink() or dest.is_file():
            dest.unlink()
        else:
            shutil.rmtree(dest)

    created = False
    try:
        dest.mkdir(parents=True, exist_ok=False)
        created = True
        tree_records: list[dict] = []
        manifest_files: list[dict] = []
        for role, staged_name, tree_path in tree_specs:
            head, dirty = collect_git_metadata(tree_path)
            tree_records.append({
                "role": role,
                "name": staged_name,
                "source": str(tree_path),
                "git_head": head,
                "git_dirty": dirty,
            })
            manifest_files.extend(copy_tree(tree_path, dest / staged_name, staged_name))

        manifest_files.sort(key=lambda item: item["path"])
        manifest = {
            "manifest_version": MANIFEST_VERSION,
            "tool": TOOL_NAME,
            "tool_version": TOOL_VERSION,
            "trees": tree_records,
            "files": manifest_files,
        }
        manifest_path = dest / MANIFEST_NAME
        manifest_path.write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    except StagingError:
        if created:
            shutil.rmtree(dest, ignore_errors=True)
        raise
    except OSError as exc:
        if created:
            shutil.rmtree(dest, ignore_errors=True)
        raise StagingError(f"failed to stage into {dest}: {exc}")

    return dest.resolve(), len(tree_records), len(manifest_files)


def _validate_manifest(manifest: object, dest: pathlib.Path) -> tuple[list[str], list[dict]]:
    if not isinstance(manifest, dict):
        raise StagingError(f"manifest root must be a JSON object: {dest / MANIFEST_NAME}")
    if manifest.get("manifest_version") != MANIFEST_VERSION:
        raise StagingError(
            f"unsupported manifest_version: {manifest.get('manifest_version')!r} "
            f"(expected {MANIFEST_VERSION})"
        )
    tool_version = manifest.get("tool_version")
    if not isinstance(tool_version, str) or not tool_version:
        raise StagingError("manifest is missing a valid tool_version")

    trees = manifest.get("trees")
    files = manifest.get("files")
    if not isinstance(trees, list) or not isinstance(files, list):
        raise StagingError("manifest must contain 'trees' and 'files' lists")

    tree_names: list[str] = []
    for record in trees:
        if not isinstance(record, dict):
            raise StagingError("manifest tree entries must be objects")
        name = record.get("name")
        if (
            not isinstance(name, str)
            or not name
            or name in {".", ".."}
            or "/" in name
            or "\\" in name
            or pathlib.Path(name).name != name
        ):
            raise StagingError(f"invalid staged tree name in manifest: {name!r}")
        if name in tree_names:
            raise StagingError(f"duplicate staged tree name in manifest: {name}")
        source = record.get("source")
        if not isinstance(source, str) or not pathlib.Path(source).is_absolute():
            raise StagingError(f"tree '{name}' source must be an absolute path")
        head = record.get("git_head")
        dirty = record.get("git_dirty")
        if head is not None and not isinstance(head, str):
            raise StagingError(f"tree '{name}' git_head must be a string or null")
        if dirty is not None and not isinstance(dirty, bool):
            raise StagingError(f"tree '{name}' git_dirty must be a boolean or null")
        tree_dir = dest / name
        if tree_dir.is_symlink() or not tree_dir.is_dir():
            raise StagingError(f"staged tree directory is missing or invalid: {tree_dir}")
        tree_names.append(name)

    missing_trees = sorted(REQUIRED_STAGED_NAMES - set(tree_names))
    if missing_trees:
        raise StagingError(f"manifest is missing required staged trees: {', '.join(missing_trees)}")
    if len(tree_names) != 4:
        raise StagingError(
            f"manifest must describe 4 staged trees (build + 3 siblings), found {len(tree_names)}"
        )

    seen_paths: set[str] = set()
    previous_path: str | None = None
    for entry in files:
        if not isinstance(entry, dict):
            raise StagingError("manifest file entries must be objects")
        rel_path = entry.get("path")
        digest = entry.get("sha256")
        if not isinstance(rel_path, str) or not rel_path:
            raise StagingError(f"invalid manifest file path: {rel_path!r}")
        pure_path = pathlib.PurePosixPath(rel_path)
        if (
            pure_path.as_posix() != rel_path
            or pure_path.is_absolute()
            or ".." in pure_path.parts
            or len(pure_path.parts) < 2
        ):
            raise StagingError(f"unsafe or non-canonical manifest file path: {rel_path!r}")
        if pure_path.parts[0] not in tree_names:
            raise StagingError(f"manifest file path is outside staged trees: {rel_path}")
        if rel_path in seen_paths:
            raise StagingError(f"duplicate file path in manifest: {rel_path}")
        if previous_path is not None and rel_path < previous_path:
            raise StagingError(
                f"manifest file entries are not sorted deterministically at: {rel_path}"
            )
        previous_path = rel_path
        seen_paths.add(rel_path)
        if (
            not isinstance(digest, str)
            or len(digest) != 64
            or any(char not in "0123456789abcdef" for char in digest)
        ):
            raise StagingError(f"invalid sha256 digest for {rel_path}: {digest!r}")

        staged_file = dest.joinpath(*pure_path.parts)
        if staged_file.is_symlink() or not staged_file.is_file():
            raise StagingError(f"missing staged regular file: {rel_path}")
        actual_digest = hash_regular_file(staged_file)
        if actual_digest != digest:
            raise StagingError(
                f"SHA-256 mismatch for {rel_path}: expected {digest}, got {actual_digest}"
            )

    actual_paths: set[str] = set()
    for tree_name in tree_names:
        for staged_file in _iter_regular_files(dest / tree_name):
            actual_paths.add(staged_file.relative_to(dest).as_posix())
    unexpected = sorted(actual_paths - seen_paths)
    if unexpected:
        preview = ", ".join(unexpected[:5])
        if len(unexpected) > 5:
            preview += ", ..."
        raise StagingError(f"staging contains unexpected unlisted regular files: {preview}")

    return tree_names, files


def verify_staging(args: argparse.Namespace) -> tuple[pathlib.Path, int, int]:
    dest = pathlib.Path(args.dest).expanduser().resolve()
    if not dest.exists():
        raise StagingError(f"staging directory does not exist: {dest}")
    if not dest.is_dir():
        raise StagingError(f"staging destination is not a directory: {dest}")
    manifest_path = dest / MANIFEST_NAME
    if not manifest_path.is_file():
        raise StagingError(f"missing manifest: {manifest_path}")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise StagingError(f"invalid manifest {manifest_path}: {exc}")
    tree_names, files = _validate_manifest(manifest, dest)
    return dest, len(tree_names), len(files)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Materialize or verify an isolated CI-equivalent staging directory.",
    )
    parser.add_argument("--dest", required=True, help="staging directory to create or verify")
    parser.add_argument(
        "--project-root",
        help="project root containing sibling trees (default: parent of build repo)",
    )
    parser.add_argument(
        "--build-repo",
        help="build worktree to copy (default: worktree containing this tool)",
    )
    parser.add_argument(
        "--source",
        help="source tree (default: <project-root>/unixnu-src)",
    )
    parser.add_argument(
        "--device",
        help="device tree (default: <project-root>/ilertnost-unixnu-sagit)",
    )
    parser.add_argument(
        "--donor",
        help="donor tree (default: <project-root>/xiahaor-unixnu-sagit)",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="replace an existing destination",
    )
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="verify an existing staging-manifest.json and hashes without copying",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.verify_only:
            dest, tree_count, file_count = verify_staging(args)
            print(f"verified {tree_count} trees, {file_count} files in {dest}")
            return 0
        dest, tree_count, file_count = prepare_staging(args)
        print(f"staged {tree_count} trees, {file_count} files in {dest}")
        return 0
    except StagingError as exc:
        raise SystemExit(f"error: {exc}")


if __name__ == "__main__":
    raise SystemExit(main())
