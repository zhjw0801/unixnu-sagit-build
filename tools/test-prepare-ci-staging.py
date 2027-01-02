#!/usr/bin/env python3
"""Stdlib-only tests for tools/prepare-ci-staging.py."""

from __future__ import annotations

import hashlib
import json
import pathlib
import shutil
import subprocess
import tempfile
import unittest

HELPER = pathlib.Path(__file__).resolve().parent / "prepare-ci-staging.py"
MANIFEST_NAME = "staging-manifest.json"
TOOL_VERSION = "1.0.0"


def write_file(path: pathlib.Path, text: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)


def run_git(repo: pathlib.Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "--no-optional-locks", "-C", str(repo), *args],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout.strip()


def init_git_repo(repo: pathlib.Path) -> str:
    for args in (
        ("init", "-q"),
        ("config", "user.email", "ci-fixture@example.invalid"),
        ("config", "user.name", "CI Fixture"),
        ("config", "commit.gpgsign", "false"),
        ("add", "-A"),
        ("commit", "-q", "-m", "fixture"),
    ):
        run_git(repo, *args)
    return run_git(repo, "rev-parse", "HEAD")


def snapshot_tree(root: pathlib.Path) -> dict[str, tuple]:
    result: dict[str, tuple] = {}
    stack = [root]
    while stack:
        directory = stack.pop()
        for entry in sorted(directory.iterdir(), key=lambda item: item.name):
            rel = entry.relative_to(root).as_posix()
            if rel == ".git" or rel.startswith(".git/"):
                continue
            if entry.is_symlink():
                result[rel] = ("symlink", entry.readlink().as_posix())
            elif entry.is_dir():
                result[rel] = ("dir", entry.stat().st_mode & 0o777)
                stack.append(entry)
            elif entry.is_file():
                result[rel] = (
                    "file",
                    entry.stat().st_mode & 0o777,
                    hashlib.sha256(entry.read_bytes()).hexdigest(),
                )
    return result


def run_helper(helper: pathlib.Path, *args: str | pathlib.Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["python3", str(helper), *(str(arg) for arg in args)],
        capture_output=True,
        text=True,
        timeout=120,
    )


class Fixture:
    def __init__(self, base: pathlib.Path):
        self.project = base / "project"
        self.build = self.project / "worktree-fixture"
        self.source = self.project / "unixnu-src"
        self.device = self.project / "ilertnost-unixnu-sagit"
        self.donor = self.project / "xiahaor-unixnu-sagit"
        self.uses_git = shutil.which("git") is not None
        self.build_head: str | None = None
        self.source_head: str | None = None

        write_file(self.build / "README.md", "build fixture\n", mode=0o640)
        write_file(self.build / "tools/run.sh", "#!/bin/sh\necho build\n", mode=0o755)
        self.helper_copy = self.build / "tools" / "prepare-ci-staging.py"
        self.helper_copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(HELPER, self.helper_copy)
        write_file(self.build / "nested/deep/file.txt", "deep\n")
        write_file(self.build / "tests/build/keep.txt", "nested build stays\n")
        (self.build / "link-to-readme").symlink_to("README.md")
        write_file(self.build / ".dot/hidden.txt", "agent state\n")
        write_file(self.build / "artifacts/artifact.bin", "artifact\n")
        write_file(self.build / "reports/report.md", "report\n")
        write_file(self.build / "out/build.bin", "output\n")
        write_file(self.build / "build/intermediate.o", "object\n")
        write_file(self.build / "dist/archive.zip", "dist\n")
        write_file(self.build / "__pycache__/module.pyc", "cache\n")
        write_file(self.build / ".cache/cache.bin", "cache\n")
        write_file(self.build / "node_modules/pkg/index.js", "js\n")
        write_file(self.build / ".DS_Store", "ds\n")
        write_file(self.build / "stale.pyc", "pyc\n")

        write_file(self.source / "include/header.h", "#define FIXTURE 1\n")
        write_file(self.source / "scripts/tool.sh", "#!/bin/sh\nexit 0\n", mode=0o755)
        write_file(self.source / "src/main.c", "int main(void) { return 0; }\n")
        write_file(self.source / "tests/build/keep.txt", "nested build stays\n")
        write_file(self.source / "reports/root-report.csv", "id,value\n")
        write_file(self.source / "out/sagit/kernel.bin", "kernel\n")
        write_file(self.source / "__pycache__/mod.pyc", "cache\n")
        write_file(self.source / "subdir/__pycache__/x.pyc", "cache\n")
        write_file(self.source / ".cache/tmp.bin", "cache\n")
        (self.source / "src/latest.c").symlink_to("main.c")

        write_file(self.device / "notes.txt", "device notes\n")
        write_file(self.device / "bin/flash.sh", "#!/bin/sh\necho flash\n", mode=0o755)
        (self.device / "notes-link").symlink_to("notes.txt")
        write_file(self.device / ".dot/secret.txt", "secret\n")
        write_file(self.device / "artifacts/device.bin", "artifact\n")
        write_file(self.device / "reports/device.md", "report\n")

        write_file(self.donor / "donor.txt", "donor notes\n")
        write_file(self.donor / "out/donor.bin", "out\n")

        if self.uses_git:
            self.build_head = init_git_repo(self.build)
            self.source_head = init_git_repo(self.source)
            write_file(self.source / "src/main.c", "int main(void) { return 42; }\n")


class PrepareCiStagingTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tempdir = tempfile.TemporaryDirectory(prefix="prepare-ci-staging-test-")
        self.addCleanup(self._tempdir.cleanup)
        self.base = pathlib.Path(self._tempdir.name)
        self.fx = Fixture(self.base)
        self.staging = self.base / "ci-staging"

    def explicit_args(self, dest: pathlib.Path) -> list[str | pathlib.Path]:
        return [
            "--dest", dest,
            "--project-root", self.fx.project,
            "--build-repo", self.fx.build,
            "--source", self.fx.source,
            "--device", self.fx.device,
            "--donor", self.fx.donor,
        ]

    def test_copy_exclusions_symlinks_modes_and_deterministic_manifest(self) -> None:
        inputs_before = {
            "build": snapshot_tree(self.fx.build),
            "source": snapshot_tree(self.fx.source),
            "device": snapshot_tree(self.fx.device),
            "donor": snapshot_tree(self.fx.donor),
        }

        result = run_helper(HELPER, *self.explicit_args(self.staging))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertIn("staged 4 trees", result.stdout)

        staged_names = ["worktree-fixture", "unixnu-src", "unixnu-sagit", "unixnu-sagit-donor"]
        for name in staged_names:
            self.assertTrue((self.staging / name).is_dir(), name)

        excluded = [
            "worktree-fixture/.git",
            "worktree-fixture/.dot",
            "worktree-fixture/artifacts",
            "worktree-fixture/reports",
            "worktree-fixture/out",
            "worktree-fixture/build",
            "worktree-fixture/dist",
            "worktree-fixture/__pycache__",
            "worktree-fixture/.cache",
            "worktree-fixture/node_modules",
            "worktree-fixture/.DS_Store",
            "worktree-fixture/stale.pyc",
            "unixnu-src/.git",
            "unixnu-src/reports",
            "unixnu-src/out",
            "unixnu-src/__pycache__",
            "unixnu-src/subdir/__pycache__",
            "unixnu-src/.cache",
            "unixnu-sagit/.dot",
            "unixnu-sagit/artifacts",
            "unixnu-sagit/reports",
            "unixnu-sagit-donor/out",
        ]
        for rel in excluded:
            self.assertFalse((self.staging / rel).exists(), rel)

        self.assertTrue((self.staging / "worktree-fixture/tests/build/keep.txt").is_file())
        self.assertTrue((self.staging / "unixnu-src/tests/build/keep.txt").is_file())
        self.assertTrue((self.staging / "worktree-fixture/nested/deep/file.txt").is_file())

        self.assertEqual(
            (self.staging / "worktree-fixture/link-to-readme").readlink().as_posix(),
            "README.md",
        )
        self.assertTrue((self.staging / "worktree-fixture/link-to-readme").is_symlink())
        self.assertEqual(
            (self.staging / "unixnu-src/src/latest.c").readlink().as_posix(),
            "main.c",
        )
        self.assertEqual(
            (self.staging / "unixnu-sagit/notes-link").readlink().as_posix(),
            "notes.txt",
        )
        self.assertEqual((self.staging / "worktree-fixture/README.md").stat().st_mode & 0o777, 0o640)
        self.assertEqual((self.staging / "worktree-fixture/tools/run.sh").stat().st_mode & 0o777, 0o755)
        self.assertEqual((self.staging / "unixnu-src/scripts/tool.sh").stat().st_mode & 0o777, 0o755)
        self.assertEqual((self.staging / "unixnu-sagit/bin/flash.sh").stat().st_mode & 0o777, 0o755)

        manifest_path = self.staging / MANIFEST_NAME
        self.assertTrue(manifest_path.is_file())
        manifest_text = manifest_path.read_text(encoding="utf-8")
        manifest = json.loads(manifest_text)
        self.assertEqual(
            set(manifest),
            {"manifest_version", "tool", "tool_version", "trees", "files"},
        )
        self.assertEqual(manifest["manifest_version"], 1)
        self.assertEqual(manifest["tool_version"], TOOL_VERSION)
        self.assertEqual(manifest_text, json.dumps(manifest, indent=2, sort_keys=True) + "\n")

        self.assertEqual([tree["role"] for tree in manifest["trees"]], ["build", "source", "device", "donor"])
        self.assertEqual([tree["name"] for tree in manifest["trees"]], staged_names)
        for tree in manifest["trees"]:
            self.assertEqual(
                set(tree),
                {"role", "name", "source", "git_head", "git_dirty"},
            )
            self.assertTrue(pathlib.Path(tree["source"]).is_absolute())

        trees = {tree["role"]: tree for tree in manifest["trees"]}
        self.assertEqual(trees["build"]["source"], str(self.fx.build.resolve()))
        self.assertEqual(trees["source"]["source"], str(self.fx.source.resolve()))
        self.assertEqual(trees["device"]["source"], str(self.fx.device.resolve()))
        self.assertEqual(trees["donor"]["source"], str(self.fx.donor.resolve()))

        if self.fx.uses_git:
            self.assertEqual(trees["build"]["git_head"], self.fx.build_head)
            self.assertIs(trees["build"]["git_dirty"], False)
            self.assertEqual(trees["source"]["git_head"], self.fx.source_head)
            self.assertIs(trees["source"]["git_dirty"], True)
        else:
            for role in ("build", "source"):
                self.assertIsNone(trees[role]["git_head"])
                self.assertIsNone(trees[role]["git_dirty"])
        for role in ("device", "donor"):
            self.assertIsNone(trees[role]["git_head"])
            self.assertIsNone(trees[role]["git_dirty"])

        file_entries = manifest["files"]
        self.assertTrue(file_entries)
        paths = [entry["path"] for entry in file_entries]
        self.assertEqual(paths, sorted(paths))
        self.assertEqual(len(paths), len(set(paths)))
        for entry in file_entries:
            self.assertEqual(set(entry), {"path", "sha256", "size", "mode"})
            staged_file = self.staging / entry["path"]
            self.assertTrue(staged_file.is_file() and not staged_file.is_symlink(), entry["path"])
            actual_sha = hashlib.sha256(staged_file.read_bytes()).hexdigest()
            self.assertEqual(actual_sha, entry["sha256"], entry["path"])
            self.assertEqual(staged_file.stat().st_size, entry["size"], entry["path"])
            pure = pathlib.PurePosixPath(entry["path"])
            self.assertNotIn(pure.parts[1], {"build", "out", "dist", ".build", "DerivedData"})
            for part in pure.parts[1:]:
                self.assertNotIn(part, {".git", ".dot", "__pycache__", ".cache", "artifacts", "reports", "node_modules"})

        by_path = {entry["path"]: entry for entry in file_entries}
        for expected_path in (
            "worktree-fixture/README.md",
            "worktree-fixture/tests/build/keep.txt",
            "unixnu-src/tests/build/keep.txt",
            "unixnu-src/src/main.c",
            "unixnu-sagit/notes.txt",
            "unixnu-sagit-donor/donor.txt",
        ):
            self.assertIn(expected_path, by_path)
        self.assertEqual(by_path["worktree-fixture/README.md"]["mode"], "0640")
        self.assertEqual(by_path["worktree-fixture/tools/run.sh"]["mode"], "0755")
        self.assertEqual(
            by_path["unixnu-src/src/main.c"]["sha256"],
            hashlib.sha256((self.fx.source / "src/main.c").read_bytes()).hexdigest(),
        )
        self.assertEqual(
            by_path["worktree-fixture/README.md"]["sha256"],
            hashlib.sha256(b"build fixture\n").hexdigest(),
        )

        second_staging = self.base / "ci-staging-second"
        second_result = run_helper(HELPER, *self.explicit_args(second_staging))
        self.assertEqual(second_result.returncode, 0, second_result.stderr)
        self.assertEqual(
            (second_staging / MANIFEST_NAME).read_text(encoding="utf-8"),
            manifest_text,
        )

        inputs_after = {
            "build": snapshot_tree(self.fx.build),
            "source": snapshot_tree(self.fx.source),
            "device": snapshot_tree(self.fx.device),
            "donor": snapshot_tree(self.fx.donor),
        }
        self.assertEqual(inputs_after, inputs_before)

    def test_defaults_from_worktree_parent_project_root(self) -> None:
        dest = self.base / "default-staging"
        result = run_helper(self.fx.helper_copy, "--dest", dest)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        manifest = json.loads((dest / MANIFEST_NAME).read_text(encoding="utf-8"))
        self.assertEqual(
            [tree["name"] for tree in manifest["trees"]],
            ["worktree-fixture", "unixnu-src", "unixnu-sagit", "unixnu-sagit-donor"],
        )
        self.assertEqual(
            [tree["source"] for tree in manifest["trees"]],
            [str(path.resolve()) for path in (self.fx.build, self.fx.source, self.fx.device, self.fx.donor)],
        )

    def test_refusals_force_and_input_immutability(self) -> None:
        inputs_before = {
            "build": snapshot_tree(self.fx.build),
            "source": snapshot_tree(self.fx.source),
            "device": snapshot_tree(self.fx.device),
            "donor": snapshot_tree(self.fx.donor),
        }

        missing_cases = [
            ("--build-repo", self.base / "missing-build"),
            ("--source", self.base / "missing-source"),
            ("--device", self.base / "missing-device"),
            ("--donor", self.base / "missing-donor"),
        ]
        for flag, missing_path in missing_cases:
            dest = self.base / f"refused-{flag[2:]}"
            args = self.explicit_args(dest)
            args[args.index(flag) + 1] = missing_path
            result = run_helper(HELPER, *args)
            self.assertNotEqual(result.returncode, 0, flag)
            self.assertIn("does not exist", result.stderr)
            self.assertIn(str(missing_path.resolve()), result.stderr)
            self.assertFalse(dest.exists())

        for label, tree in (
            ("build", self.fx.build),
            ("source", self.fx.source),
            ("device", self.fx.device),
            ("donor", self.fx.donor),
        ):
            dest = tree / "nested-staging"
            result = run_helper(HELPER, *self.explicit_args(dest))
            self.assertNotEqual(result.returncode, 0, label)
            self.assertIn("inside input tree", result.stderr)
            self.assertFalse(dest.exists())

        result = run_helper(HELPER, *self.explicit_args(self.fx.project))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("contains input tree", result.stderr)

        existing = self.base / "existing-destination"
        existing.mkdir()
        sentinel = existing / "sentinel.txt"
        sentinel.write_text("keep me\n", encoding="utf-8")
        result = run_helper(HELPER, *self.explicit_args(existing))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("already exists", result.stderr)
        self.assertIn("--force", result.stderr)
        self.assertTrue(sentinel.is_file())
        self.assertFalse((existing / MANIFEST_NAME).exists())

        result = run_helper(HELPER, *self.explicit_args(existing), "--force")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(sentinel.exists())
        self.assertTrue((existing / MANIFEST_NAME).is_file())

        inputs_after = {
            "build": snapshot_tree(self.fx.build),
            "source": snapshot_tree(self.fx.source),
            "device": snapshot_tree(self.fx.device),
            "donor": snapshot_tree(self.fx.donor),
        }
        self.assertEqual(inputs_after, inputs_before)

    def test_verify_only_validates_hashes_and_tamper(self) -> None:
        result = run_helper(HELPER, *self.explicit_args(self.staging))
        self.assertEqual(result.returncode, 0, result.stderr)
        staging_before = snapshot_tree(self.staging)
        manifest = json.loads((self.staging / MANIFEST_NAME).read_text(encoding="utf-8"))

        shutil.rmtree(self.fx.project)
        result = run_helper(HELPER, "--verify-only", "--dest", self.staging)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertIn("verified 4 trees", result.stdout)
        self.assertEqual(snapshot_tree(self.staging), staging_before)

        target = self.staging / manifest["files"][0]["path"]
        original_bytes = target.read_bytes()
        original_mode = target.stat().st_mode & 0o7777
        target.write_bytes(original_bytes + b"tampered\n")
        result = run_helper(HELPER, "--verify-only", "--dest", self.staging)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SHA-256 mismatch", result.stderr)
        self.assertIn(manifest["files"][0]["path"], result.stderr)
        target.write_bytes(original_bytes)
        target.chmod(original_mode)
        result = run_helper(HELPER, "--verify-only", "--dest", self.staging)
        self.assertEqual(result.returncode, 0, result.stderr)

        target = self.staging / manifest["files"][-1]["path"]
        original_bytes = target.read_bytes()
        original_mode = target.stat().st_mode & 0o7777
        target.unlink()
        result = run_helper(HELPER, "--verify-only", "--dest", self.staging)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing staged regular file", result.stderr)
        target.write_bytes(original_bytes)
        target.chmod(original_mode)
        result = run_helper(HELPER, "--verify-only", "--dest", self.staging)
        self.assertEqual(result.returncode, 0, result.stderr)

        extra = self.staging / "unixnu-src" / "unexpected.txt"
        extra.write_text("unexpected\n", encoding="utf-8")
        result = run_helper(HELPER, "--verify-only", "--dest", self.staging)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unexpected unlisted regular files", result.stderr)
        self.assertIn("unixnu-src/unexpected.txt", result.stderr)
        extra.unlink()
        result = run_helper(HELPER, "--verify-only", "--dest", self.staging)
        self.assertEqual(result.returncode, 0, result.stderr)

        manifest_path = self.staging / MANIFEST_NAME
        manifest_path.unlink()
        result = run_helper(HELPER, "--verify-only", "--dest", self.staging)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing manifest", result.stderr)


if __name__ == "__main__":
    unittest.main()
