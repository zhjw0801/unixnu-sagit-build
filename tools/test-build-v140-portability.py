#!/usr/bin/env python3
"""Isolated checks for build-v140.sh path portability and preflight."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
BUILD_SCRIPT = ROOT / "build-v140.sh"
VALIDATOR = ROOT / "scripts" / "patch-sagit-adt-memory.py"
PREFLIGHT_END = 'echo "== shims =="'

OVERRIDE_VARS = (
    "UNIXNU_SRC",
    "UNIXNU_DEVICE",
    "UNIXNU_DONOR",
    "UNIXNU_TOOLCHAIN",
)

MISSING_ROOT_CASES = (
    ("source", "UNIXNU_SRC"),
    ("device", "UNIXNU_DEVICE"),
    ("donor", "UNIXNU_DONOR"),
    ("toolchain", "UNIXNU_TOOLCHAIN"),
)

LINUX_TOOLCHAIN_CLANG = "llvm/bin/clang"
LINUX_TOOLCHAIN_COMPONENTS = (
    LINUX_TOOLCHAIN_CLANG,
    "CommandLineTools/usr/bin/ld",
    "CommandLineTools/usr/bin/xnu-host-cc",
    "CommandLineTools/usr/libexec/migcom",
    "XcodeDefault.xctoolchain/usr/bin/iig",
    "bin/lzfse",
)

ENV_VARS_TO_CLEAR = OVERRIDE_VARS + (
    "SAGIT_OWNED_MEMORY_SIZE",
    "SAGIT_SMP_CPUS",
    "SAGIT_ARMCPU_GIC",
    "SAGIT_INCLUDE_PROBES",
    "SAGIT_UFS_PROBE",
    "SAGIT_INPUT_PROBE",
    "SAGIT_DISP_PROBE",
    "SAGIT_HID_PUBLISH",
    "SAGIT_UFS_MEDIA",
    "STAGE1B_RAMROOT",
    "V140_VARIANT",
    "RUNNER_TEMP",
    "BASH_ENV",
    "ENV",
    "CDPATH",
    "PYTHONHOME",
    "PYTHONPATH",
)


def _extract_preflight_prefix() -> str:
    """Return only the build-v140.sh prefix through preflight."""
    text = BUILD_SCRIPT.read_text(encoding="utf-8")
    lines = text.splitlines(keepends=True)
    markers = [
        index for index, line in enumerate(lines) if line.strip() == PREFLIGHT_END
    ]
    if len(markers) != 1:
        raise AssertionError(
            f"{BUILD_SCRIPT}: expected one {PREFLIGHT_END!r} marker, found {len(markers)}"
        )

    marker = markers[0]
    prefix = "".join(lines[:marker])
    required_preflight = (
        'check_preflight_dir source UNIXNU_SRC "$SRC"',
        'check_preflight_dir device UNIXNU_DEVICE "$DEV"',
        'check_preflight_dir donor UNIXNU_DONOR "$DONOR"',
        'check_preflight_dir toolchain UNIXNU_TOOLCHAIN "$PREFIX"',
    )
    for line in required_preflight:
        if line not in prefix:
            raise AssertionError(f"{BUILD_SCRIPT}: preflight line missing: {line}")
    if 'if [ "$preflight_status" -ne 0 ]; then' not in prefix:
        raise AssertionError(f"{BUILD_SCRIPT}: preflight failure gate is missing")
    if PREFLIGHT_END in prefix:
        raise AssertionError(f"{BUILD_SCRIPT}: prefix unexpectedly includes shims")
    return prefix


class BuildV140PortabilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.prefix = _extract_preflight_prefix()
        cls.bash = shutil.which("bash") or "/bin/bash"

    def _clean_env(self, overrides: dict[str, str] | None = None) -> dict[str, str]:
        env = os.environ.copy()
        for variable in ENV_VARS_TO_CLEAR:
            env.pop(variable, None)
        if overrides:
            env.update(overrides)
        return env

    def _write_prefix_fixture(self, root: Path) -> Path:
        scripts = root / "scripts"
        scripts.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(VALIDATOR, scripts / VALIDATOR.name)
        script = root / "build-v140.sh"
        script.write_text(self.prefix, encoding="utf-8")
        return script

    def _create_linux_toolchain_fixture(self, prefix: Path) -> Path:
        for relative in LINUX_TOOLCHAIN_COMPONENTS:
            component = prefix / relative
            component.parent.mkdir(parents=True, exist_ok=True)
            component.touch()
        (prefix / LINUX_TOOLCHAIN_CLANG).chmod(0o755)
        return prefix

    def _create_override_paths(
        self,
        root: Path,
        *,
        omit: str | None = None,
    ) -> dict[str, Path]:
        paths = {
            variable: root / f"fixture-{variable.lower()}"
            for variable in OVERRIDE_VARS
        }
        for variable, path in paths.items():
            if variable == omit:
                continue
            if variable == "UNIXNU_TOOLCHAIN":
                self._create_linux_toolchain_fixture(path)
            else:
                path.mkdir()
        return paths

    @staticmethod
    def _snapshot_tree(root: Path) -> dict[str, tuple[str, int, bytes]]:
        snapshot: dict[str, tuple[str, int, bytes]] = {
            ".": ("directory", root.lstat().st_mode, b""),
        }
        for path in sorted(root.rglob("*")):
            relative = path.relative_to(root).as_posix()
            mode = path.lstat().st_mode
            if path.is_symlink():
                snapshot[relative] = ("symlink", mode, os.readlink(path).encode())
            elif path.is_dir():
                snapshot[relative] = ("directory", mode, b"")
            else:
                snapshot[relative] = ("file", mode, path.read_bytes())
        return snapshot

    def _run_prefix(
        self,
        root: Path,
        script: Path,
        overrides: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [self.bash, str(script)],
            cwd=root,
            env=self._clean_env(overrides),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )

    def test_exact_defaults_are_declared(self) -> None:
        text = BUILD_SCRIPT.read_text(encoding="utf-8")
        lines = text.splitlines()
        for assignment in (
            'SRC="${UNIXNU_SRC:-$ROOT/unixnu-src}"',
            'DEV="${UNIXNU_DEVICE:-$ROOT/unixnu-sagit}"',
            'DONOR="${UNIXNU_DONOR:-$ROOT/unixnu-sagit-donor}"',
            'PREFIX="${UNIXNU_TOOLCHAIN:-/opt/unixnu-linux}"',
        ):
            with self.subTest(assignment=assignment):
                self.assertIn(assignment, lines)

    def test_default_preflight_uses_exact_default_paths(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            script = self._write_prefix_fixture(root)
            toolchain = self._create_linux_toolchain_fixture(
                root / "fixture-toolchain"
            )
            before = self._snapshot_tree(root)
            result = self._run_prefix(
                root, script, {"UNIXNU_TOOLCHAIN": str(toolchain)}
            )

            self.assertEqual(result.returncode, 1)
            self.assertNotIn(PREFLIGHT_END, result.stdout)
            self.assertEqual(
                result.stderr.splitlines(),
                [
                    f"Missing source directory (UNIXNU_SRC): {root / 'unixnu-src'}",
                    f"Missing device directory (UNIXNU_DEVICE): {root / 'unixnu-sagit'}",
                    f"Missing donor directory (UNIXNU_DONOR): {root / 'unixnu-sagit-donor'}",
                ],
            )
            self.assertEqual(self._snapshot_tree(root), before)

    def test_all_four_overrides_pass_preflight(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            script = self._write_prefix_fixture(root)
            paths = self._create_override_paths(root)
            before = self._snapshot_tree(root)

            result = self._run_prefix(
                root,
                script,
                {variable: str(path) for variable, path in paths.items()},
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, "")
            self.assertIn("Stage 2B config:", result.stdout)
            self.assertNotIn(PREFLIGHT_END, result.stdout)
            self.assertEqual(self._snapshot_tree(root), before)

    def test_each_missing_root_reports_variable_and_path(self) -> None:
        for kind, variable in MISSING_ROOT_CASES:
            with self.subTest(variable=variable):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary).resolve()
                    script = self._write_prefix_fixture(root)
                    paths = self._create_override_paths(root, omit=variable)
                    missing = root / f"missing-{variable.lower()}"
                    paths[variable] = missing
                    before = self._snapshot_tree(root)

                    result = self._run_prefix(
                        root,
                        script,
                        {name: str(path) for name, path in paths.items()},
                    )

                    expected = f"Missing {kind} directory ({variable}): {missing}"
                    self.assertEqual(result.returncode, 1)
                    self.assertEqual(result.stderr.splitlines(), [expected])
                    self.assertNotIn(PREFLIGHT_END, result.stdout)
                    self.assertEqual(self._snapshot_tree(root), before)

    def test_each_missing_linux_toolchain_component_fails_preflight(self) -> None:
        for component in LINUX_TOOLCHAIN_COMPONENTS:
            with self.subTest(component=component):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary).resolve()
                    script = self._write_prefix_fixture(root)
                    paths = self._create_override_paths(root)
                    toolchain = paths["UNIXNU_TOOLCHAIN"]
                    (toolchain / component).unlink()
                    before = self._snapshot_tree(root)

                    result = self._run_prefix(
                        root,
                        script,
                        {name: str(path) for name, path in paths.items()},
                    )

                    expected = (
                        "Missing Linux toolchain component "
                        f"(UNIXNU_TOOLCHAIN): {toolchain / component}"
                    )
                    self.assertEqual(result.returncode, 1)
                    self.assertEqual(result.stderr.splitlines(), [expected])
                    self.assertNotIn(PREFLIGHT_END, result.stdout)
                    self.assertEqual(self._snapshot_tree(root), before)

    def test_non_executable_linux_toolchain_clang_fails_preflight(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            script = self._write_prefix_fixture(root)
            paths = self._create_override_paths(root)
            clang = paths["UNIXNU_TOOLCHAIN"] / LINUX_TOOLCHAIN_CLANG
            clang.chmod(0o644)
            before = self._snapshot_tree(root)

            result = self._run_prefix(
                root,
                script,
                {name: str(path) for name, path in paths.items()},
            )

            expected = (
                "Missing executable Linux toolchain clang "
                f"(UNIXNU_TOOLCHAIN): {clang}"
            )
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stderr.splitlines(), [expected])
            self.assertNotIn(PREFLIGHT_END, result.stdout)
            self.assertEqual(self._snapshot_tree(root), before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
