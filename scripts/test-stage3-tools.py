#!/usr/bin/env python3
"""Offline read-only test suite for Stage 3 security, storage-glue, and closure tools."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib

WT = Path(__file__).resolve().parent.parent
S_ADT = WT / "scripts" / "patch-sagit-adt-security.py"
S_STO = WT / "scripts" / "extract-20h392-storage-bindings.py"
S_CLS = WT / "scripts" / "check-stage3-closure.py"
S_GLUE = WT / "scripts" / "build-stage3-storage-glue.py"
S_TRUST = WT / "tools" / "inject-trustcache.py"
PROF = WT / "docs" / "stage3-20h392-waves.toml"

DEFAULT_ART_1B = WT.parent / "artifacts" / "stage1b-fulllog" / "ci-v140" / "kernel"
DEFAULT_ART_2A = WT.parent / "artifacts" / "stage2a-dwc3" / "ci-v140" / "kernel"


def run(cmd: list[object], expect_rc: int = 0) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run([str(c) for c in cmd], capture_output=True, text=True)
    if proc.returncode != expect_rc:
        raise AssertionError(
            f"cmd={cmd}\nexpected rc={expect_rc}, got {proc.returncode}\n"
            f"stdout={proc.stdout}\nstderr={proc.stderr}"
        )
    return proc


def load_adt_mod():
    spec = importlib.util.spec_from_file_location("test_adt_mod", S_ADT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_trustcache(tmp: Path) -> None:
    def module(uuid: bytes, *hashes: int) -> bytes:
        return struct.pack("<I16sI", 2, uuid, len(hashes)) + b"".join(
            bytes([value]) * 20 + b"\x02\x00\x00\x00" for value in hashes
        )

    def with_word(data: bytes, offset: int, value: int) -> bytes:
        return data[:offset] + struct.pack("<I", value) + data[offset + 4:]

    first = module(bytes(range(16)), 0x11, 0x22)
    second = module(bytes(reversed(range(16))), 0x11)
    second_offset = 12 + len(first)
    header = struct.pack("<3I", 2, 12, second_offset)
    valid = header + first + second
    bundle = tmp / "valid.trustcache"
    bundle.write_bytes(valid)
    cmd = [sys.executable, S_TRUST]
    report = json.loads(run([*cmd, "--validate-only", bundle, "--json"]).stdout)
    assert report == {
        "module_count": 2, "entry_count": 3, "size": len(valid),
        "modules": [
            {"offset": 12, "version": 2, "uuid": "00010203-0405-0607-0809-0a0b0c0d0e0f", "entry_count": 2},
            {"offset": second_offset, "version": 2, "uuid": "0f0e0d0c-0b0a-0908-0706-050403020100", "entry_count": 1},
        ],
    }

    invalid = tmp / "invalid.trustcache"
    for name, data, diagnostic in (
        ("count 0", with_word(valid, 0, 0), "module count"),
        ("count 129", with_word(valid, 0, 129), "module count"),
        ("offset table truncated", valid[:11], "offset table"),
        ("wrong version", with_word(valid, 12, 3), "version"),
        ("zero entries", struct.pack("<2I", 1, 8) + module(bytes(16)), "empty entry"),
        ("unsorted", header + module(bytes(16), 0x22, 0x11) + second, "strictly ascending"),
        ("duplicate", header + module(bytes(16), 0x11, 0x11) + second, "strictly ascending"),
        ("bad hash type", with_word(valid, 12 + 24 + 20, 0), "cdhash type"),
        ("truncated EOF", valid[:-1], "EOF"),
        ("trailing bytes", valid + bytes(4), "EOF"),
        ("gap before first module", with_word(valid, 4, 16), "first module offset"),
        ("unaligned offset", with_word(valid, 8, second_offset + 1), "4-byte aligned"),
        ("overlapping modules", with_word(valid, 8, second_offset - 4), "offset"),
        ("offsets repeated", with_word(valid, 8, 12), "offset range"),
        ("offset beyond EOF", with_word(valid, 8, len(valid) + 4), "offset range"),
    ):
        invalid.write_bytes(data)
        result = run([*cmd, "--validate-only", invalid], expect_rc=1)
        assert diagnostic in result.stderr, (name, result.stderr)
    print("[OK] inject-trustcache.py bundle validation passed")

    fat, out = tmp / "input.img", tmp / "output.img"
    inject = [*cmd, "--fat", fat, "--trustcache", bundle]
    fat.write_bytes(bytes(512))
    result = run([*inject, "--out", out], expect_rc=1)
    assert "ADRENOLINE FAT16" in result.stderr and not out.exists()

    if not all(shutil.which(tool) for tool in ("mformat", "mmd", "mcopy")):
        print("[SKIP] inject-trustcache.py FAT16 round-trip requires mtools")
        return

    sidecar = "::/EFI/UniXNU/Payloads/kernel.macho.trustcache"
    fat.unlink()
    run(["mformat", "-C", "-T", "32768", "-v", "ADRENOLINE", "-i", fat, "::"])
    out.write_bytes(b"previous output")
    run([*inject, "--out", out], expect_rc=1)  # Missing payload directory
    assert out.read_bytes() == b"previous output"

    run(["mmd", "-i", fat, "::/EFI", "::/EFI/UniXNU", "::/EFI/UniXNU/Payloads"])
    old_sidecar = tmp / "old.trustcache"
    old_sidecar.write_bytes(b"previous sidecar")
    run(["mcopy", "-i", fat, old_sidecar, sidecar])
    with fat.open("rb") as stream:
        original = hashlib.file_digest(stream, "sha256").digest()
    run([*inject, "--out", fat], expect_rc=1)
    alias = tmp / "alias.img"
    alias.hardlink_to(fat)
    run([*inject, "--out", alias], expect_rc=1)
    assert alias.samefile(fat)
    run([*inject, "--out", out])
    extracted = tmp / "extracted.trustcache"
    run(["mcopy", "-i", out, sidecar, extracted])
    assert extracted.read_bytes() == valid
    with fat.open("rb") as stream:
        assert hashlib.file_digest(stream, "sha256").digest() == original
    assert not list(tmp.glob(".inject-trustcache-*"))
    print("[OK] inject-trustcache.py FAT16 round-trip passed")


def main() -> int:
    if not DEFAULT_ART_1B.is_dir() or not DEFAULT_ART_2A.is_dir():
        raise SystemExit(f"Missing read-only fixtures: {DEFAULT_ART_1B} / {DEFAULT_ART_2A}")

    with tempfile.TemporaryDirectory(prefix="stage3-tools-test-") as td:
        tmp = Path(td)
        test_trustcache(tmp)

        # 0. Profile TOML validation
        prof = tomllib.loads(PROF.read_text())
        assert prof["meta"]["slide"] == -0x1000000
        assert len(prof["waves"]["wave1"]["required_roots"]) == 8
        assert len(prof["waves"]["wave2"]["required_roots"]) == 6
        assert len(prof["waves"]["wave3"]["required_roots"]) == 6
        assert len(prof["duplicate_check"]["forbidden_kernel_classes"]) == 13
        assert "amfi_allow_any_signature" in prof["security"]["forbidden_boot_args"]
        print("[OK] stage3-20h392-waves.toml valid")

        # 1. ADT security tool tests (incl. /chosen/boot-args bypass scan)
        adt_copy = tmp / "orig.adt"
        shutil.copyfile(DEFAULT_ART_1B / "kernel.macho.adt", adt_copy)
        r = run([sys.executable, S_ADT, adt_copy, "--verify-roundtrip"])
        assert "byte_exact=True" in r.stdout

        r = run([sys.executable, S_ADT, adt_copy, "--check-security", "--json"], expect_rc=1)
        orig_audit = json.loads(r.stdout)["security_audit"]
        assert not orig_audit["ok"] and len(orig_audit["issues"]) == 6

        nonce = "deadbeefcafebabe0102030405060708"
        exp_bnch = hashlib.sha384(bytes.fromhex(nonce)).hexdigest()
        p1, p2 = tmp / "patched1.adt", tmp / "patched2.adt"
        run([sys.executable, S_ADT, adt_copy, "-o", p1, "--boot-nonce", nonce])
        run([sys.executable, S_ADT, adt_copy, "-o", p2, "--boot-nonce", nonce])
        assert p1.read_bytes() == p2.read_bytes()
        r = run([sys.executable, S_ADT, p1, "--verify-roundtrip"])
        assert "byte_exact=True" in r.stdout
        r = run([sys.executable, S_ADT, p1, "--check-security", "--json"])
        paudit = json.loads(r.stdout)["security_audit"]
        assert paudit["ok"] is True
        assert paudit["manifest_properties_count"] == 1
        assert paudit["bnch_sha384"] == exp_bnch
        assert paudit["boot_manifest_hash_present"] is False
        assert paudit["duplicate_siblings"] == []

        p_strict = tmp / "patched-strict.adt"
        rpt_s = tmp / "rpt-strict.json"
        run([sys.executable, S_ADT, adt_copy, "-o", p_strict, "--boot-nonce", nonce, "--strict-20h392", "--report-json", rpt_s])
        assert json.loads(rpt_s.read_text())["patch"]["dropped_strict_keys"]
        assert len(json.loads(rpt_s.read_text())["patch"]["dropped_strict_keys"]) == 18

        run([sys.executable, S_ADT, adt_copy, "-o", tmp / "rand.adt", "--random-nonce"])
        run([sys.executable, S_ADT, tmp / "rand.adt", "--check-security"])
        raw_bnch = hashlib.sha384(b"explicit-test").hexdigest()
        run([sys.executable, S_ADT, adt_copy, "-o", tmp / "hex.adt", "--bnch-hex", raw_bnch])
        assert json.loads(run([sys.executable, S_ADT, tmp / "hex.adt", "--check-security", "--json"]).stdout)["security_audit"]["bnch_sha384"] == raw_bnch

        # Negative ADT checks
        run([sys.executable, S_ADT, adt_copy, "-o", tmp / "b47.adt", "--bnch-hex", "aa" * 47], expect_rc=2)
        run([sys.executable, S_ADT, adt_copy, "-o", tmp / "b49.adt", "--bnch-hex", "aa" * 49], expect_rc=2)
        adt_mod = load_adt_mod()

        # Non-zero boot-manifest-hash refused without force
        t = adt_mod.parse_adt(adt_copy.read_bytes())
        t.find_children("chosen")[0].set_prop("boot-manifest-hash", b"\x01" + bytes(47))
        nz = tmp / "nz.adt"
        nz.write_bytes(t.to_bytes())
        run([sys.executable, S_ADT, nz, "-o", tmp / "nz-out.adt"], expect_rc=2)

        # Duplicate manifest-properties reject / merge / conflict-reject
        t = adt_mod.parse_adt(adt_copy.read_bytes())
        t.find_children("chosen")[0].children.append(
            adt_mod.AdtNode(properties=[adt_mod.AdtProperty.make("name", b"manifest-properties\0"),
                                        adt_mod.AdtProperty.make("TEST", b"1234")])
        )
        dup_path = tmp / "dup.adt"
        dup_path.write_bytes(t.to_bytes())
        run([sys.executable, S_ADT, dup_path, "-o", tmp / "dup-out.adt"], expect_rc=2)
        run([sys.executable, S_ADT, dup_path, "-o", tmp / "dup-out.adt", "--dedup-manifest-properties"])
        merged = adt_mod.parse_adt((tmp / "dup-out.adt").read_bytes()).find_children("chosen")[0].find_children("manifest-properties")
        assert len(merged) == 1 and merged[0].get_prop("TEST").data == b"1234" and merged[0].get_prop("BNCH").size == 48
        t_conf = adt_mod.parse_adt(dup_path.read_bytes())
        t_conf.find_children("chosen")[0].find_children("manifest-properties")[0].set_prop("TEST", b"9999")
        conf = tmp / "conf.adt"
        conf.write_bytes(t_conf.to_bytes())
        run([sys.executable, S_ADT, conf, "-o", tmp / "conf-out.adt", "--dedup-manifest-properties"], expect_rc=2)

        # Forbidden bypass property key rejected
        t = adt_mod.parse_adt(adt_copy.read_bytes())
        t.find_children("chosen")[0].set_prop("amfi_get_out_of_my_way", struct.pack("<I", 1))
        bp = tmp / "bp.adt"
        bp.write_bytes(t.to_bytes())
        run([sys.executable, S_ADT, bp, "-o", tmp / "bp-out.adt"], expect_rc=2)

        # Forbidden /chosen/boot-args bypass tokens rejected (even mixed case & with =1)
        for bad_args in (
            "-v amfi_get_out_of_my_way=1 debug=0x14e",
            "-v cs_enforcement_disable=1",
            "-v sirius-skip-cs=1",
            "-v skip-cs",
            "-v AMFI_ALLOW_ANY_SIGNATURE=1",
        ):
            t = adt_mod.parse_adt(p1.read_bytes())
            t.find_children("chosen")[0].set_prop("boot-args", bad_args.encode("ascii") + b"\0")
            ba = tmp / "ba-bad.adt"
            ba.write_bytes(t.to_bytes())
            run([sys.executable, S_ADT, ba, "--check-security"], expect_rc=1)
            run([sys.executable, S_ADT, ba, "-o", tmp / "ba-out.adt"], expect_rc=2)

        # Benign /chosen/boot-args accepted
        t = adt_mod.parse_adt(p1.read_bytes())
        t.find_children("chosen")[0].set_prop("boot-args", b"-v -enable_kprintf_spam debug=0x14e\0")
        ba_ok = tmp / "ba-ok.adt"
        ba_ok.write_bytes(t.to_bytes())
        run([sys.executable, S_ADT, ba_ok, "--check-security"])
        print("[OK] patch-sagit-adt-security.py passed (incl. /chosen/boot-args bypass token tests)")

        # 2. Storage bindings extractor tests
        j1, h1, a11 = tmp / "s1.json", tmp / "s1.h", tmp / "s11.S"
        j2, h2, a16 = tmp / "s2.json", tmp / "s2.h", tmp / "s16.S"
        run([sys.executable, S_STO, "--kernel", DEFAULT_ART_1B / "kernel.macho",
             "--compare-kernel", DEFAULT_ART_2A / "kernel.macho",
             "--json-out", j1, "--header-out", h1, "--asm-out", a11, "--asm-subset", "core11"])
        run([sys.executable, S_STO, "--kernel", DEFAULT_ART_1B / "kernel.macho",
             "--compare-kernel", DEFAULT_ART_2A / "kernel.macho",
             "--json-out", j2, "--header-out", h2, "--asm-out", a16, "--asm-subset", "all16"])
        assert j1.read_bytes() == j2.read_bytes() and h1.read_bytes() == h2.read_bytes()
        assert "D1Ev" not in a11.read_text() and "D0Ev" not in a11.read_text()
        assert "D1Ev" not in a16.read_text() and "D0Ev" not in a16.read_text()
        assert a11.read_text().count(".globl ") == 11 and a16.read_text().count(".globl ") == 16
        sto = json.loads(j1.read_text())
        assert sto["compare_match"] is True and len(sto["lib_source_storage_duplicates"]) == 11
        if shutil.which("clang"):
            run(["clang", "-x", "c", "-fsyntax-only", "-Wall", "-Wextra", "-Werror", h1])
        run([sys.executable, S_STO, "--kernel", DEFAULT_ART_1B / "kernel.macho", "--fail-on-source-storage"], expect_rc=1)
        run([sys.executable, S_STO, "--kernel", DEFAULT_ART_1B / "kernel.macho", "--expected-slide", "0"], expect_rc=2)
        bad_plan = tmp / "bad-plan.json"
        po = json.loads((DEFAULT_ART_1B / "kernel.json").read_text())
        po["candidate_sha256"] = "0" * 64
        bad_plan.write_text(json.dumps(po))
        run([sys.executable, S_STO, "--kernel", DEFAULT_ART_1B / "kernel.macho", "--plan", bad_plan], expect_rc=2)
        print("[OK] extract-20h392-storage-bindings.py passed")

        # 3. Closure checker tests (incl. TOML-driven ADT alignment check)
        c1 = json.loads(run([sys.executable, S_CLS, "--kernel", DEFAULT_ART_1B / "kernel.macho",
                             "--adt", DEFAULT_ART_1B / "kernel.macho.adt", "--manifest", DEFAULT_ART_1B / "manifest.json",
                             "--target-wave", "2", "--strict", "--json"], expect_rc=1).stdout)
        assert not c1["gate_ok"] and c1["waves"]["wave1"]["complete"] and c1["waves"]["wave2"]["complete"]
        assert len(c1["lib_source_storage_duplicate_classes"]) == 11
        c2 = json.loads(run([sys.executable, S_CLS, "--kernel", DEFAULT_ART_1B / "kernel.macho",
                             "--adt", p1, "--manifest", DEFAULT_ART_1B / "manifest.json",
                             "--target-wave", "2", "--json"]).stdout)
        assert c2["adt_security_audit"]["ok"] is True and len(c2["blockers"]) == 2
        c3 = json.loads(run([sys.executable, S_CLS, "--kernel", DEFAULT_ART_1B / "kernel.macho",
                             "--target-wave", "3", "--json"]).stdout)
        assert c3["waves"]["wave3"]["present_roots"] == ["com.apple.iokit.IOHIDFamily"]
        assert len(c3["waves"]["wave3"]["missing_roots"]) == 5
        c2a = json.loads(run([sys.executable, S_CLS, "--kernel", DEFAULT_ART_2A / "kernel.macho",
                              "--target-wave", "2", "--json"]).stdout)
        assert c2a["waves"]["wave1"]["complete"] and len(c2a["waves"]["wave2"]["missing_roots"]) == 6
        print("[OK] check-stage3-closure.py passed")

        # 4. Wave 2 storage-glue generator & dry-run validator tests
        g1, g2 = tmp / "glue1", tmp / "glue2"
        r_g1 = run([sys.executable, S_GLUE, "--kernel", DEFAULT_ART_1B / "kernel.macho",
                    "--adt", p1, "--out-dir", g1, "--json"])
        run([sys.executable, S_GLUE, "--kernel", DEFAULT_ART_1B / "kernel.macho",
             "--adt", p1, "--out-dir", g2])
        for fn in ("original-bindings.S", "sagit-20h392-storage-bindings.h", "storage-glue-manifest.json"):
            assert (g1 / fn).read_bytes() == (g2 / fn).read_bytes(), f"non-deterministic {fn}"
        gm = json.loads(r_g1.stdout)
        assert gm["bindings_count"] == 11
        assert gm["archive_plan"] == {
            "archive": "libSagitStorageBindings.a",
            "members": ["original-bindings.o"],
            "driver_inputs": [],
        }
        assert gm["wave2_markers"]["apple_pmgr_nub_refs"] == [
            "com.apple.driver.AppleMobileFileIntegrity", "com.apple.driver.ApplePMGR"
        ]
        assert gm["wave2_markers"]["io_aes_accelerator_refs"] == [
            "com.apple.iokit.IOCryptoAcceleratorFamily", "com.apple.security.AppleImage4"
        ]
        assert all(v["sha256_match"] for v in gm["wave2_markers"]["kext_status"].values())
        by_id = {item["id"]: item["status"] for item in gm["checklist"]}
        assert by_id["drop-lib-source-storage"] == "ACTION_REQUIRED"
        assert by_id["amfi-early-security-init"] == "UNPINNED"
        assert by_id["adt-security-alignment"] == "PASS"

        # Strict gating flags catch real blockers
        run([sys.executable, S_GLUE, "--kernel", DEFAULT_ART_1B / "kernel.macho", "--fail-on-source-storage"], expect_rc=1)
        run([sys.executable, S_GLUE, "--kernel", DEFAULT_ART_1B / "kernel.macho", "--fail-on-missing-early-init"], expect_rc=1)

        # Symbol-file audit: valid 11 imports pass; D1Ev trap, unknown import, and duplicate provider fail
        sym_ok = tmp / "driver-ok.syms"
        sym_ok.write_text("\n".join(f"U {s}" for s in sorted(sto["core_11_bindings"])) + "\n")
        run([sys.executable, S_GLUE, "--kernel", DEFAULT_ART_1B / "kernel.macho", "--check-symbol-file", sym_ok])

        sym_trap = tmp / "driver-trap.syms"
        sym_trap.write_text("U __ZN20IOBlockStorageDeviceD1Ev\n")
        run([sys.executable, S_GLUE, "--kernel", DEFAULT_ART_1B / "kernel.macho", "--check-symbol-file", sym_trap], expect_rc=2)

        sym_unk = tmp / "driver-unk.syms"
        sym_unk.write_text("U __ZN20IOBlockStorageDevice9nonexEv\n")
        run([sys.executable, S_GLUE, "--kernel", DEFAULT_ART_1B / "kernel.macho", "--check-symbol-file", sym_unk], expect_rc=2)

        prov_a, prov_b = tmp / "prov-a.syms", tmp / "prov-b.syms"
        prov_a.write_text("D __ZTV20IOBlockStorageDevice\n")
        prov_b.write_text("D __ZTV20IOBlockStorageDevice\n")
        run([sys.executable, S_GLUE, "--kernel", DEFAULT_ART_1B / "kernel.macho",
             "--check-symbol-file", prov_a, "--check-symbol-file", prov_b], expect_rc=2)

        # Real clang object duplicate-definition audit (if clang + nm present)
        if shutil.which("clang") and shutil.which("nm"):
            c_src = tmp / "dup_def.c"
            c_src.write_text('int dup_vtable __asm__("__ZTV20IOBlockStorageDevice") = 0;\n')
            o1, o2 = tmp / "o1.o", tmp / "o2.o"
            run(["clang", "-c", c_src, "-o", o1])
            run(["clang", "-c", c_src, "-o", o2])
            run([sys.executable, S_GLUE, "--kernel", DEFAULT_ART_1B / "kernel.macho",
                 "--check-object", o1, "--check-object", o2], expect_rc=2)
            # Note: single object passes cleanly
            run([sys.executable, S_GLUE, "--kernel", DEFAULT_ART_1B / "kernel.macho", "--check-object", o1])
        print("[OK] build-stage3-storage-glue.py passed (incl. determinism, markers, trap & duplicate checks)")

    print("ALL STAGE 3 TOOL TESTS PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
