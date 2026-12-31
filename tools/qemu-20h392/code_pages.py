"""Cross-check the reader's page results with the host audit and original trust-cache entries."""

import hashlib
import json
from pathlib import Path
import runpy
import struct

from run import HERE, check


# Canonical embedded CodeDirectory metadata recovered from the two pinned volumes.
REFERENCE = "7322dadda3e52beeb41900fd8fd3b2a2c1dd1986a2296218dd1a9710ca2f1532"
PLIST = "/System/Library/xpc/launchd.plist"


class CodePages:
    def __init__(self, closure):
        audit = runpy.run_path(str(HERE.parent / "audit-20h392-userspace-closure.py"))
        modules = audit["trust_modules"](closure / "ValidTrustCaches-supplied.bin")
        report = json.loads((closure / "userspace-closure-report.json").read_text())
        self.expected = {}
        for name, path in audit["TARGETS"].items():
            self.add("/" + path, report["binaries"][name], 0, modules)
        self.add(PLIST, report["launchd_cache"], 0, modules)
        for item in report["dyld_shared_cache"]["files"]:
            self.add("/System/Library/Caches/com.apple.dyld/" + Path(item["path"]).name, item, 1, modules)
        check(len(self.expected) == 51, "wrong number of original CodeDirectories")
        self.observed = {}
        self.embedded = {}

    def add(self, path, item, module, modules):
        cdhash = item["cdhash"]
        check(path not in self.expected and item["trust_module"] == module and
              bytes.fromhex(cdhash) in modules[module], f"unexpected trust-cache entry for {path}")
        self.expected[path] = (cdhash, module)

    def accept(self, path, length, slots, data):
        check(path in self.expected and path not in self.observed, f"unexpected CodeDirectory for {path}")
        cdhash, page, limit, size = struct.unpack("<20sIII", bytes.fromhex(data))
        reference, module = self.expected[path]
        check(cdhash.hex() == reference, f"CDHash mismatch for {path}")
        check(page == (16384 if module else 4096) and limit and slots == (limit + page - 1) // page,
              f"page count mismatch for {path}")
        if path == PLIST:
            check(limit == length and size == 19006, "detached signature range mismatch")
        else:
            check(size and limit + size == length, f"embedded signature range mismatch for {path}")
            self.embedded[path] = [limit, size, reference, 2, page, slots * page, module]
        self.observed[path] = {"cdhash": reference, "trust_module": module, "page_size": page,
                               "checked_pages": slots, "code_limit": limit, "signature_bytes": size,
                               "detached": path == PLIST}
        print(f"CodeDirectory {path} {slots} pages {reference}", flush=True)

    def report(self):
        check(self.observed.keys() == self.expected.keys(), "incomplete CodeDirectory coverage")
        identity = json.dumps(self.embedded, sort_keys=True, separators=(",", ":")).encode()
        check(hashlib.sha256(identity).hexdigest() == REFERENCE, "wrong embedded CodeDirectory inventory")
        return {"hash": "SHA-256", "directories": len(self.observed),
                "checked_pages": sum(d["checked_pages"] for d in self.observed.values()),
                "covered_bytes": sum(d["code_limit"] for d in self.observed.values()),
                "files": self.observed, "amfi_authorization_verified": False}
