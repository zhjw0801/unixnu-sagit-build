"""Validate guest receipts for the original 20H392 dyld Mach-O closure."""

import hashlib
import json

from file_targets import targets
from run import check


# Pin the dependency graph independently of host volume mount paths.
GRAPH_SET_SHA256 = "9d7c0b4f6ef59a6ec5f83ec4395c8e71ff3b3529e41af5975ef9976526a1381e"
LAYOUT_SHA256 = "78a02cee6b1c8238ccd51e711454ec41f90b991b44ee19bfc9b9e6137a20ec5f"
UNION_SHA256 = "b4875b8699dc3aa8927f9564f7230e948561c8f6f19c9db1c9e8c7f513acb4f2"
RUNTIME_MAPPINGS = 51
PREAD_COUNT = 1157
GRAPHS = {
    "SpringBoard": (4, 17567, "6bdb89541365a4a977954b5ef49e11d90e6a8e14a3f6e943933a04b7776bac98"),
    "launchd": (2, 355, "a140893a8850fbfad9108f1ad6b400cff244623a490bb1c2f50bbe93f8070d53"),
    "dyld": (0, 0, "b750222a61666db3c4e09430b01c766892cd50a29a14246607655d94762f1ce7"),
    "launchd_cache_loader": (7, 1233, "6cb2f6522086da3f038ba6789f69ac43a41fd85966fd40e90548f21f7495ddd2"),
    "runningboardd": (6, 2761, "55efc53179661e72f2c9d9e73acedc015782abae1d76c09d9933390539088488"),
    "backboardd": (46, 2621, "73ed11abcc3b95400c43485310a51e7c5b8142d16354ee339bb50186b737735f"),
}


class DyldCheck:
    def __init__(self, closure):
        report = json.loads((closure / "userspace-closure-report.json").read_bytes())

        files = targets(closure)
        cache = report["dyld_shared_cache"]
        dependency = report["dependency_closure"]
        check(cache["file_count"] == len(files["SystemOS"]), "dyld cache file count mismatch")
        check(cache["image_count"] > 0 and dependency["unique_cached_images_visited"] > 0,
              "empty dyld cache closure")
        check(dependency["missing_required"] == [], "unexpected required dyld dependency")

        programs = [(i, path) for i, path in enumerate(sorted(files["OS"]))
                    if not path.endswith((".plist", ".plist.sig"))]
        check(len(programs) == 6, "unexpected dyld root set")
        self.expected = [
            (11, cache["file_count"], RUNTIME_MAPPINGS, cache["image_count"], LAYOUT_SHA256, None)
        ]
        self.references = {}
        for volume, path in programs:
            name = path.rsplit("/", 1)[-1]
            binary = report["binaries"][name]
            dependencies = binary["closure"]
            check(binary["path"].endswith(path) and dependencies["missing_required"] == [],
                  f"unexpected required dependency for {path}")
            missing_weak = sorted(dependencies["missing_weak"])
            names = b"".join(value.encode("utf-8") + b"\0"
                             for value in missing_weak)
            missing_sha256 = hashlib.sha256(names).hexdigest()
            direct_edges, edges, graph_sha256 = GRAPHS[name]
            self.references[path] = (missing_weak, binary["interpreter"])
            self.expected.extend((
                (12, volume, dependencies["cache_images"], edges, graph_sha256, path),
                (13, volume, direct_edges, len(missing_weak), missing_sha256, path),
            ))
        self.expected.append((14, len(programs), PREAD_COUNT,
                              dependency["unique_cached_images_visited"], UNION_SHA256, None))

        self.position = 0
        self.cache_index = None
        self.pending = None
        self.roots = {}
        self.total = None
        self.missing_required = dependency["missing_required"]

    def accept(self, kind, volume, index, value, digest):
        check(self.position < len(self.expected), "unexpected dyld receipt")
        expected = self.expected[self.position]
        check((kind, volume, index, value, digest) == expected[:5],
              f"unexpected dyld receipt at position {self.position}")
        if kind == 11:
            self.cache_index = {"files": volume, "runtime_mappings": index,
                                "images": value, "layout_sha256": digest}
        elif kind == 12:
            self.pending = (expected[5], index, value, digest)
        elif kind == 13:
            path, cache_images, edges, graph_sha256 = self.pending
            missing_weak, interpreter = self.references[path]
            self.roots[path] = {"cache_images": cache_images, "missing_weak": list(missing_weak),
                                "direct_edges": index, "edges": edges,
                                "graph_sha256": graph_sha256, "interpreter": interpreter}
            self.pending = None
        else:
            self.total = (index, value, digest)
        self.position += 1

    def report(self):
        check(self.position == len(self.expected) and self.pending is None and
              len(self.roots) == len(self.references), "incomplete dyld receipts")
        pread_count, unique_images, union_sha256 = self.total
        graph = {"cache_index": self.cache_index, "roots": self.roots,
                 "unique_images": unique_images, "union_sha256": union_sha256}
        canonical = json.dumps(graph, sort_keys=True, separators=(",", ":")).encode()
        check(hashlib.sha256(canonical).hexdigest() == GRAPH_SET_SHA256, "dependency graph mismatch")
        return {**graph, "pread_count": pread_count, "missing_required": list(self.missing_required)}
