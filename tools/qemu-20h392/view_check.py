"""Validate receipts written by the QEMU EL0 file reader and both unmounts."""

import errno
import struct

from run import check

EXTRA = ("_unmount", "_getuid", "_geteuid", "_write")
PAGER_COUNTERS = ("pageins", "paged_bytes", "zero_tail_bytes", "pagein_errors")
MAPPING_SYMBOLS = ("_mmap", "_munmap", "_percpu_base", "_real_ncpus",
                   *("_sagit_view_" + name for name in PAGER_COUNTERS))
LENGTH = 117


class Mappings:
    """Track read-only windows of the current file and successful unmaps."""

    def __init__(self):
        self.current = None
        self.length = 0
        self.offset = 0
        self.windows = 0
        self.total = 0
        self.digests = {}

    def begin(self, args):
        hint, length, prot, flags, fd, offset = struct.unpack("<6Q", args)
        check(not self.current and hint == 0 and prot == 1 and flags == 2 and fd < 256,
              "expected a read-only private file mapping")
        check(offset == self.offset and 0 < length <= (16 << 20) and not length % 4096,
              "wrong file window")
        self.length = length

    def mapped(self, address):
        check(address and not address % 4096, "unaligned mapped address")
        self.current = address

    def release(self, args):
        check((self.current, self.length) == struct.unpack("<QQ", args), "unmatched munmap")
        self.offset += self.length
        self.windows += 1
        self.current = None
        self.length = 0

    def finish(self, path, size, digest):
        check(not self.current and self.offset == (size + 4095) // 4096 * 4096,
              f"incomplete mapping for {path}")
        check(path not in self.digests, "duplicate mapped file")
        self.digests[path] = digest
        self.offset = 0
        self.total += size

    def report(self, read, symbols, file_sizes):
        values = {key: int.from_bytes(read(symbols["_sagit_view_" + key], 8), "little")
                  for key in PAGER_COUNTERS}
        start, end, stride = struct.unpack("<3Q", read(symbols["_percpu_base"], 24))
        cpus = int.from_bytes(read(symbols["_real_ncpus"], 4), "little")
        check(cpus == 1 and start > end and stride, "unexpected QEMU per-CPU layout")
        check(not self.current and not self.offset and len(self.digests) == len(file_sizes) and
              self.total == sum(file_sizes), "incomplete mmap lifecycle")
        check(self.windows == sum((size + (16 << 20) - 1) // (16 << 20) for size in file_sizes),
              "unexpected mmap window count")
        check(values["pageins"] > 0 and values["paged_bytes"] >= self.total and not values["pagein_errors"],
              f"invalid pager counters: {values}")
        check(values["zero_tail_bytes"] >= sum(-size % 4096 for size in file_sizes), "missing EOF padding")
        return {"files": len(self.digests), "logical_bytes": self.total, "paired_windows": self.windows,
                "protection": "PROT_READ", "flags": "MAP_PRIVATE", "cpus": cpus,
                "secondary_cpu_range_empty": start > end, **values}


class ViewCheck:
    def __init__(self, targets, mapped=False, code_pages=None, dyld=None):
        self.mapped = Mappings() if mapped else None
        self.code_pages = code_pages
        self.dyld = dyld
        self.in_closure = False
        self.pread_count = 0
        self.pread_bytes = 0
        self.targets = targets
        self.volumes = ("OS", "SystemOS")
        self.disks = {}
        self.denied = {}
        self.files = {name: {} for name in self.volumes}
        self.reader_pid = None
        self.reader_proc = None
        self.uid = None
        self.complete = False
        self.unmounts = 0

    def accept(self, data):
        check(data[:4] == b"SVF1" and data[-1:] == b"\n", "invalid view-client receipt")
        kind, volume, index, pid = (int(data[i:i+8], 16) for i in range(4, 36, 8))
        value = int.from_bytes(bytes.fromhex(data[36:52].decode()), "big", signed=True)
        digest = data[52:116].decode("ascii")
        if self.reader_pid is None:
            self.reader_pid = pid
        check(pid == self.reader_pid and pid > 1, "unexpected file reader process")
        if kind == 6:
            raise ValueError(f"EL0 failure on volume {volume}, file {index}, result {value}")
        if kind == 7:
            check(len(self.disks) == 2 and value == 501, "file client did not drop privileges")
            self.uid = value
            print(f"Reader PID {pid} UID {value}", flush=True)
            return
        if kind == 15 and self.dyld:
            check(self.uid == 501 and not self.in_closure and not self.pread_count, "bad closure start")
            check(self.files.keys() == self.targets.keys() and all(
                self.files[k].keys() == v.keys() for k, v in self.targets.items()), "closure before file checks")
            self.in_closure = True
            return
        if 11 <= kind <= 14 and self.dyld:
            check(self.in_closure, "unexpected dyld receipt")
            self.dyld.accept(kind, volume, index, value, digest)
            if kind == 12:
                path = sorted(self.targets["OS"])[volume]
                print(f"Dyld {path} images={index} edges={value} graph={digest[:12]}", flush=True)
            if kind == 14:
                check(index == self.pread_count, "EL0 and XNU pread counts disagree")
                self.in_closure = False
            return
        if kind == 4:
            check(value == 0 and self.uid == 501, "bad final receipt")
            for name in self.volumes:
                check(self.files[name].keys() == self.targets[name].keys(), f"missing {name} files")
            self.complete = True
            return
        check(volume < 2, "bad volume index")
        name = self.volumes[volume]
        if kind == 1:
            print(f"{name} mount disk{index} returned {value}", flush=True)
            check(index < 2 and name not in self.disks, "duplicate volume")
            if value == 0:
                check(index not in self.disks.values(), "device mounted twice")
                self.disks[name] = index
            return
        check(self.uid == 501 and name in self.disks, "read before mount and uid checks")
        if kind == 2:
            check(value == -errno.EROFS and name not in self.denied, f"{name} write open returned {value}")
            self.denied[name] = -value
            return
        check(name in self.denied and index == len(self.files[name]) < len(self.targets[name]),
              "missing read-only check or bad file order")
        path = sorted(self.targets[name])[index]
        size, expected = self.targets[name][path]
        if kind == 10 and self.code_pages:
            self.code_pages.accept(path, size, value, digest)
            return
        if kind == 9 and self.mapped:
            check(self.mapped.offset == value < size, "bad mapped window progress")
            return
        if kind == 8 and self.mapped:
            check((value, digest) == (size, expected), f"EL0 mapped digest mismatch for {path}")
            self.mapped.finish(path, value, digest)
            return
        if kind == 5:
            check(0 < value <= size, f"bad partial length for {path}")
            return
        check(kind == 3 and (value, digest) == (size, expected), f"EL0 content mismatch for {path}")
        self.files[name][path] = {"bytes": value, "sha256": digest}
        if self.mapped:
            check(self.mapped.digests.get(path) == digest, f"read and mmap disagree for {path}")
            self.files[name][path]["mmap_sha256"] = digest
        print(f"UID {self.uid} {name} {index + 1}/{len(self.targets[name])} {path} {digest[:12]}", flush=True)

    def observe(self, symbols, read, resume, step, breakpoint_at, guards):
        # The client writes a fixed-size ASCII record per file. Inspect the
        # kernel destination after a successful copy from the user process.
        copyin = symbols["__bcopyin"]
        unmount = symbols["_unmount"]
        real_uid = symbols["_getuid"]
        effective_uid = symbols["_geteuid"]
        write = symbols["_write"]
        getpid = symbols["_getpid"]
        if self.dyld:
            pread = symbols["_pread"]
            breakpoint_at(pread, "Z")
        if self.mapped:
            mmap = symbols["_mmap"]
            munmap = symbols["_munmap"]
            breakpoint_at(mmap, "Z")
            breakpoint_at(munmap, "Z")
        for pc in (write, unmount, real_uid, effective_uid, getpid):
            breakpoint_at(pc, "Z")
        pending = None
        write_return = None
        ids = {}
        pids = {}
        for _ in range(12000 if self.dyld else 8000):
            registers = resume()
            pc, lr = registers[32], registers[30]
            if pc == symbols["_panic"]:
                reason = read(registers[0], 120).split(b"\0", 1)[0].decode("ascii", "replace")
                if reason.startswith("%s at pc "):
                    label, fault, caller, state = struct.unpack("<4Q", read(registers[31], 32))
                    reason = read(label, 96).split(b"\0", 1)[0].decode("ascii", "replace")
                    saved = read(state, 296)
                    far, esr = struct.unpack_from("<QI", saved, 280)
                    trace = [hex(fault), hex(caller)]
                    frame = struct.unpack_from("<Q", saved, 240)[0]
                    for _ in range(10):
                        if frame < 0xffffff0000000000 or frame % 16:
                            break
                        frame, link = struct.unpack("<QQ", read(frame, 16))
                        trace.append(hex(link))
                    reason += f" FAR={far:#x} ESR={esr:#x} stack={trace}"
                if self.mapped:
                    counters = [int.from_bytes(read(symbols["_sagit_view_" + key], 8), "little")
                                for key in PAGER_COUNTERS]
                    reason += f" pager={counters} windows={self.mapped.windows}"
                raise ValueError(f"view panic at {lr - 4:#x}: {reason}")
            check(pc not in guards, f"unexpected view stop {pc:#x}")
            if pc == write_return:
                check(not pending and registers[0] == 0 and len(record) == LENGTH and
                      int.from_bytes(read(retval, 8), "little") == LENGTH, "incomplete client write")
                breakpoint_at(pc, "z")
                breakpoint_at(copyin, "z")
                write_return = None
                self.accept(bytes(record))
                continue
            if pending and pc == pending[0]:
                _, call, address = pending
                pending = None
                breakpoint_at(pc, "z")
                status = registers[0] & 0xffffffff
                check(status == 0, f"view kernel call {call:#x} failed with {status}")
                if call == copyin:
                    record.extend(read(address, chunk))
                elif call == unmount:
                    self.unmounts += 1
                    if self.unmounts == 2:
                        break
                elif call == getpid:
                    pids[process] = struct.unpack("<I", read(address, 4))[0]
                elif self.dyld and call == pread:
                    actual = int.from_bytes(read(address, 8), "little")
                    check(actual == requested, "short pread while parsing dyld graph")
                    self.pread_count += 1
                    self.pread_bytes += actual
                elif self.mapped and call == mmap:
                    self.mapped.mapped(int.from_bytes(read(address, 8), "little"))
                elif self.mapped and call == munmap:
                    self.mapped.release(address)
                else:
                    ids[call] = struct.unpack("<I", read(address, 4))[0]
                continue
            if pc == write:
                source, size = struct.unpack("<QQ", read(registers[1] + 8, 16))
                if size == LENGTH:
                    check(not write_return and not pending, "overlapping client writes")
                    if self.reader_proc is None:
                        self.reader_proc = registers[0]
                    check(registers[0] == self.reader_proc, "receipt from another process")
                    record = bytearray()
                    write_return, retval = lr, registers[2]
                    breakpoint_at(write_return, "Z")
                    breakpoint_at(copyin, "Z")
            elif pc == copyin:
                # ttwrite splits the diagnostic record across copyin calls.
                if registers[0] == source + len(record):
                    check(not pending, "overlapping receipt")
                    chunk = registers[2]
                    check(0 < chunk <= LENGTH - len(record), "receipt overflow")
                    pending = (lr, pc, registers[1])
            elif self.dyld and pc == pread:
                if self.in_closure:
                    check(not pending and registers[0] == self.reader_proc, "wrong pread process")
                    fd, _, requested, offset = struct.unpack("<4Q", read(registers[1], 32))
                    check(fd < 256 and 0 < requested <= 65536 and offset + requested <= (1 << 30),
                          "out-of-bounds dyld pread")
                    pending = (lr, pc, registers[2])
            elif self.mapped and pc in (mmap, munmap):
                if self.uid and registers[0] == self.reader_proc:
                    check(not pending, "overlapping mapping calls")
                    if pc == mmap:
                        self.mapped.begin(read(registers[1], 48))
                        pending = (lr, pc, registers[2])
                    else:
                        pending = (lr, pc, read(registers[1], 16))
            elif pc == getpid:
                check(not pending, "nested PID check")
                process = registers[0]
                pending = (lr, pc, registers[2])
            elif pc == unmount:
                check(self.complete and not pending, "unmount before all data arrived")
                check(registers[0] == int.from_bytes(read(symbols["_initproc"], 8), "little"),
                      "data volume unmount by unexpected process")
                pending = (lr, pc, None)
            elif pc in (real_uid, effective_uid):
                if len(self.disks) == 2 and not self.uid:
                    check(not pending and registers[0] != int.from_bytes(read(symbols["_initproc"], 8), "little"),
                          "UID check belongs to init")
                    check(registers[0] == self.reader_proc, "UID checks from different processes")
                    pending = (lr, pc, registers[2])
            else:
                raise ValueError(f"unexpected file-view stop {pc:#x}")
            if pending and pending[1] == pc:
                breakpoint_at(pending[0], "Z")
            step(pc)
        check(self.complete and self.unmounts == 2, "incomplete data-volume run")
        check(pids.get(self.reader_proc) == self.reader_pid, "reader process ID mismatch")
        check(ids == {real_uid: 501, effective_uid: 501}, "kernel did not return UID and EUID 501")
        file_sizes = [item["bytes"] for files in self.files.values() for item in files.values()]
        extra = {"mappings": self.mapped.report(read, symbols, file_sizes)} if self.mapped else {}
        if self.code_pages:
            extra["code_pages"] = self.code_pages.report()
        if self.dyld:
            check(not self.in_closure, "incomplete guest dyld scan")
            extra["dyld_closure"] = {**self.dyld.report(), "pread_bytes": self.pread_bytes}
        return {"reader_pid": self.reader_pid, "uid": self.uid, "euid": ids[effective_uid], **extra,
                "filesystem": "sagitapfs", "logical_bytes": sum(file_sizes), "file_count": len(file_sizes),
                "boundary_preads": sum(size >= 65544 for size in file_sizes),
                "disks": self.disks, "write_open_errno": self.denied, "unmounts": self.unmounts, "files": self.files}
