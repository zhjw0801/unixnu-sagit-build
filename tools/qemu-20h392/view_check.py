"""Validate receipts written by the QEMU EL0 file reader and both unmounts."""

import errno
import struct

from run import check

EXTRA = ("_unmount", "_getuid", "_geteuid", "_write")
LENGTH = 117


class ViewCheck:
    def __init__(self, targets):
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
        if kind == 5:
            check(0 < value <= size, f"bad partial length for {path}")
            return
        check(kind == 3 and (value, digest) == (size, expected), f"EL0 content mismatch for {path}")
        self.files[name][path] = {"bytes": value, "sha256": digest}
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
        for pc in (write, unmount, real_uid, effective_uid, getpid):
            breakpoint_at(pc, "Z")
        pending = None
        write_return = None
        ids = {}
        pids = {}
        for _ in range(6000):
            registers = resume()
            pc, lr = registers[32], registers[30]
            if pc == symbols["_panic"]:
                reason = read(registers[0], 120).split(b"\0", 1)[0].decode("ascii", "replace")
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
        return {"reader_pid": self.reader_pid, "uid": self.uid, "euid": ids[effective_uid],
                "filesystem": "sagitapfs", "logical_bytes": sum(file_sizes), "file_count": len(file_sizes),
                "boundary_preads": sum(size >= 65544 for size in file_sizes),
                "disks": self.disks, "write_open_errno": self.denied, "unmounts": self.unmounts, "files": self.files}
