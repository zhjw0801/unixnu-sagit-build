"""Verify synthetic and replayed Sagit input at the event and queue boundaries."""

import hashlib
import struct

from host_hid import HostHID
from run import check


CHECKPOINT = "_sagit_vm_event_checkpoint"
STATE = struct.Struct("<8Q")
SNAPSHOT = struct.Struct("<2Q")
QUEUE = struct.Struct("<QQIII")
DIGITIZER = struct.Struct("<IIIIiiiIIIIII")
DIGITIZER_SIZE = 104
TOUCH, RANGE, POSITION = 2, 1, 4
# The contacts are specified in panel units, before either conversion.
FULL = {slot: (slot * 111, slot * 200) for slot in range(10)}
CONTACTS = (
    {},
    {2: (100, 320), 8: (900, 1600)},
    {2: (200, 320), 8: (900, 1919)},
    {8: (900, 1919)},
    {},
    {},
    FULL,
    {**FULL, 9: (1079, 1800)},
    {},
    {},
)


def fixed(point):
    return tuple((value * 32767 // limit) * 65536 // 32767 for value, limit in zip(point, (1079, 1919)))


def digitizer(data, index):
    offset = QUEUE.size + index * DIGITIZER_SIZE
    size, kind, options, _, x, y, z, slot, transducer, identity, mask, _, _ = DIGITIZER.unpack_from(data, offset)
    check((size, kind, transducer, identity, z) == (DIGITIZER_SIZE, 11, 2, 2, 0),
          f"unexpected event header at child {index}: {size}, {kind}, {transducer}, {identity}, {z}")
    check(bool(options & 2) == (index == 0) and options & (1 << 19), f"bad collection/display flags {options:#x}")
    check(bool(options & (1 << 16)) == bool(options & (1 << 17)), "touch and range disagree")
    return {"slot": slot, "down": bool(options & (1 << 17)), "xy": (x, y), "mask": mask}


class EventCheck:
    def __init__(self, trace=None, queue_capacity=None):
        # Earlier event builds expose only the eight-word callback record.
        self.queue = HostHID(queue_capacity) if queue_capacity is not None else None
        self.contacts = CONTACTS
        self.source = "synthetic"
        if trace:
            self.contacts = [{i: p[:2] for i, p in active.items()} for _, active in trace]
            self.source = "replayed F12 log"
        self.ids = None
        self.previous = {}
        self.positions = {}
        self.centroid = (0, 0)
        self.timestamp = 0
        self.callbacks = 0
        self.frames = []
        self.finished = False

    def observe(self, read, registers):
        state = STATE.unpack(read(registers[0], STATE.size))
        ids = state[:4]
        frame, callbacks, status, finished = state[4:]
        ptr, length = registers[1:3]
        check(not status, f"event probe failed at stage {status} after {frame} frames / {callbacks} events")
        check(not self.finished and all(ids) and len(set(ids)) == 4, "invalid HID service chain")
        if self.ids is None:
            self.ids = ids
        check(self.ids == ids, "changed HID service chain")
        if self.queue:
            snapshot_ptr, snapshot_size = SNAPSHOT.unpack(read(registers[0] + STATE.size, SNAPSHOT.size))
        if finished:
            if self.queue:
                check(not snapshot_ptr and not snapshot_size and self.queue.packets == self.callbacks,
                      "incomplete HID queue teardown")
            check(frame == len(self.frames) == len(self.contacts) and callbacks == self.callbacks and
                  not self.previous and not ptr and not length, "incomplete event teardown")
            self.finished = True
            return
        check(frame == len(self.frames) + 1 and frame <= len(self.contacts), "out-of-order HID frame")
        contacts = {i: fixed(xy) for i, xy in self.contacts[frame - 1].items()}
        slots = sorted(self.previous.keys() | contacts.keys())
        result = {"frame": frame, "active": len(contacts)}
        data = b""
        if slots:
            check(ptr and length == QUEUE.size + (1 + len(slots)) * DIGITIZER_SIZE,
                  f"unexpected queue length {length} for {len(slots)} contacts on frame {frame}")
            data = read(ptr, length)
            result.update(self.parse(data, slots, contacts))
            self.callbacks += 1
        else:
            check(not ptr and not length, "duplicate neutral event")
        if self.queue:
            check(snapshot_ptr and snapshot_size == self.queue.snapshot_bytes, "invalid queue snapshot")
            packet = self.queue.dequeue(read(snapshot_ptr, snapshot_size), data)
            if slots:
                self.queue.decode(packet, ids[2], self.timestamp, result["children"])
        check(callbacks == self.callbacks, "wrong callback count")
        self.frames.append(result)
        self.previous = contacts
        self.positions.update(contacts)
        print(f"HID frame {frame} active {len(contacts)} children {len(slots)} callbacks {callbacks}", flush=True)

    def parse(self, data, slots, contacts):
        timestamp, sender, _, attributes, count = QUEUE.unpack_from(data)
        check(sender == self.ids[2] and timestamp > self.timestamp and not attributes and count == len(slots) + 1,
              "wrong event sender, timestamp or child count")
        self.timestamp = timestamp
        fingers, combined = [], 0
        for index, slot in enumerate(slots, 1):
            finger = digitizer(data, index)
            down = slot in contacts
            xy = contacts[slot] if down else self.previous[slot]
            mask = TOUCH | RANGE if (slot in self.previous) != down else 0
            if down and self.positions.get(slot, (0, 0)) != xy:
                mask |= POSITION
            check(finger == {"slot": slot, "down": down, "xy": xy, "mask": mask},
                  f"wrong finger {slot} at frame {len(self.frames) + 1}: {finger}")
            combined |= mask
            fingers.append(finger)
        if contacts:
            self.centroid = tuple(sum(axis) // len(contacts) for axis in zip(*contacts.values()))
        parent = digitizer(data, 0)
        check(parent == {"slot": 0, "down": bool(contacts), "xy": self.centroid, "mask": combined},
              f"unexpected parent digitizer event {parent}")
        return {"timestamp": timestamp, "queue_sha256": hashlib.sha256(data).hexdigest(),
                "centroid": self.centroid, "mask": combined, "children": fingers}

    def report(self):
        check(self.finished, "missing final event checkpoint")
        chain = ("SagitDigitizer", "IOHIDInterface", "SagitTouchEventService", "client")
        extra = {"shared_queue": self.queue.report()} if self.queue else {}
        return {"input": self.source, "registry_ids": dict(zip(chain, self.ids)),
                "callbacks": self.callbacks, "frames": self.frames, "closed": True, **extra,
                "user_client_consumption_verified": False, "physical_input_verified": False}
