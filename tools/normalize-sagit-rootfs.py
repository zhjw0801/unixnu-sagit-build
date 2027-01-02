#!/usr/bin/env python3
"""Deterministically normalize metadata in an 8 MiB HFS+ RAM-root copy."""

import argparse
import hashlib
import os
import stat
import struct
import sys
import tempfile


IMAGE_SIZE = 8 * 1024 * 1024
PRIMARY_HEADER = 1024
BACKUP_HEADER = IMAGE_SIZE - 1024
HFS_EPOCH_OFFSET = 2_082_844_800
JOURNALED_BIT = 1 << 13
FINDER_HASH_OFFSET = 104
FINDER_HASH_SIZE = 8


def unpack(fmt, data, offset, what):
    try:
        return struct.unpack_from(fmt, data, offset)
    except struct.error as exc:
        raise ValueError(f"{what} is outside the image") from exc


def read_u16(data, offset, what):
    return unpack(">H", data, offset, what)[0]


def read_u32(data, offset, what):
    return unpack(">I", data, offset, what)[0]


def validate_header(image, offset, label):
    if offset + 512 > len(image):
        raise ValueError(f"{label} is truncated")
    signature, version = unpack(">2sH", image, offset, label)
    if signature != b"H+" or version != 4:
        raise ValueError(f"{label} is not an H+ version 4 volume header")
    attributes = read_u32(image, offset + 4, label + " attributes")
    journal_block = read_u32(image, offset + 12, label + " journal info")
    if attributes & JOURNALED_BIT or journal_block:
        raise ValueError(f"{label} belongs to a journaled volume")

    block_size, total_blocks = unpack(
        ">II", image, offset + 40, label + " allocation geometry"
    )
    free_blocks = read_u32(image, offset + 48, label + " free block count")
    if block_size < 512 or block_size % 512:
        raise ValueError(f"{label} has an invalid allocation block size")
    if not total_blocks or block_size * total_blocks != len(image):
        raise ValueError(f"{label} geometry does not cover the 8 MiB image")
    if free_blocks > total_blocks:
        raise ValueError(f"{label} free block count exceeds total blocks")

    fork = offset + 272
    logical_size, _clump_size, fork_blocks = unpack(
        ">QII", image, fork, label + " catalog fork"
    )
    extents = [
        unpack(">II", image, fork + 16 + extent * 8, f"{label} catalog extent")
        for extent in range(8)
    ]
    start_block, extent_blocks = extents[0]
    if not fork_blocks or extent_blocks != fork_blocks:
        raise ValueError(f"{label} catalog fork is not one contiguous extent")
    if any(extent != (0, 0) for extent in extents[1:]):
        raise ValueError(f"{label} catalog fork has additional extents")
    if start_block + fork_blocks > total_blocks:
        raise ValueError(f"{label} catalog extent is outside the volume")
    if not logical_size or logical_size > fork_blocks * block_size:
        raise ValueError(f"{label} catalog logical size is invalid")
    header_blocks = {
        PRIMARY_HEADER // block_size,
        BACKUP_HEADER // block_size,
    }
    if any(start_block <= block < start_block + fork_blocks for block in header_blocks):
        raise ValueError(f"{label} catalog extent overlaps a volume header")

    return {
        "offset": offset,
        "block_size": block_size,
        "total_blocks": total_blocks,
        "catalog_logical": logical_size,
        "catalog_start": start_block,
        "catalog_blocks": fork_blocks,
    }


def node(image, base, node_size, node_index, total_nodes, label):
    if not 0 <= node_index < total_nodes:
        raise ValueError(f"{label} node index {node_index} is outside the B-tree")
    offset = base + node_index * node_size
    if offset + node_size > base + node_size * total_nodes:
        raise ValueError(f"{label} node {node_index} is truncated")
    f_link, b_link, kind, height, records = unpack(
        ">IIbBH", image, offset, f"{label} node {node_index}"
    )
    table_size = 2 * (records + 1)
    table_start = node_size - table_size
    if table_start < 14:
        raise ValueError(f"{label} node {node_index} offset table overlaps its header")
    table = unpack(
        f">{records + 1}H",
        image,
        offset + table_start,
        f"{label} node {node_index} offset table",
    )
    offsets = tuple(reversed(table))
    if offsets[0] != 14:
        raise ValueError(f"{label} node {node_index} first record does not follow its header")
    if any(left >= right for left, right in zip(offsets, offsets[1:])):
        raise ValueError(f"{label} node {node_index} record offsets are not increasing")
    if offsets[-1] > table_start or any(value % 2 for value in offsets):
        raise ValueError(f"{label} node {node_index} record offsets cross the offset table")
    return f_link, b_link, kind, height, offsets


def catalog_records(image, volume, max_key_length):
    block_size = volume["block_size"]
    base = volume["catalog_start"] * block_size
    logical_size = volume["catalog_logical"]
    logical_end = base + logical_size

    # The B-tree header record always starts after node 0's 14-byte descriptor.
    node_size = read_u16(image, base + 14 + 18, "catalog B-tree node size")
    if node_size < 512 or node_size > 32768 or node_size & (node_size - 1):
        raise ValueError("catalog B-tree node size is not a supported power of two")
    if logical_size % node_size:
        raise ValueError("catalog logical size is not a whole number of B-tree nodes")
    total_nodes = logical_size // node_size

    f_link, b_link, kind, height, offsets = node(
        image, base, node_size, 0, total_nodes, "catalog"
    )
    if f_link or b_link or kind != 1 or height != 0 or len(offsets) < 3:
        raise ValueError("catalog node 0 is not a valid B-tree header node")
    header = base + offsets[0]
    if offsets[1] - offsets[0] < 106:
        raise ValueError("catalog B-tree header record is truncated")
    (
        tree_depth,
        root_node,
        leaf_records,
        first_leaf,
        last_leaf,
        header_node_size,
        header_max_key,
        header_total_nodes,
        free_nodes,
    ) = unpack(">HIIIIHHII", image, header, "catalog B-tree header record")
    if header_node_size != node_size or header_total_nodes != total_nodes:
        raise ValueError("catalog B-tree geometry is inconsistent")
    if (
        not tree_depth
        or not leaf_records
        or not 0 < root_node < total_nodes
        or not 0 < first_leaf < total_nodes
        or not 0 < last_leaf < total_nodes
        or free_nodes > total_nodes
        or header_max_key != max_key_length
    ):
        raise ValueError("catalog B-tree header fields are inconsistent")
    attributes = read_u32(image, header + 38, "catalog B-tree attributes")
    if not attributes & 2:
        raise ValueError("catalog B-tree does not use big-endian keys")

    records = []
    seen_nodes = set()
    previous_node = 0
    current_node = first_leaf
    visited_records = 0
    while current_node:
        if current_node in seen_nodes:
            raise ValueError("catalog B-tree leaf chain contains a cycle")
        seen_nodes.add(current_node)
        f_link, b_link, kind, height, offsets = node(
            image, base, node_size, current_node, total_nodes, "catalog"
        )
        if b_link != previous_node or kind != -1 or height != 1 or not offsets[1:]:
            raise ValueError(f"catalog leaf node {current_node} is invalid")
        node_base = base + current_node * node_size
        for start, end in zip(offsets, offsets[1:]):
            key_offset = node_base + start
            record_end = node_base + end
            key_length = read_u16(image, key_offset, "catalog key length")
            if key_length < 6 or key_length > max_key_length or key_length % 2:
                raise ValueError(f"catalog leaf node {current_node} has an invalid key length")
            name_length = read_u16(image, key_offset + 6, "catalog key name length")
            if name_length > 255 or key_length != 6 + 2 * name_length:
                raise ValueError(f"catalog leaf node {current_node} has an invalid key name")
            record = key_offset + 2 + key_length
            if record + 2 > record_end:
                raise ValueError(f"catalog leaf node {current_node} has a truncated record")
            record_type = read_u16(image, record, "catalog record type")
            if record_type in (1, 2):
                record_length = 88 if record_type == 1 else 248
            elif record_type in (3, 4):
                thread_name_length = read_u16(
                    image, record + 8, "catalog thread name length"
                )
                if thread_name_length > 255:
                    raise ValueError("catalog thread name is too long")
                record_length = 10 + 2 * thread_name_length
            else:
                raise ValueError(f"catalog record type {record_type} is unsupported")
            if record + record_length != record_end:
                raise ValueError(f"catalog leaf node {current_node} record boundary is invalid")
            if record_type in (1, 2):
                records.append((record, record_type))
            visited_records += 1
        previous_node = current_node
        current_node = f_link

    if previous_node != last_leaf or visited_records != leaf_records:
        raise ValueError("catalog B-tree leaf chain disagrees with its header")
    if logical_end != base + node_size * total_nodes:
        raise AssertionError("catalog geometry check failed")
    return records


def normalize(image, epoch):
    primary = validate_header(image, PRIMARY_HEADER, "primary volume header")
    backup = validate_header(image, BACKUP_HEADER, "backup volume header")
    for field in ("block_size", "total_blocks", "catalog_logical", "catalog_start", "catalog_blocks"):
        if primary[field] != backup[field]:
            raise ValueError(f"volume headers disagree on {field.replace('_', ' ')}")

    catalog_base = primary["catalog_start"] * primary["block_size"]
    max_key_length = read_u16(
        image, catalog_base + 14 + 20, "catalog B-tree maximum key length"
    )
    records = catalog_records(image, primary, max_key_length)

    target = epoch + HFS_EPOCH_OFFSET
    if epoch < 0 or target > 0xFFFFFFFF:
        raise ValueError("epoch cannot be represented as a nonzero HFS+ timestamp")
    before = bytes(image)
    allowed = set()

    for header in (primary["offset"], backup["offset"]):
        for field in (16, 20, 24, 28):
            allowed.update(range(header + field, header + field + 4))
        for field in (16, 20, 28):
            struct.pack_into(">I", image, header + field, target)
        if read_u32(image, header + 24, "volume backup date"):
            struct.pack_into(">I", image, header + 24, target)

    for record, record_type in records:
        for field in range(12, 32, 4):
            allowed.update(range(record + field, record + field + 4))
        for field in (12, 16, 20, 24):
            struct.pack_into(">I", image, record + field, target)
        if read_u32(image, record + 28, "catalog backup date"):
            struct.pack_into(">I", image, record + 28, target)
        # hfs_format.h: both extended Finder records use a Unix date_added
        # when kHFSHasDateAddedMask is present (unlike the HFS dates above).
        if read_u16(image, record + 2, "catalog flags") & 0x0080:
            allowed.update(range(record + 68, record + 72))
            struct.pack_into(">I", image, record + 68, epoch)

    hash_offsets = (PRIMARY_HEADER + FINDER_HASH_OFFSET, BACKUP_HEADER + FINDER_HASH_OFFSET)
    for offset in hash_offsets:
        allowed.update(range(offset, offset + FINDER_HASH_SIZE))
        image[offset : offset + FINDER_HASH_SIZE] = b"\0" * FINDER_HASH_SIZE
    finder_hash = hashlib.sha256(image).digest()[:FINDER_HASH_SIZE]
    for offset in hash_offsets:
        image[offset : offset + FINDER_HASH_SIZE] = finder_hash

    changed = {index for index, (old, new) in enumerate(zip(before, image)) if old != new}
    if not changed <= allowed:
        raise AssertionError("normalization would change bytes outside metadata fields")
    return bytes(image)


def read_image(path):
    try:
        path_stat = os.lstat(path)
    except OSError as exc:
        raise ValueError(f"cannot stat {path}: {exc.strerror}") from exc
    if stat.S_ISLNK(path_stat.st_mode):
        raise ValueError(f"{path} is a symlink, not a regular file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise ValueError(f"cannot open {path}: {exc.strerror}") from exc
    try:
        opened_stat = os.fstat(descriptor)
        if not stat.S_ISREG(opened_stat.st_mode):
            raise ValueError(f"{path} is not a regular file")
        if opened_stat.st_size != IMAGE_SIZE:
            raise ValueError(f"{path} is {opened_stat.st_size} bytes; expected {IMAGE_SIZE}")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            data = bytearray(stream.read())
        if len(data) != IMAGE_SIZE:
            raise ValueError(f"{path} changed size while being read")
        return data, opened_stat
    finally:
        os.close(descriptor)


def publish(path, image, original_stat):
    directory = os.path.dirname(os.path.abspath(path))
    prefix = "." + os.path.basename(path) + "."
    descriptor, temporary = tempfile.mkstemp(prefix=prefix, dir=directory)
    try:
        os.fchmod(descriptor, stat.S_IMODE(original_stat.st_mode))
        with os.fdopen(descriptor, "wb", closefd=False) as stream:
            stream.write(image)
            stream.flush()
            os.fsync(stream.fileno())
        os.close(descriptor)
        descriptor = -1
        current = os.lstat(path)
        if (current.st_dev, current.st_ino) != (original_stat.st_dev, original_stat.st_ino):
            raise ValueError(f"{path} changed while being normalized")
        os.replace(temporary, path)
        temporary = ""
        directory_fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        if temporary:
            os.unlink(temporary)


def main():
    parser = argparse.ArgumentParser(
        description="Normalize nondeterministic metadata in an 8 MiB unjournaled HFS+ RAM-root"
    )
    parser.add_argument("image", help="writable HFS+ image copy (normalized atomically in place)")
    parser.add_argument("epoch", type=int, help="Unix epoch used for normalized timestamps")
    args = parser.parse_args()
    try:
        image, original_stat = read_image(args.image)
        image = normalize(image, args.epoch)
        publish(args.image, image, original_stat)
    except (OSError, ValueError) as exc:
        print(f"{parser.prog}: {args.image}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
