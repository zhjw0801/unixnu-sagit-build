"""Owner-signed boot manifest for the offline 20H392 QEMU pre-stage.

This is a development trust domain, not an Apple IM4M or a personalization
statement. The signed body binds the staged kernel region, boot arguments,
device tree, RAMDisk and TrustCache. The pre-stage embeds the matching RSA-3072 public
modulus and publishes SHA-384 of the complete signed envelope only after all
checks pass.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import struct


VERSION = 2
BODY_BYTES = 360
SIGNATURE_BYTES = 384
MANIFEST_BYTES = BODY_BYTES + SIGNATURE_BYTES
MODULUS_BYTES = 384
BOOT_ARGS_BYTES = 0x480
MAGIC = b"SBMAN002"
BODY = struct.Struct("<8sIIIIQQQQQQQQ48s48s48s48s48s32s")
assert BODY.size == BODY_BYTES
OWNER_MODULUS_FILE = Path(__file__).with_name("owner_root_modulus.hex")
OWNER_ROOT_PIN_FILE = Path(__file__).with_name("owner_root.json")
DEFAULT_OWNER_KEY = Path.home() / ".config/mi6-owner-root/owner.pem"


def _cryptography():
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding, rsa
    except ImportError as error:
        raise RuntimeError("cryptography is required for the pre-stage signer") from error
    return hashes, serialization, padding, rsa


def generate_key():
    _, _, _, rsa = _cryptography()
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    public_key = private_key.public_key()
    modulus = public_key.public_numbers().n.to_bytes(MODULUS_BYTES, "big")
    if len(modulus) != MODULUS_BYTES or not modulus[0] & 0x80 or not modulus[-1] & 1:
        raise RuntimeError("unexpected RSA-3072 modulus encoding")
    return private_key, modulus


def pinned_owner_modulus() -> bytes:
    modulus = bytes.fromhex(OWNER_MODULUS_FILE.read_text().strip())
    if len(modulus) != MODULUS_BYTES or not modulus[0] & 0x80 or not modulus[-1] & 1:
        raise RuntimeError("pinned owner modulus is not a valid RSA-3072 modulus")
    return modulus


def load_owner_root_pin() -> dict:
    return json.loads(OWNER_ROOT_PIN_FILE.read_text())


def load_owner_key(path=None):
    """Load the persistent owner key and require it to match the pinned anchor."""
    _, serialization, _, _ = _cryptography()
    key_path = Path(path or os.environ.get("MI6_OWNER_ROOT_KEY") or DEFAULT_OWNER_KEY).expanduser()
    if not key_path.is_file():
        raise RuntimeError(
            f"owner root key is missing at {key_path}; set MI6_OWNER_ROOT_KEY "
            "to the off-image private key"
        )
    private_key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    modulus = private_key.public_key().public_numbers().n.to_bytes(MODULUS_BYTES, "big")
    pinned = pinned_owner_modulus()
    if modulus != pinned:
        raise RuntimeError("owner root key does not match tools/qemu-20h392/owner_root_modulus.hex")
    return private_key, pinned


def public_key_pem(private_key) -> bytes:
    _, serialization, _, _ = _cryptography()
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def write_modulus_assembly(path: Path, modulus: bytes) -> None:
    if len(modulus) != MODULUS_BYTES:
        raise ValueError("wrong modulus length")
    lines = [
        ".section .rodata",
        ".global prestage_modulus",
        ".type prestage_modulus, %object",
        "prestage_modulus:",
    ]
    for start in range(0, len(modulus), 16):
        lines.append(".byte " + ", ".join(f"0x{x:02x}" for x in modulus[start:start + 16]))
    lines += [".size prestage_modulus, 384", ""]
    path.write_text("\n".join(lines))


def build_manifest(
    *,
    kernel_sha384: bytes,
    tree_sha384: bytes,
    trust_sha384: bytes,
    boot_args_sha384: bytes,
    ramdisk_sha384: bytes,
    kernel_size: int,
    tree_length: int,
    trust_size: int,
    kernel_entry: int,
    boot_args_pa: int,
    ramdisk_pa: int,
    ramdisk_size: int,
    private_key,
) -> bytes:
    digests = (kernel_sha384, tree_sha384, trust_sha384, boot_args_sha384, ramdisk_sha384)
    if any(len(item) != 48 for item in digests):
        raise ValueError("manifest digests must be SHA-384")
    body = BODY.pack(
        MAGIC, VERSION, BODY_BYTES, 1, 1,
        kernel_size, tree_length, trust_size, BOOT_ARGS_BYTES, kernel_entry,
        boot_args_pa, ramdisk_pa, ramdisk_size,
        *digests, bytes(32),
    )
    hashes, _, padding, _ = _cryptography()
    signature = private_key.sign(body, padding.PKCS1v15(), hashes.SHA384())
    if len(signature) != SIGNATURE_BYTES:
        raise ValueError("wrong RSA signature length")
    return body + signature


def manifest_summary(manifest: bytes, modulus: bytes) -> dict:
    if len(manifest) != MANIFEST_BYTES or len(modulus) != MODULUS_BYTES:
        raise ValueError("wrong manifest or modulus length")
    fields = BODY.unpack_from(manifest)
    return {
        "trust_model": "owner development RSA-3072 key embedded in QEMU pre-stage",
        "apple_personalization_claimed": False,
        "signature_algorithm": "RSA-3072 PKCS#1 v1.5 SHA-384",
        "manifest_magic": MAGIC.decode("ascii"),
        "manifest_version": VERSION,
        "public_key_modulus_sha256": hashlib.sha256(modulus).hexdigest(),
        "manifest_sha256": hashlib.sha256(manifest).hexdigest(),
        "manifest_sha384": hashlib.sha384(manifest).hexdigest(),
        "manifest_size": len(manifest),
        "kernel_size": fields[5],
        "tree_length": fields[6],
        "trust_size": fields[7],
        "boot_args_size": fields[8],
        "kernel_entry": hex(fields[9]),
        "boot_args_pa": hex(fields[10]),
        "ramdisk_pa": hex(fields[11]),
        "ramdisk_size": fields[12],
        "kernel_sha384": fields[13].hex(),
        "tree_sha384": fields[14].hex(),
        "trust_sha384": fields[15].hex(),
        "boot_args_sha384": fields[16].hex(),
        "ramdisk_sha384": fields[17].hex(),
    }


def add_manifest_placeholder(tree) -> None:
    chosen, = tree.find_children("chosen")
    if chosen.get_prop("boot-manifest-hash") is not None:
        raise ValueError("device tree already has boot-manifest-hash")
    chosen.set_prop("boot-manifest-hash", bytes(48))


def tree_with_manifest_hash(tree, manifest_sha384: bytes):
    if len(manifest_sha384) != 48:
        raise ValueError("wrong manifest hash length")
    result = copy.deepcopy(tree)
    chosen, = result.find_children("chosen")
    prop = chosen.get_prop("boot-manifest-hash")
    if prop is None or prop.data != bytes(48):
        raise ValueError("device tree lacks the reserved manifest slot")
    chosen.set_prop("boot-manifest-hash", manifest_sha384)
    return result
