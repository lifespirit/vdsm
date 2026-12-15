# SPDX-FileCopyrightText: Red Hat, Inc.
# SPDX-License-Identifier: GPL-2.0-or-later

"""Root-only helpers for the experimental native RBD storage domain."""

import base64
import binascii
import json
import logging
import os
import re
import stat
import subprocess
import tempfile
import uuid
from xml.sax.saxutils import escape

from vdsm.supervdsm_api import expose


KEYRING_DIR = "/var/lib/vdsm/rbd"
CONNECTIONS_PATH = os.path.join(KEYRING_DIR, "connections.json")
REGISTRY_FIELDS = {"id", "pool", "monitors", "cephUser", "sdUUID",
                   "secretUUID", "keyring"}
log = logging.getLogger("supervdsm.rbd")
RBD_SYSFS_DIR = "/sys/bus/rbd/devices"
# Lock metadata is shared across all hosts. Exclusive-lock is not safe here.
EXCLUSIVE_LOCK_FEATURE = 1 << 2


def _validate_registry(entries):
    if not isinstance(entries, list):
        raise ValueError("Invalid RBD registry format")
    cleaned = []
    for item in entries:
        if not isinstance(item, dict) or not item.get("pool"):
            raise ValueError("Invalid RBD registry entry")
        if set(item) - REGISTRY_FIELDS:
            raise ValueError("Unexpected RBD registry fields")
        keyring = item.get("keyring")
        if keyring:
            if (os.path.dirname(keyring) != KEYRING_DIR or
                    not keyring.endswith(".keyring")):
                raise ValueError("Invalid RBD keyring path")
            info = os.stat(keyring)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or
                    stat.S_IMODE(info.st_mode) & 0o077):
                raise ValueError("Unsafe RBD keyring permissions")
        cleaned.append(dict(item))
    return cleaned


@expose
def rbd_load_connections():
    """Load non-secret connection metadata from root-owned storage."""
    try:
        with open(CONNECTIONS_PATH) as stream:
            entries = json.load(stream)
    except FileNotFoundError:
        return []
    return _validate_registry(entries)


@expose
def rbd_save_connections(entries):
    """Atomically write non-secret metadata with root-only permissions."""
    cleaned = _validate_registry(entries)
    os.makedirs(KEYRING_DIR, mode=0o700, exist_ok=True)
    fd, path = tempfile.mkstemp(prefix=".connections-", dir=KEYRING_DIR)
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(cleaned, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(path, 0o600)
        os.replace(path, CONNECTIONS_PATH)
        directory = os.open(KEYRING_DIR, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(path):
            os.unlink(path)


@expose
def rbd_write_ceph_keyring(identity, ceph_user, ceph_key):
    """Write a private host-local Ceph keyring and return its path."""
    identity = _safe_identity(identity)
    user = _normalize_ceph_user(ceph_user) or "ovirt"
    path = os.path.join(KEYRING_DIR, "%s.keyring" % identity)
    content = "[client.%s]\n    key = %s\n" % (user, str(ceph_key).strip())

    old_umask = os.umask(0o077)
    try:
        os.makedirs(KEYRING_DIR, mode=0o700, exist_ok=True)
        tmp = "%s.tmp" % path
        with open(tmp, "w") as f:
            f.write(content)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    finally:
        os.umask(old_umask)
    return path


@expose
def rbd_ensure_libvirt_secret(secret_uuid, ceph_user, keyring, label):
    """Restore a Ceph libvirt secret without exposing the key to VDSM."""
    # Root-only endpoint: read the existing keyring, never return key data.
    import libvirt

    secret_uuid = str(uuid.UUID(str(secret_uuid)))
    ceph_user = _normalize_ceph_user(ceph_user)
    if not ceph_user:
        raise ValueError("Missing CephX user")
    ceph_key = _read_keyring(ceph_user, keyring)
    xml = (
        "<secret ephemeral='no' private='yes'>"
        "<uuid>%s</uuid>"
        "<usage type='ceph'><name>client.%s rbd-%s</name></usage>"
        "</secret>"
    ) % (escape(secret_uuid), escape(ceph_user), escape(str(label)))
    conn = libvirt.open("qemu:///system")
    if conn is None:
        raise RuntimeError("Cannot connect to libvirt for RBD secret")
    try:
        # Define or refresh the requested persistent secret. This also
        # restores a secret removed from libvirt during host reprovisioning.
        secret = conn.secretDefineXML(xml)
        secret.setValue(ceph_key, 0)
    finally:
        conn.close()
    return secret_uuid


def _read_keyring(user, path):
    """Read a root-owned Ceph keyring, requiring the expected identity."""
    if (not path or os.path.dirname(path) != KEYRING_DIR or
            not path.endswith(".keyring")):
        raise ValueError("Invalid Ceph keyring path")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if (info.st_uid != 0 or not stat.S_ISREG(info.st_mode) or
                stat.S_IMODE(info.st_mode) & 0o077):
            raise PermissionError("Unsafe Ceph keyring")
        with os.fdopen(fd, "r") as stream:
            fd = -1
            content = stream.read(4096)
    finally:
        if fd >= 0:
            os.close(fd)
    match = re.fullmatch(
        r"\[client\.([^\]\n]+)\]\s+key\s*=\s*([^\s]+)\s*",
        content)
    if not match or match.group(1) != user:
        raise ValueError("Ceph keyring identity mismatch")
    try:
        return base64.b64decode(match.group(2), validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("Invalid CephX key encoding") from None


def _rbd_json(cmd):
    return json.loads(subprocess.check_output(cmd).decode("utf-8"))


def _ceph_fsid(ceph_user, keyring, monitors):
    cmd = ["ceph"]
    user = _normalize_ceph_user(ceph_user)
    if user:
        cmd.extend(["--id", user])
    if keyring:
        cmd.extend(["--keyring", str(keyring)])
    if monitors:
        cmd.extend(["--mon-host", str(monitors)])
    result = subprocess.check_output(cmd + ["fsid"]).decode("ascii").strip()
    return str(uuid.UUID(result))


def _verify_lock_features(cmd, spec):
    info = _rbd_json(cmd + ["info", spec, "--format", "json"])
    features = info.get("features")
    # Require the known layering-only layout. Reject unknown features instead
    # of accidentally allowing an exclusive writer or journaled image.
    if features != 1:
        raise RuntimeError(
            "Unsafe RBD lock image features for %s: %r" % (spec, features))


def _sysfs_value(device_id, attribute):
    # The device ID is constrained to digits to avoid pathname traversal.
    if not str(device_id).isdigit():
        raise RuntimeError("Unexpected krbd device ID")
    path = os.path.join(RBD_SYSFS_DIR, str(device_id), attribute)
    with open(path) as stream:
        return stream.read().strip()


def _verify_mapped_lock(pool, image, path, expected_fsid, cmd):
    mappings = _rbd_json(cmd + ["device", "list", "--format", "json"])
    if not isinstance(mappings, list):
        raise RuntimeError("Invalid krbd mapping listing")
    matches = [
        m for m in mappings
        if m.get("pool") == pool and m.get("name") == image
    ]
    if len(matches) != 1:
        raise RuntimeError("Expected exactly one krbd lock mapping")
    mapping = matches[0]
    mapped_path = mapping.get("device")
    if not mapped_path or not os.path.exists(mapped_path):
        raise RuntimeError("Krbd mapping is not available")
    a = os.stat(path)
    b = os.stat(mapped_path)
    if (not stat.S_ISBLK(a.st_mode) or not stat.S_ISBLK(b.st_mode) or
            a.st_rdev != b.st_rdev):
        raise RuntimeError("RBD lock mapping has unexpected block device")
    device_id = mapping.get("id")
    if _sysfs_value(device_id, "pool") != pool:
        raise RuntimeError("Krbd pool mismatch")
    if _sysfs_value(device_id, "name") != image:
        raise RuntimeError("Krbd image name mismatch")
    actual_fsid = _sysfs_value(device_id, "cluster_fsid")
    if str(uuid.UUID(actual_fsid)) != expected_fsid:
        raise RuntimeError("Krbd cluster FSID mismatch")


@expose
def rbd_map_lock_image(pool, image, ceph_user=None, keyring=None,
                       monitors=None):
    """Verify Ceph identity, then map only the correct shared lock image."""
    spec = "%s/%s" % (pool, image)
    path = _rbd_path(pool, image)
    cmd = _rbd_cmd(ceph_user, keyring, monitors)
    _verify_lock_features(cmd, spec)
    fsid = _ceph_fsid(ceph_user, keyring, monitors)

    if not os.path.exists(path):
        _run(cmd + ["device", "map", spec])
    # Never trust a pre-existing /dev/rbd/pool/image symlink: two unrelated
    # Ceph clusters may use identical pool/image names.
    _verify_mapped_lock(pool, image, path, fsid, cmd)
    return path


@expose
def rbd_unmap_lock_image(path):
    if os.path.exists(path):
        _run(["rbd", "device", "unmap", path])


@expose
def rbd_activate_vg(vg_name):
    _run(["vgchange", "-ay", vg_name])


@expose
def rbd_deactivate_vg(vg_name):
    _run(["vgchange", "-an", vg_name])


@expose
def rbd_create_domain_layout(pool, sd_uuid, lock_size_mib, lv_sizes,
                             ceph_user=None, keyring=None,
                             monitors=None):
    """Create the root-owned RBD lock-image/LVM domain layout.

    This is the privileged half of rbdSD.RBDStorageDomain.create().  It
    creates only the shared lock/metadata image and the special LVs used by
    sanlock/VDSM.  VM data disks remain native RBD images and are not part of
    this VG.
    """
    lock_image = _lock_image_name(sd_uuid)
    vg_name = _vg_name(sd_uuid)
    spec = "%s/%s" % (pool, lock_image)
    path = _rbd_path(pool, lock_image)
    rbd_cmd = _rbd_cmd(ceph_user, keyring, monitors)

    # The lock image is expected to be shared across SANLock hosts.
    # Refuse the creation if its name already exists; do not overwrite.
    _run(rbd_cmd + [
        "create", spec,
        "--size", str(int(lock_size_mib)),
        "--image-format", "2",
        "--image-feature", "layering",
    ])

    try:
        path = rbd_map_lock_image(
            pool, lock_image, ceph_user, keyring, monitors)
        _run(["pvcreate", "-ff", "-y", path])
        _run(["vgcreate", vg_name, path])

        for lv_name, size_mib in lv_sizes:
            _run([
                "lvcreate",
                "-n", str(lv_name),
                "-L", "%dM" % int(size_mib),
                vg_name,
            ])

        _run(["vgchange", "-ay", vg_name])
        return path
    except Exception:
        # A failed create may have left metadata visible to another host.
        # Do not destroy it without verified cluster-wide fencing.
        log.exception(
            "RBD domain initialization failed; retaining layout %s/%s "
            "for explicit recovery", pool, lock_image)
        raise


@expose
def rbd_remove_domain_layout(pool, sd_uuid, ceph_user=None, keyring=None,
                             monitors=None):
    # A local node cannot prove that no remote SANLock host is using this
    # VG. Automatic deletion is unsafe until full fencing is integrated.
    raise RuntimeError(
        "RBD domain deletion requires verified cluster-wide fencing")


@expose
def rbd_vg_uuid(vg_name):
    out = subprocess.check_output([
        "vgs", "--noheadings", "-o", "vg_uuid", vg_name])
    return out.decode("utf-8").strip()


 def _lock_image_name(sd_uuid):
    return "ovirt-sd-%s-lock" % sd_uuid


def _vg_name(sd_uuid):
    return "rbdlock-%s" % sd_uuid


def _rbd_path(pool, image):
    return "/dev/rbd/%s/%s" % (pool, image)


def _rbd_cmd(ceph_user=None, keyring=None, monitors=None):
    cmd = ["rbd"]
    user = _normalize_ceph_user(ceph_user)
    if user:
        cmd.extend(["--id", user])
    if keyring:
        cmd.extend(["--keyring", str(keyring)])
    if monitors:
        cmd.extend(["--mon-host", str(monitors)])
    return cmd


def _normalize_ceph_user(user):
    user = str(user or "").strip()
    if user.startswith("client."):
        user = user[len("client."):]
    return user


def _safe_identity(identity):
    value = str(identity or "default")
    return re.sub(r"[^A-Za-z0-9_.-]", "_", value)


def _try(cmd):
    try:
        _run(cmd)
    except Exception:
        pass


def _run(cmd):
    subprocess.check_call(cmd)

