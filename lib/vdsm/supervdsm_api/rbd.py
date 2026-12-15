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
import threading
import uuid
from xml.sax.saxutils import escape

from vdsm.supervdsm_api import expose


KEYRING_DIR = "/var/lib/vdsm/rbd"
CONNECTIONS_PATH = os.path.join(KEYRING_DIR, "connections.json")
REGISTRY_FIELDS = {"id", "pool", "monitors", "cephUser", "sdUUID",
                   "secretUUID", "keyring"}
log = logging.getLogger("supervdsm.rbd")
RBD_SYSFS_DIR = "/sys/bus/rbd/devices"
SHUTDOWN_DIR = os.path.join(KEYRING_DIR, "shutdown")
_rbd_mapping_lock = threading.RLock()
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



def _shutdown_path(sd_uuid):
    # Domain UUID is part of the filename. Never accept arbitrary paths.
    value = str(uuid.UUID(str(sd_uuid)))
    if str(sd_uuid) != value:
        raise ValueError("Invalid canonical RBD storage domain UUID")
    return os.path.join(SHUTDOWN_DIR, value + ".json")


def _shutdown_directory(create=False):
    """Check root-only directory ownership, modes and symlink safety."""
    parent = os.path.dirname(SHUTDOWN_DIR)
    if create:
        os.makedirs(SHUTDOWN_DIR, mode=0o700, exist_ok=True)
    for directory in (parent, SHUTDOWN_DIR):
        try:
            st = os.lstat(directory)
        except FileNotFoundError:
            if not create:
                return False
            raise
        if (not stat.S_ISDIR(st.st_mode) or
                st.st_uid != os.geteuid() or
                stat.S_IMODE(st.st_mode) & 0o077):
            raise PermissionError("Unsafe RBD shutdown-state directory")
    return True


def _read_shutdown_state(sd_uuid):
    path = _shutdown_path(sd_uuid)
    if not _shutdown_directory():
        return None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    try:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or
                st.st_uid != os.geteuid() or
                stat.S_IMODE(st.st_mode) & 0o077):
            raise PermissionError("Unsafe RBD shutdown-state file")
        with os.fdopen(fd, "r") as stream:
            fd = -1
            content = stream.read(4097)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(content) > 4096:
        raise RuntimeError("Oversized RBD shutdown marker")
    try:
        state = json.loads(content)
    except ValueError as e:
        raise RuntimeError("Invalid RBD shutdown marker") from e
    expected = {"version": 1, "sdUUID": sd_uuid, "phase": "stopping"}
    if state != expected:
        raise RuntimeError("Unexpected RBD shutdown marker contents")
    return state


def _fsync_shutdown_directory():
    fd = os.open(SHUTDOWN_DIR, os.O_RDONLY | os.O_DIRECTORY |
                 os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _assert_domain_ready(sd_uuid):
    if _read_shutdown_state(sd_uuid) is not None:
        raise RuntimeError(
            "RBD domain %s has unfinished shutdown; host recovery required"
            % sd_uuid)


@expose
def rbd_shutdown_status(sd_uuid):
    """Read-only persistent quarantine state; never clears an unsafe stop."""
    with _rbd_mapping_lock:
        return _read_shutdown_state(sd_uuid)


@expose
def rbd_assert_domain_ready(sd_uuid):
    """Fail closed before rediscovering, mapping or activating an RBD SD."""
    with _rbd_mapping_lock:
        _assert_domain_ready(sd_uuid)


@expose
def rbd_begin_domain_shutdown(sd_uuid):
    """Durably mark shutdown before stopping the domain monitor."""
    path = _shutdown_path(sd_uuid)
    with _rbd_mapping_lock:
        _shutdown_directory(create=True)
        _assert_domain_ready(sd_uuid)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT |
                     os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            data = json.dumps({
                "version": 1, "sdUUID": sd_uuid, "phase": "stopping",
            }, sort_keys=True).encode("utf-8")
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        _fsync_shutdown_directory()


@expose
def rbd_finish_domain_shutdown(sd_uuid):
    """Clear the marker only after SANLock and local LVM are both released."""
    path = _shutdown_path(sd_uuid)
    with _rbd_mapping_lock:
        if _read_shutdown_state(sd_uuid) is None:
            raise RuntimeError("RBD shutdown marker is missing")
        _assert_local_sanlock_released(sd_uuid)
        _assert_vg_inactive(_vg_name(sd_uuid))
        os.unlink(path)
        _fsync_shutdown_directory()


def _lock_image_domain(image):
    prefix, suffix = "ovirt-sd-", "-lock"
    if not image.startswith(prefix) or not image.endswith(suffix):
        return None
    candidate = image[len(prefix):-len(suffix)]
    try:
        return str(uuid.UUID(candidate))
    except (ValueError, TypeError):
        return None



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


def _mapped_lock_devices(pool, image, expected_fsid, cmd):
    """Return krbd devices for one cluster/pool/image, never udev links.

    'rbd device list' is local to the host and may report devices mapped
    from different Ceph clusters with identical pool and image names.
    Use sysfs to distinguish them and to validate the actual block device.
    """
    mappings = _rbd_json(cmd + ["device", "list", "--format", "json"])
    if not isinstance(mappings, list):
        raise RuntimeError("Invalid krbd mapping listing")
    devices = []
    for mapping in mappings:
        if not isinstance(mapping, dict):
            raise RuntimeError("Invalid krbd mapping entry")
        if mapping.get("pool") != pool or mapping.get("name") != image:
            continue
        if mapping.get("namespace") not in (None, ""):
            continue
        if mapping.get("snap") not in (None, "", "-"):
            continue

        device = mapping.get("device")
        if not isinstance(device, str) or not re.fullmatch(
                r"/dev/rbd[0-9]+", device):
            raise RuntimeError("Unexpected krbd device path")
        device_id = mapping.get("id")
        actual_pool = _sysfs_value(device_id, "pool")
        actual_image = _sysfs_value(device_id, "name")
        if actual_pool != pool or actual_image != image:
            raise RuntimeError("Krbd mapping and sysfs identity differ")
        actual_fsid = str(uuid.UUID(_sysfs_value(
            device_id, "cluster_fsid")))
        info = os.stat(device)
        if not stat.S_ISBLK(info.st_mode):
            raise RuntimeError("Krbd mapping is not a block device")
        major = int(_sysfs_value(device_id, "major"))
        minor = int(_sysfs_value(device_id, "minor"))
        if (os.major(info.st_rdev), os.minor(info.st_rdev)) != (
                major, minor):
            raise RuntimeError("Krbd device number does not match sysfs")
        if actual_fsid == expected_fsid:
            devices.append(device)
    return devices


def _find_mapped_lock(pool, image, expected_fsid, cmd):
    devices = _mapped_lock_devices(pool, image, expected_fsid, cmd)
    if len(devices) > 1:
        raise RuntimeError(
            "Multiple krbd mappings for the same cluster/pool/image")
    return devices[0] if devices else None


def _verify_mapped_lock(pool, image, path, expected_fsid, cmd):
    """Ensure the requested block device is the verified Ceph mapping."""
    verified = _find_mapped_lock(pool, image, expected_fsid, cmd)
    if verified is None:
        raise RuntimeError("No matching krbd mapping for Ceph cluster")
    if not isinstance(path, str) or not path.startswith("/dev/"):
        raise RuntimeError("Invalid krbd device path")
    requested = os.stat(path)
    actual = os.stat(verified)
    if (not stat.S_ISBLK(requested.st_mode) or
            not stat.S_ISBLK(actual.st_mode) or
            requested.st_rdev != actual.st_rdev):
        raise RuntimeError("Krbd device path does not match mapping")
    return verified


@expose
def rbd_map_lock_image(pool, image, ceph_user=None, keyring=None,
                       monitors=None):
    """Map the lock image to a verified /dev/rbdN without relying on udev."""
    spec = "%s/%s" % (pool, image)
    cmd = _rbd_cmd(ceph_user, keyring, monitors)
    with _rbd_mapping_lock:
        sd_uuid = _lock_image_domain(image)
        if sd_uuid:
            _assert_domain_ready(sd_uuid)
        _verify_lock_features(cmd, spec)
        fsid = _ceph_fsid(ceph_user, keyring, monitors)
        existing = _find_mapped_lock(pool, image, fsid, cmd)
        if existing is not None:
            return existing

        # Ceph prints the actual kernel device (e.g. /dev/rbd3). The
        # /dev/rbd/pool/image symlink may not exist yet, or at all.
        output = subprocess.check_output(cmd + ["device", "map", spec])
        mapped = output.decode("utf-8").strip()
        if not re.fullmatch(r"/dev/rbd[0-9]+", mapped):
            raise RuntimeError("Invalid device returned by rbd device map")
        # A concurrent mapper or a broken udev rule must never cause us
        # to pick a different device from the one we just mapped.
        return _verify_mapped_lock(pool, image, mapped, fsid, cmd)


def _assert_local_sanlock_released(sd_uuid):
    """Refuse storage teardown if sanlock still owns a local lockspace.

    SANLock lockspaces remain listed during add/remove transitions. Unlike
    hasHostId(), errors must not be interpreted as a released host ID.
    This checks the whole local sanlock daemon, not only the VDSM process.
    """
    if not isinstance(sd_uuid, str) or not sd_uuid:
        raise ValueError("Storage domain UUID is required")
    try:
        import sanlock
        lockspaces = sanlock.get_lockspaces()
    except Exception as e:
        raise RuntimeError(
            "Cannot verify local SANLock state for %s" % sd_uuid) from e
    if not isinstance(lockspaces, list):
        raise RuntimeError("SANLock returned an invalid lockspace list")
    for item in lockspaces:
        if not isinstance(item, dict):
            raise RuntimeError("SANLock returned an invalid lockspace record")
        name = item.get("lockspace")
        if isinstance(name, bytes):
            name = name.decode("utf-8")
        elif not isinstance(name, str):
            raise RuntimeError("SANLock returned an invalid lockspace name")
        if name == sd_uuid:
            raise RuntimeError(
                "Local SANLock lockspace %s is still active "
                "or transitioning" % sd_uuid)


def _assert_vg_inactive(vg_name):
    """Require every metadata LV to be inactive before krbd unmap."""
    result = subprocess.check_output([
        "lvs", "--reportformat", "json", "-o", "lv_active", vg_name])
    report = json.loads(result.decode("utf-8"))
    entries = report.get("report", [])
    if not isinstance(entries, list) or len(entries) != 1:
        raise RuntimeError("Cannot verify LVM activation state")
    volumes = entries[0].get("lv", [])
    if not isinstance(volumes, list) or not volumes:
        raise RuntimeError("Cannot verify LVM volumes for %s" % vg_name)
    if any(v.get("lv_active") != "inactive" for v in volumes):
        raise RuntimeError(
            "LVM volumes in %s are active or have unknown state" % vg_name)


@expose
def rbd_unmap_lock_image(path, pool, image, ceph_user=None, keyring=None,
                         monitors=None, sd_uuid=None):
    """Unmap only after the caller has stopped all domain operations.

    This explicit operation is not called by ordinary domain teardown.
    Guard SANLock and LVM even if a caller attempts manual cleanup.
    """
    if not isinstance(sd_uuid, str) or not sd_uuid:
        raise ValueError("Storage domain UUID is required for unmap")
    if image != _lock_image_name(sd_uuid):
        raise ValueError("Not a storage domain lock image")
    if not isinstance(path, str) or not re.fullmatch(
            r"/dev/rbd[0-9]+", path):
        raise ValueError("Invalid RBD device path for unmap")
    with _rbd_mapping_lock:
        _assert_local_sanlock_released(sd_uuid)
        if not os.path.exists(path):
            return
        _assert_vg_inactive(_vg_name(sd_uuid))
        cmd = _rbd_cmd(ceph_user, keyring, monitors)
        fsid = _ceph_fsid(ceph_user, keyring, monitors)
        verified = _verify_mapped_lock(pool, image, path, fsid, cmd)
        # Never use --force. This is intentionally not an automatic release:
        # coordinate monitor shutdown and prevent host-ID reacquisition first.
        _run(cmd + ["device", "unmap", verified])


@expose
def rbd_activate_vg(vg_name):
    if not vg_name.startswith("rbdlock-"):
        raise ValueError("Not an RBD storage domain VG")
    sd_uuid = vg_name[len("rbdlock-"):]
    with _rbd_mapping_lock:
        _assert_domain_ready(sd_uuid)
        _run(["vgchange", "-ay", vg_name])


@expose
def rbd_deactivate_vg(vg_name, sd_uuid=None):
    if not isinstance(sd_uuid, str) or not sd_uuid:
        raise ValueError("Storage domain UUID is required")
    if vg_name != _vg_name(sd_uuid):
        raise ValueError("VG name does not match RBD storage domain")
    with _rbd_mapping_lock:
        _assert_local_sanlock_released(sd_uuid)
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
    rbd_cmd = _rbd_cmd(ceph_user, keyring, monitors)
    rbd_assert_domain_ready(sd_uuid)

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



def _assert_vdsm_offline():
    """Fail closed: vdsmd must be masked, stopped, and have no main PID."""
    enabled = subprocess.run(
        ["systemctl", "is-enabled", "vdsmd.service"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if enabled.stdout.decode("utf-8").strip() not in (
            "masked", "masked-runtime"):
        raise RuntimeError("Mask vdsmd.service before offline RBD recovery")

    output = subprocess.check_output([
        "systemctl", "show", "vdsmd.service", "--property=ActiveState",
        "--property=MainPID",
    ]).decode("utf-8")
    properties = dict(
        line.split("=", 1) for line in output.splitlines() if "=" in line)
    if (properties.get("ActiveState") != "inactive" or
            properties.get("MainPID") != "0"):
        raise RuntimeError("vdsmd.service must be fully stopped")


def _assert_no_active_libvirt_domains():
    """A conservative host-wide check, including non-RBD active VMs."""
    import libvirt

    conn = libvirt.openReadOnly("qemu:///system")
    if conn is None:
        raise RuntimeError("Cannot verify active libvirt domains")
    try:
        if conn.listAllDomains(libvirt.VIR_CONNECT_LIST_DOMAINS_ACTIVE):
            raise RuntimeError(
                "All local libvirt VMs must be stopped before recovery")
    finally:
        conn.close()


def rbd_offline_recovery_status(sd_uuid):
    """Read-only diagnostic report; unavailable checks stay visible."""
    with _rbd_mapping_lock:
        marker = _read_shutdown_state(sd_uuid)
        result = {
            "sdUUID": sd_uuid, "marker": marker,
            "vdsmOffline": False, "libvirtIdle": False,
            "sanlockReleased": False, "vgInactive": False,
            "errors": [],
        }
        checks = (
            ("vdsmOffline", _assert_vdsm_offline, ()),
            ("libvirtIdle", _assert_no_active_libvirt_domains, ()),
            ("sanlockReleased", _assert_local_sanlock_released,
             (sd_uuid,)),
            ("vgInactive", _assert_vg_inactive, (_vg_name(sd_uuid),)),
        )
        for field, check, args in checks:
            try:
                check(*args)
            except Exception as e:
                # Do not expose credentials or raw subprocess argv.
                result["errors"].append("%s: %s" % (
                    field, type(e).__name__))
            else:
                result[field] = True
        result["safeForLocalClear"] = (
            marker is not None and
            all(result[field] for field in (
                "vdsmOffline", "libvirtIdle",
                "sanlockReleased", "vgInactive")))
        return result


def _assert_root_recovery():
    if os.geteuid() != 0:
        raise PermissionError("Offline RBD recovery requires root")


def rbd_recover_shutdown_offline(sd_uuid, fencing_confirmed=False):
    """Explicit, root-only recovery; not exposed as a supervdsm RPC.

    Operator must separately verify cluster-wide fencing and absence of
    non-VDSM consumers. This routine enforces local safety conditions.
    """
    _assert_root_recovery()
    if fencing_confirmed is not True:
        raise RuntimeError(
            "Explicit cluster-wide fencing confirmation required")
    with _rbd_mapping_lock:
        if _read_shutdown_state(sd_uuid) is None:
            raise RuntimeError("No pending RBD shutdown to recover")
        _assert_vdsm_offline()
        _assert_no_active_libvirt_domains()
        _assert_local_sanlock_released(sd_uuid)
        _assert_vg_inactive(_vg_name(sd_uuid))
        # Close the marker only after revalidating all local conditions.
        os.unlink(_shutdown_path(sd_uuid))
        _fsync_shutdown_directory()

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

