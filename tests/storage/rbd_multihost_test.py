# SPDX-FileCopyrightText: oVirt Developers
# SPDX-License-Identifier: GPL-2.0-or-later

"""Safety regressions for shared krbd/LVM/SANLock mappings."""

import os
import stat
from types import SimpleNamespace

import pytest

from vdsm.supervdsm_api import rbd


FSID = "9a51fbe1-7b6f-4e8c-89e2-d57f3354749a"
OTHER_FSID = "b623ae1c-3056-4b79-9a5c-e2242c9dd074"


def mapping(device="/dev/rbd7", device_id=7):
    return {"pool": "pool", "name": "lock", "id": device_id,
            "device": device}


@pytest.fixture
def mapped(monkeypatch):
    entries = [mapping()]
    sysfs = {"pool": "pool", "name": "lock", "cluster_fsid": FSID,
             "major": "252", "minor": "7"}
    monkeypatch.setattr(rbd, "_rbd_json", lambda cmd: entries)
    monkeypatch.setattr(
        rbd, "_sysfs_value", lambda device_id, attr: sysfs[attr])
    monkeypatch.setattr(
        rbd.os, "stat", lambda path: SimpleNamespace(
            st_mode=stat.S_IFBLK | 0o600, st_rdev=os.makedev(252, 7)))
    return entries, sysfs


def test_layering_only_lock_image_accepted(monkeypatch):
    monkeypatch.setattr(rbd, "_rbd_json", lambda cmd: {"features": 1})
    rbd._verify_lock_features(["rbd"], "pool/lock")


@pytest.mark.parametrize("features", [None, 0, 3, 5, 65, "layering"])
def test_unsafe_or_unknown_lock_features_rejected(monkeypatch, features):
    monkeypatch.setattr(rbd, "_rbd_json", lambda cmd: {"features": features})
    with pytest.raises(RuntimeError, match="Unsafe"):
        rbd._verify_lock_features(["rbd"], "pool/lock")


def test_mapping_resolves_real_kernel_path(mapped):
    assert rbd._find_mapped_lock(
        "pool", "lock", FSID, ["rbd"]) == "/dev/rbd7"
    assert rbd._verify_mapped_lock(
        "pool", "lock", "/dev/rbd7", FSID, ["rbd"]) == "/dev/rbd7"


@pytest.mark.parametrize("attribute,wrong", [
    ("pool", "other"), ("name", "other"),
])
def test_mapping_metadata_mismatch_rejected(mapped, attribute, wrong):
    entries, sysfs = mapped
    sysfs[attribute] = wrong
    with pytest.raises(RuntimeError, match="identity differ"):
        rbd._find_mapped_lock("pool", "lock", FSID, ["rbd"])


def test_other_cluster_not_returned(mapped):
    entries, sysfs = mapped
    sysfs["cluster_fsid"] = OTHER_FSID
    assert rbd._find_mapped_lock("pool", "lock", FSID, ["rbd"]) is None


def test_multiple_mappings_rejected(mapped):
    entries, _ = mapped
    entries.append(mapping(device="/dev/rbd8", device_id=8))
    with pytest.raises(RuntimeError, match="Multiple"):
        rbd._find_mapped_lock("pool", "lock", FSID, ["rbd"])


def test_invalid_kernel_device_path_rejected(mapped):
    entries, _ = mapped
    entries[0]["device"] = "/dev/dm-3"
    with pytest.raises(RuntimeError, match="Unexpected krbd device path"):
        rbd._find_mapped_lock("pool", "lock", FSID, ["rbd"])


def test_major_minor_mismatch_rejected(mapped):
    entries, sysfs = mapped
    sysfs["minor"] = "9"
    with pytest.raises(RuntimeError, match="device number"):
        rbd._find_mapped_lock("pool", "lock", FSID, ["rbd"])


def test_missing_sysfs_data_rejected(mapped, monkeypatch):
    def missing(device_id, attr):
        raise FileNotFoundError(attr)
    monkeypatch.setattr(rbd, "_sysfs_value", missing)
    with pytest.raises(FileNotFoundError):
        rbd._find_mapped_lock("pool", "lock", FSID, ["rbd"])


def test_new_mapping_uses_rbd_command_result(monkeypatch):
    monkeypatch.setattr(rbd, "_verify_lock_features", lambda *args: None)
    monkeypatch.setattr(rbd, "_ceph_fsid", lambda *args: FSID)
    observed = [None, "/dev/rbd9"]
    monkeypatch.setattr(
        rbd, "_find_mapped_lock", lambda *args: observed.pop(0))
    monkeypatch.setattr(
        rbd.subprocess, "check_output", lambda cmd: b"/dev/rbd9\n")
    monkeypatch.setattr(
        rbd, "_verify_mapped_lock", lambda *args: "/dev/rbd9")
    assert rbd.rbd_map_lock_image("pool", "lock") == "/dev/rbd9"


def test_reuses_preexisting_verified_mapping(monkeypatch):
    monkeypatch.setattr(rbd, "_verify_lock_features", lambda *args: None)
    monkeypatch.setattr(rbd, "_ceph_fsid", lambda *args: FSID)
    monkeypatch.setattr(
        rbd, "_find_mapped_lock", lambda *args: "/dev/rbd7")
    monkeypatch.setattr(rbd.subprocess, "check_output",
                        lambda cmd: pytest.fail("unexpected new mapping"))
    assert rbd.rbd_map_lock_image("pool", "lock") == "/dev/rbd7"


def test_unmap_rejects_unverified_device(monkeypatch):
    domain = "domain-123"
    image = "ovirt-sd-%s-lock" % domain
    monkeypatch.setattr(rbd.os.path, "exists", lambda path: True)
    monkeypatch.setattr(rbd, "_assert_local_sanlock_released",
                        lambda sd_uuid: None)
    monkeypatch.setattr(rbd, "_assert_vg_inactive", lambda vg: None)
    monkeypatch.setattr(rbd, "_ceph_fsid", lambda *args: FSID)
    monkeypatch.setattr(
        rbd, "_verify_mapped_lock",
        lambda *args: (_ for _ in ()).throw(RuntimeError("wrong device")))
    monkeypatch.setattr(rbd, "_run",
                        lambda cmd: pytest.fail("unexpected unmap"))
    with pytest.raises(RuntimeError, match="wrong device"):
        rbd.rbd_unmap_lock_image(
            "/dev/rbd7", "pool", image, sd_uuid=domain)


def test_unmap_without_force(monkeypatch):
    domain = "domain-123"
    image = "ovirt-sd-%s-lock" % domain
    calls = []
    monkeypatch.setattr(rbd.os.path, "exists", lambda path: True)
    monkeypatch.setattr(rbd, "_assert_local_sanlock_released",
                        lambda sd_uuid: None)
    monkeypatch.setattr(rbd, "_assert_vg_inactive", lambda vg: None)
    monkeypatch.setattr(rbd, "_ceph_fsid", lambda *args: FSID)
    monkeypatch.setattr(
        rbd, "_verify_mapped_lock", lambda *args: "/dev/rbd7")
    monkeypatch.setattr(rbd, "_run", lambda cmd: calls.append(cmd))
    rbd.rbd_unmap_lock_image("/dev/rbd7", "pool", image, sd_uuid=domain)
    assert calls == [["rbd", "device", "unmap", "/dev/rbd7"]]


def test_domain_removal_fails_closed(monkeypatch):
    calls = []
    monkeypatch.setattr(rbd, "_run", lambda cmd: calls.append(cmd))
    with pytest.raises(RuntimeError, match="fencing"):
        rbd.rbd_remove_domain_layout("pool", "domain")
    assert calls == []


def test_creation_rollback_keeps_shared_image(monkeypatch):
    calls = []
    def run(cmd):
        calls.append(cmd)
        if cmd[0] == "pvcreate":
            raise RuntimeError("LVM failure")
    monkeypatch.setattr(rbd, "_run", run)
    monkeypatch.setattr(
        rbd, "rbd_map_lock_image", lambda *args: "/dev/rbd7")
    with pytest.raises(RuntimeError, match="LVM failure"):
        rbd.rbd_create_domain_layout(
            "pool", "domain", 8192, [("metadata", 256)])
    assert not any("rm" in cmd for cmd in calls)
    assert not any("unmap" in cmd for cmd in calls)


def test_map_refuses_unsafe_features(monkeypatch):
    monkeypatch.setattr(rbd, "_verify_lock_features",
                        lambda *args: (_ for _ in ()).throw(
                            RuntimeError("Unsafe image features")))
    monkeypatch.setattr(rbd.subprocess, "check_output",
                        lambda *args: pytest.fail("unexpected mapping"))
    with pytest.raises(RuntimeError, match="Unsafe"):
        rbd.rbd_map_lock_image("pool", "lock")
