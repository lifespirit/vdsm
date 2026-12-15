# SPDX-FileCopyrightText: oVirt Developers
# SPDX-License-Identifier: GPL-2.0-or-later

"""Safety checks for the shared krbd/LVM/SANLock lock image."""

import json
from types import SimpleNamespace

import pytest

from vdsm.supervdsm_api import rbd


FSID = "9a51fbe1-7b6f-4e8c-89e2-d57f3354749a"


def test_layering_only_lock_image_accepted(monkeypatch):
    monkeypatch.setattr(
        rbd, "_rbd_json", lambda cmd: {"features": 1})
    rbd._verify_lock_features(["rbd"], "pool/lock")


@pytest.mark.parametrize("features", [None, 0, 3, 5, 65, "layering"])
def test_unsafe_or_unknown_lock_features_rejected(monkeypatch, features):
    monkeypatch.setattr(
        rbd, "_rbd_json", lambda cmd: {"features": features})
    with pytest.raises(RuntimeError, match="Unsafe"):
        rbd._verify_lock_features(["rbd"], "pool/lock")


def test_mapping_matches_expected_cluster_and_device(monkeypatch):
    mapping = [{
        "pool": "pool", "name": "lock", "id": 7,
        "device": "/dev/rbd7",
    }]
    monkeypatch.setattr(rbd, "_rbd_json", lambda cmd: mapping)
    monkeypatch.setattr(rbd.os.path, "exists", lambda path: True)
    monkeypatch.setattr(
        rbd.os, "stat", lambda path: SimpleNamespace(
            st_mode=0o60600, st_rdev=0x700))
    data = {"pool": "pool", "name": "lock", "cluster_fsid": FSID}
    monkeypatch.setattr(
        rbd, "_sysfs_value", lambda device_id, attr: data[attr])
    rbd._verify_mapped_lock(
        "pool", "lock", "/dev/rbd/pool/lock", FSID, ["rbd"])


@pytest.mark.parametrize("attribute,wrong", [
    ("pool", "other"),
    ("name", "other"),
    ("cluster_fsid", "b623ae1c-3056-4b79-9a5c-e2242c9dd074"),
])
def test_mapping_identity_mismatch_rejected(monkeypatch, attribute, wrong):
    monkeypatch.setattr(
        rbd, "_rbd_json", lambda cmd: [{
            "pool": "pool", "name": "lock",
            "id": 7, "device": "/dev/rbd7",
        }])
    monkeypatch.setattr(rbd.os.path, "exists", lambda path: True)
    monkeypatch.setattr(
        rbd.os, "stat", lambda path: SimpleNamespace(
            st_mode=0o60600, st_rdev=0x700))
    data = {"pool": "pool", "name": "lock", "cluster_fsid": FSID}
    data[attribute] = wrong
    monkeypatch.setattr(
        rbd, "_sysfs_value", lambda device_id, attr: data[attr])
    with pytest.raises(RuntimeError):
        rbd._verify_mapped_lock(
            "pool", "lock", "/dev/rbd/pool/lock", FSID, ["rbd"])


def test_multiple_mappings_rejected(monkeypatch):
    monkeypatch.setattr(
        rbd, "_rbd_json", lambda cmd: [
            {"pool": "pool", "name": "lock"},
            {"pool": "pool", "name": "lock"},
        ])
    with pytest.raises(RuntimeError, match="exactly one"):
        rbd._verify_mapped_lock(
            "pool", "lock", "/dev/rbd/pool/lock", FSID, ["rbd"])


def test_non_block_device_rejected(monkeypatch):
    monkeypatch.setattr(
        rbd, "_rbd_json", lambda cmd: [{
            "pool": "pool", "name": "lock",
            "id": 7, "device": "/dev/rbd7",
        }])
    monkeypatch.setattr(rbd.os.path, "exists", lambda path: True)
    monkeypatch.setattr(
        rbd.os, "stat", lambda path: SimpleNamespace(
            st_mode=0o100600, st_rdev=0))
    with pytest.raises(RuntimeError, match="block device"):
        rbd._verify_mapped_lock(
            "pool", "lock", "/dev/rbd/pool/lock", FSID, ["rbd"])


def test_missing_sysfs_metadata_rejected(monkeypatch):
    monkeypatch.setattr(
        rbd, "_rbd_json", lambda cmd: [{
            "pool": "pool", "name": "lock",
            "id": 7, "device": "/dev/rbd7",
        }])
    monkeypatch.setattr(rbd.os.path, "exists", lambda path: True)
    monkeypatch.setattr(
        rbd.os, "stat", lambda path: SimpleNamespace(
            st_mode=0o60600, st_rdev=0x700))
    def missing(device_id, attr):
        raise FileNotFoundError(attr)
    monkeypatch.setattr(rbd, "_sysfs_value", missing)
    with pytest.raises(FileNotFoundError):
        rbd._verify_mapped_lock(
            "pool", "lock", "/dev/rbd/pool/lock", FSID, ["rbd"])


def test_domain_removal_fails_closed(monkeypatch):
    calls = []
    monkeypatch.setattr(rbd, "_run", lambda cmd: calls.append(cmd))
    with pytest.raises(RuntimeError, match="fencing"):
        rbd.rbd_remove_domain_layout("pool", "domain")
    assert calls == []


def test_creation_rollback_does_not_destroy_shared_image(monkeypatch):
    calls = []
    def run(cmd):
        calls.append(cmd)
        if cmd[0] == "pvcreate":
            raise RuntimeError("LVM failure")
    monkeypatch.setattr(rbd, "_run", run)
    monkeypatch.setattr(
        rbd, "rbd_map_lock_image",
        lambda *args: "/dev/rbd/pool/lock")
    with pytest.raises(RuntimeError, match="LVM failure"):
        rbd.rbd_create_domain_layout(
            "pool", "domain", 8192, [("metadata", 256)])
    assert not any("rm" in cmd for cmd in calls)
    assert not any("unmap" in cmd for cmd in calls)


def test_map_refuses_existing_unsafe_lock_image(monkeypatch):
    monkeypatch.setattr(
        rbd, "_verify_lock_features",
        lambda cmd, spec: (_ for _ in ()).throw(
            RuntimeError("Unsafe image features")))
    monkeypatch.setattr(rbd, "_run", lambda cmd: pytest.fail(
        "mapping must not be attempted"))
    with pytest.raises(RuntimeError, match="Unsafe"):
        rbd.rbd_map_lock_image("pool", "lock")
