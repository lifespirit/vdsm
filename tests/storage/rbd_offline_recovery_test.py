# SPDX-FileCopyrightText: oVirt Developers
# SPDX-License-Identifier: GPL-2.0-or-later

"""Offline-only local recovery of RBD shutdown markers."""

import json
import os
import stat
import sys
from types import SimpleNamespace

import pytest

from vdsm.supervdsm_api import rbd


SD_UUID = "7f9282ea-e69d-48e0-a94f-991bb126b2a1"


@pytest.fixture
def local_state(tmp_path, monkeypatch):
    parent = tmp_path / "rbd"
    parent.mkdir(mode=0o700)
    directory = parent / "shutdown"
    monkeypatch.setattr(rbd, "SHUTDOWN_DIR", str(directory))
    rbd.rbd_begin_domain_shutdown(SD_UUID)
    return directory / (SD_UUID + ".json")


def test_offline_service_must_be_masked(monkeypatch):
    monkeypatch.setattr(
        rbd.subprocess, "run",
        lambda *args, **kwargs: SimpleNamespace(stdout=b"enabled\n"))
    with pytest.raises(RuntimeError, match="Mask"):
        rbd._assert_vdsm_offline()


def test_offline_service_must_be_stopped(monkeypatch):
    monkeypatch.setattr(
        rbd.subprocess, "run",
        lambda *args, **kwargs: SimpleNamespace(stdout=b"masked\n"))
    monkeypatch.setattr(
        rbd.subprocess, "check_output",
        lambda *args: b"ActiveState=active\nMainPID=321\n")
    with pytest.raises(RuntimeError, match="fully stopped"):
        rbd._assert_vdsm_offline()


def test_runtime_mask_and_stopped_service_accepted(monkeypatch):
    monkeypatch.setattr(
        rbd.subprocess, "run",
        lambda *args, **kwargs:
        SimpleNamespace(stdout=b"masked-runtime\n"))
    monkeypatch.setattr(
        rbd.subprocess, "check_output",
        lambda *args: b"ActiveState=inactive\nMainPID=0\n")
    rbd._assert_vdsm_offline()


def test_active_vm_blocks_recovery(monkeypatch):
    connection = SimpleNamespace(
        listAllDomains=lambda flags: ["running-vm"],
        close=lambda: None,
    )
    monkeypatch.setitem(
        sys.modules, "libvirt", SimpleNamespace(
            openReadOnly=lambda uri: connection,
            VIR_CONNECT_LIST_DOMAINS_ACTIVE=1,
        ))
    with pytest.raises(RuntimeError, match="libvirt VMs"):
        rbd._assert_no_active_libvirt_domains()


def test_libvirt_query_error_blocks_recovery(monkeypatch):
    def fail(uri):
        raise RuntimeError("libvirt offline")

    monkeypatch.setitem(
        sys.modules, "libvirt", SimpleNamespace(openReadOnly=fail))
    with pytest.raises(RuntimeError, match="libvirt offline"):
        rbd._assert_no_active_libvirt_domains()


def test_recovery_requires_root_and_fencing(local_state, monkeypatch):
    monkeypatch.setattr(rbd, "_assert_root_recovery",
                        lambda: (_ for _ in ()).throw(
                            PermissionError("root required")))
    with pytest.raises(PermissionError, match="root"):
        rbd.rbd_recover_shutdown_offline(SD_UUID, True)
    monkeypatch.setattr(rbd, "_assert_root_recovery", lambda: None)
    with pytest.raises(RuntimeError, match="fencing"):
        rbd.rbd_recover_shutdown_offline(SD_UUID, False)
    assert local_state.exists()


def test_local_checks_failure_leaves_marker(local_state, monkeypatch):
    monkeypatch.setattr(rbd, "_assert_root_recovery", lambda: None)

    def fail():
        raise RuntimeError("VDMS still running")

    monkeypatch.setattr(rbd, "_assert_vdsm_offline", fail)
    with pytest.raises(RuntimeError, match="still running"):
        rbd.rbd_recover_shutdown_offline(SD_UUID, True)
    assert local_state.exists()


def test_successful_offline_recovery_clears_only_own_marker(
        local_state, monkeypatch):
    monkeypatch.setattr(rbd, "_assert_root_recovery", lambda: None)
    monkeypatch.setattr(rbd, "_assert_vdsm_offline", lambda: None)
    monkeypatch.setattr(rbd, "_assert_no_active_libvirt_domains",
                        lambda: None)
    monkeypatch.setattr(rbd, "_assert_local_sanlock_released",
                        lambda sd_uuid: None)
    monkeypatch.setattr(rbd, "_assert_vg_inactive", lambda name: None)
    rbd.rbd_recover_shutdown_offline(SD_UUID, True)
    assert not local_state.exists()


def test_status_is_read_only(local_state, monkeypatch):
    monkeypatch.setattr(rbd, "_assert_vdsm_offline", lambda: None)
    monkeypatch.setattr(rbd, "_assert_no_active_libvirt_domains",
                        lambda: None)
    monkeypatch.setattr(rbd, "_assert_local_sanlock_released",
                        lambda sd_uuid: None)
    monkeypatch.setattr(rbd, "_assert_vg_inactive",
                        lambda name: None)
    report = rbd.rbd_offline_recovery_status(SD_UUID)
    assert report["safeForLocalClear"] is True
    assert report["errors"] == []
    assert local_state.exists()


def test_status_fails_closed_when_sanlock_unavailable(
        local_state, monkeypatch):
    monkeypatch.setattr(rbd, "_assert_vdsm_offline", lambda: None)
    monkeypatch.setattr(rbd, "_assert_no_active_libvirt_domains",
                        lambda: None)

    def fail(sd_uuid):
        raise RuntimeError("sanlock socket timeout")

    monkeypatch.setattr(rbd, "_assert_local_sanlock_released", fail)
    monkeypatch.setattr(rbd, "_assert_vg_inactive",
                        lambda name: None)
    report = rbd.rbd_offline_recovery_status(SD_UUID)
    assert not report["safeForLocalClear"]
    assert report["errors"] == ["sanlockReleased: RuntimeError"]
    assert local_state.exists()
