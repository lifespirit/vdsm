# SPDX-FileCopyrightText: oVirt Developers
# SPDX-License-Identifier: GPL-2.0-or-later

"""Crash-safe persistent shutdown markers for native RBD domains."""

import json
import os
import stat

import pytest

from vdsm.supervdsm_api import rbd


SD_UUID = "7f9282ea-e69d-48e0-a94f-991bb126b2a1"
OTHER_UUID = "0cc7dd55-6b20-49bb-9bc5-1d651d2d275c"


@pytest.fixture
def state_dir(tmp_path, monkeypatch):
    parent = tmp_path / "rbd"
    parent.mkdir(mode=0o700)
    shutdown = parent / "shutdown"
    monkeypatch.setattr(rbd, "SHUTDOWN_DIR", str(shutdown))
    return shutdown


def test_normal_shutdown_marker_lifecycle(state_dir, monkeypatch):
    rbd.rbd_begin_domain_shutdown(SD_UUID)
    path = state_dir / (SD_UUID + ".json")
    assert path.is_file()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert rbd.rbd_shutdown_status(SD_UUID) == {
        "version": 1, "sdUUID": SD_UUID, "phase": "stopping",
    }
    with pytest.raises(RuntimeError, match="unfinished shutdown"):
        rbd.rbd_assert_domain_ready(SD_UUID)

    monkeypatch.setattr(rbd, "_assert_local_sanlock_released",
                        lambda sd_uuid: None)
    monkeypatch.setattr(rbd, "_assert_vg_inactive",
                        lambda vg: None)
    rbd.rbd_finish_domain_shutdown(SD_UUID)
    assert rbd.rbd_shutdown_status(SD_UUID) is None
    rbd.rbd_assert_domain_ready(SD_UUID)


def test_restart_sees_existing_shutdown_marker(state_dir):
    rbd.rbd_begin_domain_shutdown(SD_UUID)
    # No volatile VDSM state participates in the read.
    with pytest.raises(RuntimeError, match="host recovery required"):
        rbd.rbd_assert_domain_ready(SD_UUID)
    with pytest.raises(RuntimeError, match="unfinished shutdown"):
        rbd.rbd_begin_domain_shutdown(SD_UUID)


def test_incomplete_sanlock_release_keeps_marker(state_dir, monkeypatch):
    rbd.rbd_begin_domain_shutdown(SD_UUID)

    def fail(sd_uuid):
        raise RuntimeError("SANLock still has this lockspace")

    monkeypatch.setattr(rbd, "_assert_local_sanlock_released", fail)
    with pytest.raises(RuntimeError, match="SANLock"):
        rbd.rbd_finish_domain_shutdown(SD_UUID)
    assert rbd.rbd_shutdown_status(SD_UUID) is not None


def test_active_service_lvs_keep_marker(state_dir, monkeypatch):
    rbd.rbd_begin_domain_shutdown(SD_UUID)
    monkeypatch.setattr(rbd, "_assert_local_sanlock_released",
                        lambda sd_uuid: None)

    def busy(vg):
        raise RuntimeError("LVM still active")

    monkeypatch.setattr(rbd, "_assert_vg_inactive", busy)
    with pytest.raises(RuntimeError, match="LVM"):
        rbd.rbd_finish_domain_shutdown(SD_UUID)
    assert rbd.rbd_shutdown_status(SD_UUID) is not None


def test_failed_shutdown_marker_is_domain_scoped(state_dir):
    rbd.rbd_begin_domain_shutdown(SD_UUID)
    rbd.rbd_assert_domain_ready(OTHER_UUID)


def test_corrupt_marker_fails_closed(state_dir):
    state_dir.mkdir(mode=0o700)
    marker = state_dir / (SD_UUID + ".json")
    marker.write_text("{broken")
    marker.chmod(0o600)
    with pytest.raises(RuntimeError, match="Invalid RBD shutdown marker"):
        rbd.rbd_assert_domain_ready(SD_UUID)


def test_wrong_marker_fields_fail_closed(state_dir):
    state_dir.mkdir(mode=0o700)
    path = state_dir / (SD_UUID + ".json")
    path.write_text(json.dumps({
        "version": 1, "sdUUID": OTHER_UUID, "phase": "stopping",
    }))
    path.chmod(0o600)
    with pytest.raises(RuntimeError, match="Unexpected RBD"):
        rbd.rbd_assert_domain_ready(SD_UUID)


def test_symlink_marker_rejected(state_dir, tmp_path):
    state_dir.mkdir(mode=0o700)
    target = tmp_path / "victim"
    target.write_text("fake")
    (state_dir / (SD_UUID + ".json")).symlink_to(target)
    with pytest.raises(OSError):
        rbd.rbd_assert_domain_ready(SD_UUID)
    assert target.read_text() == "fake"


def test_rejects_noncanonical_domain_uuid(state_dir):
    with pytest.raises(ValueError, match="canonical"):
        rbd.rbd_begin_domain_shutdown(SD_UUID.upper())
    with pytest.raises(ValueError):
        rbd.rbd_shutdown_status("../unsafe")


def test_marker_blocks_service_krbd_mapping(state_dir, monkeypatch):
    rbd.rbd_begin_domain_shutdown(SD_UUID)
    monkeypatch.setattr(rbd, "_verify_lock_features",
                        lambda *args: pytest.fail("unsafe feature lookup"))
    image = "ovirt-sd-%s-lock" % SD_UUID
    with pytest.raises(RuntimeError, match="unfinished shutdown"):
        rbd.rbd_map_lock_image("pool", image)


def test_marker_blocks_service_vg_activation(state_dir, monkeypatch):
    rbd.rbd_begin_domain_shutdown(SD_UUID)
    monkeypatch.setattr(rbd, "_run",
                        lambda cmd: pytest.fail("unexpected vgchange"))
    with pytest.raises(RuntimeError, match="unfinished shutdown"):
        rbd.rbd_activate_vg("rbdlock-" + SD_UUID)


def test_unsafe_marker_permissions_fail_closed(state_dir):
    state_dir.mkdir(mode=0o700)
    path = state_dir / (SD_UUID + ".json")
    path.write_text(json.dumps({
        "version": 1, "sdUUID": SD_UUID, "phase": "stopping",
    }))
    path.chmod(0o644)
    with pytest.raises(PermissionError, match="Unsafe"):
        rbd.rbd_assert_domain_ready(SD_UUID)
