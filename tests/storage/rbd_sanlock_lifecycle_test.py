# SPDX-FileCopyrightText: oVirt Developers
# SPDX-License-Identifier: GPL-2.0-or-later

"""Fail-closed SANLock and LVM checks for native RBD teardown."""

import json
import sys
from types import SimpleNamespace

import pytest

from vdsm.supervdsm_api import rbd


DOMAIN = "domain-123"
VG = "rbdlock-" + DOMAIN
IMAGE = "ovirt-sd-" + DOMAIN + "-lock"


def lockspaces(monkeypatch, values=None, error=None):
    if error is not None:
        def fail():
            raise error
        func = fail
    else:
        func = lambda: values
    monkeypatch.setitem(
        sys.modules, "sanlock", SimpleNamespace(get_lockspaces=func))


def test_no_local_sanlock_lockspace_allows_cleanup(monkeypatch):
    lockspaces(monkeypatch, [{"lockspace": b"other-domain"}])
    rbd._assert_local_sanlock_released(DOMAIN)


@pytest.mark.parametrize("record", [
    {"lockspace": DOMAIN},
    {"lockspace": DOMAIN.encode("utf-8")},
])
def test_local_sanlock_lockspace_blocks_cleanup(monkeypatch, record):
    lockspaces(monkeypatch, [record])
    with pytest.raises(RuntimeError, match="still active"):
        rbd._assert_local_sanlock_released(DOMAIN)


def test_failed_sanlock_query_blocks_cleanup(monkeypatch):
    lockspaces(monkeypatch, error=OSError("sanlock socket unavailable"))
    with pytest.raises(RuntimeError, match="Cannot verify"):
        rbd._assert_local_sanlock_released(DOMAIN)


@pytest.mark.parametrize("bad_response", [None, {}, [None], [{}]])
def test_unknown_sanlock_response_blocks_cleanup(monkeypatch, bad_response):
    lockspaces(monkeypatch, bad_response)
    with pytest.raises(RuntimeError):
        rbd._assert_local_sanlock_released(DOMAIN)


def test_lvm_inactive_allows_unmap(monkeypatch):
    report = {"report": [{"lv": [
        {"lv_active": "inactive"}, {"lv_active": "inactive"}]}]}
    monkeypatch.setattr(
        rbd.subprocess, "check_output",
        lambda cmd: json.dumps(report).encode("utf-8"))
    rbd._assert_vg_inactive(VG)


@pytest.mark.parametrize("state", ["active", "unknown", None])
def test_active_or_unknown_lvm_prevents_unmap(monkeypatch, state):
    report = {"report": [{"lv": [{"lv_active": state}]}]}
    monkeypatch.setattr(
        rbd.subprocess, "check_output",
        lambda cmd: json.dumps(report).encode("utf-8"))
    with pytest.raises(RuntimeError, match="active or have unknown state"):
        rbd._assert_vg_inactive(VG)


def test_deactivate_vg_blocks_active_sanlock(monkeypatch):
    calls = []
    monkeypatch.setattr(
        rbd, "_assert_local_sanlock_released",
        lambda sd_uuid: (_ for _ in ()).throw(
            RuntimeError("Lockspace active")))
    monkeypatch.setattr(rbd, "_run", lambda cmd: calls.append(cmd))
    with pytest.raises(RuntimeError, match="Lockspace active"):
        rbd.rbd_deactivate_vg(VG, DOMAIN)
    assert calls == []


def test_deactivate_vg_after_sanlock_release(monkeypatch):
    calls = []
    monkeypatch.setattr(
        rbd, "_assert_local_sanlock_released",
        lambda sd_uuid: calls.append(("sanlock", sd_uuid)))
    monkeypatch.setattr(rbd, "_run", lambda cmd: calls.append(cmd))
    rbd.rbd_deactivate_vg(VG, DOMAIN)
    assert calls == [("sanlock", DOMAIN), ["vgchange", "-an", VG]]


def test_deactivate_vg_rejects_wrong_domain(monkeypatch):
    monkeypatch.setattr(
        rbd, "_run",
        lambda cmd: pytest.fail("Deactivation must not be attempted"))
    with pytest.raises(ValueError, match="does not match"):
        rbd.rbd_deactivate_vg(VG, "wrong")


def test_unmap_blocks_active_lockspace(monkeypatch):
    calls = []
    monkeypatch.setattr(
        rbd, "_assert_local_sanlock_released",
        lambda sd_uuid: (_ for _ in ()).throw(
            RuntimeError("Lockspace active")))
    monkeypatch.setattr(rbd, "_run", lambda cmd: calls.append(cmd))
    with pytest.raises(RuntimeError, match="Lockspace active"):
        rbd.rbd_unmap_lock_image("/dev/rbd7", "pool", IMAGE,
                                 sd_uuid=DOMAIN)
    assert calls == []


def test_unmap_checks_lvm_before_unmap(monkeypatch):
    calls = []
    monkeypatch.setattr(
        rbd, "_assert_local_sanlock_released",
        lambda sd_uuid: calls.append("sanlock"))
    monkeypatch.setattr(
        rbd, "_assert_vg_inactive",
        lambda vg: (_ for _ in ()).throw(RuntimeError("LVM active")))
    monkeypatch.setattr(rbd.os.path, "exists", lambda path: True)
    monkeypatch.setattr(rbd, "_run", lambda cmd: calls.append(cmd))
    with pytest.raises(RuntimeError, match="LVM active"):
        rbd.rbd_unmap_lock_image("/dev/rbd7", "pool", IMAGE,
                                 sd_uuid=DOMAIN)
    assert calls == ["sanlock"]


def test_unmap_rejects_wrong_lock_image(monkeypatch):
    monkeypatch.setattr(
        rbd, "_run",
        lambda cmd: pytest.fail("Unmap must not be attempted"))
    with pytest.raises(ValueError, match="Not a storage domain lock image"):
        rbd.rbd_unmap_lock_image("/dev/rbd7", "pool", "volume-uuid",
                                 sd_uuid=DOMAIN)
