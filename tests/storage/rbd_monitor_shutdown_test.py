# SPDX-FileCopyrightText: oVirt Developers
# SPDX-License-Identifier: GPL-2.0-or-later

"""Regression tests for RBD monitor shutdown/recovery quarantine."""

from types import SimpleNamespace

import pytest

from vdsm.storage import monitor
from vdsm.storage import rbdSD


class FakeCheckService:
    def start(self):
        pass

    def stop(self):
        pass


class FakeMonitor:
    on_join = None
    strict = True
    release_error = None

    def __init__(self, sd_uuid, host_id, interval, event, checker):
        self.sdUUID = sd_uuid
        self.poolDomain = False
        self.strict_stop = type(self).strict
        self.stop_error = None
        self.joined = False

    def start(self):
        pass

    def stop(self, shutdown=False):
        pass

    def join(self):
        if type(self).on_join is not None:
            type(self).on_join()
        self.stop_error = type(self).release_error
        self.joined = True


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setattr(monitor.check, "CheckService", FakeCheckService)
    monkeypatch.setattr(monitor, "MonitorThread", FakeMonitor)
    monkeypatch.setattr(monitor.rbd_utils, "begin_domain_shutdown",
                        lambda sd_uuid: None)
    monkeypatch.setattr(monitor.rbd_utils, "finish_domain_shutdown",
                        lambda sd_uuid: None)
    monkeypatch.setattr(FakeMonitor, "on_join", None)
    monkeypatch.setattr(FakeMonitor, "strict", True)
    monkeypatch.setattr(FakeMonitor, "release_error", None)
    return monitor.DomainMonitor(1.0)


def test_rbd_monitor_flag_enabled():
    assert rbdSD.RBDStorageDomain.requires_strict_monitor_shutdown


def test_reacquisition_rejected_while_join_in_progress(env, monkeypatch):
    attempts = []

    def during_join():
        with pytest.raises(RuntimeError, match="stopping"):
            env.startMonitoring("domain1", 2)
        attempts.append("blocked")

    monkeypatch.setattr(FakeMonitor, "on_join", during_join)
    env.startMonitoring("domain1", 1)
    env.stopMonitoring(["domain1"])
    assert attempts == ["blocked"]
    assert env.domains == []
    # Clean stop can be restarted when the previous thread has exited.
    env.startMonitoring("domain1", 2)
    assert env.domains == ["domain1"]


def test_failed_rbd_host_release_quarantines_domain(env, monkeypatch):
    monkeypatch.setattr(
        FakeMonitor, "release_error", RuntimeError("SANLock unavailable"))
    env.startMonitoring("domain1", 1)
    with pytest.raises(RuntimeError, match="failed to release"):
        env.stopMonitoring(["domain1"])
    assert env.domains == []
    with pytest.raises(RuntimeError, match="requires recovery"):
        env.startMonitoring("domain1", 1)
    with pytest.raises(RuntimeError, match="manual recovery"):
        env.stopMonitoring(["domain1"])


def test_failure_does_not_quarantine_unrelated_domain(env, monkeypatch):
    env.startMonitoring("domain1", 1)
    monkeypatch.setattr(
        FakeMonitor, "release_error", RuntimeError("SANLock unavailable"))
    with pytest.raises(RuntimeError):
        env.stopMonitoring(["domain1"])
    monkeypatch.setattr(FakeMonitor, "release_error", None)
    env.startMonitoring("domain2", 2)
    env.stopMonitoring(["domain2"])


def test_legacy_monitor_preserves_original_stop_behavior(env, monkeypatch):
    monkeypatch.setattr(FakeMonitor, "strict", False)
    monkeypatch.setattr(
        FakeMonitor, "release_error", RuntimeError("non-RBD release error"))
    env.startMonitoring("file-domain", 1)
    env.stopMonitoring(["file-domain"])
    env.startMonitoring("file-domain", 1)
    assert env.domains == ["file-domain"]


def test_real_monitor_captures_host_id_release_failure(monkeypatch):
    thread = object.__new__(monitor.MonitorThread)
    thread.sdUUID = "domain1"
    thread.hostId = 1
    thread.stop_error = None

    def fail(host_id, unused=True):
        raise RuntimeError("Cannot release SANLock host id")

    thread.domain = SimpleNamespace(releaseHostId=fail)
    thread._releaseHostId()
    assert isinstance(thread.stop_error, RuntimeError)


def test_real_monitor_captures_teardown_failure(monkeypatch):
    thread = object.__new__(monitor.MonitorThread)
    thread.sdUUID = "domain1"
    thread.stop_error = None

    def fail():
        raise RuntimeError("VG still active")

    thread.domain = SimpleNamespace(teardown=fail)
    thread._teardownDomain()
    assert isinstance(thread.stop_error, RuntimeError)
