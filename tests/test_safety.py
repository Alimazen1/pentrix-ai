"""Regression tests for PENTRIX safety guards and scanner heuristics.  Run:  PYTHONPATH=. pytest -q tests"""
import asyncio
import importlib
import os

import pytest


def _reload(env: dict):
    for k in ("PENTRIX_LAB_TARGETS", "PENTRIX_DEMO_LAB_ENABLED", "PENTRIX_DEMO_LAB_URL"):
        os.environ.pop(k, None)
    os.environ.update(env)
    from backend.app.core import config, net
    importlib.reload(config)
    return importlib.reload(net)


def test_loopback_refused_by_default():
    net = _reload({"PENTRIX_DEMO_LAB_ENABLED": "0"})
    with pytest.raises(net.ScopeError):
        net.ScopeGuard("http://127.0.0.1:8088/")


def test_lab_allowlist_is_port_exact():
    net = _reload({"PENTRIX_DEMO_LAB_ENABLED": "0", "PENTRIX_LAB_TARGETS": "127.0.0.1:8088"})
    g = net.ScopeGuard("http://127.0.0.1:8088/")
    asyncio.run(g.check("http://127.0.0.1:8088/.env"))
    for bad in ("http://127.0.0.1:22/", "http://127.0.0.1/", "http://10.0.0.1:8088/", "http://localhost:8088/"):
        with pytest.raises(net.ScopeError):
            asyncio.run(g.check(bad))
    with pytest.raises(net.ScopeError):
        net.ScopeGuard("http://127.0.0.1:9000/")


def test_internal_hosts_still_internal():
    net = _reload({"PENTRIX_LAB_TARGETS": "127.0.0.1:8088"})
    assert net.is_internal_host("127.0.0.1")  # other agents (nmap, sqlmap, discovery) keep refusing it
    assert net.is_internal_host("169.254.169.254")


def test_friendly_error_page_is_not_exposure():
    from backend.app.agents.scanner import _looks_like_error_page
    assert _looks_like_error_page("<html><head><title>Not found</title></head><body>x</body></html>")
    assert _looks_like_error_page("<h1>Oops! 404</h1>")
    assert not _looks_like_error_page("<title>Admin console</title><h1>Dashboard</h1>")
