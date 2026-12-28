# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pytest configuration with built-in asyncio coroutine support."""

from __future__ import annotations

import asyncio
import inspect
from pathlib import Path

import pytest


@pytest.fixture
def project_root() -> Path:
    return Path(__file__).resolve().parent.parent


def pytest_pyfunc_call(pyfuncitem: pytest.Function) -> bool | None:
    """Execute `async def test_*` functions natively via `asyncio.run` without external plugins."""
    test_func = pyfuncitem.obj
    if inspect.iscoroutinefunction(test_func):
        funcargs = pyfuncitem.funcargs
        testargs = {arg: funcargs[arg] for arg in pyfuncitem._fixtureinfo.argnames}
        asyncio.run(test_func(**testargs))
        return True
    return None
