"""Tests for the Tor identity-rotation tool.

Rotation must run *inside the sandbox* (a background tmux session) — not
as a local socket/subprocess call in the agent's own process, since Tor
runs in the sandbox container, not here.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from decepticon.tools.bash.bash import set_sandbox
from decepticon.tools.research.tor_identity import (
    _MIN_INTERVAL_SECONDS,
    _SESSION,
    start_tor_identity_rotation,
    stop_tor_identity_rotation,
)


class _FakeSandbox:
    def __init__(self) -> None:
        self.killed: list[str] = []
        self.started: list[tuple[str, str]] = []
        self.kill_raises = False

    def kill_session(self, session: str, workspace_path: str | None = None) -> None:
        if self.kill_raises:
            raise RuntimeError("no such session")
        self.killed.append(session)

    def start_background(
        self, command: str, session: str = "main", workspace_path: str | None = None
    ) -> None:
        self.started.append((command, session))


@pytest.fixture(autouse=True)
def _reset_sandbox() -> Iterator[None]:
    set_sandbox(None)  # type: ignore[arg-type]
    yield
    set_sandbox(None)  # type: ignore[arg-type]


@pytest.mark.asyncio
async def test_start_runs_in_the_sandbox_background_session() -> None:
    sandbox = _FakeSandbox()
    set_sandbox(sandbox)

    result = await start_tor_identity_rotation.ainvoke({"interval_seconds": 15})

    assert len(sandbox.started) == 1
    command, session = sandbox.started[0]
    assert session == _SESSION
    assert "NEWNYM" in command or "stem" in command
    assert '"15"' not in command  # interval is passed as a bare arg, not quoted-in
    assert "15" in command
    assert '"status": "rotating"' in result
    assert '"interval_seconds": 15' in result
    assert "socks5://127.0.0.1:9050" in result


@pytest.mark.asyncio
async def test_interval_below_minimum_is_clamped() -> None:
    sandbox = _FakeSandbox()
    set_sandbox(sandbox)

    result = await start_tor_identity_rotation.ainvoke({"interval_seconds": 1})

    assert f'"interval_seconds": {_MIN_INTERVAL_SECONDS}' in result
    assert '"requested_interval_seconds": 1' in result
    _, session = sandbox.started[0]
    assert session == _SESSION


@pytest.mark.asyncio
async def test_start_clears_any_prior_rotation_first() -> None:
    sandbox = _FakeSandbox()
    set_sandbox(sandbox)

    await start_tor_identity_rotation.ainvoke({"interval_seconds": 10})

    assert sandbox.killed == [_SESSION]
    assert len(sandbox.started) == 1


@pytest.mark.asyncio
async def test_start_tolerates_no_prior_session_to_kill() -> None:
    sandbox = _FakeSandbox()
    sandbox.kill_raises = True
    set_sandbox(sandbox)

    result = await start_tor_identity_rotation.ainvoke({"interval_seconds": 10})

    assert '"status": "rotating"' in result
    assert len(sandbox.started) == 1


@pytest.mark.asyncio
async def test_stop_kills_the_rotation_session() -> None:
    sandbox = _FakeSandbox()
    set_sandbox(sandbox)

    result = await stop_tor_identity_rotation.ainvoke({})

    assert sandbox.killed == [_SESSION]
    assert '"status": "stopped"' in result


@pytest.mark.asyncio
async def test_start_without_sandbox_returns_error() -> None:
    result = await start_tor_identity_rotation.ainvoke({"interval_seconds": 10})
    assert '"error"' in result


@pytest.mark.asyncio
async def test_stop_without_sandbox_returns_error() -> None:
    result = await stop_tor_identity_rotation.ainvoke({})
    assert '"error"' in result
