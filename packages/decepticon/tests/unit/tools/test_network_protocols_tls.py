"""TLS verification contract of the HTTP reconnaissance helper."""

from __future__ import annotations

import asyncio
from typing import Any

import aiohttp
import pytest

from decepticon.tools.network.protocols import http_recon


@pytest.mark.parametrize("use_https", [False, True])
@pytest.mark.parametrize("verify_ssl", [False, True])
def test_verify_ssl_applies_even_when_the_first_hop_is_plain_http(
    monkeypatch: pytest.MonkeyPatch, use_https: bool, verify_ssl: bool
) -> None:
    # aiohttp reuses this ``ssl`` value for every redirect hop, so a plain-HTTP
    # start must not switch verification off for a later HTTPS hop.
    seen: list[Any] = []

    def fake_get(self: aiohttp.ClientSession, url: str, **kwargs: Any) -> Any:
        seen.append(kwargs["ssl"])
        raise aiohttp.ClientError("stop before any network traffic")

    monkeypatch.setattr(aiohttp.ClientSession, "get", fake_get)
    asyncio.run(http_recon("target.invalid", use_https=use_https, verify_ssl=verify_ssl))

    assert seen == [verify_ssl]
