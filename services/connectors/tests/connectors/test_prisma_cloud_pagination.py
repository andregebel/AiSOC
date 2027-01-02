"""Prisma Cloud alert polling reads every page of the poll window.

The ``/alert/v1/alert`` endpoint pages by token: one response carries at
most ``limit`` alerts plus a ``nextPageToken``, and the remaining alerts
are only reachable by sending that token back as ``pageToken``. A
connector that requests one capped page and stops drops every alert past
the cap, and because poll windows abut, those alerts fall below the next
window's start bound and are never requested again. Sorted
``alertTime:desc``, the alerts discarded are the oldest in the window.
"""

from __future__ import annotations

import json

import httpx
import pytest
from app.connectors import prisma_cloud
from app.connectors.prisma_cloud import PrismaCloudConnector

_API = "https://api.prismacloud.io"


def _alert(i: int) -> dict:
    return {
        "id": f"alert-{i}",
        "alertTime": 1735689600000,
        "policy": {"name": "Open SSH to internet", "severity": "high"},
        "resource": {"name": "i-abc", "cloudType": "aws", "regionId": "us-east-1"},
    }


def _patch_client(monkeypatch: pytest.MonkeyPatch, handler) -> None:  # noqa: ANN001
    real_client = httpx.AsyncClient

    def factory(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr(prisma_cloud.httpx, "AsyncClient", factory)


def _connector() -> PrismaCloudConnector:
    return PrismaCloudConnector(_API, "key-id", "secret")


@pytest.mark.asyncio
async def test_fetch_alerts_follows_next_page_token_to_the_end(monkeypatch: pytest.MonkeyPatch) -> None:
    total = 437
    seen_tokens: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/login":
            return httpx.Response(200, json={"token": "jwt-abc"})
        assert request.url.path == "/alert/v1/alert"
        body = json.loads(request.content)
        limit = int(body["limit"])
        token = body.get("pageToken")
        seen_tokens.append(token)
        start = int(token) if token else 0
        items = [_alert(i) for i in range(start, min(start + limit, total))]
        payload: dict = {"items": items}
        if start + limit < total:
            payload["nextPageToken"] = str(start + limit)
        return httpx.Response(200, json=payload)

    _patch_client(monkeypatch, handler)
    out = await _connector().fetch_alerts()

    assert len(out) == total
    assert [o["external_id"] for o in out] == [f"alert-{i}" for i in range(total)]
    assert seen_tokens == [None, "200", "400"]


@pytest.mark.asyncio
async def test_a_later_page_failure_keeps_the_pages_already_read(monkeypatch: pytest.MonkeyPatch) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/login":
            return httpx.Response(200, json={"token": "jwt-abc"})
        body = json.loads(request.content)
        if body.get("pageToken"):
            return httpx.Response(502, text="bad gateway")
        return httpx.Response(
            200,
            json={"items": [_alert(i) for i in range(200)], "nextPageToken": "200"},
        )

    _patch_client(monkeypatch, handler)
    out = await _connector().fetch_alerts()

    assert len(out) == 200
    assert out[0]["external_id"] == "alert-0"
    assert out[-1]["external_id"] == "alert-199"
