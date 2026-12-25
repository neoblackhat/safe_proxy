from __future__ import annotations

import os
import signal
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import Response, StreamingResponse

from adapters.ffi_bridge import ProxyDirective, SafeProxyBridge

PROXY_INI = os.getenv("SAFE_PROXY_INI", "configs/proxy.ini")
PROFILES_INI = os.getenv("SAFE_PROFILES_INI", "configs/profiles.ini")
SO_PATH = os.getenv("SAFE_PROXY_SO", "build/libsafe_proxy.so")

bridge = SafeProxyBridge(SO_PATH)
http_client: httpx.AsyncClient | None = None


def _handle_sighup(signum: int, frame: object) -> None:
    bridge.reload(PROXY_INI, PROFILES_INI)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    global http_client
    bridge.init(PROXY_INI, PROFILES_INI)
    signal.signal(signal.SIGHUP, _handle_sighup)

    http_client = httpx.AsyncClient(
        timeout=httpx.Timeout(120.0, connect=10.0),
        limits=httpx.Limits(max_keepalive_connections=32, max_connections=128),
    )
    try:
        yield
    finally:
        await http_client.aclose()
        bridge.shutdown()


app = FastAPI(title="Safe Proxy HTTP/SSE Adapter", lifespan=lifespan)


def _is_stream_requested(raw_body: bytes) -> bool:
    compact = (
        raw_body.replace(b" ", b"")
        .replace(b"\n", b"")
        .replace(b"\r", b"")
        .replace(b"\t", b"")
    )
    return b'"stream":true' in compact

def _build_upstream_headers(request: Request, target_url: str) -> dict[str, str]:
    headers: dict[str, str] = {"Content-Type": "application/json"}
    incoming_auth = request.headers.get("Authorization", "").strip()
    if incoming_auth:
        headers["Authorization"] = incoming_auth
        return headers

    if "127.0.0.1" in target_url or "localhost" in target_url:
        local_key = os.getenv("LOCAL_LLM_KEY", "ollama").strip()
        if local_key:
            headers["Authorization"] = f"Bearer {local_key}"
    else:
        cloud_key = os.getenv("CLOUD_LLM_KEY", "").strip()
        if cloud_key:
            headers["Authorization"] = f"Bearer {cloud_key}"
    return headers

@app.post("/admin/reload")
async def admin_reload() -> Response:
    bridge.reload(PROXY_INI, PROFILES_INI)
    return Response(content=b'{"status":"reloaded"}', media_type="application/json")


@app.get("/health")
async def health() -> Response:
    return Response(content=b'{"status":"ok"}', media_type="application/json")


@app.post("/v1/chat/completions")
async def chat_completions(request: Request) -> Response:
    assert http_client is not None
    t0 = time.perf_counter()

    raw_body = await request.body()
    pipeline = request.headers.get("X-Pipeline", "default")
    profile = request.headers.get("X-Deid-Profile")
    override_inc = request.headers.get("X-Deid-Include")
    override_exc = request.headers.get("X-Deid-Exclude")
    stream_mode = _is_stream_requested(raw_body)

    if stream_mode:
        ctx_mgr = bridge.inspect(
            raw_json=raw_body,
            pipeline=pipeline,
            profile=profile,
            override_include=override_inc,
            override_exclude=override_exc,
        )
        decision = ctx_mgr.__enter__()
        inspect_ms = (time.perf_counter() - t0) * 1000.0

        diag_headers = {
            "X-Audit-Status": decision.audit_status.name,
            "X-Routed-Model": decision.target_model,
            "X-Guard-Score": f"{decision.guard_score:.3f}",
            "X-Inspect-Latency-Ms": f"{inspect_ms:.2f}",
        }

        if decision.directive == ProxyDirective.BLOCK:
            try:
                return Response(
                    content=decision.out_payload,
                    status_code=decision.http_status,
                    headers=diag_headers,
                    media_type="application/json",
                )
            finally:
                ctx_mgr.__exit__(None, None, None)

        if decision.directive == ProxyDirective.ASK_HUMAN:
            try:
                return Response(
                    content=decision.out_payload,
                    status_code=decision.http_status,
                    headers=diag_headers,
                    media_type="application/json",
                )
            finally:
                ctx_mgr.__exit__(None, None, None)

        upstream_headers = _build_upstream_headers(request, decision.target_url)

        async def sse_generator() -> AsyncIterator[bytes]:
            try:
                async with http_client.stream(
                    "POST",
                    decision.target_url,
                    content=decision.out_payload,
                    headers=upstream_headers,
                ) as upstream_resp:
                    if upstream_resp.status_code != 200:
                        err_body = await upstream_resp.aread()
                        yield b"data: " + err_body + b"\n\ndata: [DONE]\n\n"
                        return

                    async for chunk in upstream_resp.aiter_bytes():
                        if decision.need_stream_unmask:
                            unmasked = bridge.unmask_chunk(
                                decision.vault_id, chunk, is_final=False
                            )
                            if unmasked:
                                yield unmasked
                        else:
                            yield chunk

                    if decision.need_stream_unmask:
                        tail = bridge.unmask_chunk(
                            decision.vault_id, b"", is_final=True
                        )
                        if tail:
                            yield tail
            finally:
                ctx_mgr.__exit__(None, None, None)

        return StreamingResponse(
            sse_generator(),
            headers=diag_headers,
            media_type="text/event-stream",
        )

    with bridge.inspect(
        raw_json=raw_body,
        pipeline=pipeline,
        profile=profile,
        override_include=override_inc,
        override_exclude=override_exc,
    ) as decision:
        inspect_ms = (time.perf_counter() - t0) * 1000.0
        diag_headers = {
            "X-Audit-Status": decision.audit_status.name,
            "X-Routed-Model": decision.target_model,
            "X-Guard-Score": f"{decision.guard_score:.3f}",
            "X-Inspect-Latency-Ms": f"{inspect_ms:.2f}",
        }

        if decision.directive in (ProxyDirective.BLOCK, ProxyDirective.ASK_HUMAN):
            return Response(
                content=decision.out_payload,
                status_code=decision.http_status,
                headers=diag_headers,
                media_type="application/json",
            )

        upstream_headers = _build_upstream_headers(request, decision.target_url)
        upstream_resp = await http_client.post(
            decision.target_url,
            content=decision.out_payload,
            headers=upstream_headers,
        )
        body = upstream_resp.content
        if decision.need_stream_unmask and upstream_resp.status_code == 200:
            body = bridge.unmask_chunk(decision.vault_id, body, is_final=True)

        return Response(
            content=body,
            status_code=upstream_resp.status_code,
            headers=diag_headers,
            media_type="application/json",
        )
