from __future__ import annotations

import json
import os
import sys
from typing import Any

import httpx

from adapters.ffi_bridge import ProxyDirective, SafeProxyBridge

PROXY_INI = os.getenv("SAFE_PROXY_INI", "configs/proxy.ini")
PROFILES_INI = os.getenv("SAFE_PROFILES_INI", "configs/profiles.ini")
SO_PATH = os.getenv("SAFE_PROXY_SO", "build/libsafe_proxy.so")

TOOLS_MANIFEST = [
    {
        "name": "safe_sanitize",
        "description": (
            "De-identifies text (source code, medical records, logs) via the native C11 core "
            "using a specified policy profile and returns the sanitized text along with the audit status (PASS/REVIEW/FAIL)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Raw input text to sanitize"},
                "profile": {
                    "type": "string",
                    "description": "Profile name from profiles.ini (e.g., code_agent, medical_safe)",
                    "default": "medical_safe",
                },
                "include": {
                    "type": "string",
                    "description": "Optional comma-separated tags to include (PERSON, ADDRESS, PHONE, SECRETS, DATE...)",
                },
                "exclude": {
                    "type": "string",
                    "description": "Optional comma-separated tags to exclude (DATE, NER_LOC...)",
                },
            },
            "required": ["text"],
        },
    },
    {
        "name": "safe_route_ask",
        "description": (
            "Routes a prompt to the optimal LLM (local Qwen/Llama or cloud) through the Safe Proxy: "
            "inspects for prompt injections, masks secrets/PII before egress, and restores them in the response."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "prompt": {
                    "type": "string",
                    "description": "User prompt or code snippet",
                },
                "system": {
                    "type": "string",
                    "description": "System instruction",
                    "default": "",
                },
                "pipeline": {
                    "type": "string",
                    "description": "Routing pipeline from proxy.ini (e.g., default, med_summary)",
                    "default": "default",
                },
                "profile": {
                    "type": "string",
                    "description": "De-identification profile override",
                },
            },
            "required": ["prompt"],
        },
    },
]


def _send_jsonrpc(
    msg_id: Any,
    result: dict[str, Any] | None = None,
    error: dict[str, Any] | None = None,
) -> None:
    response: dict[str, Any] = {"jsonrpc": "2.0", "id": msg_id}
    if error is not None:
        response["error"] = error
    else:
        response["result"] = result
    sys.stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _extract_sanitized_message(out_payload: bytes) -> str:
    try:
        parsed = json.loads(out_payload)
        return parsed["messages"][-1]["content"]  # type: ignore
    except (KeyError, IndexError, json.JSONDecodeError):
        return out_payload.decode("utf-8", errors="replace")


def _extract_assistant_reply(raw_response: bytes) -> str:
    try:
        parsed = json.loads(raw_response)
        return parsed["choices"][0]["message"]["content"]  # type: ignore
    except (KeyError, IndexError, json.JSONDecodeError):
        return raw_response.decode("utf-8", errors="replace")


def _handle_tool_call(
    bridge: SafeProxyBridge, http: httpx.Client, name: str, args: dict[str, Any]
) -> dict[str, Any]:
    if name == "safe_sanitize":
        text = args.get("text", "")
        profile = args.get("profile", "medical_safe")
        inc = args.get("include")
        exc = args.get("exclude")

        req_bytes = json.dumps(
            {"messages": [{"role": "user", "content": text}]}, ensure_ascii=False
        ).encode("utf-8")
        with bridge.inspect(
            raw_json=req_bytes,
            pipeline="default",
            profile=profile,
            override_include=inc,
            override_exclude=exc,
        ) as dec:
            if dec.directive == ProxyDirective.BLOCK:
                return {
                    "isError": True,
                    "content": [
                        {"type": "text", "text": f"BLOCKED: {dec.audit_reason}"}
                    ],
                }

            clean_text = _extract_sanitized_message(dec.out_payload)
            meta = f"[Audit: {dec.audit_status.name} | GuardScore: {dec.guard_score:.2f} | Reason: {dec.audit_reason or 'ok'}]"
            return {
                "isError": False,
                "content": [{"type": "text", "text": f"{meta}\n{clean_text}"}],
            }

    if name == "safe_route_ask":
        prompt = args.get("prompt", "")
        system = args.get("system", "")
        pipeline = args.get("pipeline", "default")
        profile = args.get("profile")

        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})

        req_bytes = json.dumps(
            {"model": "auto", "messages": messages, "stream": False}, ensure_ascii=False
        ).encode("utf-8")
        with bridge.inspect(
            raw_json=req_bytes, pipeline=pipeline, profile=profile
        ) as dec:
            if dec.directive == ProxyDirective.BLOCK:
                return {
                    "isError": True,
                    "content": [
                        {
                            "type": "text",
                            "text": f"Security Policy Block: {dec.audit_reason}",
                        }
                    ],
                }
            if dec.directive == ProxyDirective.ASK_HUMAN:
                return {
                    "isError": True,
                    "content": [
                        {
                            "type": "text",
                            "text": f"Human Approval Required ({dec.audit_status.name}): {dec.audit_reason}",
                        }
                    ],
                }

            api_key = (
                os.getenv("LOCAL_LLM_KEY", "ollama")
                if ("127.0.0.1" in dec.target_url or "localhost" in dec.target_url)
                else os.getenv("CLOUD_LLM_KEY", "")
            )
            resp = http.post(
                dec.target_url,
                content=dec.out_payload,
                headers={
                    "Authorization": f"Bearer {api_key}",
                    "Content-Type": "application/json",
                },
            )
            if resp.status_code != 200:
                return {
                    "isError": True,
                    "content": [
                        {
                            "type": "text",
                            "text": f"Upstream LLM error {resp.status_code}: {resp.text}",
                        }
                    ],
                }

            raw_out = resp.content
            if dec.need_stream_unmask:
                raw_out = bridge.unmask_chunk(dec.vault_id, raw_out, is_final=True)

            reply = _extract_assistant_reply(raw_out)
            return {
                "isError": False,
                "content": [{"type": "text", "text": reply}],
            }

    return {
        "isError": True,
        "content": [{"type": "text", "text": f"Unknown tool: {name}"}],
    }


def main() -> None:
    bridge = SafeProxyBridge(SO_PATH)
    bridge.init(PROXY_INI, PROFILES_INI)
    http = httpx.Client(timeout=120.0)

    try:
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue

            msg_id = msg.get("id")
            method = msg.get("method", "")
            params = msg.get("params") or {}

            if method == "initialize":
                _send_jsonrpc(
                    msg_id,
                    {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "safe-proxy-mcp", "version": "1.0.0"},
                    },
                )
            elif method == "notifications/initialized":
                continue
            elif method == "tools/list":
                _send_jsonrpc(msg_id, {"tools": TOOLS_MANIFEST})
            elif method == "tools/call":
                tool_name = params.get("name", "")
                tool_args = params.get("arguments") or {}
                res = _handle_tool_call(bridge, http, tool_name, tool_args)
                _send_jsonrpc(msg_id, res)
            elif msg_id is not None:
                _send_jsonrpc(
                    msg_id,
                    error={"code": -32601, "message": f"Method not found: {method}"},
                )
    finally:
        http.close()
        bridge.shutdown()


if __name__ == "__main__":
    main()
