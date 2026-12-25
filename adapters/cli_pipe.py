from __future__ import annotations

import argparse
import json
import os
import sys

import httpx

from adapters.ffi_bridge import AuditStatus, ProxyDirective, SafeProxyBridge


def _build_openai_payload(text: str, system_prompt: str | None = None) -> bytes:
    messages = []
    if system_prompt:
        messages.append({"role": "system", "content": system_prompt})
    messages.append({"role": "user", "content": text})
    return json.dumps(
        {"model": "auto", "messages": messages, "stream": False}, ensure_ascii=False
    ).encode("utf-8")


def _extract_llm_text(raw_response: bytes) -> str:
    try:
        data = json.loads(raw_response)
        return data["choices"][0]["message"]["content"]  # type: ignore
    except (KeyError, IndexError, json.JSONDecodeError):
        return raw_response.decode("utf-8", errors="replace")


def _extract_deid_text(processed_payload: bytes) -> str:
    try:
        data = json.loads(processed_payload)
        return data["messages"][-1]["content"]  # type: ignore
    except (KeyError, IndexError, json.JSONDecodeError):
        return processed_payload.decode("utf-8", errors="replace")


def main() -> int:
    parser = argparse.ArgumentParser(description="Safe Proxy CLI Pipe Adapter")
    parser.add_argument(
        "-p", "--pipeline", default="default", help="Pipeline name from proxy.ini"
    )
    parser.add_argument(
        "--profile",
        default=None,
        help="De-ID profile override (e.g. medical_safe, code_agent)",
    )
    parser.add_argument(
        "--include", default=None, help="Comma-separated native tags to include"
    )
    parser.add_argument(
        "--exclude", default=None, help="Comma-separated native tags to exclude"
    )
    parser.add_argument("--system", default=None, help="Optional system prompt")
    parser.add_argument(
        "--deid-only",
        action="store_true",
        help="Do not call any LLM; print sanitized text to stdout and exit with audit status code",
    )
    parser.add_argument(
        "--interactive",
        action="store_true",
        help="Prompt user in /dev/tty if C core returns ASK_HUMAN (REVIEW / gray zone)",
    )
    parser.add_argument(
        "--proxy-ini", default=os.getenv("SAFE_PROXY_INI", "configs/proxy.ini")
    )
    parser.add_argument(
        "--profiles-ini", default=os.getenv("SAFE_PROFILES_INI", "configs/profiles.ini")
    )
    parser.add_argument(
        "--so-path", default=os.getenv("SAFE_PROXY_SO", "build/libsafe_proxy.so")
    )
    args = parser.parse_args()

    stdin_text = sys.stdin.read()
    if not stdin_text.strip():
        print("Error: empty stdin", file=sys.stderr)
        return 1

    bridge = SafeProxyBridge(args.so_path)
    bridge.init(args.proxy_ini, args.profiles_ini)

    try:
        raw_payload = _build_openai_payload(stdin_text, args.system)
        with bridge.inspect(
            raw_json=raw_payload,
            pipeline=args.pipeline,
            profile=args.profile,
            override_include=args.include,
            override_exclude=args.exclude,
        ) as decision:
            if args.deid_only:
                if decision.directive == ProxyDirective.BLOCK:
                    print(f"[BLOCK] {decision.audit_reason}", file=sys.stderr)
                    return 3
                sys.stdout.write(_extract_deid_text(decision.out_payload) + "\n")
                if decision.audit_status == AuditStatus.FAIL:
                    print(f"[AUDIT:FAIL] {decision.audit_reason}", file=sys.stderr)
                    return 2
                if decision.audit_status == AuditStatus.REVIEW:
                    print(f"[AUDIT:REVIEW] {decision.audit_reason}", file=sys.stderr)
                    return 4
                return 0

            if decision.directive == ProxyDirective.BLOCK:
                print(
                    f"[BLOCKED] {decision.audit_reason} (score={decision.guard_score:.2f})",
                    file=sys.stderr,
                )
                return 3

            if decision.directive == ProxyDirective.ASK_HUMAN:
                print(f"[REVIEW REQUIRED] {decision.audit_reason}", file=sys.stderr)
                if not args.interactive:
                    return 4
                try:
                    with open("/dev/tty", "r+", encoding="utf-8") as tty:
                        tty.write("Allow sending request to LLM? [y/N]: ")
                        tty.flush()
                        ans = tty.readline().strip().lower()
                        if ans not in ("y", "yes", "д", "да"):
                            print("[ABORTED BY USER]", file=sys.stderr)
                            return 3
                except OSError:
                    print(
                        "[ERROR] No /dev/tty available for interactive approval",
                        file=sys.stderr,
                    )
                    return 4

            api_key = (
                os.getenv("LOCAL_LLM_KEY", "ollama")
                if (
                    "127.0.0.1" in decision.target_url
                    or "localhost" in decision.target_url
                )
                else os.getenv("CLOUD_LLM_KEY", "")
            )
            headers = {
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            }

            with httpx.Client(timeout=120.0) as client:
                resp = client.post(
                    decision.target_url, content=decision.out_payload, headers=headers
                )
                if resp.status_code != 200:
                    print(
                        f"[UPSTREAM ERROR {resp.status_code}] {resp.text}",
                        file=sys.stderr,
                    )
                    return 1

                raw_out = resp.content
                if decision.need_stream_unmask:
                    raw_out = bridge.unmask_chunk(
                        decision.vault_id, raw_out, is_final=True
                    )

                sys.stdout.write(_extract_llm_text(raw_out) + "\n")
                return 0
    finally:
        bridge.shutdown()


if __name__ == "__main__":
    sys.exit(main())
