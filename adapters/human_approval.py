from __future__ import annotations

import asyncio
import json
import os
import sys
import uuid
from dataclasses import dataclass

import httpx
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from adapters.ffi_bridge import Decision


@dataclass(slots=True)
class ApprovalTicket:
    ticket_id: str
    future: asyncio.Future[bool]
    reason: str
    audit_status: str
    guard_score: float
    preview: str


class HumanApprovalGate:
    def __init__(self) -> None:
        self._pending: dict[str, ApprovalTicket] = {}
        self.channel = os.getenv(
            "APPROVAL_CHANNEL", "console"
        ).lower()  # telegram | webhook | console
        self.timeout_sec = float(os.getenv("APPROVAL_TIMEOUT_SEC", "120"))
        self.tg_bot_token = os.getenv("TG_BOT_TOKEN", "")
        self.tg_chat_id = os.getenv("TG_CHAT_ID", "")
        self.webhook_url = os.getenv("APPROVAL_WEBHOOK_URL", "")
        self._poller_task: asyncio.Task[None] | None = None

    def start_background_tasks(self) -> None:
        if self.channel == "telegram" and self.tg_bot_token and not self._poller_task:
            self._poller_task = asyncio.create_task(self._telegram_long_poll())

    async def stop_background_tasks(self) -> None:
        if self._poller_task:
            self._poller_task.cancel()
            try:
                await self._poller_task
            except asyncio.CancelledError:
                pass
            self._poller_task = None

        for ticket in list(self._pending.values()):
            if not ticket.future.done():
                ticket.future.set_result(False)
        self._pending.clear()

    def resolve(self, ticket_id: str, approved: bool) -> bool:
        ticket = self._pending.get(ticket_id)
        if not ticket or ticket.future.done():
            return False
        ticket.future.set_result(approved)
        return True

    async def request_approval(
        self, decision: Decision, http_client: httpx.AsyncClient
    ) -> bool:
        ticket_id = uuid.uuid4().hex[:8]
        loop = asyncio.get_running_loop()
        future: asyncio.Future[bool] = loop.create_future()

        preview = self._extract_preview(decision.out_payload)
        ticket = ApprovalTicket(
            ticket_id=ticket_id,
            future=future,
            reason=decision.audit_reason or "Policy gray zone / REVIEW status",
            audit_status=decision.audit_status.name,
            guard_score=decision.guard_score,
            preview=preview,
        )
        self._pending[ticket_id] = ticket

        try:
            if self.channel == "telegram":
                await self._dispatch_telegram(ticket, http_client)
            elif self.channel == "webhook":
                await self._dispatch_webhook(ticket, http_client)
            else:
                await self._dispatch_console(ticket)

            return await asyncio.wait_for(future, timeout=self.timeout_sec)
        except asyncio.TimeoutError:
            return False
        finally:
            self._pending.pop(ticket_id, None)

    @staticmethod
    def _extract_preview(payload: bytes, limit: int = 350) -> str:
        try:
            data = json.loads(payload)
            content = data.get("messages", [{}])[-1].get("content", "")
            text = str(content)
        except (json.JSONDecodeError, TypeError, IndexError):
            text = payload.decode("utf-8", errors="replace")
        return (text[:limit] + "...") if len(text) > limit else text

    async def _dispatch_telegram(
        self, ticket: ApprovalTicket, client: httpx.AsyncClient
    ) -> None:
        if not self.tg_bot_token or not self.tg_chat_id:
            raise RuntimeError(
                "TG_BOT_TOKEN and TG_CHAT_ID must be set for telegram approval channel"
            )

        msg_text = (
            f"Safe Proxy Approval Required [{ticket.ticket_id}]\n"
            f"Audit: {ticket.audit_status} | GuardScore: {ticket.guard_score:.2f}\n"
            f"Reason: {ticket.reason}\n\n"
            f"Sanitized Preview:\n{ticket.preview}"
        )
        url = f"https://telegram.org{self.tg_bot_token}/sendMessage"
        payload = {
            "chat_id": self.tg_chat_id,
            "text": msg_text,
            "reply_markup": {
                "inline_keyboard": [
                    [
                        {
                            "text": "Approve",
                            "callback_data": f"approve:{ticket.ticket_id}",
                        },
                        {
                            "text": "Reject",
                            "callback_data": f"reject:{ticket.ticket_id}",
                        },
                    ]
                ]
            },
        }
        resp = await client.post(url, json=payload)
        resp.raise_for_status()

    async def _dispatch_webhook(
        self, ticket: ApprovalTicket, client: httpx.AsyncClient
    ) -> None:
        if not self.webhook_url:
            raise RuntimeError(
                "APPROVAL_WEBHOOK_URL must be set for webhook approval channel"
            )

        await client.post(
            self.webhook_url,
            json={
                "ticket_id": ticket.ticket_id,
                "audit_status": ticket.audit_status,
                "guard_score": ticket.guard_score,
                "reason": ticket.reason,
                "preview": ticket.preview,
            },
        )

    async def _dispatch_console(self, ticket: ApprovalTicket) -> None:
        def _prompt_tty() -> bool:
            try:
                with open("/dev/tty", "r+", encoding="utf-8") as tty:
                    tty.write(
                        f"\n[APPROVAL:{ticket.ticket_id}] Audit={ticket.audit_status} "
                        f"Score={ticket.guard_score:.2f} Reason='{ticket.reason}'\n"
                        f"Preview: {ticket.preview}\n"
                        f"Forward to LLM? [y/N]: "
                    )
                    tty.flush()
                    ans = tty.readline().strip().lower()
                    return ans in ("y", "yes")
            except OSError:
                print(
                    f"[APPROVAL:{ticket.ticket_id}] No /dev/tty attached; auto-rejecting.",
                    file=sys.stderr,
                )
                return False

        approved = await asyncio.to_thread(_prompt_tty)
        self.resolve(ticket.ticket_id, approved)

    async def _telegram_long_poll(self) -> None:
        offset = 0
        base_url = f"https://telegram.org{self.tg_bot_token}"
        async with httpx.AsyncClient(timeout=35.0) as poll_client:
            while True:
                try:
                    resp = await poll_client.get(
                        f"{base_url}/getUpdates",
                        params={
                            "offset": offset,
                            "timeout": 25,
                            "allowed_updates": ["callback_query"],
                        },
                    )
                    data = resp.json()
                    for update in data.get("result", []):
                        offset = update["update_id"] + 1
                        cb = update.get("callback_query")
                        if not cb:
                            continue
                        cb_data = cb.get("data", "")
                        if ":" not in cb_data:
                            continue
                        action, ticket_id = cb_data.split(":", 1)
                        if action in ("approve", "reject"):
                            ok = self.resolve(ticket_id, action == "approve")
                            ack = (
                                "Approved"
                                if (ok and action == "approve")
                                else "Rejected or Expired"
                            )
                            await poll_client.post(
                                f"{base_url}/answerCallbackQuery",
                                json={"callback_query_id": cb["id"], "text": ack},
                            )
                except asyncio.CancelledError:
                    raise
                except Exception as error:  # noqa: BLE001
                    print(f"[APPROVAL:{ticket_id}] Error: {error}", file=sys.stderr)
                    await asyncio.sleep(2.0)


approval_gate = HumanApprovalGate()
approval_router = APIRouter(prefix="/admin/approvals", tags=["approvals"])


@approval_router.get("/pending")
async def list_pending_approvals() -> JSONResponse:
    items = [
        {
            "ticket_id": t.ticket_id,
            "audit_status": t.audit_status,
            "guard_score": t.guard_score,
            "reason": t.reason,
            "preview": t.preview,
        }
        for t in approval_gate._pending.values()
    ]
    return JSONResponse(content={"pending": items})


@approval_router.post("/{ticket_id}/approve")
async def http_approve_ticket(ticket_id: str) -> JSONResponse:
    if approval_gate.resolve(ticket_id, True):
        return JSONResponse(content={"status": "approved", "ticket_id": ticket_id})
    return JSONResponse(
        status_code=404, content={"error": "Ticket not found or expired"}
    )


@approval_router.post("/{ticket_id}/reject")
async def http_reject_ticket(ticket_id: str) -> JSONResponse:
    if approval_gate.resolve(ticket_id, False):
        return JSONResponse(content={"status": "rejected", "ticket_id": ticket_id})
    return JSONResponse(
        status_code=404, content={"error": "Ticket not found or expired"}
    )


@approval_router.post("/webhook/telegram")
async def telegram_webhook_callback(request: Request) -> JSONResponse:
    body = await request.json()
    cb = body.get("callback_query", {})
    cb_data = cb.get("data", "")
    if ":" in cb_data:
        action, ticket_id = cb_data.split(":", 1)
        if action in ("approve", "reject"):
            approval_gate.resolve(ticket_id, action == "approve")
    return JSONResponse(content={"ok": True})
