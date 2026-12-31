"""HTTP API Marshall X Guard.

POST /v1/evaluate                 — проверить вызов инструмента
GET  /v1/approvals/{id}           — статус подтверждения
POST /v1/approvals/{id}/approve   — человек разрешил
POST /v1/approvals/{id}/deny      — человек запретил
GET  /v1/approvals?user_id=...    — что ждёт решения
GET  /confirm/{id}                — простая страница с кнопками для человека
GET  /v1/audit/verify             — проверка целостности журнала
POST /telegram/webhook            — кнопки «Разрешить / Запретить» из Telegram (секретный заголовок)
GET  /health
"""

from __future__ import annotations

import hashlib
import hmac
import html
import os
import secrets
from urllib.parse import parse_qs, urlsplit
from pathlib import Path
from typing import Any

from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from . import __version__
from .approvals import ApprovalStore
from .audit import AuditLog, redact_arguments
from .policy import Decision, Policy, ToolCall, Verdict
from .telegram_notify import TelegramNotifier, from_env as telegram_from_env

DEFAULT_POLICY = Path(__file__).resolve().parent.parent / "policies" / "default.yaml"


class EvaluateRequest(BaseModel):
    user_id: str = Field(min_length=1, max_length=128)
    server: str = Field(min_length=1, max_length=128)
    tool: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    action_class: str | None = None
    server_risk: str = "unverified"
    server_label: str | None = Field(default=None, max_length=80)
    # Имена аргументов-путей из каталога (только добавляют проверки, ослабить ничего не могут).
    path_args: list[str] = Field(default_factory=list, max_length=16)


def create_app(
    policy: Policy | None = None,
    audit_path: str | None = None,
    api_token: str | None = None,
    approval_ttl: float = 300,
    telegram: TelegramNotifier | None | str = "env",
    insecure_dev: bool | None = None,
) -> FastAPI:
    policy = policy or Policy.from_file(os.environ.get("MARSHALL_X_GUARD_POLICY", DEFAULT_POLICY))
    audit = AuditLog(audit_path or os.environ.get("MARSHALL_X_GUARD_AUDIT", "data/audit.jsonl"))
    approvals = ApprovalStore(ttl_seconds=approval_ttl)
    token = api_token if api_token is not None else os.environ.get("MARSHALL_X_GUARD_TOKEN", "")
    if insecure_dev is None:
        insecure_dev = os.environ.get("MARSHALL_X_GUARD_INSECURE_DEV", "") == "1"
    if not token and not insecure_dev:
        # Fail closed (MARSHALL_X_RULES.md section 2): no token used to mean "no
        # auth at all", so anyone could approve a pending action over the API.
        raise RuntimeError(
            "MARSHALL_X_GUARD_TOKEN is empty: set a token (python -c \"import secrets;"
            "print(secrets.token_hex(32))\"), or MARSHALL_X_GUARD_INSECURE_DEV=1 for a local demo only"
        )
    if not insecure_dev and not os.environ.get("MARSHALL_X_GUARD_AUDIT_KEY", ""):
        # Without a key the audit checkpoint is a bare hash: whoever can write the
        # files can cut the journal and recompute it. Fail closed.
        raise RuntimeError("MARSHALL_X_GUARD_AUDIT_KEY is empty: set a secret for the audit checkpoint HMAC")
    expected_auth = f"Bearer {token}".encode()
    # Per-process key for the confirm page's anti-CSRF field (bound to one approval).
    csrf_key = secrets.token_bytes(32)

    def csrf_for(approval_id: str) -> str:
        return hmac.new(csrf_key, approval_id.encode(), hashlib.sha256).hexdigest()
    notifier = telegram_from_env(audit.path.parent) if telegram == "env" else telegram

    app = FastAPI(title="Marshall X Guard", version=__version__)

    def require_token(authorization: str = Header(default="")) -> None:
        if not token:
            return  # MARSHALL_X_GUARD_INSECURE_DEV=1: explicit local demo mode only
        if not hmac.compare_digest(authorization.encode(), expected_auth):
            raise HTTPException(status_code=401, detail="bad token")

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {"ok": True, "version": __version__}

    @app.post("/v1/evaluate", dependencies=[Depends(require_token)])
    def evaluate(req: EvaluateRequest, background: BackgroundTasks) -> dict[str, Any]:
        call = ToolCall(
            user_id=req.user_id, server=req.server, tool=req.tool, arguments=req.arguments,
            action_class=req.action_class, server_risk=req.server_risk, server_label=req.server_label,
            path_args=[a for a in req.path_args if isinstance(a, str) and len(a) <= 64],
        )
        verdict = policy.evaluate(call)
        fingerprint = redact_arguments(req.arguments)["sha256"] + ":" + call.qualified_name
        used = None
        if verdict.decision == Decision.CONFIRM:
            used = approvals.consume_approved(req.user_id, fingerprint)
            if used is not None:
                verdict = Verdict(Decision.ALLOW, verdict.action_class, verdict.reasons + ["вы уже разрешили это действие"],
                                  "Вы разрешили это действие — выполняю.", "approved_by_user")
        result = verdict.to_dict()
        if used is not None:
            result["approval_id"] = used.id
        if verdict.decision == Decision.CONFIRM:
            pending = approvals.create(req.user_id, call.qualified_name, verdict.explanation, fingerprint=fingerprint)
            result["approval_id"] = pending.id
            result["confirm_url"] = f"/confirm/{pending.id}"
            if notifier is not None and notifier.links.chat_for(req.user_id) is not None:
                result["telegram"] = True
                background.add_task(_notify, pending.id, req.user_id, verdict.explanation)
        audit.append("evaluate", {
            "user_id": req.user_id, "tool": call.qualified_name, "decision": verdict.decision.value,
            "action_class": verdict.action_class, "rule": verdict.rule, "reasons": verdict.reasons,
            "arguments": redact_arguments(req.arguments), "approval_id": result.get("approval_id"),
        })
        return result

    def _notify(approval_id: str, user_id: str, explanation: str) -> None:
        outcome = notifier.notify(approval_id, user_id, explanation)
        if outcome != "duplicate":
            # Без номера чата и текста — только факт отправки.
            audit.append("notify", {"approval_id": approval_id, "channel": "telegram", "result": outcome})

    @app.get("/v1/approvals", dependencies=[Depends(require_token)])
    def list_approvals(user_id: str) -> list[dict[str, Any]]:
        return [p.to_dict() for p in approvals.list_for(user_id)]

    @app.get("/v1/approvals/{approval_id}", dependencies=[Depends(require_token)])
    def get_approval(approval_id: str) -> dict[str, Any]:
        item = approvals.get(approval_id)
        if item is None:
            raise HTTPException(status_code=404, detail="not found")
        return item.to_dict()

    def _decide(approval_id: str, approve: bool, background: BackgroundTasks | None = None) -> dict[str, Any]:
        before = approvals.get(approval_id)
        was_pending = before is not None and before.status == "pending"
        item = approvals.decide(approval_id, approve)
        if item is None:
            raise HTTPException(status_code=404, detail="not found")
        audit.append("decision", {"approval_id": approval_id, "tool": item.tool, "user_id": item.user_id,
                                  "status": item.status, "via": "web"})
        if was_pending:
            if notifier is not None and background is not None:
                background.add_task(notifier.mark_decided, approval_id, item.status)
        return item.to_dict()

    @app.post("/v1/approvals/{approval_id}/approve", dependencies=[Depends(require_token)])
    def approve(approval_id: str, background: BackgroundTasks) -> dict[str, Any]:
        return _decide(approval_id, True, background)

    @app.post("/v1/approvals/{approval_id}/deny", dependencies=[Depends(require_token)])
    def deny(approval_id: str, background: BackgroundTasks) -> dict[str, Any]:
        return _decide(approval_id, False, background)

    @app.get("/confirm/{approval_id}", response_class=HTMLResponse)
    def confirm_page(approval_id: str) -> str:
        # Ссылка с непредсказуемым id сама по себе служит одноразовым ключом.
        item = approvals.get(approval_id)
        if item is None:
            raise HTTPException(status_code=404, detail="not found")
        tg_link = notifier.link_url(item.user_id) if notifier is not None and item.status == "pending" else None
        tg = (f'<p class=st><a class=tg href="{html.escape(tg_link)}" rel=noopener>Присылать такие запросы в Telegram</a> '
              "— ссылка действует 10 минут.</p>") if tg_link else ""
        return _CONFIRM_PAGE.format(
            text=html.escape(item.explanation), status=_STATUS_RU.get(item.status, item.status), id=html.escape(item.id),
            pending="" if item.status == "pending" else "hidden", telegram=tg,
            csrf=csrf_for(item.id),
        )

    @app.post("/confirm/{approval_id}/{choice}", response_class=HTMLResponse)
    async def confirm_click(approval_id: str, choice: str, request: Request, background: BackgroundTasks) -> str:
        if choice not in ("approve", "deny"):
            raise HTTPException(status_code=400, detail="bad choice")
        # Anti-CSRF: a form posted from another site has neither our page's token
        # nor our origin. Sec-Fetch-Site / Origin are checked when the browser sends them.
        if request.headers.get("sec-fetch-site", "") == "cross-site":
            raise HTTPException(status_code=403, detail="cross-site request")
        origin = request.headers.get("origin", "")
        if origin and origin != "null" and urlsplit(origin).netloc != request.headers.get("host", ""):
            raise HTTPException(status_code=403, detail="foreign origin")
        form = parse_qs((await request.body()).decode("utf-8", "replace"), max_num_fields=4)
        sent = (form.get("csrf") or [""])[0]
        if not hmac.compare_digest(sent.encode(), csrf_for(approval_id).encode()):
            raise HTTPException(status_code=403, detail="missing or wrong page token")
        item = await run_in_threadpool(_decide, approval_id, choice == "approve", background)
        word = {"approved": "Разрешено ✓", "denied": "Запрещено ✕", "expired": "Время вышло",
                "used": "Уже выполнено"}.get(item["status"], item["status"])
        hint = "Вернитесь в чат и напишите «готово» — агент выполнит действие." if item["status"] == "approved" else "Можно вернуться в чат."
        return ("<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
                "<body style='margin:0;background:#0f1115;color:#f2f3f5;font:18px/1.5 system-ui;padding:32px'>"
                f"<h2>{word}</h2><p>{hint}</p>")

    @app.post("/telegram/webhook")
    async def telegram_webhook(request: Request,
                               x_telegram_bot_api_secret_token: str = Header(default="")) -> dict[str, Any]:
        # Без бота или без секрета вебхук не существует; чужой запрос — 404, а не подсказка.
        if notifier is None or not notifier.secret_ok(x_telegram_bot_api_secret_token):
            raise HTTPException(status_code=404, detail="not found")
        try:
            update = await request.json()
        except ValueError:
            return {"ok": True}
        if not isinstance(update, dict):
            return {"ok": True}

        def decide(approval_id: str, approve: bool, user_id: str) -> Any:
            before = approvals.get(approval_id)
            if before is not None and before.user_id != user_id:
                raise PermissionError("not the owner")
            item = approvals.decide(approval_id, approve, user_id=user_id)
            if item is not None:
                audit.append("decision", {"approval_id": approval_id, "tool": item.tool, "user_id": item.user_id,
                                          "status": item.status, "via": "telegram"})
            return item

        outcome = await run_in_threadpool(notifier.handle_update, update, decide)
        if outcome.get("handled") in ("linked", "unlinked"):
            audit.append("telegram_link", {"result": outcome["handled"]})
        return {"ok": True}

    @app.get("/v1/audit/verify", dependencies=[Depends(require_token)])
    def audit_verify() -> dict[str, Any]:
        return audit.verify()

    return app


_STATUS_RU = {"pending": "ждёт вашего решения", "approved": "разрешено", "denied": "запрещено",
              "expired": "время вышло", "used": "выполнено"}

_CONFIRM_PAGE = """<!doctype html><html lang=ru><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1"><title>Marshall X — нужно ваше решение</title>
<style>body{{margin:0;background:#0f1115;color:#f2f3f5;font:17px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}}
main{{max-width:520px;margin:0 auto;padding:28px 18px}}.top{{color:#9aa0aa;font-size:14px}}
.card{{background:#181b22;border:1px solid #2fbf71;border-radius:16px;padding:18px;margin:18px 0;font-size:18px}}
.st{{color:#9aa0aa;font-size:15px}}.row{{display:flex;gap:12px;margin-top:18px}}form{{flex:1}}
button{{width:100%;padding:16px;border:0;border-radius:12px;font-size:18px;font-weight:600}}
.y{{background:#2fbf71;color:#06140c}}.n{{background:#262b36;color:#f2f3f5}}[hidden]{{display:none}}.tg{{color:#7cc4ff}}</style>
<main><div class=top>Marshall X · Защищено Marshall X</div><h2>Нужно ваше решение</h2>
<div class=card>{text}</div><div class=st>Статус: {status}</div>
<div class=row {pending}><form method=post action="/confirm/{id}/approve"><input type=hidden name=csrf value="{csrf}"><button class=y>Разрешить</button></form>
<form method=post action="/confirm/{id}/deny"><input type=hidden name=csrf value="{csrf}"><button class=n>Запретить</button></form></div>
<p class=st>Если вы не просили агента об этом — нажмите «Запретить».</p>{telegram}</main></html>"""

# Запуск: uvicorn --factory marshall_x_guard.api:create_app --host 0.0.0.0 --port 8787
