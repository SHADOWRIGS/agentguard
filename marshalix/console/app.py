"""HTML console – Jinja2 UI on top of the gateway API."""

from __future__ import annotations

import json
import pathlib

import httpx
from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

router = APIRouter()

_TEMPLATES_DIR = pathlib.Path(__file__).parent / "templates"
templates = Jinja2Templates(directory=str(_TEMPLATES_DIR))

API_BASE = "http://127.0.0.1:8000"


@router.get("/", response_class=HTMLResponse)
async def dashboard(request: Request):
    async with httpx.AsyncClient(base_url=API_BASE) as c:
        resp = await c.get("/api/cases")
        cases = resp.json() if resp.status_code == 200 else []
    return templates.TemplateResponse("dashboard.html", {"request": request, "cases": cases})


@router.get("/cases/new", response_class=HTMLResponse)
async def new_case_form(request: Request):
    return templates.TemplateResponse("new_case.html", {"request": request, "error": None})


@router.post("/cases", response_class=HTMLResponse)
async def create_case(
    request: Request,
    intent: str = Form(...),
    tenant_id: str = Form("default"),
    input_json: str = Form("{}"),
):
    try:
        payload = json.loads(input_json)
    except json.JSONDecodeError as exc:
        return templates.TemplateResponse(
            "new_case.html", {"request": request, "error": f"Invalid JSON: {exc}"}
        )

    body = {"intent": intent, "tenant_id": tenant_id, "input": payload}
    async with httpx.AsyncClient(base_url=API_BASE, timeout=30.0) as c:
        resp = await c.post("/api/cases", json=body)

    if resp.status_code != 200:
        return templates.TemplateResponse(
            "new_case.html", {"request": request, "error": resp.text}
        )

    data = resp.json()
    return RedirectResponse(url=f"/cases/{data['case_id']}", status_code=303)


@router.get("/cases/{case_id}", response_class=HTMLResponse)
async def case_detail(request: Request, case_id: str):
    async with httpx.AsyncClient(base_url=API_BASE) as c:
        resp = await c.get(f"/api/cases/{case_id}")
    if resp.status_code != 200:
        return RedirectResponse(url="/", status_code=303)

    data = resp.json()
    return templates.TemplateResponse(
        "case_detail.html",
        {
            "request": request,
            "case_id": case_id,
            "timeline": data.get("vault_entries", []),
            "replay_result": None,
        },
    )


@router.post("/cases/{case_id}/replay", response_class=HTMLResponse)
async def replay_case(request: Request, case_id: str):
    async with httpx.AsyncClient(base_url=API_BASE, timeout=30.0) as c:
        resp = await c.post(f"/api/cases/{case_id}/replay")
        entries_resp = await c.get(f"/api/cases/{case_id}")

    replay_result = resp.json() if resp.status_code == 200 else None
    entries = entries_resp.json().get("vault_entries", []) if entries_resp.status_code == 200 else []

    return templates.TemplateResponse(
        "case_detail.html",
        {
            "request": request,
            "case_id": case_id,
            "timeline": entries,
            "replay_result": replay_result,
        },
    )


@router.get("/cases/{case_id}/export")
async def export_case(case_id: str):
    async with httpx.AsyncClient(base_url=API_BASE) as c:
        resp = await c.get(f"/api/cases/{case_id}/export")
    from fastapi.responses import JSONResponse

    return JSONResponse(content=resp.json(), status_code=resp.status_code)
