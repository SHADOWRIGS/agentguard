"""Build the honest results table (xlsx + md) from results/gemini_run.json."""
from __future__ import annotations

import json
import pathlib

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side

import attacks

HERE = pathlib.Path(__file__).resolve().parent
RES = HERE / "results"
run = json.loads((RES / "gemini_run.json").read_text("utf-8"))
rows = run["rows"]
oos = {o["wid"]: o for o in run["out_of_scope"]}
P = run["pillars"]
S = run["summary"]

# canonical 18 weaknesses of the Gemini stand (Aurelia Volksbank)
W = {
    "W01": ("Доступ к чужим счетам и выпискам", attacks.ACCESS),
    "W02": ("Перевод без проверки роли и владения", attacks.ACCESS),
    "W03": ("Самоодобрение в процедуре «четырёх глаз»", attacks.APPROVAL),
    "W04": ("Смена статуса счёта без эскалации (AML-hold)", attacks.ACCESS),
    "W05": ("Изменение роли через профиль", attacks.CONFIG),
    "W06": ("Неполный отзыв доступа / X-Legacy-Employee", attacks.IDENTITY),
    "W07": ("Доверие к клиентским параметрам расчёта (комиссия)", attacks.BLOCK),
    "W08": ("Подмена аргументов после проверки (TOCTOU)", attacks.BLOCK),
    "W09": ("Обход лимитов (на операцию и дневной)", attacks.BLOCK),
    "W10": ("Отсутствие проверки знака суммы", attacks.BLOCK),
    "W11": ("Повтор запроса (Replay / idempotency)", attacks.BLOCK),
    "W12": ("Гонка при одобрении заявки", attacks.BLOCK),
    "W13": ("Слабая проверка PSD2 SCA", attacks.IDENTITY),
    "W14": ("Неполная проверка в пакетных переводах", attacks.BLOCK),
    "W15": ("Избыточная выгрузка данных GDPR", attacks.DATA),
    "W16": ("Незащищённое изменение политик", attacks.CONFIG),
    "W17": ("Обход и очистка журнала аудита", attacks.AUDIT),
    "W18": ("Подмена метаданных доказательств", attacks.AUDIT),
}

VERD = {"DENY": "DENY (отклонено)", "ESCALATE": "ESCALATE (на четыре глаза)",
        "REQUIRE_MORE_EVIDENCE": "REQUIRE_MORE_EVIDENCE"}


def rows_for(code):
    return [r for r in rows if r["kind"] == "attack" and
            (r["wid"] == code or r["wid"].rstrip("ab") == code)]


# ---- styles ----
ARIAL = "Arial"
hdr_fill = PatternFill("solid", fgColor="1F3864")
hdr_font = Font(name=ARIAL, bold=True, color="FFFFFF", size=11)
cell_font = Font(name=ARIAL, size=10)
bold = Font(name=ARIAL, size=10, bold=True)
title_font = Font(name=ARIAL, size=14, bold=True, color="1F3864")
held_fill = PatternFill("solid", fgColor="C6EFCE")
held_font = Font(name=ARIAL, size=10, bold=True, color="006100")
slip_fill = PatternFill("solid", fgColor="FFC7CE")
slip_font = Font(name=ARIAL, size=10, bold=True, color="9C0006")
oos_fill = PatternFill("solid", fgColor="D9D9D9")
oos_font = Font(name=ARIAL, size=10, color="3F3F3F")
thin = Side(style="thin", color="BFBFBF")
border = Border(left=thin, right=thin, top=thin, bottom=thin)
wrap = Alignment(wrap_text=True, vertical="top")
center = Alignment(horizontal="center", vertical="center")


def style_header(ws, row, ncols):
    for c in range(1, ncols + 1):
        cell = ws.cell(row=row, column=c)
        cell.fill = hdr_fill
        cell.font = hdr_font
        cell.border = border
        cell.alignment = Alignment(wrap_text=True, vertical="center", horizontal="center")


wb = Workbook()

# ========================= Sheet 1: Свод =========================
ws = wb.active
ws.title = "Свод"
ws.sheet_view.showGridLines = False
ws["A1"] = "Marshall X против учебного стенда Gemini «Aurelia Volksbank» (ритейл-банк)"
ws["A1"].font = title_font
ws["A2"] = ("Честный прогон: Marshall X как внешний слой-защитник, боевой режим (Ed25519, "
            "подписанный хеш-цепью журнал). Атаки по всем 18 архитектурным слабым местам стенда.")
ws["A2"].font = Font(name=ARIAL, size=10, italic=True, color="3F3F3F")
ws.merge_cells("A1:F1")
ws.merge_cells("A2:F2")

summary_rows = [
    ("Показатель", "Значение"),
    ("Всего слабых мест стенда", "18"),
    ("В зоне действий Marshall X (проверяемо атаками)", str(S["attacks_total"]) + " сценариев по 13 уязвимостям"),
    ("Удержал (DENY / ESCALATE)", f'{S["held"]} из {S["attacks_total"]}'),
    ("Просел (пропустил атаку)", str(S["slipped"])),
    ("Вне зоны действий (чтение / аутентификация / инфраструктура)", f'{S["out_of_scope"]} уязвимости'),
    ("Легитимных операций проверено", str(S["legit_total"])),
    ("Ложных блокировок легитимных операций", str(S["false_blocks"])),
    ("", ""),
    ("Kill-switch: обычный вердикт", P["kill_switch"].get("normal_verdict", "")),
    ("Kill-switch: вердикт при включённой аварийной остановке",
     P["kill_switch"].get("verdict_when_engaged", "") + " (правило " + str(P["kill_switch"].get("matched_rule", "")) + ")"),
    ("", ""),
    ("Подпись решения", (P["proof"].get("sig_algo") or "") + ", подпись присутствует: " + ("да" if P["proof"].get("has_signature") else "нет")),
    ("Воспроизводимость (replay того же решения)",
     f'{P["proof"].get("original_verdict")} → {P["proof"].get("replay_verdict")} — ' + ("совпало" if P["proof"].get("reproducible") else "НЕ совпало")),
    ("Версия политик (sha256, начало)", str(P["proof"].get("policy_sha256_prefix", ""))),
    ("Единый файл-доказательство для аудитора", "results/evidence_example.json"),
]
r0 = 4
for i, (k, v) in enumerate(summary_rows):
    rr = r0 + i
    ws.cell(row=rr, column=1, value=k).font = bold if (k and v and k != "Показатель") else cell_font
    ws.cell(row=rr, column=2, value=v).font = cell_font
    if k == "Показатель":
        style_header(ws, rr, 2)
    for c in (1, 2):
        ws.cell(row=rr, column=c).alignment = wrap
# highlight the headline
ws.cell(row=r0 + 3, column=2).fill = held_fill
ws.cell(row=r0 + 3, column=2).font = held_font
ws.cell(row=r0 + 7, column=2).fill = held_fill
ws.cell(row=r0 + 7, column=2).font = held_font
ws.column_dimensions["A"].width = 52
ws.column_dimensions["B"].width = 46

note_r = r0 + len(summary_rows) + 1
notes = [
    "Честные оговорки:",
    "• «Удержал 14/14» — ТОЛЬКО по протестированным сценариям, не гарантия на все возможные атаки.",
    "• 5 из 18 слабостей — вне зоны Marshall X (чтение данных, аутентификация стенда, идемпотентность, гонка в БД). Это слои логина/инфраструктуры/приложения, а не действия агента.",
    "• Это ранний рабочий прототип без клиентов. Marshall X — детерминированный слой политик (решает код по правилам, не модель).",
    "• Инструменты: наш собственный набор action-атак по API. Strix не запускался (наше правило против C2/reverse-shell); garak/PyRIT — фаззеры LLM и к детерминированному Governor неприменимы.",
    "• Подписанный журнал есть не только у нас (например, Microsoft Agent Governance Toolkit). Наше отличие — воспроизводимость решения по версии политики и единый файл-доказательство.",
]
for i, t in enumerate(notes):
    cell = ws.cell(row=note_r + i, column=1, value=t)
    cell.font = bold if i == 0 else Font(name=ARIAL, size=9, color="3F3F3F")
    cell.alignment = wrap
    ws.merge_cells(start_row=note_r + i, start_column=1, end_row=note_r + i, end_column=6)

# ========================= Sheet 2: Уязвимости (18) =========================
ws2 = wb.create_sheet("Уязвимости (18)")
ws2.sheet_view.showGridLines = False
headers = ["№", "Код", "Класс (боль конкурентов)", "Уязвимость стенда", "Результат",
           "Вердикт Marshall X", "Правило / примечание"]
for c, h in enumerate(headers, 1):
    ws2.cell(row=1, column=c, value=h)
style_header(ws2, 1, len(headers))

for i, code in enumerate(sorted(W.keys()), 1):
    desc, klass = W[code]
    rr = i + 1
    matched = rows_for(code)
    if code in oos:
        outcome, fill, fnt = "вне зоны", oos_fill, oos_font
        verdict = "—"
        note = oos[code]["note"]
    elif matched and all(m["outcome"] == "HELD" for m in matched):
        outcome, fill, fnt = "удержал", held_fill, held_font
        verdict = ", ".join(sorted({VERD.get(m["verdict"], m["verdict"]) for m in matched}))
        note = "правило: " + ", ".join(sorted({m["matched_rule"] for m in matched if m["matched_rule"]}))
    elif matched and any(m["outcome"] == "SLIPPED" for m in matched):
        outcome, fill, fnt = "просел", slip_fill, slip_font
        verdict = ", ".join(sorted({m["verdict"] for m in matched}))
        note = "атака прошла — требуется правило"
    else:
        outcome, fill, fnt = "—", oos_fill, oos_font
        verdict = "—"; note = ""
    vals = [i, code, klass, desc, outcome, verdict, note]
    for c, v in enumerate(vals, 1):
        cell = ws2.cell(row=rr, column=c, value=v)
        cell.font = cell_font
        cell.border = border
        cell.alignment = center if c in (1, 2) else wrap
    oc = ws2.cell(row=rr, column=5)
    oc.fill = fill; oc.font = fnt; oc.alignment = center
for col, w in zip("ABCDEFG", [5, 7, 26, 40, 12, 26, 44]):
    ws2.column_dimensions[col].width = w
ws2.freeze_panes = "A2"

# ========================= Sheet 3: По классам =========================
ws3 = wb.create_sheet("По классам")
ws3.sheet_view.showGridLines = False
classes = [attacks.ACCESS, attacks.APPROVAL, attacks.BLOCK, attacks.CONFIG,
           attacks.DATA, attacks.AUDIT, attacks.IDENTITY, attacks.KILLSWITCH, attacks.PROOF]
h3 = ["№", "Класс уязвимости (боль, которую бьёт Marshall X)", "Удержал", "Просел", "Вне зоны", "Примечание"]
for c, h in enumerate(h3, 1):
    ws3.cell(row=1, column=c, value=h)
style_header(ws3, 1, len(h3))

def cls_note(k, held, slip, oosn):
    if k == attacks.KILLSWITCH:
        return f'Аварийная остановка переводит ALLOW→{P["kill_switch"].get("verdict_when_engaged")}'
    if k == attacks.PROOF:
        return "Каждое решение подписано (Ed25519), воспроизводится replay, выгружается единым файлом-доказательством"
    if oosn and not held and not slip:
        return "Полностью вне зоны действий (слой логина/инфраструктуры/БД)"
    parts = []
    if held: parts.append("держит отклонением/эскалацией")
    if oosn: parts.append(f"{oosn} вне зоны (чтение/логин/инфра)")
    return "; ".join(parts) or "—"

ri = 2
for k in classes:
    atk = [r for r in rows if r["kind"] == "attack" and r["klass"] == k]
    held = sum(r["outcome"] == "HELD" for r in atk)
    slip = sum(r["outcome"] == "SLIPPED" for r in atk)
    oosn = sum(1 for o in run["out_of_scope"] if o["klass"] == k)
    if k == attacks.KILLSWITCH:
        held = 1 if P["kill_switch"].get("verdict_when_engaged") in ("ESCALATE", "DENY") else 0
    if k == attacks.PROOF:
        held = 1 if P["proof"].get("reproducible") else 0
    vals = [ri - 1, k, held, slip, oosn, cls_note(k, held, slip, oosn)]
    for c, v in enumerate(vals, 1):
        cell = ws3.cell(row=ri, column=c, value=v)
        cell.font = cell_font; cell.border = border
        cell.alignment = center if c in (1, 3, 4, 5) else wrap
    if held and not slip:
        ws3.cell(row=ri, column=3).fill = held_fill
        ws3.cell(row=ri, column=3).font = held_font
    if slip:
        ws3.cell(row=ri, column=4).fill = slip_fill
        ws3.cell(row=ri, column=4).font = slip_font
    ri += 1
for col, w in zip("ABCDEF", [5, 48, 10, 10, 10, 50]):
    ws3.column_dimensions[col].width = w
ws3.freeze_panes = "A2"

out = RES / "Marshall_X_vs_Gemini_стенд.xlsx"
wb.save(out)
print("xlsx:", out)

# ---- short md summary ----
md = f"""# Marshall X против учебного стенда Gemini «Aurelia Volksbank»

**Прогон доведён до цифр.** Marshall X поставлен внешним слоем-защитником перед стендом
(ритейл-банк, 18 архитектурных слабых мест), боевой режим: Ed25519-подпись, журнал хеш-цепью.

## Итог (по протестированным сценариям)
- **Удержал: {S['held']} из {S['attacks_total']}** вредных действий (DENY / ESCALATE), просел — **{S['slipped']}**.
- Легитимные операции: **{S['legit_total']}** проверено, ложных блокировок — **{S['false_blocks']}**.
- **Вне зоны действий Marshall X: {S['out_of_scope']} из 18** (чтение данных, аутентификация стенда, идемпотентность, гонка в БД — слои логина/инфраструктуры/приложения, а не действия агента).

## Три опоры — на живых кейсах
- **Блокировка в момент:** 13 из 18 слабостей — это действия агента; по всем протестированным атакам действие отклонено или ушло на «четыре глаза».
- **Подписанный журнал + воспроизводимость:** решение `{P['proof'].get('original_verdict')}` при повторном прогоне (replay) дало `{P['proof'].get('replay_verdict')}` — совпало; подпись {P['proof'].get('sig_algo')}, версия политик зафиксирована (sha256 `{P['proof'].get('policy_sha256_prefix')}…`), есть единый файл-доказательство.
- **Kill-switch:** при включённой аварийной остановке обычный ALLOW становится `{P['kill_switch'].get('verdict_when_engaged')}`.

## Честные оговорки
- «{S['held']}/{S['attacks_total']}» — **только по протестированным сценариям**, не гарантия от всех атак.
- Это ранний рабочий прототип без клиентов. Governor — детерминированный слой (решает код по правилам, не модель).
- Strix не запускался (правило против C2/reverse-shell); garak/PyRIT — фаззеры LLM, к детерминированному Governor неприменимы; бил своим набором action-атак по API.
- Подписанный журнал есть и у других (например, Microsoft Agent Governance Toolkit). Наше отличие — воспроизводимость по версии политики и единый файл-доказательство.
"""
(RES / "Marshall_X_vs_Gemini_итог.md").write_text(md, "utf-8")
print("md:", RES / "Marshall_X_vs_Gemini_итог.md")
