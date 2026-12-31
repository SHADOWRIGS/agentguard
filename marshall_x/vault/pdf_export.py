"""One-page auditor PDF for a single case.

Turns the JSON export into a human-readable report: verdict, policy & rule,
who signed, chain integrity, and the event timeline. Used by the gateway's
``/api/cases/{id}/export.pdf`` endpoint.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from marshall_x.vault.export import export_case

if TYPE_CHECKING:
    from marshall_x.vault.store import VaultStore


def case_pdf(vault: VaultStore, case_id: str) -> bytes:
    from fpdf import FPDF

    pkg = export_case(vault, case_id)
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 10, "Marshall X - Audit Report", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    pdf.cell(0, 6, f"Case: {case_id}", new_x="LMARGIN", new_y="NEXT")

    if "error" in pkg:
        pdf.cell(0, 6, pkg["error"], new_x="LMARGIN", new_y="NEXT")
        return bytes(pdf.output())

    dec = pkg.get("decision") or {}
    ovr = pkg.get("human_override") or {}
    pdf.ln(2)
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "Decision", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    for k, label in [("verdict", "Verdict"), ("matched_rule", "Rule"),
                     ("policy_id", "Policy"), ("policy_version", "Policy version"),
                     ("sig_algo", "Signature algorithm"),
                     ("public_key", "Public key (verify offline)"),
                     ("signature", "Signature")]:
        v = str(dec.get(k, "-")) or "-"
        if k in ("signature", "public_key") and len(v) > 40:
            v = v[:40] + "..."
        if k == "sig_algo" and v in ("-", ""):
            v = "hmac (legacy)"
        pdf.cell(0, 6, f"{label}: {v}", new_x="LMARGIN", new_y="NEXT")
    del ovr
    for i, d in enumerate(pkg.get("decisions") or [], 1):
        if d is not dec:
            pdf.cell(0, 6, f"Earlier decision {i}: {d.get('verdict', '-')} "
                           f"({d.get('matched_rule', '-')})", new_x="LMARGIN", new_y="NEXT")
    for o in pkg.get("human_overrides") or []:
        stage = o.get("stage") or ("final" if o.get("approved") else "refusal")
        pdf.cell(0, 6, f"Human answer ({stage}): {o.get('reviewer', '-')} "
                       f"approved={o.get('approved', '-')}", new_x="LMARGIN", new_y="NEXT")

    pdf.ln(2)
    pdf.set_font("Helvetica", "B", 12)
    integrity = "VALID" if pkg.get("chain_verified") else "BROKEN"
    pdf.cell(0, 8, f"Hash-chain integrity: {integrity}", new_x="LMARGIN", new_y="NEXT")

    pdf.ln(2)
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "Timeline", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Courier", "", 8)
    for it in pkg.get("timeline", []):
        line = f"{it['timestamp']}  {it['event_type']:<16}  {it['entry_hash'][:16]}"
        pdf.cell(0, 5, line, new_x="LMARGIN", new_y="NEXT")

    pdf.ln(3)
    pdf.set_font("Helvetica", "I", 8)
    pdf.multi_cell(0, 4, "Evidence of how the decision was made and which rule applied. "
                         "Not a certificate of EU AI Act conformity.")
    return bytes(pdf.output())
