"""Email outreach tool — draft and queue emails for BOSS approval."""

from __future__ import annotations

from typing import Any

from agent_factory.models import Lead


class EmailTool:
    """Prepares outreach emails. NEVER sends without approval."""

    def __init__(self) -> None:
        self.queue: list[dict[str, Any]] = []

    def draft(
        self,
        lead: Lead,
        template: str,
        sender_name: str = "[Your Name]",
    ) -> dict[str, Any]:
        """Create a draft email for a lead."""
        email = {
            "to": lead.contact_email or f"{lead.contact_name}@{lead.domain}",
            "subject": template.split("\\n")[0].replace("Subject: ", ""),
            "body": template.format(
                first_name=lead.contact_name.split()[0] if lead.contact_name else "there",
                company=lead.company,
                use_case="financial services",
                sender_name=sender_name,
                link="[pack_url]",
            ),
            "status": "draft",
            "lead_id": lead.lead_id,
        }
        self.queue.append(email)
        return email

    def get_queue(self) -> list[dict[str, Any]]:
        return self.queue

    def approve_and_send(self, email_ids: list[str]) -> dict[str, Any]:
        """Mark emails as approved. Actual sending is external."""
        return {
            "status": "approved",
            "count": len(email_ids),
            "note": "Emails approved — use external email client to send",
        }
