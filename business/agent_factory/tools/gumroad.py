"""Gumroad integration for selling digital products."""

from __future__ import annotations

import os
from typing import Any


class GumroadClient:
    """Thin wrapper around Gumroad API for product management."""

    def __init__(self, access_token: str | None = None) -> None:
        self.access_token = access_token or os.getenv("GUMROAD_ACCESS_TOKEN", "")
        self.base_url = "https://api.gumroad.com/v2"

    def create_product(
        self,
        name: str,
        price: int,
        description: str,
    ) -> dict[str, Any]:
        """Create a product draft on Gumroad.

        Returns the product data. Actual API call deferred
        until BOSS approval.
        """
        return {
            "action": "create_product",
            "payload": {
                "name": name,
                "price": price,
                "description": description,
            },
            "status": "pending_approval",
            "note": "Will call Gumroad API after BOSS approves",
        }

    def list_products(self) -> dict[str, Any]:
        return {
            "action": "list_products",
            "status": "requires_token",
            "note": "Set GUMROAD_ACCESS_TOKEN to enable",
        }
