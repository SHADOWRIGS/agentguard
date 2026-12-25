"""Run the Governor service: ``python -m agentguard.governor_service``."""

import os

import uvicorn

from agentguard.governor_service.app import create_app_from_env

if __name__ == "__main__":
    uvicorn.run(
        create_app_from_env(),
        host=os.environ.get("AGENTGUARD_GOVERNOR_HOST", "127.0.0.1"),
        port=int(os.environ.get("AGENTGUARD_GOVERNOR_PORT", "8100")),
    )
