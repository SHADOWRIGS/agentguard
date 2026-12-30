"""Run Marshall X server."""

import uvicorn

from marshall_x.gateway.app import app

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)
