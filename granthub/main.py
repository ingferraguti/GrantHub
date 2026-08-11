from __future__ import annotations

import uvicorn

from granthub.web import create_app

app = create_app()


def run() -> None:
    uvicorn.run("granthub.main:app", host="127.0.0.1", port=8000, reload=True)


if __name__ == "__main__":
    run()
