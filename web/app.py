import json
import sys
import threading
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

WEB_DIR = Path(__file__).resolve().parent
# app.js checks the same limit before sending.
MAX_BODY = 128 * 1024
# A long text can need a second or two of work. Two at a time leaves room for everyone else.
LONG_TEXT = 20_000
long_checks = threading.BoundedSemaphore(2)
if __name__ == "__main__":
    sys.path.insert(0, str(WEB_DIR.parent))

from core.checks import Checker


@asynccontextmanager
async def lifespan(app):
    app.state.checker = Checker()
    app.state.checker.start()
    try:
        yield
    finally:
        app.state.checker.stop.set()


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
app.mount("/static", StaticFiles(directory=WEB_DIR / "static"), name="static")


class UrlInput(BaseModel):
    url: str


class EmailInput(BaseModel):
    sender: str = ""
    display_name: str = ""
    subject: str = ""
    body: str = ""
    reply_to: str | None = None
    headers: str = ""


class PhoneInput(BaseModel):
    number: str
    message: str = ""
    personal_match: bool = False


class MessageInput(BaseModel):
    text: str


class BodyLimit:
    """Stop reading a request as soon as it passes the limit."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        size = 0

        async def limited():
            nonlocal size
            message = await receive()
            size += len(message.get("body", b""))
            if size > MAX_BODY:
                raise HTTPException(
                    status_code=413,
                    detail="This text is too long. Paste only the part you want to check.",
                )
            return message

        await self.app(scope, limited if scope["type"] == "http" else receive, send)


app.add_middleware(BodyLimit)


@app.middleware("http")
async def response_headers(request: Request, call_next):
    response = await call_next(request)
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; connect-src 'self'; img-src 'self' data:; object-src 'none'; "
        "base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
    )
    return response


@app.exception_handler(RequestValidationError)
async def invalid_input(request: Request, exc: RequestValidationError):
    # Validation errors can include the submitted text.
    return JSONResponse(
        {"detail": "Check the input fields and try again."}, status_code=422
    )


@app.get("/")
def index():
    template = (WEB_DIR / "templates" / "index.html").read_text(encoding="utf-8")
    settings = json.loads(
        (WEB_DIR.parent / "settings.json").read_text(encoding="utf-8")
    )
    embedded = json.dumps(settings).replace("<", "\\u003c")
    return HTMLResponse(template.replace("__CHECKER_SETTINGS__", embedded))


def public_result(result):
    if not result["is_valid"]:
        raise HTTPException(status_code=422, detail=result["reasons"][0])
    return {key: result[key] for key in ("score", "band", "reasons", "info")}


def run_check(kind, data):
    fields = data.model_dump()
    size = sum(len(value) for value in fields.values() if isinstance(value, str))
    if size <= LONG_TEXT:
        return public_result(app.state.checker.check(kind, fields))
    if not long_checks.acquire(blocking=False):
        raise HTTPException(
            status_code=503, detail="The checker is busy. Try again in a minute."
        )
    try:
        return public_result(app.state.checker.check(kind, fields))
    finally:
        long_checks.release()


@app.post("/api/check-url")
def url_route(data: UrlInput):
    return run_check("url", data)


@app.post("/api/check-email")
def email_route(data: EmailInput):
    return run_check("email", data)


@app.post("/api/check-phone")
def phone_route(data: PhoneInput):
    return run_check("phone", data)


@app.post("/api/check-message")
def message_route(data: MessageInput):
    return run_check("message", data)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8000, access_log=False)
