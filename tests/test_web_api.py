import json
import socket
import threading
import time
from http.client import HTTPConnection

import pytest
import uvicorn

from core import check_email, check_message, check_phone, check_url
from core.checks import ROOT, Checker
from web.app import app, long_checks


@pytest.fixture(scope="module")
def request_web(tmp_path_factory):
    env = pytest.MonkeyPatch()
    env.setenv("PHISHING_CHECKER_OFFLINE", "1")
    env.setenv("PHISHING_CHECKER_DATA", str(tmp_path_factory.mktemp("web-data")))
    config = uvicorn.Config(app, access_log=False, log_level="error", ws="none")
    server = uvicorn.Server(config)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        address = listener.getsockname()
        thread = threading.Thread(
            target=server.run, kwargs={"sockets": [listener]}, daemon=True
        )
        thread.start()
        try:
            deadline = time.monotonic() + 10
            while (
                thread.is_alive() and not server.started and time.monotonic() < deadline
            ):
                time.sleep(0.01)
            assert server.started, "The local checker did not start"

            def request(method, path, payload=None):
                conn = HTTPConnection(*address, timeout=5)
                try:
                    body = json.dumps(payload) if payload is not None else None
                    conn.request(
                        method, path, body, {"Content-Type": "application/json"}
                    )
                    response = conn.getresponse()
                    return response.status, response.headers, response.read().decode()
                finally:
                    conn.close()

            yield request
        finally:
            server.should_exit = True
            thread.join(5)
            env.undo()
            assert not thread.is_alive()


@pytest.mark.parametrize(
    "route,checker,fields",
    [
        ("url", check_url, {"url": "https://example.test/notes"}),
        ("url", check_url, {"url": "http://192.0.2.8/report.exe"}),
        (
            "email",
            check_email,
            {
                "sender": "desk@example.test",
                "display_name": "",
                "subject": "",
                "body": "Class starts at nine.",
            },
        ),
        (
            "email",
            check_email,
            {
                "sender": "desk@example.test",
                "display_name": "Example Desk",
                "subject": "Notice",
                "body": "Please see the notes.",
                "reply_to": "desk@other.test",
            },
        ),
        ("phone", check_phone, {"number": "56767", "message": "Class starts at nine."}),
        (
            "phone",
            check_phone,
            {"number": "56767", "message": "Please call back on 2025550142."},
        ),
        ("message", check_message, {"text": "Class starts at nine."}),
        ("message", check_message, {"text": "Urgent. Enter your OTP."}),
    ],
)
def test_api_matches_core(request_web, route, checker, fields):
    status, headers, body = request_web("POST", "/api/check-" + route, fields)
    assert checker(**fields)["is_valid"]
    expected = Checker(online=False).check(route, fields)
    assert status == 200
    assert headers["Cache-Control"] == "no-store"
    assert json.loads(body) == {
        key: expected[key] for key in ("score", "band", "reasons", "info")
    }


@pytest.mark.parametrize(
    "route,fields",
    [
        ("url", {"url": " "}),
        ("email", {"sender": "invalid"}),
        ("phone", {"number": "123"}),
        ("message", {"text": " "}),
    ],
)
def test_invalid_input_is_not_a_low_score(request_web, route, fields):
    status, _, body = request_web("POST", "/api/check-" + route, fields)
    assert status == 422
    assert set(json.loads(body)) == {"detail"}


def test_validation_error_does_not_echo_input(request_web):
    status, headers, body = request_web(
        "POST", "/api/check-email", {"body": {"sample": "private fixture text"}}
    )
    assert status == 422
    assert headers["Cache-Control"] == "no-store"
    assert "private fixture text" not in body
    assert set(json.loads(body)) == {"detail"}


def test_only_four_post_api_routes():
    routes = {r.path: r.methods for r in app.routes if r.path.startswith("/api/")}
    assert routes == {
        "/api/check-" + kind: {"POST"} for kind in ("url", "email", "phone", "message")
    }


@pytest.mark.parametrize("path", ["/openapi.json", "/docs", "/redoc"])
def test_no_extra_public_api(request_web, path):
    assert request_web("GET", path)[0] == 404


def test_page_and_assets_are_served(request_web):
    for path, content_type in (
        ("/", "text/html"),
        ("/static/style.css", "text/css"),
        ("/static/app.js", "javascript"),
    ):
        status, headers, body = request_web("GET", path)
        assert status == 200
        assert content_type in headers["Content-Type"]
        assert body.strip()


def test_oversized_text_is_refused(request_web):
    allowed = {"text": "a " * 50_000}
    assert request_web("POST", "/api/check-message", allowed)[0] == 200
    status, headers, body = request_web(
        "POST", "/api/check-message", {"text": "a " * 140_000}
    )
    assert status == 413
    assert headers["Cache-Control"] == "no-store"
    assert "too long" in json.loads(body)["detail"]


def test_two_long_texts_at_a_time(request_web):
    text = {"text": "a " * 15_000}
    with long_checks, long_checks:
        status, _, body = request_web("POST", "/api/check-message", text)
        assert status == 503 and "busy" in json.loads(body)["detail"]
        assert request_web("POST", "/api/check-message", {"text": "Hi"})[0] == 200
    assert request_web("POST", "/api/check-message", text)[0] == 200


def test_page_has_help_and_hindi_advice(request_web):
    page = request_web("GET", "/")[2]
    assert 'href="tel:1930"' in page and "https://cybercrime.gov.in" in page
    settings = json.loads((ROOT / "settings.json").read_text(encoding="utf-8"))
    for key in ("advice", "advice_hi"):
        assert set(settings[key]) == {"Low", "Medium", "High"}
    assert "does not mean it is safe" in settings["advice"]["Low"]
