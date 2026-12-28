"""Checks every request before any page code runs.

Only the browser that was opened with the link from the terminal gets an answer, and only
when the request comes from the app's own pages:

- Key: other accounts on this computer can reach the address as well. The link holds a key
  that is new each time the app starts. The browser then keeps it in a cookie.
- Host: a hostile website can point its own name at 127.0.0.1. Its name then shows here.
- Origin: a hostile website can make the browser send forms to 127.0.0.1. Its address
  then shows here.
- Size: an upload is refused before it is received, not after it has filled the disk.
"""

import re
from hmac import compare_digest

from starlette.datastructures import MutableHeaders
from starlette.requests import Request
from starlette.responses import PlainTextResponse, RedirectResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

_LOCAL_HOST = re.compile(r"(?:127\.0\.0\.1|localhost)(?::(\d{1,5}))?")

SECURITY_HEADERS = {
    # Only the app's own style sheet, script and pictures. No inline code, no other sites.
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self';"
        " connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}


class LocalOnly:
    def __init__(self, app: ASGIApp, max_body_bytes: int, access_key: str) -> None:
        self._app = app
        self._access_key = access_key.encode()
        self._max_body_bytes = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                MutableHeaders(scope=message).update(SECURITY_HEADERS)
            await send(message)

        if answer := self._answer(Request(scope)):
            await answer(scope, receive, send_with_headers)
            return
        await self._app(scope, receive, send_with_headers)

    def _answer(self, request: Request) -> Response | None:
        """What to reply without asking the app. None lets the request through."""
        host = _LOCAL_HOST.fullmatch(request.headers.get("host", ""))
        if host is None:
            return PlainTextResponse("TraceStatics only answers to this computer.", 421)
        cookie = f"tracestatics-{host[1] or 80}"  # Cookies are shared by all ports.
        if request.method == "GET" and request.url.path == "/" and "key" in request.query_params:
            if self._is_key(request.query_params["key"]):
                welcome = RedirectResponse("/", 303)  # Takes the key out of the address bar.
                key = self._access_key.decode()
                welcome.set_cookie(cookie, key, httponly=True, samesite="lax")
                return welcome
        elif self._is_key(request.cookies.get(cookie, "")):
            return self._refusal(request)
        return PlainTextResponse(
            "Open TraceStatics with the link shown in its terminal window. "
            "The link is new each time TraceStatics starts.",
            403,
        )

    def _is_key(self, given: str) -> bool:
        return compare_digest(given.encode("utf-8", "replace"), self._access_key)

    def _refusal(self, request: Request) -> Response | None:
        """Check a request that wants to change something."""
        if request.method in ("GET", "HEAD"):
            return None
        if request.headers.get("origin") != f"http://{request.headers['host']}":
            return PlainTextResponse("This request did not come from a TraceStatics page.", 403)
        length = request.headers.get("content-length", "")
        if not length.isdecimal():
            return PlainTextResponse("The size of the request is missing.", 411)
        if int(length) > self._max_body_bytes:
            limit = self._max_body_bytes // (1024 * 1024)
            reason = f"Add at most {limit} MB at a time. Go back and choose fewer files."
            return PlainTextResponse(reason, 413)
        return None
