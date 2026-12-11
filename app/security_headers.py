"""Issue #35: security headers on every response (ASVS V14).

- Content-Security-Policy: scripts, styles and requests only from this service. The web
  client has no inline scripts (they are in web/*.js), so 'unsafe-inline' is not needed.
  img-src allows data: for the TOTP QR code, which the client shows as a data: URL.
  frame-ancestors 'none' stops other sites from putting the pages in a frame (clickjacking).
- X-Frame-Options: DENY, the same for older browsers.
- X-Content-Type-Options: nosniff, so a file is only used as the type the server says.
- Referrer-Policy: no-referrer, so recovery ids or run ids in a URL do not leak to other sites.

/docs and /redoc (FastAPI's API pages) load their scripts from a CDN and use an inline
script, so they get every header except the CSP. Whether they stay open in the final
delivery is a team decision (Issue #35)."""
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request

CSP = ("default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; "
       "form-action 'self'; frame-ancestors 'none'")

HEADERS = {
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}

API_DOC_PATHS = ("/docs", "/redoc")


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        for name, value in HEADERS.items():
            response.headers.setdefault(name, value)
        if not request.url.path.startswith(API_DOC_PATHS):
            response.headers.setdefault("Content-Security-Policy", CSP)
        return response
