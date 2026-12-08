"""A small JSON-over-HTTP front for the engine, stdlib only (http.server).

Meant to sit on a private network or behind your reverse proxy, which should terminate TLS and apply its own limits. The
built-in protections are the basics: two bearer tokens (`app` for your product backend, `admin` for operators),
constant-time comparison, a 64 KiB body cap, a content-type check, socket timeouts, a per-address rate limit, and error
bodies that never contain stack traces. The Consent Manager webhook authenticates by signature instead of token.

    GET  /healthz
    POST /v1/consents                  app    record a grant
    POST /v1/consents/withdraw         app    record a withdrawal and erase what that purpose alone justified
    POST /v1/consents/query            app    state of one purpose for one person
    POST /v1/gate/check                app    may this actor use these fields for this purpose, right now
    POST /v1/rights                    app    a Data Principal's request (access, correction, erasure, grievance, nomination)
    GET  /v1/rights/{id}               app    its status
    POST /v1/webhooks/consent-manager  sig    events from a Consent Manager
    POST /v1/erasure                   admin  erase a person (what the law does not require us to keep)
    GET  /v1/erasure/{job_id}          admin  job status and, once finished, the signed certificate
    POST /v1/breaches                  admin  open a breach record (starts the clock)
    GET  /v1/breaches/{id}             admin  status and what is still owed
    GET  /v1/ledger/verify             admin  verify the consent, access and receipt chains
"""
from __future__ import annotations

import hmac
import json
import re
import threading
import time
from dataclasses import asdict
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Dict, Optional, Tuple

from .app import Sammati
from .breach import BreachError
from .identity import IdentityConflict
from .ledger import ConsentError
from .rights import RightsError

MAX_BODY = 64 * 1024
MAX_JSON_DEPTH = 8
SOCKET_TIMEOUT = 15.0
RATE_LIMIT = 120               # requests per window per client address
RATE_WINDOW = 60.0
MAX_TRACKED_CLIENTS = 10_000


class ApiError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status, self.message = status, message


class RateLimiter:
    """Fixed window per client address, bounded in memory."""

    def __init__(self, limit: int = RATE_LIMIT, window: float = RATE_WINDOW, now: Any = time.monotonic) -> None:
        self.limit, self.window, self._now = limit, window, now
        self._hits: Dict[str, Tuple[float, int]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        t = self._now()
        with self._lock:
            if len(self._hits) > MAX_TRACKED_CLIENTS:
                self._hits = {k: v for k, v in self._hits.items() if t - v[0] < self.window}
                if len(self._hits) > MAX_TRACKED_CLIENTS:
                    self._hits.clear()
            start, n = self._hits.get(key, (t, 0))
            if t - start >= self.window:
                start, n = t, 0
            if n >= self.limit:
                self._hits[key] = (start, n)
                return False
            self._hits[key] = (start, n + 1)
            return True


def _depth_ok(obj: Any, depth: int = 0) -> bool:
    if depth > MAX_JSON_DEPTH:
        return False
    if isinstance(obj, dict):
        return all(_depth_ok(v, depth + 1) for v in obj.values())
    if isinstance(obj, list):
        return all(_depth_ok(v, depth + 1) for v in obj)
    return True


def _idents(body: Dict[str, Any]) -> Dict[str, str]:
    ids = body.get("identifiers")
    if not (isinstance(ids, dict) and ids and len(ids) <= 8 and all(isinstance(k, str) and isinstance(v, str) and 0 < len(v) <= 320 for k, v in ids.items())):
        raise ApiError(400, "identifiers must be an object of 1-8 name: value strings")
    return ids


def _str(body: Dict[str, Any], key: str, maxlen: int = 200, required: bool = True) -> str:
    v = body.get(key)
    if v is None and not required:
        return ""
    if not isinstance(v, str) or not v or len(v) > maxlen:
        raise ApiError(400, f"{key} is required (a string of at most {maxlen} characters)")
    return v


class Service:
    """The routes, separated from the HTTP plumbing so they can be tested directly."""

    def __init__(self, sm: Sammati) -> None:
        self.sm = sm

    def dispatch(self, method: str, path: str, role: Optional[str], body: Any, headers: Dict[str, str], raw: bytes) -> Tuple[int, Any]:
        sm = self.sm
        if path == "/healthz" and method == "GET":
            return 200, {"status": "ok"}
        if path == "/v1/webhooks/consent-manager" and method == "POST":
            hook = sm.webhook.handle(headers, raw)
            return hook.status, {"message": hook.message, "applied": hook.applied}
        need_admin = path.startswith(("/v1/erasure", "/v1/breaches", "/v1/ledger"))
        if role is None:
            raise ApiError(401, "missing or invalid token")
        if need_admin and role != "admin":
            raise ApiError(403, "this endpoint needs the admin token")
        if method == "POST" and not isinstance(body, dict):
            raise ApiError(400, "body must be a JSON object")
        if method == "POST":
            if path == "/v1/consents":
                return 201, self._grant(body)
            if path == "/v1/consents/withdraw":
                return 200, self._withdraw(body)
            if path == "/v1/consents/query":
                return 200, self._query(body)
            if path == "/v1/gate/check":
                return 200, self._gate(body)
            if path == "/v1/rights":
                return 201, self._rights_submit(body)
            if path == "/v1/erasure":
                try:
                    job = sm.erase_person(_idents(body))
                except KeyError:
                    raise ApiError(404, "unknown person: nothing to erase, or already erased")
                return 202, self._job(job.job_id)
            if path == "/v1/breaches":
                bid = sm.breaches.open(_str(body, "summary", 4000), _str(body, "nature", 4000, False), affected_estimate=int(body.get("affected_estimate", 0) or 0),
                                       systems=_str(body, "systems", 4000, False))
                return 201, asdict(sm.breaches.status(bid))
        elif method == "GET":
            m = re.fullmatch(r"/v1/rights/(rq_[0-9a-f]{16})", path)
            if m:
                try:
                    r = sm.rights.get(m.group(1))
                except KeyError:
                    raise ApiError(404, "no such request")
                return 200, {"id": r.id, "kind": r.kind, "status": r.status, "received_at": r.received_at, "due_at": r.due_at, "statutory_by": r.statutory_by,
                             "closed_at": r.closed_at, "outcome": r.outcome}
            m = re.fullmatch(r"/v1/erasure/(job_[0-9a-f]{16})", path)
            if m:
                return 200, self._job(m.group(1))
            m = re.fullmatch(r"/v1/breaches/(br_[0-9a-f]{12})", path)
            if m:
                try:
                    return 200, asdict(sm.breaches.status(m.group(1)))
                except KeyError:
                    raise ApiError(404, "no such breach record")
            if path == "/v1/ledger/verify":
                return 200, self._verify()
        raise ApiError(404, "not found")

    # ------------------------------------------------------------------------------------------------ handlers
    def _grant(self, b: Dict[str, Any]) -> Dict[str, Any]:
        ev = b.get("evidence")
        if not isinstance(ev, dict):
            raise ApiError(400, "evidence must be an object")
        age = b.get("age_class", "adult")
        if age not in ("adult", "child", "guardian-managed"):
            raise ApiError(400, "age_class must be adult, child or guardian-managed")
        vd = b.get("valid_days")
        if vd is not None and not (isinstance(vd, int) and not isinstance(vd, bool) and 0 < vd <= 3650):
            raise ApiError(400, "valid_days must be an integer between 1 and 3650")
        e = self.sm.grant(_idents(b), _str(b, "purpose"), _str(b, "channel"), ev, age, vd)
        return {"seq": e.seq, "ts": e.ts, "purpose": e.purpose, "purpose_version": e.purpose_version, "action": e.action, "hash": e.hash}

    def _withdraw(self, b: Dict[str, Any]) -> Dict[str, Any]:
        r = self.sm.withdraw(_idents(b), _str(b, "purpose"), _str(b, "channel"), erase=b.get("erase", True) is not False)
        if r["event"] is None and r["job"] is None and r["message"] == "unknown person":
            raise ApiError(404, "unknown person")
        job = r["job"]
        return {"message": r["message"], "seq": r["event"].seq if r["event"] else None,
                "erasure": None if job is None else {"job_id": job.job_id, "status": job.status, "message": job.message}}

    def _query(self, b: Dict[str, Any]) -> Dict[str, Any]:
        pid = self.sm.identities.resolve_any(_idents(b))
        purpose = _str(b, "purpose")
        if pid is None:
            return {"purpose": purpose, "state": "none", "usable": False}
        s = self.sm.ledger.status(pid, purpose)
        return {"purpose": purpose, "state": s.state, "usable": s.usable, "since": s.since, "version": s.version, "expires_at": s.expires_at}

    def _gate(self, b: Dict[str, Any]) -> Dict[str, Any]:
        pid = self.sm.identities.resolve_any(_idents(b))
        purpose = _str(b, "purpose")
        fields = b.get("fields")
        if not (isinstance(fields, list) and 0 < len(fields) <= 64 and all(isinstance(f, str) and 0 < len(f) <= 100 for f in fields)):
            raise ApiError(400, "fields must be a list of 1-64 names")
        if pid is None:
            return {"allowed": False, "reason": "unknown person", "purpose": purpose}
        d = self.sm.gate.check(pid, purpose, fields, _str(b, "actor", 100), b.get("role") if isinstance(b.get("role"), str) else None)
        return {"allowed": d.allowed, "reason": d.reason, "purpose": d.purpose, "basis": d.basis}

    def _rights_submit(self, b: Dict[str, Any]) -> Dict[str, Any]:
        pid = self.sm.identities.resolve_any(_idents(b))
        if pid is None:
            raise ApiError(404, "unknown person")
        detail = b.get("detail", {})
        if not isinstance(detail, dict):
            raise ApiError(400, "detail must be an object")
        r = self.sm.rights.submit(pid, _str(b, "kind", 30), detail)
        return {"id": r.id, "kind": r.kind, "status": r.status, "due_at": r.due_at, "statutory_by": r.statutory_by}

    def _job(self, job_id: str) -> Dict[str, Any]:
        try:
            v = self.sm.erasure.view(job_id)
        except KeyError:
            raise ApiError(404, "no such job")
        out: Dict[str, Any] = {"job_id": v.job_id, "status": v.status, "trigger": v.trigger, "message": v.message,
                               "steps": [{k: s[k] for k in ("store", "target", "action", "status", "columns", "detail", "retain_until")} for s in v.steps]}
        if v.status in ("completed", "holding", "incomplete", "partial"):
            out["certificate"] = self.sm.erasure.certificate(job_id)
        return out

    def _verify(self) -> Dict[str, Any]:
        sm = self.sm
        res = {"consent_ledger": sm.ledger.verify(), "access_log": sm.gate.verify(), "erasure_receipts": sm.erasure.verify_receipts()}
        return {"ok": all(r.ok for r in res.values()), **{k: {"ok": r.ok, "rows": r.rows, "message": r.message, "head": r.head} for k, r in res.items()}}


def make_handler(service: Service, tokens: Dict[str, str], limiter: RateLimiter) -> type:
    class Handler(BaseHTTPRequestHandler):
        server_version = "sammati"
        sys_version = ""
        protocol_version = "HTTP/1.1"
        timeout = SOCKET_TIMEOUT

        def log_message(self, fmt: str, *args: Any) -> None:             # no access log: request lines can carry identifiers
            return

        def _role(self) -> Optional[str]:
            h = self.headers.get("Authorization", "")
            if not h.startswith("Bearer "):
                return None
            given = h[7:].strip().encode()
            found = None
            for role, tok in tokens.items():                           # compare against both, always
                if hmac.compare_digest(given, tok.encode()):
                    found = role
            return found

        def _send(self, status: int, payload: Any) -> None:
            data = json.dumps(payload, sort_keys=True).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            if status in (400, 413, 408):
                self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)

        def _handle(self, method: str) -> None:
            try:
                if not limiter.allow(self.client_address[0]):
                    raise ApiError(429, "too many requests")
                path = self.path.split("?", 1)[0]
                if len(self.path) > 300:
                    raise ApiError(414, "path too long")
                raw = b""
                body: Any = None
                if method == "POST":
                    ctype = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
                    if ctype != "application/json":
                        raise ApiError(415, "Content-Type must be application/json")
                    try:
                        n = int(self.headers.get("Content-Length", ""))
                    except ValueError:
                        raise ApiError(411, "Content-Length is required")
                    if n < 0 or n > MAX_BODY:
                        raise ApiError(413, "body too large")
                    raw = self.rfile.read(n)
                    if len(raw) != n:
                        raise ApiError(400, "body shorter than Content-Length")
                    if path != "/v1/webhooks/consent-manager":
                        try:
                            body = json.loads(raw)
                        except (ValueError, RecursionError):
                            raise ApiError(400, "body is not valid JSON")
                        if not _depth_ok(body):
                            raise ApiError(400, "JSON nested too deeply")
                status, payload = service.dispatch(method, path, self._role(), body, {k: v for k, v in self.headers.items()}, raw)
                self._send(status, payload)
            except ApiError as e:
                self._send(e.status, {"error": e.message})
            except (ConsentError, RightsError, BreachError, IdentityConflict) as e:
                self._send(422, {"error": str(e)[:300]})
            except TimeoutError:
                self._send(408, {"error": "request timed out"})
            except (BrokenPipeError, ConnectionError):
                return
            except Exception:                                           # never leak internals to the caller
                self._send(500, {"error": "internal error"})

        def do_GET(self) -> None:
            self._handle("GET")

        def do_POST(self) -> None:
            self._handle("POST")

        def do_PUT(self) -> None:
            self._send(405, {"error": "method not allowed"})

        do_DELETE = do_PATCH = do_PUT

    return Handler


class PooledHTTPServer(HTTPServer):
    """HTTPServer that handles requests on a fixed pool of threads. One thread per request (ThreadingHTTPServer) would give every request
    its own database connection and let a burst of slow clients exhaust threads; a pool bounds both."""

    request_queue_size = 64

    def __init__(self, addr: Tuple[str, int], handler: Any, workers: int = 8) -> None:
        super().__init__(addr, handler)
        self._pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="sammati-api")

    def process_request(self, request: Any, client_address: Any) -> None:
        self._pool.submit(self._work, request, client_address)

    def _work(self, request: Any, client_address: Any) -> None:
        try:
            self.finish_request(request, client_address)
        except Exception:
            self.handle_error(request, client_address)
        finally:
            self.shutdown_request(request)

    def handle_error(self, request: Any, client_address: Any) -> None:       # the default prints a traceback to stderr, which may include request data
        return

    def server_close(self) -> None:
        super().server_close()
        self._pool.shutdown(wait=True, cancel_futures=True)


def make_server(sm: Sammati, host: str = "127.0.0.1", port: int = 0, limiter: Optional[RateLimiter] = None, workers: int = 8) -> PooledHTTPServer:
    tokens = {"app": sm.token("app"), "admin": sm.token("admin")}
    if tokens["app"] == tokens["admin"]:
        raise ValueError("the app and admin tokens must differ")
    return PooledHTTPServer((host, port), make_handler(Service(sm), tokens, limiter or RateLimiter()), workers)


def serve(sm: Sammati, host: str, port: int) -> None:
    srv = make_server(sm, host, port)
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
