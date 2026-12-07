#!/usr/bin/env python3
"""The loopback transport: a small HTTP server on 127.0.0.1 that any local app can drive.

The bridge in the browser cannot import Python, so the broker exposes a JSON API over
loopback and writes a ``server.json`` describing where it is listening — the same pattern the
omarchy-qutebrowser reader server already uses, so this is proven plumbing rather than a new
invention. Two properties are load-bearing:

  * it binds to 127.0.0.1 only — never 0.0.0.0 — so nothing off the machine can reach it;
  * every request must carry the token from the 0600 ``token`` file, so another local user
    (or a process that is not the owner) cannot register or assert against the store.

Together those make the per-user daemon the security boundary. A system-wide polkit daemon is
a later option; it is not required to be safe for this single-user laptop.
"""
import hmac
import json
import os
import secrets
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import broker_paths


# The page the popup transport opens. GitHub (and Stripe) send a Content-Security-Policy whose
# `connect-src` does not name the loopback origin, so no XHR from those pages can reach this
# daemon — measured on github.com, where the request fails with NetworkError while the daemon
# answers /health from a shell. A policy governs the requests a DOCUMENT makes, not the
# documents a page opens, so the bridge opens THIS page instead: it is served by the daemon, its
# requests are same-origin, and the answer goes back to the opener over postMessage.
#
# It is deliberately not a general proxy. Only the two ceremony routes are accepted, the opener
# must be the window that loaded this page for anything to happen at all, and the broker token —
# which the bridge holds and this page never stores — is what makes the daemon act. A page that
# opens this window on its own has no token, so the daemon refuses the request with 403.
CEREMONY_PAGE = """<!doctype html>
<meta charset="utf-8">
<title>Omarchy passkey broker</title>
<style>body{font:13px system-ui,sans-serif;margin:1rem;color:#222}</style>
<p id="state">Completing the sign-in\u2026</p>
<script>
(function () {
  'use strict';
  var ROUTES = ['/register', '/authenticate'];
  var state = document.getElementById('state');
  function tell(message) {
    try { if (window.opener) { window.opener.postMessage(message, '*'); } } catch (e) {}
  }
  function done() { setTimeout(function () { try { window.close(); } catch (e) {} }, 50); }
  window.addEventListener('message', function (event) {
    var d = event.data || {};
    if (event.source !== window.opener) { return; }
    if (d.t !== 'request' || ROUTES.indexOf(d.path) < 0) { return; }
    var xhr = new XMLHttpRequest();
    xhr.open('POST', d.path, true);
    xhr.setRequestHeader('Content-Type', 'application/json');
    xhr.setRequestHeader('X-Broker-Token', String(d.token || ''));
    xhr.timeout = Number(d.timeout) || 15000;
    function answer(data) {
      tell({t: 'response', reqId: d.reqId, data: data});
      state.textContent = 'Done.';
      done();
    }
    xhr.onload = function () {
      var data;
      try { data = JSON.parse(xhr.responseText); }
      catch (e) { data = {ok: false, error: 'bad_response'}; }
      answer(data);
    };
    xhr.onerror = function () { answer({ok: false, error: 'unreachable'}); };
    xhr.ontimeout = function () { answer({ok: false, error: 'timeout'}); };
    state.textContent = 'Waiting for the security key\u2026';
    xhr.send(JSON.stringify(d.payload || {}));
  });
  tell({t: 'ready'});
})();
</script>
"""


def build_stamp(directory=None):
    """A short id for the running code, stamped into server.json.

    Same idea as the reader server: a client that finds the port can also confirm WHICH build
    is answering, so a stale daemon (old code, still bound) is visible rather than silently
    mis-answering. Derived from the mtimes of the broker sources, so editing any of them
    changes the stamp.

    `directory` defaults to this file's own directory and is a parameter so a test can point it
    at a throwaway tree instead of the real one.
    """
    here = directory if directory is not None else os.path.dirname(os.path.abspath(__file__))
    newest = 0
    for name in sorted(os.listdir(here)):
        if name.endswith(".py") or name == "passkey-broker":
            try:
                newest = max(newest, int(os.path.getmtime(os.path.join(here, name))))
            except OSError:
                continue
    return "b%x" % (newest,)


class _Handler(BaseHTTPRequestHandler):
    server_version = "passkey-broker"

    # A request body here is a small JSON object (a client_data blob, an allow_ids list). Cap it
    # so a client cannot announce an enormous Content-Length and make the worker read forever.
    MAX_BODY_BYTES = 64 * 1024
    # And bound every socket read so a client that opens the connection and trickles (or stalls
    # outright) releases the thread instead of pinning it. http.server reads the request line
    # under this timeout and turns it into a clean close.
    SOCKET_TIMEOUT = 10

    def setup(self):
        # BaseHTTPRequestHandler.setup does NOT install a socket timeout (unlike
        # StreamRequestHandler), so set it here on the connection before any read.
        super().setup()
        self.connection.settimeout(self.SOCKET_TIMEOUT)

    # The bridge runs as a page script, so its XHR to this loopback server is CROSS-ORIGIN (the
    # page's origin differs by port) and the browser applies CORS. Without these headers the
    # response is blocked and the bridge reports "broker unreachable" on every site, and the
    # platform-authenticator probe never resolves true. A wildcard origin is safe here because
    # every mutating route is still gated on the token, which only the bridge (a userscript with
    # it baked in) can present — a page that lacks the token gets a 403 and learns nothing.
    CORS_HEADERS = (
        ("Access-Control-Allow-Origin", "*"),
        ("Access-Control-Allow-Methods", "GET, POST, OPTIONS"),
        ("Access-Control-Allow-Headers", "Content-Type, X-Broker-Token"),
        ("Access-Control-Max-Age", "600"),
    )

    # One line per request on stderr, which systemd turns into the journal. The daemon used to be
    # completely silent, and a silent daemon cannot tell "the page never asked" from "the page
    # asked and was refused" - and that difference is the whole of the user's symptom, "I clicked
    # the passkey button and nothing happened". One line, no secrets: the query string is dropped
    # except for `host`, because /has?host=... is the only query we take and the host is the part
    # worth reading; the token travels in a header and never appears in a URL.
    def log_message(self, *args):
        # Keep http.server's own line ("127.0.0.1 - - [..]") out of the journal: the line below
        # carries the same facts without a timestamp duplicating journald's.
        pass

    def log_request(self, code="-", size="-"):
        parsed = None
        host = ""
        try:
            parsed = urlparse(self.path)
            host = (parse_qs(parsed.query or "").get("host") or [""])[0][:80]
        except (ValueError, TypeError):
            pass
        target = (parsed.path if parsed else "-") + (f" host={host}" if host else "")
        outcome = getattr(self, "_outcome", "")
        print(f"passkey-broker: {self.command} {target} -> {code}"
              + (f" {outcome}" if outcome else ""),
              file=sys.stderr, flush=True)

    # ── plumbing ──────────────────────────────────────────────────────────────

    def _cors(self):
        for name, value in self.CORS_HEADERS:
            self.send_header(name, value)

    def _send(self, code, payload):
        body = json.dumps(payload).encode()
        self.send_response(code)
        self._cors()
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        # CORS preflight: the bridge sends Content-Type and X-Broker-Token, both of which make
        # the request non-simple, so the browser asks this first.
        self.send_response(204)
        self._cors()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _token_ok(self):
        supplied = self.headers.get("X-Broker-Token", "")
        expected = self.server.auth_token
        # compare_digest avoids leaking the token length/prefix through timing.
        return bool(expected) and hmac.compare_digest(supplied, expected)

    def _read_json(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        # An unbounded read lets a client announce a huge length and pin this thread while it
        # dribbles the body out. Reject oversize up front, before touching the socket.
        if length < 0 or length > self.MAX_BODY_BYTES:
            return None
        if length == 0:
            return {}
        try:
            raw = self.rfile.read(length)
        except OSError:
            # the socket read timed out (socket.timeout is an OSError): a trickling client must
            # not hold the worker thread open indefinitely.
            return None
        try:
            return json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None

    # ── routes ────────────────────────────────────────────────────────────────

    def do_GET(self):
        if self.path == "/health":
            # Health is deliberately unauthenticated: it reveals only liveness and the build,
            # which a client needs before it has read the token, and nothing about credentials.
            self._send(200, {"ok": True, "build": self.server.build,
                             "backends": sorted(self.server.broker.backends)})
            return
        if self.path.startswith("/has"):
            self._handle_has()
            return
        if self.path.startswith("/ceremony.html"):
            self._send_ceremony_page()
            return
        self._send(404, {"ok": False, "error": "not_found"})

    def _handle_has(self):
        """What may the bridge do on the ASKING page's site: install, and is there work?

        The bridge must be able to ask this BEFORE it has any reason to touch WebAuthn, and a
        page cannot read the 0600 token, so this one route is unauthenticated. It leaks nothing
        because the answer is scoped to the caller: the Origin header must name the very host
        the caller asks about, so a page cannot enumerate which sites the user has passkeys
        for. (A non-browser caller can omit Origin — but a local process can read the 0600
        credential directory directly anyway, so that grants nothing new.)

        ``install`` is False for a host whose sign-in refuses an overridden WebAuthn API
        (Google; see broker_sites) — overriding it there is read as a tampered browser and the
        login is refused. ``has`` reports whether a credential exists, which the bridge uses to
        decide whether to advertise a platform authenticator. They are independent on purpose:
        install must stay true on a site with no credential yet, or a new passkey could never
        be registered.
        """
        host = (parse_qs(urlparse(self.path).query).get("host") or [""])[0].strip().lower()
        origin = self.headers.get("Origin", "")
        if origin:
            origin_host = (urlparse(origin).hostname or "").lower()
            if not host or origin_host != host:
                self._send(403, {"ok": False, "error": "origin_mismatch"})
                return
        if not host:
            self._send(403, {"ok": False, "error": "no_host"})
            return
        policy = self.server.broker.site_policy(host)
        self._send(200, {"ok": True, "has": policy["has"], "install": policy["install"]})

    def _send_ceremony_page(self):
        """Serve the transport page the popup bridge opens. Unauthenticated BY DESIGN.

        It carries no secret and makes no decision: its only job is to POST a payload the
        opener handed it, from this origin, where the opener's Content-Security-Policy has no
        say. Authentication is unchanged — the daemon still requires the token, which this page
        receives in the same postMessage as the payload and forwards as a header.
        """
        body = CEREMONY_PAGE.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        # The page needs nothing but its own inline script. Stated rather than left to the
        # browser's defaults, because this document is opened by arbitrary sites.
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'unsafe-inline'; connect-src 'self'")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self._outcome = ""
        if not self._token_ok():
            self._send(403, {"ok": False, "error": "forbidden"})
            return
        body = self._read_json()
        if body is None:
            self._send(400, {"ok": False, "error": "bad_json"})
            return
        handler = self.server.routes.get(self.path)
        if handler is None:
            self._send(404, {"ok": False, "error": "not_found"})
            return
        try:
            result = handler(body)
        except Exception as exc:                        # a backend fault must not kill the daemon
            self._send(500, {"ok": False, "error": "internal", "detail": str(exc)})
            return
        self._outcome = self._outcome_of(result)
        self._send(200, result)

    @staticmethod
    def _outcome_of(result):
        """The one field worth logging: did the ceremony finish, and if not, why.

        `POST /authenticate -> 200` cannot separate "signed" from "refused" - both are 200 with
        an `ok` flag - and that difference is exactly the question a failed sign-in asks. Detail
        is trimmed so a long CTAP message cannot flood the journal.
        """
        if not isinstance(result, dict):
            return ""
        if result.get("ok"):
            return "ok" + ("/%s" % result["backend"] if result.get("backend") else "") + \
                   ("/uv" if result.get("user_verified") else "")
        error = str(result.get("error") or "?")
        detail = str(result.get("detail") or "")[:70]
        return "fail:%s%s" % (error, (" — " + detail) if detail else "")


class BrokerServer:
    PORT_ENV = "PASSKEY_BROKER_PORT"

    def __init__(self, broker, token=None, host="127.0.0.1", port=0):
        self.broker = broker
        self.host = host
        self.port = port
        self.build = build_stamp()
        self.auth_token = token if token is not None else self._load_or_create_token()
        self._httpd = None
        self._thread = None

    # ── token ─────────────────────────────────────────────────────────────────

    @staticmethod
    def _load_or_create_token():
        path = broker_paths.token_path()
        broker_paths.ensure_dir(path.parent)
        if path.exists():
            text = path.read_text(encoding="utf-8").strip()
            if text:
                return text
        token = secrets.token_hex(32)
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(token)
        return token

    # ── routes ────────────────────────────────────────────────────────────────

    def _refresh_bridge(self):
        """Re-render the userscript so its baked host lists match the store just changed.

        The lists the bridge decides from are a snapshot taken when the script is rendered, and a
        registration adds an rp_id the bridge has to recognise without asking the page — so the
        daemon re-renders here. A failure is not fatal: the next start renders it again.
        """
        try:
            import bridge_build
            bridge_build.install_live(store=self.broker.store)
        except Exception:
            pass

    def _register(self, body):
        result = self.broker.register(
            body.get("rp_id", ""), body.get("client_data", ""),
            body.get("user_handle", "") or "", body.get("backend") or None,
            bool(body.get("verify", True)))
        if result.get("ok"):
            self._refresh_bridge()
        return result

    def _delete(self, body):
        result = self.broker.delete(body.get("cred_id", ""))
        if result.get("ok"):
            self._refresh_bridge()
        return result

    def routes(self):
        broker = self.broker
        return {
            "/register": self._register,
            "/authenticate": lambda b: broker.authenticate(
                b.get("rp_id", ""), b.get("client_data", ""),
                b.get("allow_ids"), bool(b.get("verify", True))),
            "/list": lambda b: {"ok": True, "credentials": broker.list_credentials()},
            "/delete": self._delete,
        }

    # ── lifecycle ─────────────────────────────────────────────────────────────

    def _remembered_port(self):
        """The port this daemon bound last time, or 0 when there was none.

        The port is BAKED into the browser userscript, so a daemon that picks a fresh port on
        every start silently breaks a live bridge: the browser keeps talking to a dead port, and
        nothing short of re-rendering the script (then restarting the browser) can fix it. That is
        not something a user should ever have to know. Reusing the last port keeps the baked one
        correct across restarts; a port that is genuinely taken still falls back to a free one.
        """
        try:
            data = json.loads(broker_paths.server_json_path().read_text(encoding="utf-8"))
            port = int(data.get("port") or 0)
        except (OSError, ValueError, TypeError):
            return 0
        return port if 0 < port < 65536 else 0

    def _wanted_port(self):
        """The port to try first: the caller's, the environment's, or the one used last time."""
        if self.port:
            return self.port
        try:
            env = int(os.environ.get(self.PORT_ENV) or 0)
        except ValueError:
            env = 0
        if 0 < env < 65536:
            return env
        return self._remembered_port()

    def _bind(self, port):
        """Bind the wanted port, else any free one — a busy port must not keep the daemon down."""
        try:
            return ThreadingHTTPServer((self.host, port), _Handler)
        except OSError:
            if not port:
                raise
            return ThreadingHTTPServer((self.host, 0), _Handler)

    def start(self):
        httpd = self._bind(self._wanted_port())
        httpd.daemon_threads = True
        httpd.booker = self  # not serialized; just keeps a reference for the handler
        httpd.broker = self.broker
        httpd.auth_token = self.auth_token
        httpd.build = self.build
        httpd.routes = self.routes()
        self._httpd = httpd
        self.port = httpd.server_address[1]
        self._thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        self._thread.start()
        self._write_server_json()
        return self.port

    def _write_server_json(self):
        path = broker_paths.server_json_path()
        broker_paths.ensure_dir(path.parent)
        payload = json.dumps({"port": self.port, "host": self.host, "pid": os.getpid(),
                              "build": self.build}, indent=2)
        tmp = str(path) + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(payload)
        os.replace(tmp, path)

    def stop(self):
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
