"""The web server that ties everything together.

Browser  -> POST /api/login, /api/command, /api/end
Browser  <- GET  /api/status, /api/sessions, and the files in web/
"""
import json
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from .brain import Brain
from .classify import classify
from .settings import load
from .shell import WEB, WORLD, FakeShell
from .store import Store

CITIES = json.loads((WEB / "cities.json").read_text(encoding="utf-8"))


class Honeypot:
    """All the logic, separate from the web part so tests can use it directly."""

    def __init__(self, settings=None, store=None, client=None):
        self.settings = settings or load()
        self.store = store or Store()
        self.brain = Brain(self.settings, self.store, client)
        self.live = {}                  # session id -> that attacker's FakeShell
        self.lock = threading.Lock()    # one request at a time keeps things simple

    def status(self):
        return {"app": "icebox", "opus": bool(self.brain.client), "why_off": self.brain.why_off,
                "last_error": self.brain.last_error, "model": self.settings["opus"]["model"],
                "spent": round(self.store.spent(), 4), "budget": self.settings["opus"]["budget_usd"]}

    def login(self, username, password, city):
        worked = username == "root" and password in WORLD["weak_passwords"]
        self.store.login(username[:100], password[:100], worked)
        if not worked:
            return {"ok": False}
        sid = self.store.start(city if city in CITIES else "San Diego", password)
        self.live[sid] = FakeShell()
        return {"ok": True, "id": sid, "motd": WORLD["motd"], "cwd": "/root"}

    def command(self, sid, line):
        shell = self.live.get(sid)
        if not shell:
            return {"error": "That session is over. Log in again."}
        line = line[:2000]
        events = self.store.session(sid)["events"]
        if len(events) >= 300:
            return self.end(sid) | {"output": "Connection closed.", "closed": True, "labels": [], "cwd": "/"}
        opus_used = sum(e["answered_by"] == "opus" for e in events)
        fallback = None
        if opus_used < self.settings["opus"]["max_calls_per_session"]:
            calls = []
            def fallback(cmd, sh):      # at most one Opus call per typed line
                if calls:
                    return None
                calls.append(cmd)
                return self.brain.answer(cmd, sh, events)
        cwd = shell.cwd
        output, who = shell.run(line, fallback)
        labels = classify(line)
        self.store.event(sid, cwd, line, output, who, labels)
        if shell.closed:
            self.end(sid)
        return {"output": output, "cwd": shell.cwd, "answered_by": who, "labels": labels, "closed": shell.closed}

    def end(self, sid):
        if self.live.pop(sid, None):
            self.store.end(sid, self.brain.report(self.store.session(sid)))
        return {"ok": True}


def make_handler(pot, port):
    allowed = {f"localhost:{port}", f"127.0.0.1:{port}"}

    class Handler(SimpleHTTPRequestHandler):
        def __init__(self, *a, **k):
            super().__init__(*a, directory=str(WEB), **k)

        def log_message(self, *a):
            pass

        def send_json(self, data, code=200):
            body = json.dumps(data).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def from_here(self):
            """Refuse other websites that try to talk to this server."""
            origin = self.headers.get("Origin")
            return self.headers.get("Host") in allowed and (
                origin is None or origin.removeprefix("http://") in allowed)

        def do_GET(self):
            if not self.from_here():
                return self.send_json({"error": "local only"}, 403)
            if self.path == "/api/status":
                return self.send_json(pot.status())
            if self.path == "/api/sessions":
                with pot.lock:
                    return self.send_json(pot.store.sessions())
            return super().do_GET()

        def do_POST(self):
            size = int(self.headers.get("Content-Length") or 0)
            if not self.from_here() or not 0 < size < 20_000:
                return self.send_json({"error": "refused"}, 403)
            try:
                d = {k: str(v) for k, v in json.loads(self.rfile.read(size)).items()}
            except (ValueError, AttributeError):
                return self.send_json({"error": "bad request"}, 400)
            with pot.lock:
                if self.path == "/api/login":
                    return self.send_json(pot.login(d.get("username", ""), d.get("password", ""), d.get("city", "")))
                if self.path == "/api/command":
                    return self.send_json(pot.command(d.get("id", ""), d.get("command", "")))
                if self.path == "/api/end":
                    return self.send_json(pot.end(d.get("id", "")))
            self.send_json({"error": "not found"}, 404)

    return Handler


def serve():
    pot = Honeypot()
    port = pot.settings["server"]["port"]
    # 127.0.0.1 means "this computer only". Nobody else can connect.
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(pot, port))
    s = pot.status()
    print(f"Icebox is running. Open http://localhost:{port}")
    print("Opus: ON, budget $%.2f, spent $%.4f" % (s["budget"], s["spent"]) if s["opus"]
          else f"Opus: OFF ({s['why_off']}). Scripts only, no cost.")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
