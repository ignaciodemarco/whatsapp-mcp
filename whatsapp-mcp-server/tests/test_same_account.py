"""Tests for same_account (feature 006, FR-023).

This file is copied unchanged into the other shared servers, so it imports
nothing from the fork except the same_account module.
"""

import asyncio
import ctypes
import http.client
import os
import re
import socket
import subprocess
import sys
import threading
import time

import pytest

import same_account

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="uses Windows TCP table and token APIs")

FOREIGN_SID = "S-1-5-21-1-2-3-1007"
REFUSAL_LINE = r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d\d:\d\d same-account: refused pid=%s$"

CHILD_CODE = (
    "import os, socket, sys\n"
    "s = socket.create_connection(('127.0.0.1', int(sys.argv[1])))\n"
    "print(os.getpid(), flush=True)\n"
    "sys.stdin.read()\n"
    "s.close()\n"
)


@pytest.fixture
def child_connection():
    """A loopback connection whose client end lives in a child process (same account)."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    proc = subprocess.Popen(
        [sys.executable, "-c", CHILD_CODE, str(port)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    listener.settimeout(20)
    conn, _ = listener.accept()
    child_pid = int(proc.stdout.readline())
    info = {
        "client": conn.getpeername(),
        "server": conn.getsockname(),
        "child_pid": child_pid,
        "conn": conn,
        "proc": proc,
    }
    try:
        yield info
    finally:
        conn.close()
        listener.close()
        if proc.poll() is None:
            proc.stdin.close()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        for stream in (proc.stdin, proc.stdout):
            try:
                stream.close()
            except OSError:
                pass


@windows_only
class TestRealConnection:
    def test_caller_pid_is_the_child_not_this_process(self, child_connection):
        pid = same_account.caller_pid(child_connection["client"], child_connection["server"])
        assert pid == child_connection["child_pid"]
        assert pid != os.getpid()

    def test_is_same_account_true_with_child_pid(self, child_connection):
        result = same_account.is_same_account(child_connection["client"], child_connection["server"])
        assert result == (True, child_connection["child_pid"])

    def test_after_client_closes_nothing_matches(self, child_connection):
        client, server = child_connection["client"], child_connection["server"]
        child_connection["proc"].stdin.close()
        child_connection["proc"].wait(timeout=20)
        child_connection["conn"].close()
        deadline = time.time() + 10
        while time.time() < deadline and same_account.caller_pid(client, server) is not None:
            time.sleep(0.1)
        assert same_account.caller_pid(client, server) is None
        assert same_account.is_same_account(client, server) == (False, None)


@windows_only
class TestIsSameAccountFailures:
    @pytest.mark.parametrize(
        "client",
        [None, "127.0.0.1:5000", ("127.0.0.1",), ("::1", 5000, 0, 0), ("not-an-ip", 5000), (1, 2), ("127.0.0.1", "80")],
    )
    def test_bad_client_is_false_and_never_raises(self, client):
        result = same_account.is_same_account(client, ("127.0.0.1", 8000))
        assert result[0] is False

    @pytest.mark.parametrize(
        "server",
        [None, "127.0.0.1:5000", ("127.0.0.1",), ("::1", 5000, 0, 0), ("not-an-ip", 5000), (1, 2), ("127.0.0.1", "80")],
    )
    def test_bad_server_is_false_and_never_raises(self, server):
        result = same_account.is_same_account(("127.0.0.1", 5000), server)
        assert result[0] is False

    def test_unmatched_pair_is_false_without_pid(self):
        assert same_account.is_same_account(("127.0.0.1", 1), ("127.0.0.1", 2)) == (False, None)

    def test_sid_lookup_error_is_false_with_pid(self, child_connection, monkeypatch):
        def boom(pid):
            raise OSError("denied")

        monkeypatch.setattr(same_account, "process_user_sid", boom)
        result = same_account.is_same_account(child_connection["client"], child_connection["server"])
        assert result == (False, child_connection["child_pid"])

    def test_foreign_sid_is_false_with_pid(self, child_connection, monkeypatch):
        monkeypatch.setattr(same_account, "process_user_sid", lambda pid: FOREIGN_SID)
        result = same_account.is_same_account(child_connection["client"], child_connection["server"])
        assert result == (False, child_connection["child_pid"])


@windows_only
class TestSidAndTokenRights:
    def test_own_user_sid_matches_process_user_sid(self):
        sid = same_account.own_user_sid()
        assert sid == same_account.process_user_sid(os.getpid())
        assert sid.startswith("S-1-")

    def test_process_user_sid_raises_oserror_for_bad_pid(self):
        with pytest.raises(OSError):
            same_account.process_user_sid(0x7FFFFFF0)

    def test_process_token_rights_of_this_process(self):
        restricted, app_container, rid = same_account.process_token_rights(os.getpid())
        assert restricted is False
        assert app_container is False
        assert isinstance(rid, int)
        assert rid >= 0x2000

    def test_process_token_rights_raises_oserror_for_bad_pid(self):
        with pytest.raises(OSError):
            same_account.process_token_rights(0x7FFFFFF0)

    @pytest.mark.parametrize(
        "rights",
        [(True, False, 0x2000), (False, True, 0x2000), (False, False, 0x1000), (True, True, 0x1000)],
        ids=["restricted", "app-container", "low-integrity", "all-three"],
    )
    def test_weak_token_is_refused_with_pid(self, child_connection, monkeypatch, rights):
        monkeypatch.setattr(same_account, "process_token_rights", lambda pid: rights)
        result = same_account.is_same_account(child_connection["client"], child_connection["server"])
        assert result == (False, child_connection["child_pid"])

    def test_token_rights_error_is_refused_with_pid(self, child_connection, monkeypatch):
        def boom(pid):
            raise OSError("denied")

        monkeypatch.setattr(same_account, "process_token_rights", boom)
        result = same_account.is_same_account(child_connection["client"], child_connection["server"])
        assert result == (False, child_connection["child_pid"])

    @pytest.mark.parametrize("rid", [0x2000, 0x3000], ids=["medium", "high-elevated"])
    def test_same_sid_medium_or_high_is_allowed(self, child_connection, monkeypatch, rid):
        monkeypatch.setattr(same_account, "process_token_rights", lambda pid: (False, False, rid))
        result = same_account.is_same_account(child_connection["client"], child_connection["server"])
        assert result == (True, child_connection["child_pid"])


# ---- middleware, over a real uvicorn server ----------------------------------------------------


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class _Served:
    def __init__(self, middleware_factory):
        import uvicorn
        from starlette.applications import Starlette
        from starlette.responses import PlainTextResponse
        from starlette.routing import Route

        self.calls = []
        self.events = []
        events = self.events
        calls = self.calls

        async def hello(request):
            calls.append((request.method, request.url.path))
            await request.body()
            return PlainTextResponse("hello from app")

        from contextlib import asynccontextmanager

        @asynccontextmanager
        async def lifespan(app):
            events.append("startup")
            yield
            events.append("shutdown")

        app = Starlette(routes=[Route("/hello", hello, methods=["GET", "POST"])], lifespan=lifespan)
        self.port = _free_port()
        config = uvicorn.Config(
            middleware_factory(app), host="127.0.0.1", port=self.port, log_config=None, lifespan="on"
        )
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def start(self):
        self.thread.start()
        deadline = time.time() + 20
        while not self.server.started and time.time() < deadline:
            time.sleep(0.05)
        assert self.server.started

    def stop(self):
        self.server.should_exit = True
        self.thread.join(timeout=20)

    def request(self, method, path, body=None, extra_headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        try:
            headers = {"Content-Type": "text/plain"} if body is not None else {}
            headers.update(extra_headers or {})
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            return resp.status, resp.getheader("Content-Type"), resp.read()
        finally:
            conn.close()


@pytest.fixture
def served():
    started = []

    def make(factory):
        s = _Served(factory)
        s.start()
        started.append(s)
        return s

    yield make
    for s in started:
        s.stop()


def _deny(pid=4242):
    return lambda client, server: (False, pid)


@windows_only
class TestMiddlewareAllows:
    def test_real_check_lets_this_process_through(self, served):
        s = served(lambda app: same_account.SameAccountMiddleware(app))
        assert s.request("GET", "/hello")[0] == 200
        status, _, body = s.request("POST", "/hello", body=b"payload")
        assert status == 200
        assert body == b"hello from app"
        assert len(s.calls) == 2

    def test_lifespan_reaches_the_app(self, served):
        s = served(lambda app: same_account.SameAccountMiddleware(app))
        assert s.events == ["startup"]
        s.stop()
        assert s.events == ["startup", "shutdown"]


class TestMiddlewareRefuses:
    @pytest.mark.parametrize(
        ("method", "path", "body"),
        [("GET", "/hello", None), ("GET", "/no-such-path", None), ("POST", "/hello", b"secret-body-text")],
        ids=["existing-route", "unknown-path", "post-with-body"],
    )
    def test_refusal_is_403_forbidden_and_app_untouched(self, served, tmp_path, method, path, body):
        log = tmp_path / "refusals.log"
        s = served(lambda app: same_account.SameAccountMiddleware(app, log_path=str(log), check=_deny()))
        status, content_type, content = s.request(method, path, body=body)
        assert status == 403
        assert content_type.startswith("text/plain")
        assert content == b"Forbidden"
        assert s.calls == []
        lines = log.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 1
        assert re.match(REFUSAL_LINE % "4242", lines[0])
        assert "secret-body-text" not in log.read_text(encoding="utf-8")
        assert path not in lines[0]

    def test_one_line_per_refusal(self, served, tmp_path):
        log = tmp_path / "refusals.log"
        s = served(lambda app: same_account.SameAccountMiddleware(app, log_path=str(log), check=_deny()))
        for _ in range(3):
            s.request("GET", "/hello")
        assert len(log.read_text(encoding="utf-8").splitlines()) == 3

    def test_unknown_pid_is_logged_as_unknown(self, served, tmp_path):
        log = tmp_path / "refusals.log"
        s = served(
            lambda app: same_account.SameAccountMiddleware(
                app, log_path=str(log), check=lambda client, server: (False, None)
            )
        )
        assert s.request("GET", "/hello")[0] == 403
        lines = log.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 1
        assert re.match(REFUSAL_LINE % "unknown", lines[0])

    def test_without_log_path_the_logger_gets_a_warning(self, served, caplog):
        s = served(lambda app: same_account.SameAccountMiddleware(app, log_path=None, check=_deny()))
        with caplog.at_level("WARNING", logger="same_account"):
            assert s.request("GET", "/hello")[0] == 403
        records = [r for r in caplog.records if r.name == "same_account"]
        assert len(records) == 1
        assert records[0].levelname == "WARNING"
        assert records[0].getMessage() == "same-account: refused pid=4242"

    def test_unwritable_log_path_falls_back_to_the_logger(self, served, tmp_path, caplog):
        bad = tmp_path / "no-such-dir" / "refusals.log"
        s = served(lambda app: same_account.SameAccountMiddleware(app, log_path=str(bad), check=_deny()))
        with caplog.at_level("WARNING", logger="same_account"):
            assert s.request("GET", "/hello")[0] == 403
        assert [r.getMessage() for r in caplog.records if r.name == "same_account"] == [
            "same-account: refused pid=4242"
        ]

    def test_check_is_looked_up_at_call_time(self, served, monkeypatch):
        s = served(lambda app: same_account.SameAccountMiddleware(app))
        monkeypatch.setattr(same_account, "is_same_account", lambda client, server: (False, 7))
        assert s.request("GET", "/hello")[0] == 403
        assert s.calls == []
        monkeypatch.setattr(same_account, "is_same_account", lambda client, server: (True, 7))
        assert s.request("GET", "/hello")[0] == 200
        assert len(s.calls) == 1

    def test_check_receives_the_connection_ends(self, served):
        seen = []

        def check(client, server):
            seen.append((client, server))
            return True, 1

        s = served(lambda app: same_account.SameAccountMiddleware(app, check=check))
        assert s.request("GET", "/hello")[0] == 200
        ((client, server),) = seen
        assert server[0] == "127.0.0.1" and server[1] == s.port
        assert client[0] == "127.0.0.1" and client[1] != s.port


# ---- forwarded headers are refused before the check is consulted -------------------------------


def _http_scope(headers):
    return {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/hello",
        "raw_path": b"/hello",
        "query_string": b"",
        "headers": headers,
        "client": ("127.0.0.1", 5000),
        "server": ("127.0.0.1", 8000),
    }


def _drive(middleware, scope):
    sent = []
    receive_calls = []

    async def receive():
        receive_calls.append(1)
        return {"type": "http.request", "body": b"secret-body-text", "more_body": False}

    async def send(message):
        sent.append(message)

    asyncio.run(middleware(scope, receive, send))
    return sent, receive_calls


FORWARDED_CASES = [
    ([(b"x-forwarded-for", b"127.0.0.1:5000")], "x-forwarded-for-lower"),
    ([(b"X-Forwarded-For", b"203.0.113.9")], "x-forwarded-for-mixed-case"),
    ([(b"X-FORWARDED-FOR", b"")], "x-forwarded-for-empty-value"),
    ([(b"forwarded", b"for=127.0.0.1")], "forwarded-lower"),
    ([(b"Forwarded", b"for=203.0.113.9;proto=http")], "forwarded-mixed-case"),
    ([(b"FORWARDED", b"")], "forwarded-empty-value"),
    ([(b"host", b"127.0.0.1"), (b"accept", b"*/*"), (b"x-forwarded-for", b"1.2.3.4")], "among-other-headers"),
]


class TestForwardedHeadersRefused:
    @pytest.mark.parametrize(("headers", "case"), FORWARDED_CASES, ids=[c[1] for c in FORWARDED_CASES])
    def test_refused_before_the_check_even_when_the_check_would_allow(self, tmp_path, headers, case):
        log = tmp_path / "refusals.log"
        check_calls = []
        app_calls = []

        def check(client, server):
            check_calls.append((client, server))
            return True, 1

        async def app(scope, receive, send):
            app_calls.append(scope)

        middleware = same_account.SameAccountMiddleware(app, log_path=str(log), check=check)
        sent, receive_calls = _drive(middleware, _http_scope(headers))
        assert check_calls == []
        assert app_calls == []
        assert receive_calls == []
        assert [m["type"] for m in sent] == ["http.response.start", "http.response.body"]
        assert sent[0]["status"] == 403
        assert dict(sent[0]["headers"])[b"content-type"].startswith(b"text/plain")
        assert sent[1]["body"] == b"Forbidden"
        lines = log.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 1
        assert re.match(REFUSAL_LINE % r"\S+", lines[0])
        assert "secret-body-text" not in lines[0]

    def test_without_those_headers_the_allowing_check_lets_the_request_through(self):
        app_calls = []

        async def app(scope, receive, send):
            app_calls.append(scope)

        middleware = same_account.SameAccountMiddleware(app, check=lambda client, server: (True, 1))
        _drive(middleware, _http_scope([(b"host", b"127.0.0.1"), (b"x-forwarded-proto", b"http")]))
        assert len(app_calls) == 1

    @windows_only
    def test_uvicorn_defaults_cannot_be_used_to_borrow_another_connection(self, served, tmp_path):
        log = tmp_path / "refusals.log"
        s = served(lambda app: same_account.SameAccountMiddleware(app, log_path=str(log)))
        # A real connection of this process to the server: its port is a valid (same-account) row.
        held = socket.create_connection(("127.0.0.1", s.port), timeout=20)
        try:
            held_port = held.getsockname()[1]
            spoofed = {"X-Forwarded-For": f"127.0.0.1:{held_port}"}
            status, _, content = s.request("GET", "/hello", extra_headers=spoofed)
            assert (status, content) == (403, b"Forbidden")
            assert s.calls == []
            assert len(log.read_text(encoding="utf-8").splitlines()) == 1
            assert s.request("GET", "/hello")[0] == 200
            assert len(s.calls) == 1
        finally:
            held.close()


# ---- token reads fail closed -------------------------------------------------------------------

_TOKEN_RESTRICTED_SIDS = 11


class _FailingApi:
    """Wraps the module's Windows API object; chosen calls report failure (FALSE with an error code)."""

    def __init__(self, real, failing, token_classes_failing=()):
        self._real = real
        self._failing = failing
        self._classes = token_classes_failing

    def __getattr__(self, name):
        target = getattr(self._real, name)
        if name in self._failing:
            return self._fail
        if name == "GetTokenInformation" and self._classes:

            def wrapped(handle, info_class, *rest):
                if info_class in self._classes:
                    return self._fail()
                return target(handle, info_class, *rest)

            return wrapped
        return target

    @staticmethod
    def _fail(*args):
        ctypes.set_last_error(5)
        return 0


@windows_only
class TestTokenReadsFailClosed:
    def test_restricted_query_failure_raises_oserror(self, monkeypatch):
        real = same_account._api()
        fake = _FailingApi(real, {"IsTokenRestricted"}, token_classes_failing={_TOKEN_RESTRICTED_SIDS})
        monkeypatch.setattr(same_account, "_api_cache", fake)
        with pytest.raises(OSError):
            same_account.process_token_rights(os.getpid())

    def test_restricted_query_failure_means_refused_with_pid(self, child_connection, monkeypatch):
        real = same_account._api()
        fake = _FailingApi(real, {"IsTokenRestricted"}, token_classes_failing={_TOKEN_RESTRICTED_SIDS})
        monkeypatch.setattr(same_account, "_api_cache", fake)
        result = same_account.is_same_account(child_connection["client"], child_connection["server"])
        assert result == (False, child_connection["child_pid"])

    @pytest.mark.parametrize("failing", ["OpenProcess", "OpenProcessToken", "GetSidSubAuthority"])
    def test_any_failing_windows_call_raises_oserror(self, monkeypatch, failing):
        fake = _FailingApi(same_account._api(), {failing})
        monkeypatch.setattr(same_account, "_api_cache", fake)
        with pytest.raises(OSError):
            same_account.process_token_rights(os.getpid())

    @pytest.mark.parametrize("info_class", [25, 29], ids=["integrity-level", "app-container"])
    def test_any_failing_token_information_class_raises_oserror(self, monkeypatch, info_class):
        fake = _FailingApi(same_account._api(), set(), token_classes_failing={info_class})
        monkeypatch.setattr(same_account, "_api_cache", fake)
        with pytest.raises(OSError):
            same_account.process_token_rights(os.getpid())

    def test_unknown_pid_is_refused_without_error(self, monkeypatch):
        monkeypatch.setattr(same_account, "caller_pid", lambda client, server: 0x7FFFFFF0)
        assert same_account.is_same_account(("127.0.0.1", 1), ("127.0.0.1", 2)) == (False, 0x7FFFFFF0)


# ---- real reduced-rights callers (Low integrity, restricted token), started unelevated ----------

_REDUCED_CHILD_CODE = (
    "import socket,sys;"
    "g=socket.create_connection(('127.0.0.1',int(sys.argv[1])));g.recv(1);"
    "s=socket.create_connection(('127.0.0.1',int(sys.argv[2])));"
    "s.sendall(sys.argv[3].replace('|','\\r\\n').encode());"
    "d=b''.join(iter(lambda:s.recv(4096),b''));"
    "sys.exit(int(d.split(b' ')[1]) if d else 1)"
)


def _start_reduced_child(kind, argv_tail):
    """Start this interpreter as a child whose token is a Low-integrity or restricted copy of ours.

    Returns (process_handle, thread_handle). No privilege is needed: the new token is derived from our own.
    """
    from ctypes import wintypes

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    vp = ctypes.c_void_p
    k32.GetCurrentProcess.restype = vp
    k32.CloseHandle.argtypes = [vp]
    adv.OpenProcessToken.argtypes = [vp, wintypes.DWORD, ctypes.POINTER(vp)]
    adv.DuplicateTokenEx.argtypes = [vp, wintypes.DWORD, vp, ctypes.c_int, ctypes.c_int, ctypes.POINTER(vp)]
    adv.ConvertStringSidToSidW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(vp)]
    adv.GetLengthSid.argtypes = [vp]
    adv.GetLengthSid.restype = wintypes.DWORD
    adv.SetTokenInformation.argtypes = [vp, ctypes.c_int, vp, wintypes.DWORD]

    class SidAndAttributes(ctypes.Structure):
        _fields_ = [("Sid", vp), ("Attributes", wintypes.DWORD)]

    adv.CreateRestrictedToken.argtypes = [
        vp,
        wintypes.DWORD,
        wintypes.DWORD,
        vp,
        wintypes.DWORD,
        vp,
        wintypes.DWORD,
        ctypes.POINTER(SidAndAttributes),
        ctypes.POINTER(vp),
    ]

    class StartupInfo(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("lpReserved", wintypes.LPWSTR),
            ("lpDesktop", wintypes.LPWSTR),
            ("lpTitle", wintypes.LPWSTR),
            ("dwX", wintypes.DWORD),
            ("dwY", wintypes.DWORD),
            ("dwXSize", wintypes.DWORD),
            ("dwYSize", wintypes.DWORD),
            ("dwXCountChars", wintypes.DWORD),
            ("dwYCountChars", wintypes.DWORD),
            ("dwFillAttribute", wintypes.DWORD),
            ("dwFlags", wintypes.DWORD),
            ("wShowWindow", wintypes.WORD),
            ("cbReserved2", wintypes.WORD),
            ("lpReserved2", vp),
            ("hStdInput", vp),
            ("hStdOutput", vp),
            ("hStdError", vp),
        ]

    class ProcessInformation(ctypes.Structure):
        _fields_ = [
            ("hProcess", vp),
            ("hThread", vp),
            ("dwProcessId", wintypes.DWORD),
            ("dwThreadId", wintypes.DWORD),
        ]

    adv.CreateProcessAsUserW.argtypes = [
        vp,
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        vp,
        vp,
        wintypes.BOOL,
        wintypes.DWORD,
        vp,
        wintypes.LPCWSTR,
        ctypes.POINTER(StartupInfo),
        ctypes.POINTER(ProcessInformation),
    ]

    def check(ok, what):
        if not ok:
            raise OSError(f"{what} failed (error {ctypes.get_last_error()})")

    own = vp()
    # TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT
    check(adv.OpenProcessToken(k32.GetCurrentProcess(), 0x2 | 0x8 | 0x1 | 0x80, ctypes.byref(own)), "OpenProcessToken")
    primary = vp()
    check(adv.DuplicateTokenEx(own, 0, None, 2, 1, ctypes.byref(primary)), "DuplicateTokenEx")
    k32.CloseHandle(own)
    sids = []

    def sid(text):
        pointer = vp()
        check(adv.ConvertStringSidToSidW(text, ctypes.byref(pointer)), "ConvertStringSidToSidW")
        sids.append(pointer)
        return pointer

    if kind == "low":
        label = sid("S-1-16-4096")
        tml = SidAndAttributes(label, 0x20)  # SE_GROUP_INTEGRITY
        check(
            adv.SetTokenInformation(primary, 25, ctypes.byref(tml), ctypes.sizeof(tml) + adv.GetLengthSid(label)),
            "SetTokenInformation",
        )
        token = primary
    else:
        restrict = (SidAndAttributes * 3)(
            SidAndAttributes(sid(same_account.own_user_sid()), 0),
            SidAndAttributes(sid("S-1-1-0"), 0),
            SidAndAttributes(sid("S-1-5-32-545"), 0),
        )
        token = vp()
        check(
            adv.CreateRestrictedToken(primary, 0, 0, None, 0, None, 3, restrict, ctypes.byref(token)),
            "CreateRestrictedToken",
        )
        k32.CloseHandle(primary)
    exe = sys.executable
    cmd = ctypes.create_unicode_buffer(
        subprocess.list2cmdline([exe, "-I", "-B", "-c", _REDUCED_CHILD_CODE, *argv_tail])
    )
    si = StartupInfo()
    si.cb = ctypes.sizeof(si)
    pi = ProcessInformation()
    # CREATE_NO_WINDOW
    created = adv.CreateProcessAsUserW(token, exe, cmd, None, None, False, 0x08000000, None, None, si, pi)
    error = ctypes.get_last_error()
    k32.CloseHandle(token)
    for pointer in sids:
        ctypes.windll.kernel32.LocalFree(pointer)
    if not created:
        raise OSError(f"CreateProcessAsUserW failed (error {error})")
    return pi.hProcess, pi.hThread


def _finish_reduced_child(process, thread, timeout_ms=30000):
    from ctypes import wintypes

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    vp = ctypes.c_void_p
    k32.WaitForSingleObject.argtypes = [vp, wintypes.DWORD]
    k32.GetExitCodeProcess.argtypes = [vp, ctypes.POINTER(wintypes.DWORD)]
    k32.TerminateProcess.argtypes = [vp, wintypes.UINT]
    k32.CloseHandle.argtypes = [vp]
    k32.WaitForSingleObject(process, timeout_ms)
    code = wintypes.DWORD()
    k32.GetExitCodeProcess(process, ctypes.byref(code))
    if code.value == 259:  # STILL_ACTIVE
        k32.TerminateProcess(process, 1)
    k32.CloseHandle(process)
    k32.CloseHandle(thread)
    return code.value


def _reduced_client(kind, server_port, extra_headers=()):
    """Run a reduced-rights child that asks the server for /hello.

    Returns (pid, rights, status): the pid of the child's connection, its token rights as read from this
    process before it sent anything, and the HTTP status it received (the child's exit code).
    """
    gate = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    gate.bind(("127.0.0.1", 0))
    gate.listen(1)
    request = "GET /hello HTTP/1.1|Host: 127.0.0.1|Connection: close|" + "".join(h + "|" for h in extra_headers) + "|"
    process, thread = _start_reduced_child(kind, [str(gate.getsockname()[1]), str(server_port), request])
    conn = None
    try:
        gate.settimeout(30)
        conn, _ = gate.accept()
        pid = same_account.caller_pid(conn.getpeername(), conn.getsockname())
        assert pid is not None
        rights = same_account.process_token_rights(pid)
        conn.sendall(b"g")
    finally:
        if conn is not None:
            status = _finish_reduced_child(process, thread)
            conn.close()
        else:
            status = _finish_reduced_child(process, thread, timeout_ms=1)
        gate.close()
    return pid, rights, status


@windows_only
class TestRealReducedCallers:
    @pytest.mark.parametrize(
        ("kind", "rights"),
        [("low", (False, False, 0x1000))],
        ids=["low-integrity"],
    )
    def test_reduced_child_reports_its_rights_and_is_refused(self, served, tmp_path, kind, rights):
        log = tmp_path / "refusals.log"
        s = served(lambda app: same_account.SameAccountMiddleware(app, log_path=str(log)))
        pid, seen, status = _reduced_client(kind, s.port)
        assert seen == rights
        assert status == 403
        assert s.calls == []
        lines = log.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 1
        assert re.match(REFUSAL_LINE % pid, lines[0])

    def test_low_integrity_child_cannot_borrow_a_connection_with_forwarded_for(self, served, tmp_path):
        log = tmp_path / "refusals.log"
        s = served(lambda app: same_account.SameAccountMiddleware(app, log_path=str(log)))
        held = socket.create_connection(("127.0.0.1", s.port), timeout=20)
        try:
            held_port = held.getsockname()[1]
            _, rights, status = _reduced_client("low", s.port, [f"X-Forwarded-For: 127.0.0.1:{held_port}"])
        finally:
            held.close()
        assert rights == (False, False, 0x1000)
        assert status == 403
        assert s.calls == []
        assert len(log.read_text(encoding="utf-8").splitlines()) == 1
