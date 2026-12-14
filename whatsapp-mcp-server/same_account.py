"""Answer a local HTTP request only when the calling program runs under this process's Windows account.

Standard library only, importable on any platform (the Windows calls are resolved on first use). The check is
fail-closed: anything that cannot be determined is a refusal. A caller is answered only when its token's user SID
equals this process's, the token is not restricted, is not an AppContainer, and has an integrity level of Medium or
higher.

Use it by wrapping an ASGI app: ``SameAccountMiddleware(app, log_path=...)``.
"""

import ctypes
import logging
import os
import socket
import struct
import sys
from datetime import datetime

__all__ = [
    "SameAccountMiddleware",
    "caller_pid",
    "is_same_account",
    "own_user_sid",
    "process_token_rights",
    "process_user_sid",
]

_logger = logging.getLogger("same_account")

SECURITY_MANDATORY_MEDIUM_RID = 0x2000

_AF_INET = 2
_TCP_TABLE_OWNER_PID_ALL = 5
_ERROR_INSUFFICIENT_BUFFER = 122
_NO_ERROR = 0
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_TOKEN_QUERY = 0x0008
_TOKEN_USER = 1
_TOKEN_RESTRICTED_SIDS = 11
_TOKEN_INTEGRITY_LEVEL = 25
_TOKEN_IS_APP_CONTAINER = 29

_api_cache = None
_own_sid_cache = None


class _Api:
    """ctypes bindings, with explicit argtypes/restype so 64-bit handles and pointers are not truncated."""

    def __init__(self):
        from ctypes import wintypes

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        adv = ctypes.WinDLL("advapi32", use_last_error=True)
        iph = ctypes.WinDLL("iphlpapi", use_last_error=True)
        void_p = ctypes.c_void_p

        self.OpenProcess = k32.OpenProcess
        self.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        self.OpenProcess.restype = void_p
        self.CloseHandle = k32.CloseHandle
        self.CloseHandle.argtypes = [void_p]
        self.CloseHandle.restype = wintypes.BOOL
        self.LocalFree = k32.LocalFree
        self.LocalFree.argtypes = [void_p]
        self.LocalFree.restype = void_p

        self.OpenProcessToken = adv.OpenProcessToken
        self.OpenProcessToken.argtypes = [void_p, wintypes.DWORD, ctypes.POINTER(void_p)]
        self.OpenProcessToken.restype = wintypes.BOOL
        self.GetTokenInformation = adv.GetTokenInformation
        self.GetTokenInformation.argtypes = [
            void_p,
            ctypes.c_int,
            void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        self.GetTokenInformation.restype = wintypes.BOOL
        self.IsTokenRestricted = adv.IsTokenRestricted
        self.IsTokenRestricted.argtypes = [void_p]
        self.IsTokenRestricted.restype = wintypes.BOOL
        self.ConvertSidToStringSidW = adv.ConvertSidToStringSidW
        self.ConvertSidToStringSidW.argtypes = [void_p, ctypes.POINTER(ctypes.c_wchar_p)]
        self.ConvertSidToStringSidW.restype = wintypes.BOOL
        self.GetSidSubAuthorityCount = adv.GetSidSubAuthorityCount
        self.GetSidSubAuthorityCount.argtypes = [void_p]
        self.GetSidSubAuthorityCount.restype = void_p
        self.GetSidSubAuthority = adv.GetSidSubAuthority
        self.GetSidSubAuthority.argtypes = [void_p, wintypes.DWORD]
        self.GetSidSubAuthority.restype = void_p

        self.GetExtendedTcpTable = iph.GetExtendedTcpTable
        self.GetExtendedTcpTable.argtypes = [
            void_p,
            ctypes.POINTER(wintypes.DWORD),
            wintypes.BOOL,
            wintypes.ULONG,
            ctypes.c_int,
            wintypes.ULONG,
        ]
        self.GetExtendedTcpTable.restype = wintypes.DWORD


def _api():
    global _api_cache
    if _api_cache is None:
        if sys.platform != "win32":
            raise OSError("same_account needs Windows")
        _api_cache = _Api()
    return _api_cache


def _last_error(what):
    code = ctypes.get_last_error()
    return OSError(f"{what} failed (error {code})")


def _ipv4_pair(value):
    """Return (packed network-order address, port) for an IPv4 (host, port) pair, else None."""
    if not isinstance(value, (tuple, list)) or len(value) != 2:
        return None
    host, port = value
    if not isinstance(host, str) or not isinstance(port, int) or isinstance(port, bool):
        return None
    if not 0 <= port <= 65535:
        return None
    try:
        packed = socket.inet_pton(socket.AF_INET, host)
    except OSError:
        return None
    return packed, port


def _tcp_rows():
    """Yield (local_addr, local_port, remote_addr, remote_port, pid) for every IPv4 TCP row."""
    api = _api()
    from ctypes import wintypes

    size = wintypes.DWORD(0)
    buf = None
    for _ in range(16):
        rc = api.GetExtendedTcpTable(buf, ctypes.byref(size), False, _AF_INET, _TCP_TABLE_OWNER_PID_ALL, 0)
        if rc == _NO_ERROR:
            break
        if rc != _ERROR_INSUFFICIENT_BUFFER:
            raise OSError(f"GetExtendedTcpTable failed (error {rc})")
        # The table can grow between calls: leave headroom.
        buf = ctypes.create_string_buffer(size.value + 4096)
        size = wintypes.DWORD(ctypes.sizeof(buf))
    else:
        raise OSError("GetExtendedTcpTable kept growing")
    if buf is None:
        return
    data = buf.raw
    (count,) = struct.unpack_from("<I", data, 0)
    for i in range(count):
        # MIB_TCPROW_OWNER_PID: state, local addr, local port, remote addr, remote port, pid (DWORDs).
        _state, laddr, lport, raddr, rport, pid = struct.unpack_from("<6I", data, 4 + 24 * i)
        yield (
            struct.pack("<I", laddr),
            socket.ntohs(lport & 0xFFFF),
            struct.pack("<I", raddr),
            socket.ntohs(rport & 0xFFFF),
            pid,
        )


def caller_pid(client, server):
    """Owning pid of the IPv4 TCP row whose local end is ``client`` and remote end is ``server``, else None."""
    c = _ipv4_pair(client)
    s = _ipv4_pair(server)
    if c is None or s is None:
        return None
    for laddr, lport, raddr, rport, pid in _tcp_rows():
        if (laddr, lport) == c and (raddr, rport) == s:
            return pid or None
    return None


class _Token:
    """An open process token, closed on exit."""

    def __init__(self, pid):
        api = _api()
        self.api = api
        self.handle = None
        process = api.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not process:
            raise _last_error("OpenProcess")
        try:
            token = ctypes.c_void_p()
            if not api.OpenProcessToken(process, _TOKEN_QUERY, ctypes.byref(token)):
                raise _last_error("OpenProcessToken")
            self.handle = token.value
        finally:
            api.CloseHandle(process)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        if self.handle:
            self.api.CloseHandle(self.handle)
            self.handle = None

    def info(self, info_class):
        from ctypes import wintypes

        api = self.api
        needed = wintypes.DWORD(0)
        api.GetTokenInformation(self.handle, info_class, None, 0, ctypes.byref(needed))
        if needed.value == 0:
            raise _last_error("GetTokenInformation")
        buf = ctypes.create_string_buffer(needed.value)
        if not api.GetTokenInformation(self.handle, info_class, buf, needed.value, ctypes.byref(needed)):
            raise _last_error("GetTokenInformation")
        return buf

    def sid_pointer(self, info_class):
        """Pointer to the SID inside a TOKEN_USER / TOKEN_MANDATORY_LABEL buffer (kept alive by the returned buf)."""
        buf = self.info(info_class)
        ptr = ctypes.c_void_p.from_buffer(buf).value
        if not ptr:
            raise OSError("token holds no SID")
        return buf, ptr


def _sid_to_string(ptr):
    api = _api()
    out = ctypes.c_wchar_p()
    if not api.ConvertSidToStringSidW(ptr, ctypes.byref(out)):
        raise _last_error("ConvertSidToStringSidW")
    try:
        return out.value
    finally:
        # out is a c_wchar_p; LocalFree needs the raw address of the allocation.
        api.LocalFree(ctypes.cast(out, ctypes.c_void_p))


def process_user_sid(pid):
    """String SID of the user of process ``pid``'s token. Raises OSError on any failure."""
    with _Token(pid) as token:
        buf, ptr = token.sid_pointer(_TOKEN_USER)
        sid = _sid_to_string(ptr)
        del buf
        return sid


def process_token_rights(pid):
    """(restricted, app_container, integrity_rid) of process ``pid``'s token. Raises OSError on any failure."""
    with _Token(pid) as token:
        api = token.api
        # TOKEN_GROUPS starts with a DWORD GroupCount: any restricting SID makes the token restricted. Reading
        # the fact this way (not IsTokenRestricted, which cannot tell FALSE from failure) fails closed.
        restricted = ctypes.c_uint32.from_buffer(token.info(_TOKEN_RESTRICTED_SIDS)).value > 0
        app_container = bool(ctypes.c_uint32.from_buffer(token.info(_TOKEN_IS_APP_CONTAINER)).value)
        buf, ptr = token.sid_pointer(_TOKEN_INTEGRITY_LEVEL)
        count_ptr = api.GetSidSubAuthorityCount(ptr)
        if not count_ptr:
            raise _last_error("GetSidSubAuthorityCount")
        count = ctypes.c_ubyte.from_address(count_ptr).value
        if count == 0:
            raise OSError("integrity label has no subauthority")
        rid_ptr = api.GetSidSubAuthority(ptr, count - 1)
        if not rid_ptr:
            raise _last_error("GetSidSubAuthority")
        rid = ctypes.c_uint32.from_address(rid_ptr).value
        del buf
        return restricted, app_container, rid


def own_user_sid():
    """String SID of this process's user, read once."""
    global _own_sid_cache
    if _own_sid_cache is None:
        _own_sid_cache = process_user_sid(os.getpid())
    return _own_sid_cache


def is_same_account(client, server):
    """(answer, pid): whether the program on the client end of the connection may be answered. Never raises."""
    pid = None
    try:
        if sys.platform != "win32":
            return False, None
        pid = caller_pid(client, server)
        if pid is None:
            return False, None
        if process_user_sid(pid) != own_user_sid():
            return False, pid
        restricted, app_container, rid = process_token_rights(pid)
        if restricted or app_container or rid < SECURITY_MANDATORY_MEDIUM_RID:
            return False, pid
        return True, pid
    except Exception:
        return False, pid


_FORWARDING_HEADERS = (b"x-forwarded-for", b"forwarded")


def _has_forwarding_header(scope):
    """Whether the request carries X-Forwarded-For or Forwarded (any case, any value, even empty)."""
    for item in scope.get("headers") or ():
        try:
            name = bytes(item[0]).lower()
        except (TypeError, IndexError):
            continue
        if name in _FORWARDING_HEADERS:
            return True
    return False


class SameAccountMiddleware:
    """Pure ASGI middleware: refuse http requests from other accounts, reduced-rights callers or forwarded requests with 403."""

    def __init__(self, app, *, log_path=None, check=None):
        self.app = app
        self.log_path = log_path
        self.check = check

    async def __call__(self, scope, receive, send):
        kind = scope["type"]
        if kind == "lifespan":
            await self.app(scope, receive, send)
            return
        if kind not in ("http", "websocket"):
            return
        if _has_forwarding_header(scope):
            # A forwarding header can name a different peer than the socket's: never trust it, never check.
            allowed, pid = False, None
        else:
            check = self.check if self.check is not None else is_same_account
            try:
                allowed, pid = check(scope.get("client"), scope.get("server"))
            except Exception:
                allowed, pid = False, None
        if allowed and kind == "http":
            await self.app(scope, receive, send)
            return
        self._log_refusal(pid)
        if kind == "websocket":
            # No server here serves websockets; close without passing them on.
            await send({"type": "websocket.close", "code": 1008})
            return
        body = b"Forbidden"
        await send(
            {
                "type": "http.response.start",
                "status": 403,
                "headers": [
                    (b"content-type", b"text/plain; charset=utf-8"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})

    def _log_refusal(self, pid):
        message = f"same-account: refused pid={pid if pid is not None else 'unknown'}"
        if self.log_path:
            line = f"{datetime.now().astimezone().isoformat(timespec='seconds')} {message}\n"
            try:
                with open(self.log_path, "a", encoding="utf-8") as handle:
                    handle.write(line)
                return
            except OSError:
                pass
        _logger.warning(message)
