from starlette.requests import Request

from backend.routers.dependencies import _is_local_request


def make_request(peer: str, forwarded_for: str = "") -> Request:
    headers = [(b"x-forwarded-for", forwarded_for.encode())] if forwarded_for else []
    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": "/",
        "raw_path": b"/",
        "query_string": b"",
        "headers": headers,
        "client": (peer, 12345),
        "server": ("service", 80),
    }
    return Request(scope)


def test_forwarded_loopback_does_not_make_remote_peer_local():
    assert not _is_local_request(make_request("8.8.8.8", "127.0.0.1"))


def test_local_transport_peer_is_local_without_forwarded_header():
    assert _is_local_request(make_request("127.0.0.1"))


def test_private_non_loopback_transport_peer_is_not_implicitly_trusted():
    assert not _is_local_request(make_request("10.0.0.8", "10.0.0.1"))
