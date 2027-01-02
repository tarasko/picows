import logging
import urllib.parse
from http import HTTPStatus

import pytest
from multidict import CIMultiDict

import picows
from picows import WSUpgradeResponse
from picows.api import _maybe_handle_redirect
from picows.url import parse_url
from picows.websockets.asyncio.client import connect
from tests.utils import ServerEchoListener, WSClient, WSServer


@pytest.mark.parametrize("api", ["core", "iterator", "websockets"])
async def test_redirect_headers(api, caplog):
    headers = CIMultiDict([
        ("Authorization", "secret-1"),
        ("AUTHORIZATION", "secret-2"),
        ("cookie", "secret-3"),
        ("Proxy-Authorization", "secret-4"),
        ("X-API-KEY", "secret-5"),
        ("X-Other", "first"),
        ("X-Other", "second"),
    ])
    original = list(headers.items())
    received = []

    def factory(request):
        received.append(request.headers)
        if request.path == b"/done":
            return ServerEchoListener()
        location = {b"/": "/next", b"/next": other.url + "back", b"/back": start.url + "done"}[request.path]
        response = WSUpgradeResponse.create_redirect_response(HTTPStatus.FOUND, location)
        return picows.WSUpgradeResponseWithListener(response, None)

    caplog.set_level(logging.WARNING)
    async with WSServer(factory) as start, WSServer(factory) as other:
        if api == "websockets":
            async with connect(start.url, additional_headers=headers, proxy=None):
                pass
        else:
            extra_headers = iter(headers.items()) if api == "iterator" else headers
            async with WSClient(start, extra_headers=extra_headers):
                pass

    assert list(headers.items()) == original
    assert len(received) == 4
    for i, request_headers in enumerate(received):
        for name in ("Authorization", "Cookie", "Proxy-Authorization", "X-Api-Key"):
            assert request_headers.getall(name, []) == (headers.getall(name) if i < 2 else [])
        assert request_headers.getall("X-Other") == ["first", "second"]
    assert [r.message for r in caplog.records if r.levelno == logging.WARNING] == [
        "Removed headers on cross-origin redirect: Authorization, Cookie, Proxy-Authorization, X-Api-Key"
    ]


async def test_url_non_ascii():
    # Test non-ASCII characters
    parsed_url = parse_url("ws://логин:пароль@роскомнадзор.ру:666/ws?param=val")
    assert parsed_url.host == 'xn--80aijjkgebfljd.xn--p1ag'
    assert parsed_url.port == 666
    assert parsed_url.path == "/ws"
    assert parsed_url.query == "param=val"
    assert parsed_url.user_info is not None
    assert parsed_url.user_info[0] == urllib.parse.quote("логин")
    assert parsed_url.user_info[1] == urllib.parse.quote("пароль")


async def test_url_parse_errors():
    with pytest.raises(picows.WSInvalidURL, match="scheme isn't ws or wss"):
        parse_url("www://hello.com")

    with pytest.raises(picows.WSInvalidURL, match="hostname isn't provided"):
        parse_url("ws://:2345")

    with pytest.raises(picows.WSInvalidURL, match="fragment identifier is meaningless"):
        parse_url("ws://hello.com?param=val#fragment")


async def test_redirect_location():
    exc = picows.WSHandshakeError("initial redirect")
    parsed_url = parse_url("ws://test_login:test_pws@my.domain.org/ws?param=val")
    assert not parsed_url.is_secure

    # Test empty response in exception
    with pytest.raises(picows.WSHandshakeError, match="initial redirect"):
        _maybe_handle_redirect(exc, parsed_url, 1)

    response = WSUpgradeResponse()
    response.version = b"HTTP/1.1"
    response.status = HTTPStatus.MOVED_PERMANENTLY
    response.headers = CIMultiDict()
    response.body = None

    exc.response = response

    # Test no Location header
    with pytest.raises(picows.WSHandshakeError, match="without Location header"):
        _maybe_handle_redirect(exc, parsed_url, 1)

    response.headers["Location"] = "/new_rel_path"

    # Check that redirect are done when max_redirects=0
    with pytest.raises(picows.WSHandshakeError, match="initial redirect"):
        _maybe_handle_redirect(exc, parsed_url, 0)

    new_parsed_url = _maybe_handle_redirect(exc, parsed_url, 1)
    assert new_parsed_url.url == "ws://test_login:test_pws@my.domain.org/new_rel_path"

    # Rel path completely replaces previous path
    # This is how urllib.parse.urljoin behaves. But I wonder if it is according to RFC?
    response.headers["Location"] = "new_rel_path"
    new_parsed_url = _maybe_handle_redirect(exc, parsed_url, 1)
    assert new_parsed_url.url == "ws://test_login:test_pws@my.domain.org/new_rel_path"

    response.headers["Location"] = "new_rel_path?param=val2"
    new_parsed_url = _maybe_handle_redirect(exc, parsed_url, 1)
    assert new_parsed_url.url == "ws://test_login:test_pws@my.domain.org/new_rel_path?param=val2"

    # Test abs location
    response.headers["Location"] = "ws://my.domain.org:8080/"
    new_parsed_url = _maybe_handle_redirect(exc, parsed_url, 1)
    assert new_parsed_url.url == "ws://my.domain.org:8080/"

    # Test TLS upgrade
    response.headers["Location"] = "wss://my.domain.org:8080/"
    new_parsed_url = _maybe_handle_redirect(exc, parsed_url, 1)
    assert new_parsed_url.url == "wss://my.domain.org:8080/"
    assert new_parsed_url.is_secure

    # Test TLS downgrade
    parsed_url = parse_url("wss://my.domain.org/ws?param=val")
    assert parsed_url.is_secure
    response.headers["Location"] = "ws://my.domain.org:8080/"

    with pytest.raises(picows.WSHandshakeError, match="non-secure URL"):
        _maybe_handle_redirect(exc, parsed_url, 1)

