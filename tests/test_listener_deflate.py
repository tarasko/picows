import asyncio
import zlib

import pytest

from picows import (WSListener, WSMsgType, WSProtocolError, WSHandshakeError, WSUpgradeResponse,
                    WSUpgradeResponseWithListener, WSCloseCode, ws_connect)
from tests.utils import WSServer, WSClient, TIMEOUT


def server_factory(frames, extension="permessage-deflate"):
    class Sender(WSListener):
        def on_ws_connected(self, transport):
            for args in frames:
                transport.send(*args)

    def factory(request):
        headers = {"Sec-WebSocket-Extensions": extension} if extension else None
        return WSUpgradeResponseWithListener(WSUpgradeResponse.create_101_response(headers), Sender())

    return factory


def compress(encoder, data):
    return (encoder.compress(data) + encoder.flush(zlib.Z_SYNC_FLUSH))[:-4]


@pytest.mark.parametrize("reset", [False, True])
async def test_listener_decodes_frames_before_callback(reset):
    extension = "permessage-deflate" + ("; server_no_context_takeover" if reset else "")
    encoder = zlib.compressobj(wbits=-15)
    data = b"sample payload" * 50
    first = compress(encoder, data)
    second = compress(zlib.compressobj(wbits=-15) if reset else encoder, data)
    frames = [
        (WSMsgType.BINARY, first[:1], False, True),
        (WSMsgType.PING, b"ping"),
        (WSMsgType.CONTINUATION, first[1:], True),
        (WSMsgType.TEXT, b"plain"),
        (WSMsgType.BINARY, second, True, True),
    ]
    async with WSServer(server_factory(frames, extension)) as server:
        async with WSClient(server, compression="deflate", max_frame_size=len(data)) as client:
            assert client.transport.request.headers["Sec-WebSocket-Extensions"] == (
                "permessage-deflate; client_max_window_bits")
            start, ping, end, plain, complete = [await client.get_message() for _ in frames]
            assert start.msg_type == WSMsgType.BINARY and not start.fin and not start.rsv1
            assert ping.msg_type == WSMsgType.PING and ping.payload_as_bytes == b"ping"
            assert end.msg_type == WSMsgType.CONTINUATION and end.fin
            assert start.payload_as_bytes + end.payload_as_bytes == data
            assert plain.payload_as_utf8_text == "plain"
            assert complete.payload_as_bytes_from_mv == data and not complete.rsv1


async def test_listener_accepts_plain_fallback():
    async with WSServer(server_factory([(WSMsgType.TEXT, b"hello")], None)) as server:
        async with WSClient(server, compression="deflate") as client:
            assert (await client.get_message()).payload_as_utf8_text == "hello"


async def test_invalid_negotiation():
    async with WSServer(server_factory([], "permessage-deflate; server_max_window_bits=99")) as server:
        with pytest.raises(WSHandshakeError):
            await ws_connect(WSListener, server.url, compression="deflate")


@pytest.mark.parametrize("extension,frame,code", [
    (None, (WSMsgType.TEXT, b"bad", True, True), WSCloseCode.PROTOCOL_ERROR),
    ("permessage-deflate", (WSMsgType.PING, b"bad", True, True), WSCloseCode.PROTOCOL_ERROR),
    ("permessage-deflate", (WSMsgType.BINARY, b"\xff", True, True), WSCloseCode.PROTOCOL_ERROR),
    ("permessage-deflate", (WSMsgType.TEXT, compress(zlib.compressobj(wbits=-15), b"x" * 1000), True, True),
     WSCloseCode.MESSAGE_TOO_BIG),
])
async def test_bad_frame_never_reaches_listener(extension, frame, code):
    async with WSServer(server_factory([frame], extension)) as server:
        async with WSClient(server, compression="deflate", max_frame_size=32) as client:
            with pytest.raises(WSProtocolError) as exc:
                await asyncio.wait_for(client.transport.wait_disconnected(), TIMEOUT)
            assert exc.value.args[0] == code
            assert client.msg_queue.empty()


async def test_listener_interoperates_with_websockets():
    from websockets.asyncio.server import serve

    async def echo(socket):
        await socket.send(await socket.recv())

    text = "hello π" * 100
    async with serve(echo, "127.0.0.1", 0, compression="deflate") as server:
        port = server.sockets[0].getsockname()[1]
        async with WSClient(f"ws://127.0.0.1:{port}", compression="deflate") as client:
            assert "permessage-deflate" in client.transport.response.headers["Sec-WebSocket-Extensions"]
            client.transport.send(WSMsgType.TEXT, text.encode())
            frame = await client.get_message()
            assert frame.payload_as_utf8_text == text and not frame.rsv1


async def test_listener_rejects_conflicting_options():
    with pytest.raises(ValueError, match="compression"):
        await ws_connect(WSListener, "ws://localhost", compression="gzip")
    with pytest.raises(ValueError, match="Sec-WebSocket-Extensions"):
        await ws_connect(WSListener, "ws://localhost", compression="deflate",
                         extra_headers={"sec-websocket-extensions": "custom"})


async def test_default_preserves_raw_extension_frames():
    payload = compress(zlib.compressobj(wbits=-15), b"raw")
    headers = {"Sec-WebSocket-Extensions": "permessage-deflate"}
    async with WSServer(server_factory([(WSMsgType.BINARY, payload, True, True)])) as server:
        async with WSClient(server, extra_headers=headers) as client:
            frame = await client.get_message()
            assert frame.rsv1 and frame.payload_as_bytes == payload
