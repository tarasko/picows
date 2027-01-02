picows Release History
=================================

.. contents::
   :depth: 1
   :local:

2.3.3 ()
------------------

* GHSA-wq7p-636g-w282: Fix decompression bomb bypasses max_size in picows.websockets (memory exhaustion)
* GHSA-q78v-5jfx-688c: Fix ws_connect re-sends caller-supplied authentication headers to a different host when following a cross-origin HTTP redirect

2.3.2 (2026-11-25)
------------------

* #119: fix 400 Bad Request due to "Connection: keep-alive, Upgrade" header from the Firefox browser by @anzz1

2.3.1 (2026-09-15)
------------------

* #115: fix error 400 when upgrade header is not in lowercase
* Harden some other checks in HTTP request/response parser.

2.3.0 (2026-09-13)
------------------

* #112: allow serving custom HTTP responses for non-upgrade requests
* Validate incoming HTTP request lines (GET, non-empty target, HTTP/1.1), header names and values
  (token names, no folded headers or invalid control characters, 128-header limit), and body framing
  (no Transfer-Encoding; Content-Length, when present, must be a single zero value).
* Add ``WSUpgradeResponse.create_ok_response`` for constructing HTTP 200 responses
* Add HTTPS proxy support to ``ws_connect``, including proxy authentication and a separate
  ``proxy_ssl_context`` for the TLS connection to the proxy

2.2.0 (2026-09-11)
------------------

* #107: allow to override Host header through extra_headers in Core API and additional_headers in websockets API
* #108: fix websockets.InvalidStatus.response is the raw WSUpgradeResponse not websockets.Response
* #108: fix websockets.serve process_request receives ServerHandshakeConnection object that doesn't have respond method.

2.1.3 (2026-08-04)
------------------

* Various small optimizations

2.1.2 (2026-07-30)
------------------

* GHSA-583m-hcmv-qpq9: Invalid 64-bit WebSocket payload length causes websocket server crash

2.1.1 (2026-06-05)
-----------------

* Bump aiofastnet requirements, this fixes potential issues with python distributions that are statically linked with openssl

2.1.0 (2026-05-18)
-----------------

* Websockets: add open, closed attributes to ConnectionBase for compatibility with legacy API.
* Websockets: add protocol module with State enum for compatibility
* Websockets: alias WebsocketClientProtocol to ClientConnection for compatibility with legacy API

2.0.0 (2026-05-18)
-----------------

This release does NOT introduce any breaking changes to existing code that is using picows.
You can update safely.

The major version increase is done because of the new picows.websockets subpackage,
which is a 2x faster drop-in replacement for the popular **websockets** library.
Check out the benchmark!
If you're already using websockets, you only need to update
your imports to get a decent performance boost.

* Added picows.websockets subpackage
* Expose WSFrame.payload_size property to pure python users
* Fix: WSTransport.close_handshake wasn't properly filled in some edge cases
* Fix: Apply max_frame_size to non-control frames only. Control frames payload size only checked against 127 bytes limit.

1.20.0 (2026-05-08)
------------------

* ws_connect/ws_create_server logger_name parameter can now accept a logger-like object
* ws_connect/ws_create_server websocket_handshake_timeout param can now accept None to disable handshake timeouts
* Introduce new exceptions: WSInvalidMessageError, WSInvalidStatusError, WSInvalidHeaderError, WSInvalidUpgradeError
* Allow sending close frames only using send_close to simplify logic
* Raise ValueError instead of assert on some invalid user input
* Added rsv2 and rsv3 to WSTransport send methods
* WSTransport send, send_ping, send_pong, send_close can now accept `str` type as message. The message will be encoded as utf-8 before sending
* User on_ws_connect and on_ws_frame implementation can now signalize protocol errors by raising WSProtocolError
* Add is_disconnected property to WSTransport.
* Fix send_* methods raising exceptions when attempting to send after connection abort and without prior CLOSE frame.
* Add missing WSUpgradeResponse.body attribute at the client side.
* Add missing WSTransport.request attribute for the server side.
* ws_connect can now accept listener_factory that takes WSUpgradeRequest, WSUpgradeResponse as arguments. Old argument-less client_factory also works.

1.19.0 (2026-04-24)
------------------

* Enable sse2, avx2, avx512, neon speedups for windows builds
* Disconnect if unknown frame opcode is received (RFC 6455 requirement)
* Disconnect if client doesn't mask frame or server mask (RFC 6455 requirement)
* Do not log "Protocol writing pause/resume requested" if user overrides WSListener pause_writing/resume_writing
* Allow rsv2 and rsv3 bits in frames
* Use Transport.write_nocheck from aiofastnet 0.5.0 for performance

1.18.0 (2026-04-03)
------------------

* Raise exception if WSTransport methods are called from a wrong thread.
* Add examples illustrating how to properly utilized multithreading with free-threaded Python.
* Install aiofastnet and use it by default.
* Fix docs compilation and add 'free threaded python' topic guide

1.17.0 (2026-03-13)
------------------

* Improve masking performance on large frames.
* Add aiofastnet as an optional dependency to speedup networking.

1.16.0 (2026-02-27)
------------------

* Add socket_factory argument to ws_connect
* Formalize exception hierarchy, new exceptions added: WSProtocolError, WSHandshakeError
* Send CLOSE(MESSAGE_TO_BIG) instead of CLOSE(PROTOCOL_ERROR) on frame size violation
* Deprecate zero_copy_unsafe_ssl_write in ws_connect and ws_create_server

1.15.0 (2026-02-22)
------------------

* Expose WSTransport.is_close_frame_sent read-only property
* Add 'Graceful websocket shutdown' topic guide
* Add 'Setting socket options' topic guide
* Always use BufferedProtocol (previously was only used with uvloop)
* Implement exponential grow of the internal read buffer
* Add read_buffer_init_size argument to ws_connect and ws_create_server
* Add zero_copy_unsafe_ssl_write argument to ws_connect and ws_create_server

1.14.0 (2026-02-19)
------------------

* WSTransport.wait_disconnected raises WSError exception if disconnect was cause by protocol parsing error.
* Transfer user exception from on_ws_disconnected to wait_disconnected on the client side
* Expand 'Exceptions handling' topic guide to explain how exceptions are transferred from user callbacks to wait_disconnected

1.13.1 (2026-02-15)
------------------

* Add more examples and update docs

1.13.0 (2026-02-14)
------------------

* #23: add support for SOCKS4, SOCKS5, HTTP proxies (no support for HTTPS proxy yet)

1.12.0 (2026-02-11)
------------------

* #71: add support for HTTP redirects
* Following discussion #68 added raw_header, raw_body and response attributes to WSUpgradeFailure exception.
* Added additional checks for URL and WSInvalidURL exception
* Some non-latency critical code has been "de-cythonized" for better debugging experience.
* WSUpgradeRequest, WSUpgradeResponse, WSUpgradeResponseWithListener moved to a pure python module
* Mark picows extension module freethreading compatible

1.11.1 (2026-02-05)
------------------

* Fix accidentally disabled -O2 optimization flag (somehow picows was still faster than any other library)

1.11.0 (2026-02-04)
------------------

* #72: fixed possible memory leak due to never deleted child loggers
* Added faster versions of _mask_payload using sse2/avx2/avx512/neon intrinsics
* Switched to using BufferedProtocol for uvloop

1.10.2 (2026-01-04)
------------------

* #65: enable 3.14 builds
* #64: allow 'HTTP/1.1 101 null' upgrade response

1.10.1 (2025-08-23)
------------------

* #57: fix plain WSTransport.send does not produce 'on_ws_disconnected' event in case of errors

1.10.0 (2025-08-23)
------------------

* Drop python 3.8 support
* Strip extensions on Linux and MacOS. Reduce package's size

1.9.0 (2025-06-05)
------------------

* #47: Added WSTransport.send_reuse_external_bytearray to allow buffer sharing with msgspec or similar libraries
* #45: Clarified WSTransport.send behaviour in the reference
* #48: Re-raise exception from wait_disconnected when it is raised by user handler
* Fixed WSTransport.send_reuse_external_buffer, it was broken for client side websockets

1.8.0 (2025-02-11)
------------------

* #37: Add an option to ws_connect/ws_create_server to increase maximum allowed frame size
* Change default value of max_frame_size to 10Mb
* Allow weak references to WSTransport objects
* Be more reliable when delivering close frames with errors sent by picows itself

1.7.2 (2024-12-13)
------------------

* #27: Type stubs are missing return type annotations
* #28: New logo, credits to @River-Shi
* Fix lint warnings, more rigorous CI checks

1.7.1 (2024-11-27)
------------------

* Added extra_headers argument to ws_connect
* Added request/response attributes to WSTransport. They can be used to access headers after successful negotiation
* listener_factory passed to ws_create_server can now return WSUpgradeResponseWithListener to customize upgrade responses

1.6.0 (2024-10-15)
------------------

* Added optional automatic replies to incoming PING messages, enabled by default
* Added auto_ping_strategy argument to ws_connect/ws_create_server that controls when pings are sent
* Added new topic guides to the documentation

1.5.0 (2024-10-10)
------------------

* Added WSTransport.measure_roundtrip_time method + example

1.4.1 (2024-10-08)
------------------

* Log disconnect due to no PONG reply on INFO level
* Make WSFrame string representation more descriptive
* Fix minor mistakes in documentation

1.4.0 (2024-10-07)
------------------

* Added optional automatic ping-pong mechanism to detect broken connection
* Added an option to WSTransport.disconnect to disconnect immediately without flushing send buffers
* Re-structured documentation, added 'Topic guides' section

1.3.0 (2024-10-01)
------------------

* Change WSUpgradeRequest.headers type from Dict to CIMultiDict
* Fix: ws_connect is ignoring URI query parameters
* Fix: WSUpgradeRequest.version field is always None

1.2.2 (2024-09-13)
------------------

* Fix: picows wasn't working on windows with asyncio and python<=3.10 because data_received callback gets bytearray object instead of bytes.
* Fix: ws_connect was throwing TimeoutError on handshake timeouts, changed to asyncio.TimeoutError just to be consistent with the rest asyncio behaviour

1.2.1 (2024-09-11)
------------------

* Optimization: Internal memory buffers were calling PyMem_Realloc too often

1.2.0 (2024-09-05)
------------------

* Optimization: use direct send syscall and forward data to underlying transport only on EWOULDBLOCK.
* Optimization: disable usage of BufferedProtocol because profiler showed that it is slower than regular data_received

1.1.1 (2024-08-30)
------------------

* Release binary wheels along with source dist


1.1.0 (2024-08-23)
------------------

* Add fin and rsv1 parameters to send and send_reuse_external_buffer methods
* Cleanup API reference


1.0.0 (2024-08-21)
------------------

**First non-beta release**
