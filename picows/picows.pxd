from libc.stdint cimport uint8_t, uint16_t, uint32_t, uint64_t


cdef enum NoResult:
    # Side-effect-only Cython helpers use EXC as their exception sentinel. The
    # generated C caller checks the value, while the Cython caller ignores it.
    # This helps to remove unnecessary incref/decref on Py_NONE objects when
    # function doesn't return any value.
    EXC = -1
    SUCCESS = 0


cdef enum WSParserState:
    WAIT_UPGRADE_RESPONSE = 0
    READ_HEADER = 1
    READ_PAYLOAD_LENGTH = 2
    READ_PAYLOAD_MASK = 3
    READ_PAYLOAD = 4


cpdef enum WSMsgType:
    # websocket spec types
    CONTINUATION = 0x0
    TEXT = 0x1
    BINARY = 0x2
    PING = 0x9
    PONG = 0xA
    CLOSE = 0x8


cpdef enum WSCloseCode:
    NO_INFO = 0
    OK = 1000
    GOING_AWAY = 1001
    PROTOCOL_ERROR = 1002
    UNSUPPORTED_DATA = 1003
    ABNORMAL_CLOSURE = 1006
    INVALID_TEXT = 1007
    POLICY_VIOLATION = 1008
    MESSAGE_TOO_BIG = 1009
    MANDATORY_EXTENSION = 1010
    INTERNAL_ERROR = 1011
    SERVICE_RESTART = 1012
    TRY_AGAIN_LATER = 1013
    BAD_GATEWAY = 1014


cpdef enum WSAutoPingStrategy:
    PING_WHEN_IDLE = 1
    PING_PERIODICALLY = 2


cdef class WSCloseInfo:
    cdef:
        readonly WSCloseCode code
        readonly str reason


cdef class WSCloseHandshake:
    cdef:
        readonly WSCloseInfo recv
        readonly WSCloseInfo sent
        readonly bint recv_then_sent


cdef class MemoryBuffer:
    cdef:
        Py_ssize_t size
        Py_ssize_t capacity
        char* data

    cdef inline NoResult _reserve(self, Py_ssize_t target_size) except NoResult.EXC
    cdef inline NoResult resize(self, Py_ssize_t new_size) except NoResult.EXC


cdef class WSFrame:
    cdef:
        bytes _payload_obj # Owns decoded or test data when payload_ptr points outside the read buffer
        char* payload_ptr
        readonly Py_ssize_t payload_size
        readonly Py_ssize_t tail_size
        readonly WSMsgType msg_type
        readonly uint8_t fin
        readonly uint8_t rsv1
        readonly uint8_t rsv2
        readonly uint8_t rsv3
        readonly uint8_t last_in_buffer

    cpdef bytes get_payload_as_bytes(self)
    cpdef str get_payload_as_utf8_text(self)
    cpdef str get_payload_as_ascii_text(self)
    cpdef object get_payload_as_memoryview(self)

    cpdef WSCloseCode get_close_code(self)
    cpdef bytes get_close_message(self)
    cpdef str get_close_reason(self)


cpdef WSFrame _make_test_ws_frame(WSMsgType msg_type, bytes payload, bint fin, bint rsv1)
cpdef object _parse_http_request(bytes raw_headers)
cpdef bytes _validate_upgrade_request(object upgrade_request)
cpdef object _parse_upgrade_response(bytes data, bytes websocket_key_b64)


cdef class WSTransport:
    cdef:
        object __weakref__
        unsigned long _thread_id
        object _loop
        object _logger                         #: Logger
        bint _log_debug_enabled
        bint _is_aiofn_transport
        object _tr_get_write_buffer_size
        object _tr_write
        int _socket

        readonly object underlying_transport        #: asyncio.Transport
        readonly object request                     #: WSUpgradeRequest
        readonly object response                    #: WSUpgradeResponse
        readonly WSCloseHandshake close_handshake   #: Optional[WSCloseHandshake]
        readonly bint is_client_side
        readonly bint is_secure
        readonly bint is_close_frame_sent
        readonly bint is_disconnected

        # These are not public API, but accessed directly from WSProtocol
        # Therefore without _. Perhaps I should add underscore, since accessing
        # from Cython is possible for the user
        bint auto_ping_expect_pong
        object pong_received_at_future
        object listener_proxy
        object disconnected_future             #: asyncio.Future

        MemoryBuffer _write_buffer


    cdef inline NoResult send_reuse_external_buffer(self, WSMsgType msg_type,
                                                    char* msg_ptr, Py_ssize_t msg_size,
                                                    bint fin=*, bint rsv1=*, bint rsv2=*,
                                                    bint rsv3=*) except NoResult.EXC
    cpdef send(self, WSMsgType msg_type, message, bint fin=*, bint rsv1=*, bint rsv2=*, bint rsv3=*)
    cpdef send_reuse_external_bytearray(self, WSMsgType msg_type, bytearray buffer, Py_ssize_t msg_offset, bint fin=*, bint rsv1=*, bint rsv2=*, bint rsv3=*)
    cpdef send_ping(self, message=*)
    cpdef send_pong(self, message=*)
    cpdef send_close(self, WSCloseCode close_code=*, close_message=*)
    cpdef disconnect(self, bint graceful=*)
    cpdef notify_user_specific_pong_received(self)

    cdef inline NoResult _check_thread(self, meth) except NoResult.EXC
    cdef inline Py_ssize_t _get_header_size(self, Py_ssize_t msg_size) noexcept
    cdef inline NoResult _send_buffer(self, WSMsgType msg_type,
                             char* msg_ptr, Py_ssize_t msg_size,
                             bint fin, bint rsv1, bint rsv2, bint rsv3) except NoResult.EXC
    cdef inline NoResult _send(self, WSMsgType msg_type, message,
                               bint fin, bint rsv1, bint rsv2, bint rsv3) except NoResult.EXC
    cdef inline uint32_t _prepare_header(self, uint8_t* header_ptr, WSMsgType msg_type, Py_ssize_t msg_size, bint fin, bint rsv1, bint rsv2, bint rsv3) noexcept
    cdef inline NoResult _send_http_handshake(self, bytes ws_path, bytes host_port,
                                              bytes websocket_key_b64, object extra_headers) except NoResult.EXC
    cdef inline NoResult _send_http_handshake_response(self, response,
                                                       bytes accept_val) except NoResult.EXC
    cdef inline NoResult _fast_write(self, char* ptr, Py_ssize_t sz) except NoResult.EXC


cdef class WSListener:
    cdef object __weakref__

    cpdef on_ws_connected(self, WSTransport transport)
    cpdef on_ws_frame(self, WSTransport transport, WSFrame frame)
    cpdef on_ws_disconnected(self, WSTransport transport)

    cpdef send_user_specific_ping(self, WSTransport transport)
    cpdef is_user_specific_pong(self, WSFrame frame)

    cpdef pause_writing(self)
    cpdef resume_writing(self)
