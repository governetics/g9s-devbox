"""vpnlib.dnsprobe — the one DNS codec of the image probes.

Standard library only, Python 3.9+. A single A question over UDP to a named
server (never the system resolver) and a strict parser of the answer. The
three consumers that live in images with the library use it: route-init
(started under ``python3 -I``, which ignores PYTHONPATH — it adds the library
directory itself), the router healthcheck and the sidecar supervisor. The
inline fragment of the devbox entrypoint barrier is the one copy outside this
module (that image gets no new file); a cross test feeds one corpus of
answers to both and requires the same outcome.

Public names
    build_query(name, query_id, qtype=QT_A) -> bytes
        A one-question message: RD set, QDCOUNT 1, IN class. ``name`` is ASCII
        (a trailing dot is dropped, empty labels are skipped), ``query_id`` is
        two bytes. ``DnsError("not-ascii")`` for a name that is not ASCII.
    parse_response(data, query_id) -> (rcode, [ipv4, ...])
        The rcode (0..15) and the A records of the answer section (class IN,
        rdlength 4); names with compression pointers are followed. ``DnsError``
        when the datagram is not an answer to our question: ``short`` (< 12
        bytes), ``id-mismatch``, ``not-response`` (QR clear), ``truncated``
        (TC set), ``malformed`` (a name or a record runs past the end, a
        compression pointer loop). A non-zero rcode is NOT an error here: the
        caller reads it.
    query(server, name, port=53, timeout=2.0, attempts=1) -> (rcode, [ipv4, ...])
        Sends ``build_query`` with a random id and returns ``parse_response``
        of the reply. ``attempts`` > 1 repeats the whole exchange after a
        network error or an unusable answer. The failure of the LAST attempt
        propagates as it is: the socket's ``OSError`` (``socket.timeout``
        included) or ``DnsError`` — consumers map them to their own refusal
        names.
    DnsError(ValueError)
        ``reason`` is one of ``REASONS``, ``detail`` the measured fact;
        ``str()`` is the human text (``"short response"``, ``"transaction id
        mismatch"``, ``"not a response"``, ``"truncated response"``, or the
        measured part of a malformed message: ``"truncated name"``,
        ``"bad compression pointer"``, …) — a ``ValueError``, so a consumer
        that already catches ``ValueError`` keeps catching it.

Named limits: the question section is skipped, not compared — the transaction
id is the correlation between request and answer (as in the barrier fragment).
The fake-ip range policy (198.18.0.0/15) is not here: it belongs to the
verdicts of the consumers.
"""

import os
import socket
import struct

QT_A = 1
QC_IN = 1
REASONS = ("not-ascii", "short", "id-mismatch", "not-response", "truncated", "malformed")
MAX_JUMPS = 16
RECV_SIZE = 4096

_TEXTS = {"not-ascii": "name is not ASCII", "short": "short response",
          "id-mismatch": "transaction id mismatch", "not-response": "not a response",
          "truncated": "truncated response"}


class DnsError(ValueError):
    """An unusable name or answer; ``reason`` is one of ``REASONS``. The text
    is the fixed sentence of the reason, or the measured part when the
    message is malformed (``"truncated name"``, ``"bad compression pointer"``,
    ``"truncated record"``, ``"truncated rdata"``, ``"reserved label type"``)."""

    def __init__(self, reason, detail=""):
        super().__init__(_TEXTS.get(reason, detail))
        self.reason = reason
        self.detail = detail


def build_query(name, query_id, qtype=QT_A):
    """A one-question DNS message: RD set, QDCOUNT 1, IN class."""
    try:
        labels = [label.encode("ascii") for label in name.rstrip(".").split(".") if label]
    except UnicodeEncodeError:
        raise DnsError("not-ascii", repr(name)[:64])
    if any(len(label) > 63 for label in labels):
        raise DnsError("not-ascii", "a label longer than 63 octets")
    header = query_id + b"\x01\x00" + struct.pack(">HHHH", 1, 0, 0, 0)
    return header + b"".join(bytes([len(label)]) + label for label in labels) \
        + b"\x00" + struct.pack(">HH", qtype, QC_IN)


def _skip_name(data, offset):
    """Offset just past a (possibly compressed) domain name: the position
    after the name as it stands in the stream, i.e. right after a
    compression pointer, wherever the pointer leads. A pointer must stay
    inside the datagram, point to an EARLIER position and be followed at
    most ``MAX_JUMPS`` times; the inline fragment of the devbox entrypoint
    barrier repeats these checks (cross test of the package C module)."""
    end = None
    jumps = 0
    while True:
        if offset >= len(data):
            raise DnsError("malformed", "truncated name")
        length = data[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data) or jumps >= MAX_JUMPS:
                raise DnsError("malformed", "bad compression pointer")
            if end is None:
                end = offset + 2
            target = ((length & 0x3F) << 8) | data[offset + 1]
            if target >= offset:  # a pointer names an EARLIER occurrence (RFC 1035 §4.1.4)
                raise DnsError("malformed", "forward compression pointer")
            offset = target
            jumps += 1
            continue
        if length & 0xC0:
            raise DnsError("malformed", "reserved label type")
        offset += 1
        if length == 0:
            return offset if end is None else end
        offset += length


def parse_response(data, query_id):
    """``(rcode, [IPv4 text, ...])`` of a response to ``query_id``; a reply
    with another transaction id, without the QR bit, with TC set, or a
    message running past its end is ``DnsError``."""
    if len(data) < 12:
        raise DnsError("short")
    if data[:2] != query_id:
        raise DnsError("id-mismatch")
    flags = struct.unpack(">H", data[2:4])[0]
    if not flags & 0x8000:
        raise DnsError("not-response")
    if flags & 0x0200:
        raise DnsError("truncated")
    qdcount, ancount = struct.unpack("!HH", data[4:8])
    offset = 12
    for _ in range(qdcount):
        offset = _skip_name(data, offset) + 4
    addresses = []
    for _ in range(ancount):
        offset = _skip_name(data, offset)
        if offset + 10 > len(data):
            raise DnsError("malformed", "truncated record")
        rtype, rclass, _ttl, rdlength = struct.unpack("!HHIH", data[offset:offset + 10])
        offset += 10
        if offset + rdlength > len(data):
            raise DnsError("malformed", "truncated rdata")
        if rtype == QT_A and rclass == QC_IN and rdlength == 4:
            addresses.append(socket.inet_ntoa(data[offset:offset + 4]))
        offset += rdlength
    return flags & 0x000F, addresses


def query(server, name, port=53, timeout=2.0, attempts=1):
    """``(rcode, [IPv4 text, ...])`` from one A question to ``server:port``
    over UDP (a new transaction id per attempt); the failure of the last
    attempt propagates unchanged (``OSError`` of the socket or ``DnsError``)."""
    failure = None
    for _attempt in range(max(1, attempts)):
        query_id = os.urandom(2)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                sock.sendto(build_query(name, query_id), (server, port))
                data, _peer = sock.recvfrom(RECV_SIZE)
            return parse_response(data, query_id)
        except (OSError, DnsError) as exc:
            failure = exc
    raise failure
