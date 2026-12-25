"""SNMP v2c: BER-кодек, клиент GET/GETNEXT/WALK и сбор метрик.

Реализовано на стандартной библиотеке, без pysnmp. Есть встроенный
имитатор агента (MockAgent) — он позволяет показать работу задания
без реального коммутатора.
"""

from __future__ import annotations

import random
import socket
import threading
import time
from dataclasses import dataclass

from . import report, util

DEFAULT_PORT = 161
DEFAULT_COMMUNITY = "public"

# Типы ASN.1, которые встречаются в SNMP
T_INTEGER = 0x02
T_OCTET = 0x04
T_NULL = 0x05
T_OID = 0x06
T_IPADDRESS = 0x40
T_COUNTER32 = 0x41
T_GAUGE32 = 0x42
T_TIMETICKS = 0x43
T_OPAQUE = 0x44
T_COUNTER64 = 0x46
T_NOSUCHOBJECT = 0x80
T_NOSUCHINSTANCE = 0x81
T_ENDOFMIBVIEW = 0x82

GET_REQUEST = 0xA0
GET_NEXT = 0xA1
GET_RESPONSE = 0xA2
GET_BULK = 0xA5

EXCEPTIONS = {
    T_NOSUCHOBJECT: "noSuchObject",
    T_NOSUCHINSTANCE: "noSuchInstance",
    T_ENDOFMIBVIEW: "endOfMibView",
}

# --------------------------------------------------------------------------
# BER / ASN.1
# --------------------------------------------------------------------------


class SnmpError(Exception):
    pass


def _enc_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _enc_len(len(value)) + value


def _enc_int(value: int) -> bytes:
    if value >= 0:
        raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
    else:
        length = max(1, (value.bit_length() + 8) // 8)
        raw = value.to_bytes(length, "big", signed=True)
    return _tlv(T_INTEGER, raw)


def _b128(number: int) -> bytes:
    """Кодирование неотрицательного целого в base-128 (для OID)."""
    if number == 0:
        return b"\x00"
    chunk = []
    while number:
        chunk.append(number & 0x7F)
        number >>= 7
    out = bytearray()
    for i, byte in enumerate(reversed(chunk)):
        out.append(byte | (0x80 if i < len(chunk) - 1 else 0))
    return bytes(out)


def _enc_oid(oid: str) -> bytes:
    parts = [int(p) for p in oid.strip(".").split(".") if p != ""]
    if len(parts) < 2 or parts[0] > 2 or (parts[0] < 2 and parts[1] >= 40):
        raise SnmpError(f"Некорректный OID: {oid}")
    out = bytearray(_b128(40 * parts[0] + parts[1]))
    for number in parts[2:]:
        if number < 0:
            raise SnmpError(f"Некорректный OID: {oid}")
        out += _b128(number)
    return _tlv(T_OID, bytes(out))


def _dec_tlv(data: bytes, offset: int = 0):
    if offset >= len(data):
        raise SnmpError("Обрыв BER-сообщения")
    tag = data[offset]
    offset += 1
    length = data[offset]
    offset += 1
    if length & 0x80:
        count = length & 0x7F
        if count == 0:
            raise SnmpError("Не поддерживается BER с неопределённой длиной")
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    value = data[offset:offset + length]
    if len(value) != length:
        raise SnmpError("Неполный BER-блок")
    return tag, value, offset + length


def _dec_oid(raw: bytes) -> str:
    if not raw:
        return ""
    values: list[int] = []
    number = 0
    for byte in raw:
        number = (number << 7) | (byte & 0x7F)
        if not byte & 0x80:
            values.append(number)
            number = 0
    if not values:
        return ""
    first = values[0]
    if first < 40:
        parts = [0, first]
    elif first < 80:
        parts = [1, first - 40]
    else:
        parts = [2, first - 80]
    parts.extend(values[1:])
    return ".".join(str(p) for p in parts)


def _dec_int(raw: bytes) -> int:
    return int.from_bytes(raw, "big", signed=True)


def decode_value(tag: int, raw: bytes):
    if tag == T_INTEGER:
        return _dec_int(raw)
    if tag == T_OCTET:
        return raw
    if tag == T_NULL:
        return None
    if tag == T_OID:
        return _dec_oid(raw)
    if tag == T_IPADDRESS:
        return ".".join(str(b) for b in raw) if len(raw) == 4 else raw.hex()
    if tag in (T_COUNTER32, T_GAUGE32, T_TIMETICKS, T_COUNTER64):
        return int.from_bytes(raw, "big")
    if tag in EXCEPTIONS:
        return EXCEPTIONS[tag]
    return raw


def encode_value(tag: int, value) -> bytes:
    if tag in (T_INTEGER, T_COUNTER32, T_GAUGE32, T_TIMETICKS, T_COUNTER64):
        if tag in (T_COUNTER32, T_GAUGE32, T_TIMETICKS):
            value = int(value) & 0xFFFFFFFF
            raw = value.to_bytes(4, "big")
        elif tag == T_COUNTER64:
            raw = int(value).to_bytes(8, "big")
        else:
            return _enc_int(int(value))
        return _tlv(tag, raw)
    if tag == T_OCTET:
        if isinstance(value, str):
            value = value.encode("utf-8")
        return _tlv(tag, bytes(value))
    if tag == T_OID:
        return _enc_oid(str(value))
    if tag == T_IPADDRESS:
        return _tlv(tag, bytes(int(p) for p in str(value).split(".")))
    if tag == T_NULL:
        return _tlv(tag, b"")
    if tag in EXCEPTIONS:
        return _tlv(tag, b"")
    raise SnmpError(f"Неизвестный тип значения: {tag:#x}")


@dataclass
class VarBind:
    oid: str
    tag: int
    value: object

    @property
    def is_exception(self) -> bool:
        return self.tag in EXCEPTIONS

    def as_text(self) -> str:
        if self.is_exception:
            return str(self.value)
        if isinstance(self.value, (bytes, bytearray)):
            raw = bytes(self.value)
            if not raw:
                return ""
            try:
                text = raw.decode("utf-8")
                if all(ch.isprintable() or ch in "\r\n\t" for ch in text):
                    return text
            except UnicodeDecodeError:
                pass
            return ":".join(f"{b:02x}" for b in raw)
        if self.value is None:
            return ""
        return str(self.value)


def _varbind(oid: str, tag: int = T_NULL, value=None) -> bytes:
    return _tlv(0x30, _enc_oid(oid) + encode_value(tag, value))


def build_request(community: str, oids, request_id: int,
                  pdu_tag: int = GET_REQUEST, field1: int = 0,
                  field2: int = 0) -> bytes:
    """GET/GETNEXT: field1=error-status, field2=error-index (0,0).
    GETBULK: field1=non-repeaters, field2=max-repetitions."""
    vbs = b"".join(_varbind(oid) for oid in oids)
    pdu = _tlv(
        pdu_tag,
        _enc_int(request_id) + _enc_int(field1) + _enc_int(field2) + _tlv(0x30, vbs),
    )
    return _tlv(0x30, _enc_int(1) + _tlv(T_OCTET, community.encode()) + pdu)


def build_response(community: str, request_id: int, varbinds) -> bytes:
    vbs = b"".join(_varbind(oid, tag, value) for oid, tag, value in varbinds)
    pdu = _tlv(
        GET_RESPONSE,
        _enc_int(request_id) + _enc_int(0) + _enc_int(0) + _tlv(0x30, vbs),
    )
    return _tlv(0x30, _enc_int(1) + _tlv(T_OCTET, community.encode()) + pdu)


def parse_message(data: bytes) -> dict:
    tag, content, _ = _dec_tlv(data, 0)
    if tag != 0x30:
        raise SnmpError("Ожидалась последовательность BER")
    offset = 0
    _, version_raw, offset = _dec_tlv(content, offset)
    _, community_raw, offset = _dec_tlv(content, offset)
    pdu_tag, pdu, offset = _dec_tlv(content, offset)
    inner = 0
    _, rid_raw, inner = _dec_tlv(pdu, inner)
    _, err_raw, inner = _dec_tlv(pdu, inner)
    _, idx_raw, inner = _dec_tlv(pdu, inner)
    _, vbl_raw, inner = _dec_tlv(pdu, inner)

    varbinds = []
    pos = 0
    while pos < len(vbl_raw):
        _, vb_raw, pos = _dec_tlv(vbl_raw, pos)
        p = 0
        _, oid_raw, p = _dec_tlv(vb_raw, p)
        vtag, value_raw, p = _dec_tlv(vb_raw, p)
        varbinds.append(VarBind(_dec_oid(oid_raw), vtag, decode_value(vtag, value_raw)))

    return {
        "version": _dec_int(version_raw),
        "community": community_raw.decode("utf-8", "replace"),
        "pdu": pdu_tag,
        "request_id": _dec_int(rid_raw),
        "error_status": _dec_int(err_raw),
        "error_index": _dec_int(idx_raw),
        "varbinds": varbinds,
    }


def oid_under(oid: str, base: str) -> bool:
    return oid == base or oid.startswith(base + ".")


def oid_index(oid: str, base: str) -> str:
    return oid[len(base) + 1:] if oid.startswith(base + ".") else ""


# --------------------------------------------------------------------------
# Клиент
# --------------------------------------------------------------------------


class SnmpClient:
    def __init__(self, host: str, community: str = DEFAULT_COMMUNITY,
                 port: int = DEFAULT_PORT, timeout: float = 1.5,
                 retries: int = 2):
        self.host = host
        self.community = community
        self.port = port
        self.timeout = timeout
        self.retries = retries
        self._sock: socket.socket | None = None
        self._rid = random.randint(1, 0x3FFFFFFF)

    def _next_id(self) -> int:
        self._rid = (self._rid + 1) & 0x7FFFFFFF
        return self._rid

    def _socket(self) -> socket.socket:
        if self._sock is None:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._sock.settimeout(self.timeout)
        return self._sock

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _request(self, oids, pdu_tag: int, field1: int = 0, field2: int = 0):
        payload = build_request(self.community, oids, self._next_id(), pdu_tag,
                                field1, field2)
        rid = self._rid
        last_error = "нет ответа"
        for _ in range(self.retries + 1):
            sock = self._socket()
            try:
                sock.sendto(payload, (self.host, self.port))
            except OSError as exc:
                raise SnmpError(f"Не удалось отправить запрос: {exc}") from exc
            deadline = time.monotonic() + self.timeout
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                sock.settimeout(remaining)
                try:
                    data, _addr = sock.recvfrom(65535)
                except socket.timeout:
                    break
                except OSError as exc:
                    last_error = str(exc)
                    break
                try:
                    msg = parse_message(data)
                except SnmpError:
                    continue
                if msg["request_id"] != rid:
                    continue  # запоздавший ответ на предыдущий запрос
                if msg["error_status"]:
                    raise SnmpError(
                        f"Агент вернул ошибку {msg['error_status']} "
                        f"(индекс {msg['error_index']})"
                    )
                return msg["varbinds"]
        raise SnmpError(
            f"{self.host}:{self.port} не ответил по SNMP "
            f"(community '{self.community}', таймаут {self.timeout:g} с)"
        )

    def get(self, *oids) -> list[VarBind]:
        return self._request(list(oids), GET_REQUEST)

    def get_one(self, oid: str) -> VarBind:
        return self.get(oid)[0]

    def get_next(self, oid: str) -> VarBind | None:
        vbs = self._request([oid], GET_NEXT)
        return vbs[0] if vbs else None

    def walk(self, base: str, max_rows: int = 256, use_bulk: bool = True) -> list[VarBind]:
        """Обход поддерева. По умолчанию — GETBULK (меньше запросов), иначе GETNEXT."""
        result: list[VarBind] = []
        seen = set()
        current = base
        while len(result) < max_rows:
            if use_bulk:
                repetitions = min(16, max_rows - len(result))
                try:
                    varbinds = self._request([current], GET_BULK, 0, repetitions)
                except SnmpError:
                    if not result:
                        raise
                    break
                progressed = False
                for vb in varbinds:
                    if vb.is_exception or not oid_under(vb.oid, base) or vb.oid in seen:
                        return result
                    seen.add(vb.oid)
                    result.append(vb)
                    current = vb.oid
                    progressed = True
                    if len(result) >= max_rows:
                        return result
                if not progressed:
                    break
            else:
                vb = self.get_next(current)
                if (vb is None or vb.is_exception or not oid_under(vb.oid, base)
                        or vb.oid in seen):
                    break
                seen.add(vb.oid)
                result.append(vb)
                current = vb.oid
        return result


# --------------------------------------------------------------------------
# Стандартные OID
# --------------------------------------------------------------------------

SYS_OIDS = {
    "sysDescr": "1.3.6.1.2.1.1.1.0",
    "sysObjectID": "1.3.6.1.2.1.1.2.0",
    "sysUpTime": "1.3.6.1.2.1.1.3.0",
    "sysContact": "1.3.6.1.2.1.1.4.0",
    "sysName": "1.3.6.1.2.1.1.5.0",
    "sysLocation": "1.3.6.1.2.1.1.6.0",
    "ifNumber": "1.3.6.1.2.1.2.1.0",
}

IF_COLUMNS = {
    "descr": "1.3.6.1.2.1.2.2.1.2",
    "type": "1.3.6.1.2.1.2.2.1.3",
    "speed": "1.3.6.1.2.1.2.2.1.5",
    "mac": "1.3.6.1.2.1.2.2.1.6",
    "admin": "1.3.6.1.2.1.2.2.1.7",
    "oper": "1.3.6.1.2.1.2.2.1.8",
    "in_octets": "1.3.6.1.2.1.2.2.1.10",
    "in_errors": "1.3.6.1.2.1.2.2.1.14",
    "out_octets": "1.3.6.1.2.1.2.2.1.16",
    "out_errors": "1.3.6.1.2.1.2.2.1.20",
    "hc_in": "1.3.6.1.2.1.31.1.1.1.6",
    "hc_out": "1.3.6.1.2.1.31.1.1.1.10",
    "high_speed": "1.3.6.1.2.1.31.1.1.1.15",
    "alias": "1.3.6.1.2.1.31.1.1.1.18",
}

IF_TYPE_NAMES = {
    1: "other", 6: "ethernet", 24: "loopback", 53: "propVirtual",
    71: "ieee80211", 131: "tunnel", 135: "l2vlan", 161: "ieee8023adLag",
}

IF_STATUS = {1: "up", 2: "down", 3: "testing", 4: "unknown", 5: "dormant",
             6: "notPresent", 7: "lowerLayerDown"}


def collect_system(host: str, community: str = DEFAULT_COMMUNITY,
                   port: int = DEFAULT_PORT, timeout: float = 1.5,
                   client: SnmpClient | None = None) -> dict:
    own = client is None
    client = client or SnmpClient(host, community, port, timeout)
    try:
        vbs = client.get(*SYS_OIDS.values())
    finally:
        if own:
            client.close()
    data = {}
    for (key, _oid), vb in zip(SYS_OIDS.items(), vbs):
        data[key] = vb
    return data


def collect_interfaces(host: str, community: str = DEFAULT_COMMUNITY,
                       port: int = DEFAULT_PORT, timeout: float = 1.5,
                       max_rows: int = 128) -> list[dict]:
    client = SnmpClient(host, community, port, timeout)
    merged: dict[str, dict] = {}
    try:
        for key, base in IF_COLUMNS.items():
            try:
                vbs = client.walk(base, max_rows=max_rows)
            except SnmpError:
                continue
            for vb in vbs:
                index = oid_index(vb.oid, base)
                if not index:
                    continue
                merged.setdefault(index, {})[key] = vb.value
    finally:
        client.close()

    interfaces = []
    for index, values in merged.items():
        try:
            ifindex = int(index.split(".")[0])
        except ValueError:
            ifindex = 0
        speed_bps = values.get("speed") or 0
        high_speed = values.get("high_speed") or 0
        speed_mbps = high_speed if high_speed else (speed_bps / 1_000_000 if speed_bps else 0)
        in_octets = values.get("hc_in")
        if in_octets is None:
            in_octets = values.get("in_octets")
        out_octets = values.get("hc_out")
        if out_octets is None:
            out_octets = values.get("out_octets")
        interfaces.append({
            "ifindex": ifindex,
            "name": _text(values.get("descr")) or f"if{ifindex}",
            "alias": _text(values.get("alias")),
            "type": IF_TYPE_NAMES.get(values.get("type"), str(values.get("type"))),
            "mac": _mac(values.get("mac")),
            "speed_mbps": float(speed_mbps or 0),
            "admin": IF_STATUS.get(values.get("admin"), str(values.get("admin"))),
            "oper": IF_STATUS.get(values.get("oper"), str(values.get("oper"))),
            "in_octets": int(in_octets) if in_octets is not None else None,
            "out_octets": int(out_octets) if out_octets is not None else None,
            "in_errors": int(values.get("in_errors") or 0),
            "out_errors": int(values.get("out_errors") or 0),
        })
    interfaces.sort(key=lambda x: x["ifindex"])
    return interfaces


def _text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace").strip("\x00")
    return str(value)


def _mac(value) -> str:
    if isinstance(value, (bytes, bytearray)) and value:
        return ":".join(f"{b:02x}" for b in value)
    return _text(value)


# --------------------------------------------------------------------------
# Имитатор SNMP-агента (для демонстрации и тестов)
# --------------------------------------------------------------------------

_SIM_IFACES = [
    # index, name, alias, speed_mbps, in_Mbps, out_Mbps, errors
    (1, "GigabitEthernet0/1", "Uplink to ISP", 1000, 46.0, 11.5, 0),
    (2, "GigabitEthernet0/2", "Server room", 1000, 8.4, 32.0, 2),
    (3, "FastEthernet0/3", "Office VLAN 10", 100, 1.8, 0.9, 7),
    (4, "GigabitEthernet0/4", "Wi-Fi access point", 1000, 27.5, 6.2, 1),
]


class MockAgent(threading.Thread):
    """UDP-агент SNMP v2c с правдоподобным набором OID.

    Счётчики интерфейсов растут во времени, поэтому на нём можно
    проверять учёт трафика (задание 7).
    """

    def __init__(self, host: str = "127.0.0.1", port: int = 0,
                 community: str = DEFAULT_COMMUNITY, seed: int = 7):
        super().__init__(daemon=True)
        self.host = host
        self.community = community
        self._stop_event = threading.Event()
        self._started_at = time.time()
        self._base = int(time.time()) % 100000
        self._rng = random.Random(seed)
        # фиксированные коэффициенты на запуск: счётчики должны монотонно расти
        self._jitter = [1.0 + self._rng.uniform(-0.04, 0.04) for _ in _SIM_IFACES]
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((host, port))
        self.sock.settimeout(0.3)
        self.port = self.sock.getsockname()[1]
        self.values: dict[str, tuple[int, object]] = {}
        self._build_values()

    # --- модель устройства ------------------------------------------------
    def _build_values(self) -> None:
        v = self.values
        v["1.3.6.1.2.1.1.1.0"] = (T_OCTET, "NetAdmin Demo Switch, firmware 2.4.1")
        v["1.3.6.1.2.1.1.2.0"] = (T_OID, "1.3.6.1.4.1.8072.3.2.10")
        v["1.3.6.1.2.1.1.3.0"] = (T_TIMETICKS, 0)
        v["1.3.6.1.2.1.1.4.0"] = (T_OCTET, "admin@example.local")
        v["1.3.6.1.2.1.1.5.0"] = (T_OCTET, "sw-demo-01")
        v["1.3.6.1.2.1.1.6.0"] = (T_OCTET, "Учебная лаборатория, стойка 1")
        v["1.3.6.1.2.1.2.1.0"] = (T_INTEGER, len(_SIM_IFACES))

        for index, name, alias, speed, _in, _out, errors in _SIM_IFACES:
            mac = bytes([0x00, 0x1A, 0x2B, 0x00, 0x00, index])
            v[f"1.3.6.1.2.1.2.2.1.2.{index}"] = (T_OCTET, name)
            v[f"1.3.6.1.2.1.2.2.1.3.{index}"] = (T_INTEGER, 6)
            v[f"1.3.6.1.2.1.2.2.1.5.{index}"] = (T_GAUGE32, speed * 1_000_000)
            v[f"1.3.6.1.2.1.2.2.1.6.{index}"] = (T_OCTET, mac)
            v[f"1.3.6.1.2.1.2.2.1.7.{index}"] = (T_INTEGER, 1)
            v[f"1.3.6.1.2.1.2.2.1.8.{index}"] = (T_INTEGER, 1)
            v[f"1.3.6.1.2.1.2.2.1.14.{index}"] = (T_COUNTER32, errors)
            v[f"1.3.6.1.2.1.2.2.1.20.{index}"] = (T_COUNTER32, errors // 2)
            v[f"1.3.6.1.2.1.31.1.1.1.15.{index}"] = (T_GAUGE32, speed)
            v[f"1.3.6.1.2.1.31.1.1.1.18.{index}"] = (T_OCTET, alias)
            v[f"1.3.6.1.2.1.31.1.1.1.6.{index}"] = (T_COUNTER64, 0)
            v[f"1.3.6.1.2.1.31.1.1.1.10.{index}"] = (T_COUNTER64, 0)
            v[f"1.3.6.1.2.1.2.2.1.10.{index}"] = (T_COUNTER32, 0)
            v[f"1.3.6.1.2.1.2.2.1.16.{index}"] = (T_COUNTER32, 0)

    def _refresh(self) -> None:
        elapsed = max(0.0, time.time() - self._started_at)
        self.values["1.3.6.1.2.1.1.3.0"] = (T_TIMETICKS, int(elapsed * 100))
        for i, (index, _name, _alias, _speed, in_mbps, out_mbps, _err) in enumerate(_SIM_IFACES):
            jitter = self._jitter[i]
            in_octets = int(elapsed * in_mbps * 1_000_000 / 8 * jitter) + self._base
            out_octets = int(elapsed * out_mbps * 1_000_000 / 8 * jitter) + self._base // 2
            self.values[f"1.3.6.1.2.1.31.1.1.1.6.{index}"] = (T_COUNTER64, in_octets)
            self.values[f"1.3.6.1.2.1.31.1.1.1.10.{index}"] = (T_COUNTER64, out_octets)
            self.values[f"1.3.6.1.2.1.2.2.1.10.{index}"] = (T_COUNTER32, in_octets & 0xFFFFFFFF)
            self.values[f"1.3.6.1.2.1.2.2.1.16.{index}"] = (T_COUNTER32, out_octets & 0xFFFFFFFF)

    # --- сеть -------------------------------------------------------------
    def run(self) -> None:
        while not self._stop_event.is_set():
            try:
                data, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                msg = parse_message(data)
            except SnmpError:
                continue
            if msg["community"] != self.community:
                continue
            self._refresh()
            reply = self._make_reply(msg)
            if reply:
                try:
                    self.sock.sendto(reply, addr)
                except OSError:
                    break

    def _make_reply(self, msg: dict) -> bytes | None:
        pdu = msg["pdu"]
        if pdu not in (GET_REQUEST, GET_NEXT, GET_BULK):
            return None
        oids = sorted(self.values)
        result = []
        if pdu == GET_BULK:
            max_repetitions = max(1, min(64, msg["error_index"]))  # в запросе это max-repetitions
            for vb in msg["varbinds"]:
                current = vb.oid
                for _ in range(max_repetitions):
                    nxt = next((o for o in oids if o > current), None)
                    if nxt is None:
                        result.append((current, T_ENDOFMIBVIEW, None))
                        break
                    tag, value = self.values[nxt]
                    result.append((nxt, tag, value))
                    current = nxt
        else:
            for vb in msg["varbinds"]:
                if pdu == GET_REQUEST:
                    if vb.oid in self.values:
                        tag, value = self.values[vb.oid]
                        result.append((vb.oid, tag, value))
                    else:
                        result.append((vb.oid, T_NOSUCHOBJECT, None))
                else:
                    nxt = next((o for o in oids if o > vb.oid), None)
                    if nxt is None:
                        result.append((vb.oid, T_ENDOFMIBVIEW, None))
                    else:
                        tag, value = self.values[nxt]
                        result.append((nxt, tag, value))
        return build_response(self.community, msg["request_id"], result)

    def stop(self) -> None:
        self._stop_event.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.join(timeout=1.0)


# --------------------------------------------------------------------------
# Сбор метрик и отчёт (задание 5)
# --------------------------------------------------------------------------


def gather(host: str, community: str = DEFAULT_COMMUNITY,
           port: int = DEFAULT_PORT, timeout: float = 1.5) -> dict:
    """Снимает системные метрики и таблицу интерфейсов по SNMP."""
    system = collect_system(host, community, port, timeout)
    interfaces = collect_interfaces(host, community, port, timeout)
    return {
        "host": host,
        "community": community,
        "port": port,
        "collected": util.now_iso(),
        "system": system,
        "interfaces": interfaces,
    }


def to_json(data: dict) -> dict:
    system = {}
    for key, vb in data["system"].items():
        system[key] = {
            "oid": SYS_OIDS.get(key, ""),
            "value": vb.as_text(),
            "type": hex(vb.tag),
        }
    return {
        "host": data["host"],
        "port": data["port"],
        "community": data["community"],
        "collected": data["collected"],
        "system": system,
        "interfaces": data["interfaces"],
    }


def print_metrics(data: dict) -> None:
    system = data["system"]

    def text(key: str) -> str:
        vb = system.get(key)
        return vb.as_text().strip() if vb else "—"

    print()
    print(util.header(f"SNMP-метрики {data['host']} (community '{data['community']}', UDP/{data['port']})"))
    rows = [
        ["sysDescr", SYS_OIDS["sysDescr"], text("sysDescr")],
        ["sysName", SYS_OIDS["sysName"], text("sysName")],
        ["sysObjectID", SYS_OIDS["sysObjectID"], text("sysObjectID")],
        ["sysUpTime", SYS_OIDS["sysUpTime"], util.fmt_uptime_ticks(system["sysUpTime"].value) if system.get("sysUpTime") else "—"],
        ["sysContact", SYS_OIDS["sysContact"], text("sysContact")],
        ["sysLocation", SYS_OIDS["sysLocation"], text("sysLocation")],
        ["ifNumber", SYS_OIDS["ifNumber"], text("ifNumber")],
    ]
    print(util.table(["Метрика", "OID", "Значение"], rows,
                     aligns=["<", "<", "<"], max_width=52))
    if data["interfaces"]:
        rows = []
        for i in data["interfaces"]:
            rows.append([
                str(i["ifindex"]), i["name"],
                i["oper"], f'{i["speed_mbps"]:.0f}' if i["speed_mbps"] else "—",
                util.human_bytes(i["in_octets"]), util.human_bytes(i["out_octets"]),
                f'{i["in_errors"]}/{i["out_errors"]}',
                util.fmt_mac(i["mac"]),
            ])
        print()
        print(util.header("Таблица интерфейсов (IF-MIB)"))
        print(util.table(
            ["№", "Интерфейс", "Состояние", "Мбит/с", "Вх. октеты", "Исх. октеты", "Ошибки in/out", "MAC"],
            rows, aligns=["<", "<", "<", ">", ">", ">", ">", "<"], max_width=34,
        ))
    else:
        print("  Агент не вернул интерфейсы IF-MIB.")


def render_html(data: dict) -> str:
    system = data["system"]

    def text(key: str) -> str:
        vb = system.get(key)
        return vb.as_text().strip() if vb else "—"

    interfaces = data.get("interfaces", [])
    up = sum(1 for i in interfaces if i.get("oper") == "up")
    uptime_vb = system.get("sysUpTime")
    uptime = util.fmt_uptime_ticks(uptime_vb.value) if uptime_vb else "—"
    if_number_vb = system.get("ifNumber")
    if_number = if_number_vb.as_text() if if_number_vb else str(len(interfaces))

    cards = report.cards([
        ("Устройство (sysName)", f'<span class="mono">{report.esc(text("sysName"))}</span>', report.esc(data["host"])),
        ("Время работы (sysUpTime)", report.esc(uptime), "с момента последней загрузки"),
        ("Интерфейсов (ifNumber)", report.esc(if_number), "по данным агента"),
        ("Интерфейсов up", f"{up} из {len(interfaces)}", "operStatus = up"),
        ("Адрес агента", f'{report.esc(data["host"])}:{data["port"]}', f'community «{report.esc(data["community"])}»'),
    ])

    sys_rows = []
    labels = [
        ("sysDescr", "Описание системы"),
        ("sysObjectID", "Идентификатор объекта (вендор)"),
        ("sysUpTime", "Время работы"),
        ("sysContact", "Контакт администратора"),
        ("sysLocation", "Расположение"),
        ("sysName", "Имя устройства"),
        ("ifNumber", "Количество интерфейсов"),
    ]
    for key, label in labels:
        vb = system.get(key)
        value = "—"
        if vb is not None:
            value = util.fmt_uptime_ticks(vb.value) if key == "sysUpTime" else vb.as_text().strip() or "—"
        sys_rows.append([
            report.esc(label), f'<span class="mono">{report.esc(key)}</span>',
            f'<span class="mono muted">{report.esc(SYS_OIDS[key])}</span>',
            report.esc(value),
        ])
    sys_table = report.table(["Метрика", "Имя", "OID", "Значение"], sys_rows)

    rows = []
    for i in interfaces:
        oper_kind = "ok" if i["oper"] == "up" else "err"
        rows.append([
            str(i["ifindex"]),
            f'<b>{report.esc(i["name"])}</b>',
            report.esc(i.get("alias") or ""),
            report.esc(i["type"]),
            f'<span class="mono">{report.esc(i["mac"] or "—")}</span>',
            report.badge(i["oper"], oper_kind),
            f'{i["speed_mbps"]:.0f}' if i["speed_mbps"] else "—",
            util.human_bytes(i["in_octets"]),
            util.human_bytes(i["out_octets"]),
            f'{i["in_errors"]} / {i["out_errors"]}',
        ])
    if_table = report.table(
        ["№", "Интерфейс", "Описание (ifAlias)", "Тип", "MAC", "Состояние", "Скорость, Мбит/с",
         "Вх. октеты", "Исх. октеты", "Ошибки in / out"],
        rows, num_cols=(0, 6, 7, 8, 9), empty="Агент не вернул таблицу интерфейсов IF-MIB",
    )

    body = "\n".join([
        cards,
        "<section><h2>Системные метрики (SNMPv2-MIB)</h2>",
        sys_table,
        "</section>",
        "<section><h2>Интерфейсы (IF-MIB / IF-MIB high capacity)</h2>",
        if_table,
        "</section>",
        "<section><h2>Что и как опрашивается</h2>",
        report.note(
            "Протокол SNMPv2c, транспорт UDP/161, community-строка задаётся параметром "
            "--community. Системные метрики читаются запросами GET по OID из SNMPv2-MIB "
            "(1.3.6.1.2.1.1.* и ifNumber 1.3.6.1.2.1.2.1.0). Таблица интерфейсов собирается "
            "обходом GETNEXT по столбцам ifDescr, ifType, ifSpeed, ifPhysAddress, "
            "ifAdminStatus, ifOperStatus, ifInOctets, ifOutOctets, ifInErrors, ifOutErrors, "
            "ifHighSpeed, ifAlias, ifHCInOctets, ifHCOutOctets; 64-битные счётчики "
            "ifHCInOctets/ifHCOutOctets предпочтительнее 32-битных. sysUpTime передаётся в "
            "сотых долях секунды (TimeTicks). Результат сохраняется в HTML и JSON."
        ),
        "</section>",
    ])
    return report.page(
        "SNMP-метрики устройства",
        body,
        subtitle=f"Задание 5 · определение метрик по SNMP · {data['host']}",
        meta=f"Сформировано: {data['collected']} · UDP/{data['port']}",
    )
