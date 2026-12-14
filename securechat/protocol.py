"""Bounded length-prefixed UTF-8 JSON framing over a TLS stream."""

import asyncio
import json
import struct

MAX_FRAME = 64 * 1024
MAX_TEXT = 16 * 1024
ALPN = "securechat/1"


class ProtocolError(Exception):
    pass


def encode_frame(message):
    raw = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if not 0 < len(raw) <= MAX_FRAME:
        raise ProtocolError("消息帧大小超出限制。")
    return struct.pack("!I", len(raw)) + raw


async def send_frame(writer, message):
    writer.write(encode_frame(message))
    await asyncio.wait_for(writer.drain(), 15)


async def read_frame(reader):
    # No idle timeout before the first byte: humans may pause indefinitely.
    first = await reader.readexactly(1)
    try:
        rest = await asyncio.wait_for(reader.readexactly(3), 15)
        size = struct.unpack("!I", first + rest)[0]
        if not 0 < size <= MAX_FRAME:
            raise ProtocolError("对端发送了过大的或空的消息帧。")
        data = await asyncio.wait_for(reader.readexactly(size), 15)
        message = json.loads(data)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise ProtocolError("消息不是合法的 UTF-8 JSON。") from exc
    if not isinstance(message, dict):
        raise ProtocolError("消息必须是 JSON 对象。")
    return message
