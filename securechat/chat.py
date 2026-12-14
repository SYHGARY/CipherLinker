"""Full-duplex chat. asyncio owns all TLS I/O; local history is encrypted first."""

import asyncio
import os
import stat
import sys
import uuid
from datetime import datetime, timezone

from .protocol import MAX_TEXT, ProtocolError, read_frame, send_frame
from .tls import verify_peer


def timestamp():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def safe_text(text):
    """Escape control sequences, terminal escapes, and bidi formatting controls."""
    result = []
    for ch in str(text):
        code = ord(ch)
        if (code < 32 or 127 <= code <= 159 or 0x202A <= code <= 0x202E
                or 0x2066 <= code <= 0x2069):
            result.append(f"\\u{code:04x}")
        else:
            result.append(ch)
    return "".join(result)


class Console:
    """Cancelable Linux stdin reader, with bounded buffering and no input thread."""
    def __init__(self):
        self.queue = asyncio.Queue(maxsize=64)
        self.buffer = b""
        self.fd = sys.stdin.fileno()
        self.loop = asyncio.get_running_loop()
        self.regular = stat.S_ISREG(os.fstat(self.fd).st_mode)
        self.closed = False

    def start(self):
        if self.regular:
            self.loop.call_soon(self._read)
        else:
            self.loop.add_reader(self.fd, self._read)

    def _put(self, item):
        if self.queue.full():
            self.close()
            # Reserve a fatal error even if input was supplied faster than TLS.
            self.queue.get_nowait()
            self.queue.put_nowait(ProtocolError("标准输入过快，待发送队列已满。"))
        else:
            self.queue.put_nowait(item)

    def _read(self):
        if self.closed:
            return
        try:
            data = os.read(self.fd, 4096)
            self.buffer += data
            while b"\n" in self.buffer and not self.closed:
                line, self.buffer = self.buffer.split(b"\n", 1)
                self._put(line.rstrip(b"\r").decode("utf-8"))
            if len(self.buffer) > 64 * 1024:
                raise ProtocolError("输入行过长。")
            if not data:
                if self.buffer:
                    self._put(self.buffer.decode("utf-8"))
                self._put(None)
                self.close()
            elif self.regular:
                self.loop.call_soon(self._read)
        except (OSError, UnicodeError, ProtocolError) as exc:
            self._put(exc)
            self.close()

    async def readline(self):
        item = await self.queue.get()
        if isinstance(item, Exception):
            raise item
        return item

    def close(self):
        if not self.closed:
            self.closed = True
            if not self.regular:
                self.loop.remove_reader(self.fd)


async def close_writer(writer):
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), 3)
    except Exception:
        writer.transport.abort()


async def chat_session(reader, writer, vault, expected_fingerprint, *,
                       input_source=None, output=print):
    peer, cipher = verify_peer(writer, expected_fingerprint)
    await send_frame(writer, {"type": "hello", "version": 1})
    hello = await asyncio.wait_for(read_frame(reader), 10)
    if hello != {"type": "hello", "version": 1}:
        raise ProtocolError("对端应用协议版本不匹配。")
    session_id = uuid.uuid4().hex
    pending = set()
    acknowledgements = asyncio.Event()
    acknowledgements.set()
    # Incoming sequence numbers are bounded, ordered and session-scoped.
    incoming_seq, outgoing_seq = 0, 0
    vault.append({"event": "session", "ts": timestamp(), "session": session_id,
                  "peer_sha256": peer, "tls": "TLSv1.3", "cipher": cipher})
    output(f"双向认证通过 | TLSv1.3 | {cipher}")
    output(f"对端证书 SHA-256: {peer}")
    output("输入消息后回车发送；/help 查看帮助；/quit 退出。")

    def record(event, **fields):
        vault.append({"event": event, "ts": timestamp(), "session": session_id,
                      "peer_sha256": peer, **fields})

    console = input_source if input_source is not None else Console()
    if input_source is None:
        console.start()

    async def receive():
        nonlocal incoming_seq
        while True:
            frame = await read_frame(reader)
            kind = frame.get("type")
            if kind == "chat":
                seq, text = frame.get("seq"), frame.get("text")
                if (type(seq) is not int or seq != incoming_seq + 1
                        or not isinstance(text, str) or not text.strip()
                        or len(text.encode("utf-8")) > MAX_TEXT):
                    raise ProtocolError("对端消息内容或序号不合法。")
                record("message", direction="in", seq=seq, text=text,
                       delivery="received")
                incoming_seq = seq
                await send_frame(writer, {"type": "ack", "seq": seq})
                output(f"\n[对方] {safe_text(text)}")
                output("我> ", end="", flush=True)
            elif kind == "ack":
                seq = frame.get("seq")
                if type(seq) is not int or seq not in pending:
                    raise ProtocolError("对端确认序号不合法。")
                record("ack", direction="out", seq=seq, delivery="confirmed")
                pending.remove(seq)
                if not pending:
                    acknowledgements.set()
            elif kind == "close" and frame == {"type": "close"}:
                output("\n对方已结束聊天。")
                return
            else:
                raise ProtocolError("未知消息类型。")

    async def send():
        nonlocal outgoing_seq
        output("我> ", end="", flush=True)
        while True:
            text = await console.readline()
            if text is None or text.strip() == "/quit":
                # Let the receiver process ACKs before announcing orderly close.
                if pending:
                    await asyncio.wait_for(acknowledgements.wait(), 10)
                await send_frame(writer, {"type": "close"})
                return
            if text.strip() == "/help":
                output("/quit 退出；/help 帮助。历史记录请退出聊天后用 history 命令查看。")
            elif not text.strip():
                pass
            elif len(text.encode("utf-8")) > MAX_TEXT:
                output("单条消息不能超过 16384 个 UTF-8 字节，请缩短后重发。")
            else:
                if len(pending) >= 64:
                    raise ProtocolError("对端未及时确认消息，停止继续发送。")
                outgoing_seq += 1
                # Intent is durably encrypted before touching the socket. A later
                # ACK event proves the peer saved it, not just that send() ran.
                record("message", direction="out", seq=outgoing_seq,
                       text=text, delivery="pending")
                pending.add(outgoing_seq)
                acknowledgements.clear()
                await send_frame(writer, {"type": "chat", "seq": outgoing_seq, "text": text})
            output("我> ", end="", flush=True)

    tasks = [asyncio.create_task(receive()), asyncio.create_task(send())]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
    finally:
        console.close()
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        record("disconnect", unconfirmed_outgoing=sorted(pending))
        if pending:
            output(f"\n有 {len(pending)} 条消息未获得对端保存确认，请查看历史状态。")


async def serve_once(context, host, port, vault, fingerprint):
    loop = asyncio.get_running_loop()
    finished = loop.create_future()
    active = False
    server = None

    async def accept(reader, writer):
        nonlocal active
        if active:
            await close_writer(writer)
            return
        try:
            # An unintended CA-signed client must not consume the one chat slot.
            verify_peer(writer, fingerprint)
        except ProtocolError as exc:
            print(f"拒绝连接：{exc}", flush=True)
            await close_writer(writer)
            return
        active = True
        server.close()
        try:
            await chat_session(reader, writer, vault, fingerprint)
        except Exception as exc:
            if not finished.done():
                finished.set_exception(exc)
        else:
            if not finished.done():
                finished.set_result(None)
        finally:
            await close_writer(writer)

    server = await asyncio.start_server(
        accept, host, port, ssl=context, ssl_handshake_timeout=10,
        limit=128 * 1024,
    )
    addresses = ", ".join(str(s.getsockname()) for s in server.sockets)
    print(f"正在监听 {addresses}，等待指定对端……", flush=True)
    async with server:
        await finished


async def connect_once(context, host, port, server_name, vault, fingerprint):
    reader, writer = await asyncio.wait_for(asyncio.open_connection(
        host, port, ssl=context, server_hostname=server_name,
        ssl_handshake_timeout=10, limit=128 * 1024,
    ), 15)
    try:
        await chat_session(reader, writer, vault, fingerprint)
    finally:
        await close_writer(writer)
