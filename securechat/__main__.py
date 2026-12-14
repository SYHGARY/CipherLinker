import argparse
import asyncio
import getpass
import json
import os
import ssl
import sys
from pathlib import Path

from .chat import connect_once, safe_text, serve_once
from .protocol import ProtocolError
from .tls import certificate_fingerprint, make_context
from .vault import Vault, VaultError


def ask_password(new=False):
    if not sys.stdin.isatty():
        raise ValueError("口令需要在交互终端输入；请直接在终端运行本命令。")
    password = getpass.getpass("设置本地记录口令（至少12字符）: " if new else "本地记录口令: ")
    if new:
        if len(password) < 12:
            raise ValueError("新口令至少需要 12 个字符。")
        if password != getpass.getpass("再次输入口令: "):
            raise ValueError("两次口令不一致。")
    if not password:
        raise ValueError("口令不能为空。")
    return password


def parser():
    root = argparse.ArgumentParser(description="基于 OpenSSL 的 Linux 点到点安全聊天")
    root.add_argument("--version", action="version", version=f"securechat 1.0.0 | {ssl.OPENSSL_VERSION}")
    commands = root.add_subparsers(dest="command", required=True)
    for name, help_text in [("listen", "作为监听端聊天"), ("connect", "主动连接对端")]:
        p = commands.add_parser(name, help=help_text)
        p.add_argument("--host", default="127.0.0.1", help="绑定地址/连接地址，默认127.0.0.1")
        p.add_argument("--port", type=int, default=8443)
        p.add_argument("--ca", required=True, type=Path, help="信任的CA证书")
        p.add_argument("--cert", required=True, type=Path, help="本端证书")
        p.add_argument("--key", required=True, type=Path, help="本端私钥，权限必须为600")
        p.add_argument("--peer-cert", required=True, type=Path, help="预先安全获取的指定对端公开证书")
        p.add_argument("--history", required=True, type=Path, help="本端加密记录数据库路径")
        p.add_argument("--key-password", action="store_true", help="提示输入加密PEM私钥的口令")
        if name == "connect":
            p.add_argument("--server-name", default="localhost", help="证书中的DNS名/IP SAN，默认localhost")
    h = commands.add_parser("history", help="使用口令解密并查看本地历史记录")
    h.add_argument("--history", required=True, type=Path)
    h.add_argument("--limit", type=int, default=50, help="最近消息数量，0表示全部")
    h.add_argument("--json", action="store_true", help="输出完整事件JSON至终端，包含ACK状态")
    f = commands.add_parser("fingerprint", help="显示证书SHA-256指纹以便线下核对")
    f.add_argument("certificate", type=Path)
    return root


def show_history(vault, limit, json_output):
    events = vault.entries()
    if json_output:
        print(json.dumps(events, ensure_ascii=True, indent=2))
        return
    confirmed = {(e["session"], e["seq"]) for e in events if e.get("event") == "ack"}
    messages = [e for e in events if e.get("event") == "message"]
    total = len(messages)
    if limit:
        messages = messages[-limit:]
    print(f"校验通过。共 {total} 条消息，显示 {len(messages)} 条。时间采用 UTC。")
    for e in messages:
        outgoing = e["direction"] == "out"
        who = "我" if outgoing else "对方"
        status = ("对端已保存" if (e["session"], e["seq"]) in confirmed
                  else "未确认") if outgoing else "已接收"
        print(f"[{safe_text(e['ts'])}] {who}（{status}）: {safe_text(e['text'])}")


def main():
    os.umask(0o077)
    cli = parser()
    args = cli.parse_args()
    try:
        if args.command == "fingerprint":
            print(certificate_fingerprint(args.certificate))
            return 0
        if args.command == "history":
            if args.limit < 0:
                cli.error("--limit 不能为负数")
            if not args.history.is_file():
                raise ValueError("记录文件不存在；请检查 --history 路径。")
            with Vault(args.history, ask_password()) as vault:
                show_history(vault, args.limit, args.json)
            return 0
        if not 1 <= args.port <= 65535:
            cli.error("端口必须在1到65535之间")
        fingerprint = certificate_fingerprint(args.peer_cert)
        key_password = getpass.getpass("私钥口令: ") if args.key_password else None
        context = make_context(server=args.command == "listen", ca=args.ca,
                               cert=args.cert, key=args.key, key_password=key_password)
        new = not args.history.exists()
        password = ask_password(new)
        with Vault(args.history, password, create=new) as vault:
            del password
            if args.command == "listen":
                asyncio.run(serve_once(context, args.host, args.port, vault, fingerprint))
            else:
                asyncio.run(connect_once(context, args.host, args.port, args.server_name,
                                         vault, fingerprint))
        print("\n聊天已结束，本地记录已加密保存。")
        return 0
    except KeyboardInterrupt:
        print("\n已退出。")
        return 130
    except (OSError, ValueError, VaultError, ProtocolError,
            asyncio.IncompleteReadError, TimeoutError) as exc:
        if isinstance(exc, asyncio.IncompleteReadError):
            detail = "对端连接已中断。"
        elif isinstance(exc, TimeoutError):
            detail = "连接、协议读取或消息确认超时。"
        else:
            detail = safe_text(exc)
        print(f"错误：{detail}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
