"""Real terminal smoke test: both CLI processes, getpass, chat and history."""

import contextlib
import errno
import os
import pty
import select
import signal
import socket
import sys
import tempfile
import time
import unittest
from pathlib import Path

from scripts.generate_certs import generate

PROJECT = Path(__file__).resolve().parents[1]
PASSWORD = "terminal-test-passphrase"


class Terminal:
    def __init__(self, args):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.chdir(PROJECT)
            os.execv(sys.executable, [sys.executable, "-m", "securechat", *map(str, args)])
        self.buffer = b""
        self.transcript = b""
        self.status = None

    def expect(self, text, timeout=10):
        target = text.encode("utf-8")
        deadline = time.monotonic() + timeout
        while target not in self.buffer:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AssertionError(f"等待 {text!r} 超时。输出: {self.transcript.decode(errors='replace')}")
            if select.select([self.fd], [], [], remaining)[0]:
                try:
                    data = os.read(self.fd, 65536)
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    data = b""
                if not data:
                    raise AssertionError(f"进程提前退出，等待 {text!r}；输出: {self.transcript.decode(errors='replace')}")
                self.buffer += data
                self.transcript += data
        _, self.buffer = self.buffer.split(target, 1)

    def send(self, text):
        os.write(self.fd, (text + "\n").encode("utf-8"))

    def wait(self, timeout=10):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            pid, status = os.waitpid(self.pid, os.WNOHANG)
            if pid:
                self.status = os.waitstatus_to_exitcode(status)
                return self.status
            time.sleep(0.02)
        raise AssertionError("CLI未及时退出")

    def close(self):
        if self.status is None:
            with contextlib.suppress(ProcessLookupError):
                os.kill(self.pid, signal.SIGKILL)
            with contextlib.suppress(ChildProcessError):
                os.waitpid(self.pid, 0)
        os.close(self.fd)


class CLITests(unittest.TestCase):
    def test_two_real_terminals_and_password_protected_history(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            certs = generate(root / "certs")
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]

            def args(command, who, peer):
                return [command, "--host", "127.0.0.1", "--port", port,
                        "--ca", certs / who / "ca.crt", "--cert", certs / who / f"{who}.crt",
                        "--key", certs / who / f"{who}.key", "--peer-cert", certs / who / f"{peer}.crt",
                        "--history", root / f"{who}.db"]

            with contextlib.ExitStack() as stack:
                alice = Terminal(args("listen", "alice", "bob"))
                stack.callback(alice.close)
                alice.expect("设置本地记录口令")
                # Consume the full prompt before typing: getpass disables echo
                # before printing it, and no password is ever a CLI argument.
                alice.expect(": ")
                alice.send(PASSWORD)
                alice.expect("再次输入口令: ")
                alice.send(PASSWORD)
                alice.expect("正在监听")

                bob = Terminal(args("connect", "bob", "alice"))
                stack.callback(bob.close)
                bob.expect("设置本地记录口令")
                bob.expect(": ")
                bob.send(PASSWORD)
                bob.expect("再次输入口令: ")
                bob.send(PASSWORD)
                alice.expect("双向认证通过")
                bob.expect("双向认证通过")
                alice.send("真实终端 Alice 测试消息")
                bob.expect("[对方] 真实终端 Alice 测试消息")
                bob.send("真实终端 Bob 回复")
                alice.expect("[对方] 真实终端 Bob 回复")
                alice.send("/quit")
                self.assertEqual(alice.wait(), 0)
                self.assertEqual(bob.wait(), 0)
                self.assertNotIn(PASSWORD.encode(), alice.transcript)
                self.assertNotIn(PASSWORD.encode(), bob.transcript)

                viewer = Terminal(["history", "--history", root / "alice.db"])
                stack.callback(viewer.close)
                viewer.expect("本地记录口令: ")
                viewer.send(PASSWORD)
                viewer.expect("校验通过")
                viewer.expect("真实终端 Alice 测试消息")
                viewer.expect("真实终端 Bob 回复")
                self.assertEqual(viewer.wait(), 0)

                wrong = Terminal(["history", "--history", root / "alice.db"])
                stack.callback(wrong.close)
                wrong.expect("本地记录口令: ")
                wrong.send("incorrect-password")
                wrong.expect("口令错误")
                self.assertEqual(wrong.wait(), 1)
                self.assertNotIn("真实终端 Alice 测试消息".encode(), wrong.transcript)

                # Reopen both existing vaults with their original passwords.
                alice2 = Terminal(args("listen", "alice", "bob"))
                stack.callback(alice2.close)
                alice2.expect("本地记录口令: ")
                alice2.send(PASSWORD)
                alice2.expect("正在监听")
                bob2 = Terminal(args("connect", "bob", "alice"))
                stack.callback(bob2.close)
                bob2.expect("本地记录口令: ")
                bob2.send(PASSWORD)
                bob2.expect("双向认证通过")
                alice2.expect("双向认证通过")
                bob2.send("/quit")
                self.assertEqual(alice2.wait(), 0)
                self.assertEqual(bob2.wait(), 0)


if __name__ == "__main__":
    unittest.main()
