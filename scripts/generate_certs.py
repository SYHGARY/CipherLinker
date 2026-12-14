#!/usr/bin/env python3
"""Generate a fresh private CA and two dual-role identities via OpenSSL CLI.

No pre-generated keys ship with the project. Generation never overwrites a PKI.
"""

import argparse
import ipaddress
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path


def run(*args):
    subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True)


def generate(out, server_name="localhost", server_ip="127.0.0.1"):
    out = Path(out).absolute()
    if out.exists():
        raise ValueError(f"目录已存在，拒绝覆盖已有证书：{out}")
    if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", server_name):
        raise ValueError("server-name 必须是有效DNS名（不能包含空白或配置字符）")
    ipaddress.ip_address(server_ip)
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".securechat-pki-", dir=out.parent) as temp:
        root = Path(temp)
        ca = root / "authority-private"
        ca.mkdir(mode=0o700)
        ca_key, ca_cert = ca / "ca.key", root / "ca.crt"
        run("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", ca_key)
        run("req", "-x509", "-new", "-key", ca_key, "-sha256", "-days", "3650",
            "-subj", "/CN=SecureChat Private Root CA", "-out", ca_cert,
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-addext", "subjectKeyIdentifier=hash")
        for who in ("alice", "bob"):
            endpoint = root / who
            endpoint.mkdir(mode=0o700)
            key, cert, csr = endpoint / f"{who}.key", endpoint / f"{who}.crt", root / f"{who}.csr"
            extensions = root / f"{who}.ext"
            extensions.write_text(
                "basicConstraints=critical,CA:FALSE\n"
                "keyUsage=critical,digitalSignature\n"
                "extendedKeyUsage=serverAuth,clientAuth\n"
                "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n"
                f"subjectAltName=DNS:localhost,DNS:{who}.chat,DNS:{server_name},IP:127.0.0.1,IP:{server_ip}\n",
                encoding="ascii",
            )
            run("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", key)
            run("req", "-new", "-key", key, "-subj", f"/CN={who}", "-out", csr)
            run("x509", "-req", "-in", csr, "-CA", ca_cert, "-CAkey", ca_key,
                "-set_serial", str(int.from_bytes(os.urandom(16), "big") or 1),
                "-days", "365", "-sha256", "-extfile", extensions, "-out", cert)
            csr.unlink()
            extensions.unlink()
            shutil.copyfile(ca_cert, endpoint / "ca.crt")
        shutil.copyfile(root / "bob/bob.crt", root / "alice/bob.crt")
        shutil.copyfile(root / "alice/alice.crt", root / "bob/alice.crt")
        for item in root.rglob("*"):
            item.chmod(0o700 if item.is_dir() else 0o600)
        # Refuse replacement even if another process created an output meanwhile.
        out.mkdir(mode=0o700)
        for child in root.iterdir():
            shutil.move(str(child), out / child.name)
    return out


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description="使用OpenSSL生成双方证书及专属CA")
    parser.add_argument("--out", type=Path, default=Path("certs"))
    parser.add_argument("--server-name", default="localhost")
    parser.add_argument("--server-ip", default="127.0.0.1")
    args = parser.parse_args()
    try:
        out = generate(args.out, args.server_name, args.server_ip)
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        detail = exc.stderr.decode(errors="replace") if isinstance(exc, subprocess.CalledProcessError) else str(exc)
        parser.exit(1, f"证书生成失败：{detail}\n")
    print(f"证书生成完成：{out}")
    print("Alice仅取得alice目录；Bob仅取得bob目录。CA私钥保存在authority-private，离线保管。")
    print("两端证书兼具serverAuth/clientAuth用途，均可担任监听端。")


if __name__ == "__main__":
    main()
