"""OpenSSL-backed mutual TLS plus explicit authorization of the intended peer."""

import hashlib
import hmac
import ssl
import stat
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from .protocol import ALPN, ProtocolError


def certificate_fingerprint(path):
    cert = x509.load_pem_x509_certificate(Path(path).read_bytes())
    return hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest()


def make_context(*, server, ca, cert, key, key_password=None):
    mode = stat.S_IMODE(Path(key).stat().st_mode)
    if mode & 0o077:
        raise ValueError(f"私钥权限过宽，请执行 chmod 600 {key}")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(cafile=str(ca))
    # Never let OpenSSL open an unexpected second password prompt itself.
    context.load_cert_chain(str(cert), str(key), password=key_password or "")
    context.set_alpn_protocols([ALPN])
    if server:
        context.num_tickets = 0
    return context


def verify_peer(writer, expected_fingerprint):
    connection = writer.get_extra_info("ssl_object")
    if connection is None or connection.version() != "TLSv1.3":
        raise ProtocolError("必须使用 TLS 1.3。")
    if connection.selected_alpn_protocol() != ALPN:
        raise ProtocolError("应用协议协商失败。")
    der = connection.getpeercert(binary_form=True)
    fingerprint = hashlib.sha256(der or b"").hexdigest()
    if not der or not hmac.compare_digest(fingerprint, expected_fingerprint):
        raise ProtocolError("对端证书与指定证书不一致，拒绝连接。")
    return fingerprint, connection.cipher()[0]
