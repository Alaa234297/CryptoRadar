import socket
import ssl
import sys


def inspect_tls_endpoint(host: str, port: int = 443, timeout: float = 5.0) -> dict:
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            cert = ssock.getpeercert()
            cipher = ssock.cipher()
            version = ssock.version()
            subject = dict(x[0] for x in cert.get("subject", ()))
            issuer = dict(x[0] for x in cert.get("issuer", ()))
            return {
                "host": host,
                "port": port,
                "tls_version": version,
                "cipher_suite": cipher[0] if cipher else None,
                "cipher_bits": cipher[2] if cipher else None,
                "subject_cn": subject.get("commonName"),
                "issuer_cn": issuer.get("commonName"),
                "not_after": cert.get("notAfter"),
            }


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    info = inspect_tls_endpoint(target)
    for k, v in info.items():
        print(f"{k}: {v}")
