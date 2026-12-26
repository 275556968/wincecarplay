"""PUBLIC deterministic synthetic device keypair for offline 4.5 tests only."""
import hashlib
from Crypto.PublicKey import RSA
from cryptography.hazmat.primitives import serialization


def fixtures(path):
    """Generate deterministic public simulated device RSA-2048 fixture header."""
    i = 0

    def public_bytes(n):
        nonlocal i
        i += 1
        return hashlib.shake_256(
            b"PUBLIC CEProbe 4.5 offline device sample " + i.to_bytes(8, "big")
        ).digest(n)

    rsa_key = RSA.generate(2048, randfunc=public_bytes)
    priv = serialization.load_der_private_key(rsa_key.export_key("DER"), None)
    pub_pkcs1 = priv.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.PKCS1
    )

    def emit(label, b):
        if isinstance(b, int):
            b = b.to_bytes((b.bit_length() + 7) // 8, "big")
        lines = [",".join(str(x) for x in b[k : k + 20]) for k in range(0, len(b), 20)]
        return "static const B " + label + "[]={\n" + ",\n".join(lines) + "\n};\n"

    out = "// PUBLIC SYNTHETIC SAMPLE ONLY, NEVER FOR REAL CONNECTIONS\n"
    out += emit("devPubPkcs1", pub_pkcs1)
    numbers = priv.private_numbers()
    for item in ("p", "q", "dmp1", "dmq1", "iqmp"):
        out += emit("dev" + item, getattr(numbers, item))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(out, encoding="ascii")
    return priv, pub_pkcs1
