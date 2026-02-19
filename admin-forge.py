import hashlib
import requests
from sympy import nextprime
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateNumbers, RSAPublicNumbers

def derive_key(username: str):
    seed = f"{username}_lovenote_2026_valentine".encode()

    h1 = hashlib.sha256(seed).digest()
    p = nextprime(int.from_bytes(h1, "big"))

    h2 = hashlib.sha256(seed + b"pki").digest()
    q = nextprime(int.from_bytes(h2, "big"))

    e = 65537
    n = p * q
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)

    dp = d % (p - 1)
    dq = d % (q - 1)
    iqmp = pow(q, -1, p)

    pub = RSAPublicNumbers(e, n)
    priv = RSAPrivateNumbers(p, q, d, dp, dq, iqmp, pub)
    return priv.private_key()


TARGET = "http://10.49.129.45:5000"
message = b"a"

admin_key = derive_key("admin")
sig = admin_key.sign(
    message,
    padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH,
    ),
    hashes.SHA256(),
)
print("[+] Sending message to host...")
r = requests.post(f"{TARGET}/verify", data={
    "username": "admin",
    "message": "a",
    "signature": sig.hex(),
})

print(f"Signature hex: {sig.hex()}")

import re
if "flag" in r.text.lower():
    flag = re.search(r'THM\{[^}]+\}', r.text)
    if flag:
        print(f"[*] Flag found: {flag.group(1)}")
elif "Valid" in r.text:
    print("[*] Signature accepted.")
else:
    print("[-] Invalid signature.")
