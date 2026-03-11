#!/usr/bin/env python3
"""ed25519 - Ed25519 digital signatures (RFC 8032).

Usage: python ed25519.py [--demo]
"""
import os, hashlib

# Ed25519 parameters
p = 2**255 - 19
d = -121665 * pow(121666, p-2, p) % p
q = 2**252 + 27742317777372353535851937790883648493
By = 4 * pow(5, p-2, p) % p  # y = 4/5
_y2 = By*By % p; _x2 = (_y2-1) * pow(d*_y2+1, p-2, p) % p
Bx = pow(_x2, (p+3)//8, p)
if Bx*Bx % p != _x2: Bx = Bx * pow(2, (p-1)//4, p) % p
if Bx & 1: Bx = p - Bx  # even x

def inv(x): return pow(x, p-2, p)

def point_add(P, Q):
    x1,y1 = P; x2,y2 = Q
    # Twisted Edwards: -x²+y²=1+d·x²y² (a=-1)
    x3 = (x1*y2+x2*y1) * inv(1+d*x1*x2*y1*y2) % p
    y3 = (y1*y2+x1*x2) * inv(1-d*x1*x2*y1*y2) % p
    return (x3, y3)

def scalar_mult(s, P):
    Q = (0, 1)  # Identity
    while s > 0:
        if s & 1: Q = point_add(Q, P)
        P = point_add(P, P)
        s >>= 1
    return Q

def point_encode(P):
    x, y = P
    # Encode y with sign of x in high bit
    enc = y.to_bytes(32, 'little')
    enc = bytearray(enc)
    enc[31] |= (x & 1) << 7
    return bytes(enc)

def point_decode(enc):
    enc = bytearray(enc)
    x_sign = (enc[31] >> 7) & 1
    enc[31] &= 0x7f
    y = int.from_bytes(enc, 'little')
    # Recover x from curve equation: x^2 = (y^2-1)/(d*y^2+1)
    y2 = y*y % p
    x2 = (y2 - 1) * inv(d*y2 + 1) % p
    x = pow(x2, (p+3)//8, p)
    if x*x % p != x2 % p:
        x = x * pow(2, (p-1)//4, p) % p
    if x*x % p != x2 % p:
        return None
    if (x & 1) != x_sign:
        x = p - x
    return (x, y)

def sha512(data):
    return hashlib.sha512(data).digest()

def keygen(seed=None):
    if seed is None: seed = os.urandom(32)
    h = sha512(seed)
    a = int.from_bytes(h[:32], 'little')
    a &= (1 << 254) - 8
    a |= (1 << 254)
    A = scalar_mult(a, (Bx, By))
    return seed, point_encode(A), a

def sign(msg, seed):
    h = sha512(seed)
    a = int.from_bytes(h[:32], 'little')
    a &= (1 << 254) - 8; a |= (1 << 254)
    A = scalar_mult(a, (Bx, By))
    prefix = h[32:]
    r = int.from_bytes(sha512(prefix + msg), 'little') % q
    R = scalar_mult(r, (Bx, By))
    R_enc = point_encode(R)
    A_enc = point_encode(A)
    k = int.from_bytes(sha512(R_enc + A_enc + msg), 'little') % q
    S = (r + k * a) % q
    return R_enc + S.to_bytes(32, 'little')

def verify(msg, sig, pub_enc):
    R_enc = sig[:32]; S = int.from_bytes(sig[32:], 'little')
    R = point_decode(R_enc); A = point_decode(pub_enc)
    if R is None or A is None: return False
    k = int.from_bytes(sha512(R_enc + pub_enc + msg), 'little') % q
    lhs = scalar_mult(S, (Bx, By))
    rhs = point_add(R, scalar_mult(k, A))
    return lhs == rhs

def main():
    print("=== Ed25519 Digital Signatures (RFC 8032) ===\n")
    seed, pub, _ = keygen()
    print(f"Secret: {seed.hex()[:32]}...")
    print(f"Public: {pub.hex()[:32]}...")

    msg = b"Hello, Ed25519!"
    sig = sign(msg, seed)
    print(f"Signature: {sig.hex()[:40]}...")

    ok = verify(msg, sig, pub)
    print(f"Verify: {'✓' if ok else '✗'}")

    # Tampered message
    ok2 = verify(b"Tampered!", sig, pub)
    print(f"Tampered: {'✓' if ok2 else '✗ (correctly rejected)'}")

    # RFC 8032 test vector 1 (empty message)
    tv_seed = bytes.fromhex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60')
    tv_pub_exp = 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa3f4a18446b0b8d183f8e3'
    _, tv_pub, _ = keygen(tv_seed)
    print(f"\nRFC 8032 vector 1:")
    print(f"  Pub match: {'✓' if tv_pub.hex()==tv_pub_exp else '✗'}")
    tv_sig = sign(b"", tv_seed)
    tv_sig_exp = 'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b'
    print(f"  Sig match: {'✓' if tv_sig.hex()==tv_sig_exp else '✗'}")
    print(f"  Verify:    {'✓' if verify(b'', tv_sig, tv_pub) else '✗'}")

if __name__ == "__main__":
    main()
