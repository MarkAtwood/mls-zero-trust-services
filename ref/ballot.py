"""Reference check of the boardroom ballot profile math (draft section "Boardroom Ballot Profile").

Not an implementation of the MLS component: it checks the keys, Y values,
bit proofs, sum proof and tally exactly as the draft writes them, over
ristretto255 from the system libsodium.

ponytail: ctypes on libsodium, no new dependency; identity handled by a
sentinel because libsodium refuses identity results in scalarmult.
"""
import ctypes
import ctypes.util
import hashlib
import os
import struct

_lib = ctypes.CDLL(ctypes.util.find_library("sodium") or "libsodium.so.23")
assert _lib.sodium_init() >= 0

ID = bytes(32)  # RFC 9496 encoding of the identity
L = 2**252 + 27742317777372353535851937790883648493


def _sc(n):
    return (n % L).to_bytes(32, "little")


def scalar_from_64(b):
    """RFC 9496 section 4.4: 64 uniform bytes, little-endian, reduced mod L."""
    return int.from_bytes(b, "little") % L


def rand_scalar():
    return scalar_from_64(os.urandom(64))


def mul(n, p):
    n %= L
    if n == 0 or p == ID:
        return ID
    out = ctypes.create_string_buffer(32)
    if _lib.crypto_scalarmult_ristretto255(out, _sc(n), p) != 0:
        return ID  # result was the identity
    return out.raw


def base(n):
    n %= L
    if n == 0:
        return ID
    out = ctypes.create_string_buffer(32)
    assert _lib.crypto_scalarmult_ristretto255_base(out, _sc(n)) == 0
    return out.raw


def add(p, q):
    if p == ID:
        return q
    if q == ID:
        return p
    out = ctypes.create_string_buffer(32)
    assert _lib.crypto_core_ristretto255_add(out, p, q) == 0
    return out.raw


def neg(p):
    return mul(L - 1, p)


def sub(p, q):
    return add(p, neg(q))


G = base(1)


SUITE_ID = b"ristretto255_XMD:SHA-512_R255MAP_RO_"


def dst(label):
    """The draft's domain separation tag: fixed ASCII, nothing a member
    chooses, so it never reaches RFC 9380's oversize-tag rule."""
    return b"MLS-ZT-v1-" + label + b"-with-" + SUITE_ID


def expand_message_xmd(msg, tag, length):
    """RFC 9380 section 5.3.1, XMD with SHA-512, which is what the
    ristretto255 suite ID names."""
    b_in, s_in = 64, 128
    ell = -(-length // b_in)
    # RFC 9380 section 5.3.1 step 2. Unreachable from this document, whose
    # only lengths are 48 and 64 under a fixed tag, but the function is
    # named for the RFC's and a later caller should not have to find out.
    assert ell <= 255 and length <= 65535 and len(tag) <= 255
    tag_prime = tag + bytes([len(tag)])
    b_0 = hashlib.sha512(
        bytes(s_in) + msg + length.to_bytes(2, "big") + b"\x00" + tag_prime
    ).digest()
    b_i = hashlib.sha512(b_0 + b"\x01" + tag_prime).digest()
    out = b_i
    for i in range(2, ell + 1):
        b_i = hashlib.sha512(
            bytes(a ^ b for a, b in zip(b_0, b_i)) + bytes([i]) + tag_prime
        ).digest()
        out += b_i
    return out[:length]


def hash_to_scalar(label, data):
    """hash_to_field of RFC 9380 with m = 1, over the integers modulo the
    group order. L = ceil((253 + 128) / 8) = 48 for ristretto255."""
    return int.from_bytes(expand_message_xmd(data, dst(label), 48), "big") % L


def hash_to_element(label, data):
    """hash_to_curve of RFC 9380 for ristretto255: the one-way map applied
    to 64 bytes of expand_message_xmd, not to a bare SHA-512."""
    import ctypes
    out = ctypes.create_string_buffer(32)
    h = expand_message_xmd(data, dst(label), 64)
    assert _lib.crypto_core_ristretto255_from_hash(out, h) == 0
    return out.raw


def h2s(label, data):
    return hash_to_scalar(b"ballot-" + label, data)


def vec(b):
    """TLS opaque<V> with the MLS variable-length integer prefix (short forms only)."""
    n = len(b)
    if n < 64:
        return bytes([n]) + b
    assert n < 16384
    return struct.pack(">H", 0x4000 | n) + b


def ctx(group_id, run_id, opened, leaf, slot):
    """The draft's ProofContext. opened is the epoch of the run's
    PkRunState: a run_id may be reused once its run has ended, so without
    it every proof context of the ended run would be one of the new
    run's."""
    return vec(group_id) + vec(run_id) + struct.pack(">QIB", opened, leaf, slot)


# --- round 0 -----------------------------------------------------------------

def make_key(c_):
    x = rand_scalar() or 1
    X = base(x)
    r = rand_scalar()
    c = h2s(b"key", c_ + X + base(r))
    return x, (X, c, (r + c * x) % L)


def check_key(c_, key):
    X, c, z = key
    return X != ID and c == h2s(b"key", c_ + X + sub(base(z), mul(c, X)))


def y_values(keys_by_voter, k):
    """keys_by_voter[i][k] is X_ik. Returns Y_ik for every voter i."""
    out = []
    for i in range(len(keys_by_voter)):
        y = ID
        for j, ks in enumerate(keys_by_voter):
            if j < i:
                y = add(y, ks[k])
            elif j > i:
                y = sub(y, ks[k])
        out.append(y)
    return out


# --- round 1 -----------------------------------------------------------------

def make_bit(c_, x, X, Y, v):
    B = add(mul(x, Y), base(v))
    u = 1 - v
    c, z, R1, R2 = [0, 0], [0, 0], [None, None], [None, None]
    c[u], z[u] = rand_scalar(), rand_scalar()
    R1[u] = sub(base(z[u]), mul(c[u], X))
    R2[u] = sub(mul(z[u], Y), mul(c[u], sub(B, base(u))))
    r = rand_scalar()
    R1[v], R2[v] = base(r), mul(r, Y)
    ch = h2s(b"bit", c_ + X + Y + B + R1[0] + R2[0] + R1[1] + R2[1])
    c[v] = (ch - c[u]) % L
    z[v] = (r + c[v] * x) % L
    return (B, c[0], c[1], z[0], z[1])


def check_bit(c_, X, Y, entry):
    B, c0, c1, z0, z1 = entry
    R = []
    for j, (cj, zj) in enumerate(((c0, z0), (c1, z1))):
        R.append(sub(base(zj), mul(cj, X)))
        R.append(sub(mul(zj, Y), mul(cj, sub(B, base(j)))))
    return (c0 + c1) % L == h2s(b"bit", c_ + X + Y + B + b"".join(R))


def make_sum(c_, xs, Xs, Ys, Bs):
    D = sub(_sum(Bs), G)
    rs = [rand_scalar() for _ in xs]
    Rs = [base(r) for r in rs]
    RD = _sum(mul(r, Y) for r, Y in zip(rs, Ys))
    c = h2s(b"sum", c_ + b"".join(Xs) + b"".join(Ys) + D + b"".join(Rs) + RD)
    return c, [(r + c * x) % L for r, x in zip(rs, xs)]


def check_sum(c_, Xs, Ys, Bs, proof):
    c, zs = proof
    D = sub(_sum(Bs), G)
    Rs = [sub(base(z), mul(c, X)) for z, X in zip(zs, Xs)]
    RD = sub(_sum(mul(z, Y) for z, Y in zip(zs, Ys)), mul(c, D))
    return c == h2s(b"sum", c_ + b"".join(Xs) + b"".join(Ys) + D + b"".join(Rs) + RD)


def _sum(points):
    acc = ID
    for p in points:
        acc = add(acc, p)
    return acc


def tally(Bs_by_voter, k):
    T = _sum(bs[k] for bs in Bs_by_voter)
    for t in range(len(Bs_by_voter) + 1):
        if base(t) == T:
            return t
    return None


# --- anonymous veto (profile 4) ----------------------------------------------

def vh2s(label, data):
    return hash_to_scalar(b"veto-" + label, data)


def make_veto_key(c_):
    x = rand_scalar() or 1
    X = base(x)
    r = rand_scalar()
    c = vh2s(b"key", c_ + X + base(r))
    return x, (X, c, (r + c * x) % L)


def check_veto_key(c_, key):
    X, c, z = key
    return X != ID and c == vh2s(b"key", c_ + X + sub(base(z), mul(c, X)))


def make_veto(c_, x, Y, objects):
    """V = x*Y to agree, or a random multiple of Y to object, with a proof of knowledge of the exponent."""
    e = (rand_scalar() or 1) if objects else x
    V = mul(e, Y)
    r = rand_scalar()
    c = vh2s(b"veto", c_ + Y + V + mul(r, Y))
    return V, c, (r + c * e) % L


def check_veto(c_, Y, entry):
    V, c, z = entry
    return V != ID and c == vh2s(b"veto", c_ + Y + V + sub(mul(z, Y), mul(c, V)))


def veto_result(Vs):
    """True if anyone objected."""
    return _sum(Vs) != ID
