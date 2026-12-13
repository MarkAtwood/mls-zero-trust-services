"""Reference check of the standing committed value component.

A value that outlives any one run: a Pedersen commitment held in the group
state, raised by public amounts with no proof and by secret amounts with a
proof that each one is a member of a declared set, and opened at the end.

Covers: the commitment, a public increment, the one-of-many proof for a
secret increment, opening, and the bound that makes a range proof
unnecessary. Wire encoding is not covered.

ponytail: reuses the ristretto255 ctypes helpers from ballot.py.
"""
import hashlib

from ballot import ID, L, add, base, mul, neg, rand_scalar, scalar_from_64, sub


def h2s(label, data):
    return scalar_from_64(hashlib.sha512(b"MLS ZT standing " + label + data).digest())


def h2e(label, data):
    """The second generator, by hashing, so no member knows its discrete
    logarithm with respect to G."""
    import ctypes

    from ballot import _lib

    out = ctypes.create_string_buffer(32)
    h = hashlib.sha512(b"MLS ZT standing " + label + data).digest()
    assert _lib.crypto_core_ristretto255_from_hash(out, h) == 0
    return out.raw


def u32(i):
    return i.to_bytes(4, "big")


def u64(i):
    return i.to_bytes(8, "big")


def gen_h(group_id, label):
    return h2e(b"gen", _vec(group_id) + _vec(label))


def _vec(b):
    return len(b).to_bytes(4, "big") + b


def val_ctx(group_id, label, leaf):
    return _vec(group_id) + _vec(label) + u32(leaf)


def scalar_of(n):
    """A signed Python integer as a Scalar."""
    return n % L


def commit(v, r, H):
    """C = v * G + r * H."""
    return add(mul(scalar_of(v), base(1)), mul(scalar_of(r), H))


def start():
    """A new value: committed to zero with a zero randomiser, so every member
    can check the starting point. It is the base case of the bound."""
    return ID


def add_public(C, d):
    """A public increment needs no proof and no act by the owner: the
    commitment is homomorphic, so every member computes the same new one."""
    return add(C, mul(scalar_of(d), base(1)))


# --- a secret increment, and the one-of-many proof that bounds it -----------

def prove_secret(c_, C, allowed, index, rho, H):
    """Prove that the new commitment raises the value by allowed[index],
    without saying which member of allowed that is.

    One Schnorr proof per branch, of which all but the true one are
    simulated: the challenges must sum to the hash, so a prover can forge
    at most as many branches as it has free challenges, and the true branch
    is the one it cannot choose.
    """
    n = len(allowed)
    D = add(mul(scalar_of(allowed[index]), base(1)), mul(scalar_of(rho), H))
    Cp = add(C, D)
    cs = [0] * n
    zs = [0] * n
    Ts = [None] * n
    w = rand_scalar()
    for k in range(n):
        if k == index:
            Ts[k] = mul(w, H)
        else:
            cs[k] = rand_scalar()
            zs[k] = rand_scalar()
            # T = z * H - c * (D - i_k * G), the simulated announcement
            Dk = sub(D, mul(scalar_of(allowed[k]), base(1)))
            Ts[k] = sub(mul(zs[k], H), mul(cs[k], Dk))
    c = h2s(b"increment", c_ + C + Cp + b"".join(Ts))
    cs[index] = (c - sum(cs[k] for k in range(n) if k != index)) % L
    zs[index] = (w + cs[index] * scalar_of(rho)) % L
    return Cp, (cs, zs)


def check_secret(c_, C, Cp, allowed, proof, H):
    cs, zs = proof
    n = len(allowed)
    if len(cs) != n or len(zs) != n:
        return False
    D = sub(Cp, C)
    Ts = []
    for k in range(n):
        Dk = sub(D, mul(scalar_of(allowed[k]), base(1)))
        Ts.append(sub(mul(zs[k], H), mul(cs[k], Dk)))
    return sum(cs) % L == h2s(b"increment", c_ + C + Cp + b"".join(Ts))


def open_value(C, v, r, H):
    """Anyone checks an opening."""
    return C == commit(v, r, H)


def bound(public_total, secret_updates, allowed):
    """What the value must lie within, with no range proof anywhere.

    The commitment starts at zero, every secret increment is a member of
    allowed, and the number of them is public, so the total is bounded by
    induction. This is why the component needs no range proof and no proof
    of non-negativity.
    """
    lo = public_total + secret_updates * min(allowed)
    hi = public_total + secret_updates * max(allowed)
    return lo, hi
