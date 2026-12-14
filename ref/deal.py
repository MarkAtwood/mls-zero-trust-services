"""Reference check of the shuffle and deal profile math (draft section "Shuffle and Deal Profile").

Covers: run keys and the joint key, card encoding, re-encryption shuffle with
the Terelius-Wikstrom proof as the draft writes it, decryption shares with
Chaum-Pedersen proofs, and decryption. Wire encoding is not covered.

ponytail: reuses the ristretto255 ctypes helpers from ballot.py.
"""
import ctypes
import random
import struct

from ballot import (
    ID, L, G, _lib, add, base, hash_to_element, hash_to_scalar, mul, neg,
    rand_scalar, scalar_from_64, sub, vec,
)
from commitreveal import expand_with_label

PUBLIC = 0xFFFFFFFF


def h2s(label, data):
    return hash_to_scalar(b"deal-" + label, data)


def h2e(label, data):
    return hash_to_element(b"deal-" + label, data)


def run_ctx(group_id, run_id, opened):
    """The draft's RunCtx. Without opened, a reused run_id would give the
    new run the ended run's card encodings and generators, so its starting
    deck would be the same deck."""
    return vec(group_id) + vec(run_id) + struct.pack(">Q", opened)


def ctx(group_id, run_id, opened, leaf, rnd, index):
    return run_ctx(group_id, run_id, opened) + struct.pack(">III", leaf, rnd, index)


def u32(i):
    return struct.pack(">I", i)


def card(rc, k):
    return h2e(b"card", rc + u32(k))


def gens(rc, n):
    """H and H_1..H_n."""
    return h2e(b"gen", rc + u32(0)), [h2e(b"gen", rc + u32(i)) for i in range(1, n + 1)]


def msum(points):
    acc = ID
    for p in points:
        acc = add(acc, p)
    return acc


# --- keys --------------------------------------------------------------------

def make_key(c_):
    y = rand_scalar() or 1
    Y = base(y)
    r = rand_scalar()
    c = h2s(b"key", c_ + Y + base(r))
    return y, (Y, c, (r + c * y) % L)


def check_key(c_, key):
    Y, c, z = key
    return Y != ID and c == h2s(b"key", c_ + Y + sub(base(z), mul(c, Y)))


# --- shuffle -----------------------------------------------------------------

def reenc(ct, s, pk):
    A, B = ct
    return add(A, base(s)), add(B, mul(s, pk))


def ser(cts):
    return b"".join(A + B for A, B in cts)


def shuffle(c_, rc, deck, pk, rng=random.SystemRandom()):
    """Returns (new_deck, proof). new_deck[i] is a re-encryption of deck[psi[i]]."""
    N = len(deck)
    psi = list(range(N))
    rng.shuffle(psi)
    s = [rand_scalar() for _ in range(N)]
    out = [reenc(deck[psi[i]], s[i], pk) for i in range(N)]
    H, Hs = gens(rc, N)
    # 1. permutation commitment, indexed by input j
    r = [0] * N
    C = [None] * N
    for i in range(N):
        j = psi[i]
        r[j] = rand_scalar()
        C[j] = add(base(r[j]), Hs[i])
    # 2. challenges per input
    base_u = c_ + ser(deck) + ser(out) + b"".join(C)
    u = [h2s(b"shuffle u", base_u + u32(j + 1)) for j in range(N)]  # draft: j = 1..m
    up = [u[psi[i]] for i in range(N)]
    # 4. commitment chain
    rh = [rand_scalar() for _ in range(N)]
    Ch = [H]
    for i in range(N):
        Ch.append(add(base(rh[i]), mul(up[i], Ch[i])))
    # 5. announcements
    w1, w2, w3, w4 = (rand_scalar() for _ in range(4))
    wh = [rand_scalar() for _ in range(N)]
    wp = [rand_scalar() for _ in range(N)]
    T1 = base(w1)
    T2 = base(w2)
    T3 = add(base(w3), msum(mul(wp[i], Hs[i]) for i in range(N)))
    T4A = sub(msum(mul(wp[i], out[i][0]) for i in range(N)), base(w4))
    T4B = sub(msum(mul(wp[i], out[i][1]) for i in range(N)), mul(w4, pk))
    Th = [add(base(wh[i]), mul(wp[i], Ch[i])) for i in range(N)]
    c = h2s(b"shuffle c", base_u + b"".join(Ch[1:]) + pk + T1 + T2 + T3 + T4A + T4B + b"".join(Th))
    # 7. responses
    rbar = sum(r) % L
    v = [0] * (N + 1)
    v[N] = 1
    for i in range(N, 0, -1):
        v[i - 1] = up[i - 1] * v[i] % L
    rhat = sum(rh[i] * v[i + 1] for i in range(N)) % L
    rr = sum(r[j] * u[j] for j in range(N)) % L
    st = sum(s[i] * up[i] for i in range(N)) % L
    proof = dict(
        C=C, Ch=Ch[1:], c=c,
        s1=(w1 + c * rbar) % L, s2=(w2 + c * rhat) % L,
        s3=(w3 + c * rr) % L, s4=(w4 + c * st) % L,
        sh=[(wh[i] + c * rh[i]) % L for i in range(N)],
        sp=[(wp[i] + c * up[i]) % L for i in range(N)],
    )
    return out, proof


def check_shuffle(c_, rc, deck, out, pk, p):
    N = len(deck)
    if len(out) != N or len(p["C"]) != N or len(p["Ch"]) != N:
        return False
    H, Hs = gens(rc, N)
    C, c = p["C"], p["c"]
    Ch = [H] + p["Ch"]
    base_u = c_ + ser(deck) + ser(out) + b"".join(C)
    u = [h2s(b"shuffle u", base_u + u32(j + 1)) for j in range(N)]  # draft: j = 1..m
    uprod = 1
    for x in u:
        uprod = uprod * x % L
    Cbar = sub(msum(C), msum(Hs))
    Chat = sub(Ch[N], mul(uprod, H))
    Ctil = msum(mul(u[j], C[j]) for j in range(N))
    Ap = msum(mul(u[j], deck[j][0]) for j in range(N))
    Bp = msum(mul(u[j], deck[j][1]) for j in range(N))
    T1 = sub(base(p["s1"]), mul(c, Cbar))
    T2 = sub(base(p["s2"]), mul(c, Chat))
    T3 = sub(add(base(p["s3"]), msum(mul(p["sp"][i], Hs[i]) for i in range(N))), mul(c, Ctil))
    T4A = sub(sub(msum(mul(p["sp"][i], out[i][0]) for i in range(N)), base(p["s4"])), mul(c, Ap))
    T4B = sub(sub(msum(mul(p["sp"][i], out[i][1]) for i in range(N)), mul(p["s4"], pk)), mul(c, Bp))
    Th = [sub(add(base(p["sh"][i]), mul(p["sp"][i], Ch[i])), mul(c, Ch[i + 1])) for i in range(N)]
    return c == h2s(b"shuffle c", base_u + b"".join(Ch[1:]) + pk + T1 + T2 + T3 + T4A + T4B + b"".join(Th))


# --- decryption shares -------------------------------------------------------

def make_share(c_, y, Y, A):
    D = mul(y, A)
    r = rand_scalar()
    c = h2s(b"share", c_ + Y + A + D + base(r) + mul(r, A))
    return D, c, (r + c * y) % L


def check_share(c_, Y, A, share):
    D, c, z = share
    R1 = sub(base(z), mul(c, Y))
    R2 = sub(mul(z, A), mul(c, D))
    return c == h2s(b"share", c_ + Y + A + D + R1 + R2)


def decrypt(B, Ds, rc, m):
    M = sub(B, msum(Ds))
    for k in range(m):
        if card(rc, k) == M:
            return k
    return None


# --- exclusion keys, for a card dealt to every participant but one -----------

def key_commit(rc, e, K):
    """KeyCommit(e, K): what a generator publishes so the complement can
    check it was all sent the same key.

    This and the three below are ExpandWithLabel keyed by the secret, not
    a hash of a label and its arguments: the KDF length-prefixes both its
    label and its context, so no label can be read as the start of another
    and no argument as the end of the one before it.
    """
    return expand_with_label(K, b"zt deal exclusion", rc + u32(e), 32)


def seal_key_nonce(rc, e, K, leaf, rnd, index, nk=16, nn=12):
    """The AEAD key and nonce that seal one share under the exclusion key of
    the participant at leaf index e.

    The nonce takes the leaf, round and item index of the share, so that a
    key that seals many shares never repeats a nonce. nk and nn default to
    AES-128-GCM, the AEAD of MLS cipher suite 1.
    """
    base_ = rc + u32(e)
    key = expand_with_label(K, b"zt deal seal key", base_, nk)
    nonce = expand_with_label(
        K, b"zt deal seal nonce", base_ + u32(leaf) + u32(rnd) + u32(index), nn
    )
    return key, nonce


# --- width-w shuffle, for a deck whose cards are tuples of ciphertexts -------
#
# A card of width w is w ciphertexts shuffled together, so that one
# permutation moves the whole tuple. The permutation commitment, its
# challenges and the commitment chain are shared across the components,
# which is what binds every component to the same permutation; only the
# terms that tie re-encryption randomness to ciphertexts are per component.

def ser_w(deck):
    return b"".join(A + B for card in deck for A, B in card)


def shuffle_w(c_, rc, deck, pk, rng=random.SystemRandom()):
    """Returns (new_deck, proof). new_deck[i] re-encrypts every component of
    deck[psi[i]] under one permutation psi."""
    N, W = len(deck), len(deck[0])
    psi = list(range(N))
    rng.shuffle(psi)
    s = [[rand_scalar() for _ in range(W)] for _ in range(N)]
    out = [
        [reenc(deck[psi[i]][d], s[i][d], pk) for d in range(W)]
        for i in range(N)
    ]
    H, Hs = gens(rc, N)
    r = [0] * N
    C = [None] * N
    for i in range(N):
        j = psi[i]
        r[j] = rand_scalar()
        C[j] = add(base(r[j]), Hs[i])
    base_u = c_ + ser_w(deck) + ser_w(out) + b"".join(C)
    u = [h2s(b"shuffle u", base_u + u32(j + 1)) for j in range(N)]  # draft: j = 1..m
    up = [u[psi[i]] for i in range(N)]
    rh = [rand_scalar() for _ in range(N)]
    Ch = [H]
    for i in range(N):
        Ch.append(add(base(rh[i]), mul(up[i], Ch[i])))
    w1, w2, w3 = (rand_scalar() for _ in range(3))
    w4 = [rand_scalar() for _ in range(W)]
    wh = [rand_scalar() for _ in range(N)]
    wp = [rand_scalar() for _ in range(N)]
    T1 = base(w1)
    T2 = base(w2)
    T3 = add(base(w3), msum(mul(wp[i], Hs[i]) for i in range(N)))
    T4A = [
        sub(msum(mul(wp[i], out[i][d][0]) for i in range(N)), base(w4[d]))
        for d in range(W)
    ]
    T4B = [
        sub(msum(mul(wp[i], out[i][d][1]) for i in range(N)), mul(w4[d], pk))
        for d in range(W)
    ]
    Th = [add(base(wh[i]), mul(wp[i], Ch[i])) for i in range(N)]
    c = h2s(
        b"shuffle c",
        base_u + b"".join(Ch[1:]) + pk + T1 + T2 + T3
        + b"".join(T4A) + b"".join(T4B) + b"".join(Th),
    )
    rbar = sum(r) % L
    v = [0] * (N + 1)
    v[N] = 1
    for i in range(N, 0, -1):
        v[i - 1] = up[i - 1] * v[i] % L
    rhat = sum(rh[i] * v[i + 1] for i in range(N)) % L
    rr = sum(r[j] * u[j] for j in range(N)) % L
    proof = dict(
        C=C, Ch=Ch[1:], c=c,
        s1=(w1 + c * rbar) % L, s2=(w2 + c * rhat) % L,
        s3=(w3 + c * rr) % L,
        s4=[
            (w4[d] + c * sum(s[i][d] * up[i] for i in range(N))) % L
            for d in range(W)
        ],
        sh=[(wh[i] + c * rh[i]) % L for i in range(N)],
        sp=[(wp[i] + c * up[i]) % L for i in range(N)],
    )
    return out, proof


def check_shuffle_w(c_, rc, deck, out, pk, p):
    N, W = len(deck), len(deck[0])
    if len(out) != N or len(p["C"]) != N or len(p["Ch"]) != N:
        return False
    if len(p["s4"]) != W or any(len(card) != W for card in out):
        return False
    H, Hs = gens(rc, N)
    C, c = p["C"], p["c"]
    Ch = [H] + p["Ch"]
    base_u = c_ + ser_w(deck) + ser_w(out) + b"".join(C)
    u = [h2s(b"shuffle u", base_u + u32(j + 1)) for j in range(N)]  # draft: j = 1..m
    uprod = 1
    for x in u:
        uprod = uprod * x % L
    Cbar = sub(msum(C), msum(Hs))
    Chat = sub(Ch[N], mul(uprod, H))
    Ctil = msum(mul(u[j], C[j]) for j in range(N))
    T1 = sub(base(p["s1"]), mul(c, Cbar))
    T2 = sub(base(p["s2"]), mul(c, Chat))
    T3 = sub(add(base(p["s3"]), msum(mul(p["sp"][i], Hs[i]) for i in range(N))), mul(c, Ctil))
    T4A, T4B = [], []
    for d in range(W):
        Ap = msum(mul(u[j], deck[j][d][0]) for j in range(N))
        Bp = msum(mul(u[j], deck[j][d][1]) for j in range(N))
        T4A.append(sub(sub(msum(mul(p["sp"][i], out[i][d][0]) for i in range(N)),
                           base(p["s4"][d])), mul(c, Ap)))
        T4B.append(sub(sub(msum(mul(p["sp"][i], out[i][d][1]) for i in range(N)),
                           mul(p["s4"][d], pk)), mul(c, Bp)))
    Th = [sub(add(base(p["sh"][i]), mul(p["sp"][i], Ch[i])), mul(c, Ch[i + 1])) for i in range(N)]
    return c == h2s(
        b"shuffle c",
        base_u + b"".join(Ch[1:]) + pk + T1 + T2 + T3
        + b"".join(T4A) + b"".join(T4B) + b"".join(Th),
    )


# --- jointly generated secret elements ---------------------------------------
#
# A faction key cannot be a public card: every member computes the public
# card encoding, so a key derived from one is a key everybody has. These
# are elements that no participant knows, each carried by a ciphertext any
# member can compute, so the deck's structure stays public while its
# values do not.

def contribute_element(c_, pk):
    """One participant's contribution to a secret element: an encryption of
    x * G, with a proof of knowledge of x and of the encryption randomness."""
    x = rand_scalar()
    s = rand_scalar()
    A, B = base(s), add(base(x), mul(s, pk))
    a, b = rand_scalar(), rand_scalar()
    T1 = base(b)
    T2 = add(base(a), mul(b, pk))
    c = h2s(b"element", c_ + pk + A + B + T1 + T2)
    return x, (A, B), (c, (a + c * x) % L, (b + c * s) % L)


def check_contribution(c_, pk, ct, proof):
    A, B = ct
    c, za, zb = proof
    T1 = sub(base(zb), mul(c, A))
    T2 = sub(add(base(za), mul(zb, pk)), mul(c, B))
    return c == h2s(b"element", c_ + pk + A + B + T1 + T2)


def combine_contributions(cts):
    """The ciphertext of the element the contributions add up to. Any member
    computes it; no participant knows the plaintext."""
    return msum(A for A, _ in cts), msum(B for _, B in cts)


def faction_key(rc, element):
    """The AEAD key a participant derives from an element it decrypted.

    The label is fixed because readers and writers must derive the same key
    from the same element: a caller-chosen label is how the two ends drift
    apart.
    """
    return expand_with_label(element, b"zt faction key", rc, 16)


def post_nonce(rc, slot, element):
    """The AEAD nonce for the post in one slot. Keyed by the same element as
    the key, so one nonce per slot is enough: two participants sharing a
    write element never repeat one."""
    return expand_with_label(element, b"zt faction nonce", rc + u32(slot), 12)
