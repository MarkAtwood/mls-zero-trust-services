"""Reference check of the standing committed value component.

A value that outlives any one run: a Pedersen commitment held in the group
state, raised by public amounts with no proof and by secret amounts with a
proof that each one is a member of a declared set, and opened at the end.

Covers: the commitment, a public increment, the one-of-many proof for a
secret increment, opening, and the bound that makes a range proof
unnecessary. The structures an update carries are not encoded here, but
the lengths a generator and a proof context hash over are: they are
opaque<V>, the MLS variable-length prefix, because a tag derived from
them has to be the tag every implementation derives.

ponytail: reuses the ristretto255 ctypes helpers from ballot.py.
"""

from ballot import (
    ID, L, add, base, hash_to_element, hash_to_scalar, mul, neg, rand_scalar, sub, vec,
)


def h2s(label, data):
    return hash_to_scalar(b"standing-" + label, data)


def h2e(label, data):
    """The second generator, by hashing, so no member knows its discrete
    logarithm with respect to G."""
    return hash_to_element(b"standing-" + label, data)


def u32(i):
    return i.to_bytes(4, "big")


def u64(i):
    return i.to_bytes(8, "big")


def gen_h(group_id, label):
    return h2e(b"gen", vec(group_id) + vec(label))


def val_ctx(group_id, label, leaf):
    return vec(group_id) + vec(label) + u32(leaf)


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


def bound(public_total, set_updates, allowed, card_updates=0, card_values=()):
    """What the value must lie within, with no range proof anywhere.

    The commitment starts at zero, every secret increment is a member of a
    declared set, and how many came from each set is public, so the total
    is bounded by induction. This is why the component needs no range proof
    and no proof of non-negativity.

    The two kinds of secret increment are counted apart because they draw
    from different sets. A value raised both by set increments from allowed
    and by card increments from card_values has a bound that neither set
    gives alone: one term over one set is too tight at one end and too
    loose at the other, and too tight is unsound, because an honest reveal
    of a value outside it is rejected. In the component's state
    card_updates is the length of used and set_updates is secret_updates
    minus that length.

    A count of zero contributes nothing and its set is never consulted, so
    a value that takes no cards needs no card_values.
    """
    lo = public_total + set_updates * min(allowed)
    hi = public_total + set_updates * max(allowed)
    if card_updates:
        lo += card_updates * min(card_values)
        hi += card_updates * max(card_values)
    return lo, hi


# --- linking an increment to the card that was dealt ------------------------
#
# A set-membership proof says the increment was legal. It does not say it
# was the increment the dealt card is worth: a player who drew a knight can
# still claim the victory point. This links the two.
#
# The deal of ZTDEAL leaves, for a position dealt privately to q, every
# decryption share but q's in the clear. Writing X for B minus those public
# shares, the card at that position is k exactly when q's own share is
# X - M_k. So "my card is k" is a statement about q's run key, and
# "my increment is what card k is worth" is a statement about the
# commitment. Each branch of the proof is their conjunction, and the proof
# is the disjunction over the deck: the prover can only complete the branch
# for the card it actually holds, and only with that card's value.

def prove_card_increment(c_, C, A, X, Yq, cards, values, k, yq, rho, H):
    """Prove that C' - C commits to values[k], and that the dealt position
    holds card k, without saying which k that is.

    cards is the deck's card encodings M_0 .. M_m-1 and values[k] is what
    card k is worth. yq is the prover's run key from the deal, and rho the
    randomiser of the increment.
    """
    m = len(cards)
    D = add(mul(scalar_of(values[k]), base(1)), mul(scalar_of(rho), H))
    Cp = add(C, D)
    cs = [0] * m
    z1 = [0] * m
    z2 = [0] * m
    T1 = [None] * m
    T2 = [None] * m
    T3 = [None] * m
    w1 = rand_scalar()
    w2 = rand_scalar()
    for j in range(m):
        if j == k:
            T1[j] = mul(w1, base(1))
            T2[j] = mul(w1, A)
            T3[j] = mul(w2, H)
        else:
            cs[j] = rand_scalar()
            z1[j] = rand_scalar()
            z2[j] = rand_scalar()
            T1[j] = sub(mul(z1[j], base(1)), mul(cs[j], Yq))
            T2[j] = sub(mul(z1[j], A), mul(cs[j], sub(X, cards[j])))
            T3[j] = sub(mul(z2[j], H),
                        mul(cs[j], sub(D, mul(scalar_of(values[j]), base(1)))))
    c = h2s(b"card-increment",
            c_ + C + Cp + A + X + Yq + b"".join(T1) + b"".join(T2) + b"".join(T3))
    cs[k] = (c - sum(cs[j] for j in range(m) if j != k)) % L
    z1[k] = (w1 + cs[k] * yq) % L
    z2[k] = (w2 + cs[k] * scalar_of(rho)) % L
    return Cp, (cs, z1, z2)


def check_card_increment(c_, C, Cp, A, X, Yq, cards, values, proof, H):
    cs, z1, z2 = proof
    m = len(cards)
    if not (len(cs) == len(z1) == len(z2) == m == len(values)):
        return False
    D = sub(Cp, C)
    T1, T2, T3 = [], [], []
    for j in range(m):
        T1.append(sub(mul(z1[j], base(1)), mul(cs[j], Yq)))
        T2.append(sub(mul(z1[j], A), mul(cs[j], sub(X, cards[j]))))
        T3.append(sub(mul(z2[j], H),
                      mul(cs[j], sub(D, mul(scalar_of(values[j]), base(1))))))
    return sum(cs) % L == h2s(
        b"card-increment",
        c_ + C + Cp + A + X + Yq + b"".join(T1) + b"".join(T2) + b"".join(T3),
    )


def card_ctx(group_id, label, owner, run_id, opened, position):
    """Binds the proof to one value and one dealt position, so that a proof
    for one does not verify for another.

    opened is the epoch the named deal run was opened in. A run_id may be
    reused once its run has ended, so the id alone names a position in
    every run that ever bore it; ZTDEAL binds its own derivations to the
    same epoch for the same reason.
    """
    return (vec(group_id) + vec(label) + u32(owner)
            + vec(run_id) + u64(opened) + u32(position))
