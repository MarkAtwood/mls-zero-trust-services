"""Cost of each zero-trust profile: wire bytes, group operations, wall clock.

Two of the three numbers here are properties of the protocol rather than of
this code. Wire bytes are exact: a ristretto255 element and a scalar are both
32 octets, so a proof's size follows from its structure. Group operations are
counted by instrumenting the primitives, so they are the same count in any
implementation of the same equations. Wall clock is Python over libsodium
through ctypes and is an upper bound only -- it is reported to show the shape
of the curve, never as the speed of the protocol.

Run: python3 -I bench.py
"""
import os
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import ballot as b
import deal as d
import standing as st

GID, RID = b"group", b"bench"
OPENED = 7   # the epoch the run opened in, as the vectors have it
RC = d.run_ctx(GID, RID, OPENED)
MODULES = (b, d, st)
NAMES = ("mul", "base", "add", "sub", "neg")


class Count:
    """Counts group operations by wrapping the primitives in every module.

    Each module did `from ballot import mul`, so it holds its own reference and
    every module has to be patched separately.
    """

    def __enter__(self):
        self.n = dict.fromkeys(NAMES, 0)
        self.saved = []
        for mod in MODULES:
            for name in NAMES:
                fn = getattr(mod, name, None)
                if fn is None:
                    continue
                self.saved.append((mod, name, fn))
                setattr(mod, name, self._wrap(name, fn))
        return self

    def _wrap(self, name, fn):
        def wrapped(*a, **k):
            self.n[name] += 1
            return fn(*a, **k)
        return wrapped

    def __exit__(self, *exc):
        for mod, name, fn in self.saved:
            setattr(mod, name, fn)
        return False

    @property
    def scalar_mults(self):
        return self.n["mul"] + self.n["base"]

    @property
    def point_adds(self):
        return self.n["add"] + self.n["sub"] + self.n["neg"]


def wire(obj):
    """Octets this structure occupies on the wire.

    An element and a scalar are both 32 octets. Integers are scalars; 32-octet
    byte strings are elements; anything else is counted as its own length.
    """
    if isinstance(obj, bool):
        return 1
    if isinstance(obj, int):
        return 32
    if isinstance(obj, (bytes, bytearray)):
        return len(obj)
    if isinstance(obj, (list, tuple)):
        return sum(wire(x) for x in obj)
    if isinstance(obj, dict):
        # Field names are not on the wire: the draft's structures are TLS
        # presentation syntax, where a field costs only its value.
        return sum(wire(v) for v in obj.values())
    raise TypeError(type(obj))


def timed(fn, budget=0.4):
    """Seconds per call, averaged over as many calls as fit in the budget."""
    fn()                                     # warm
    n, t0 = 0, time.perf_counter()
    while time.perf_counter() - t0 < budget:
        fn()
        n += 1
    return (time.perf_counter() - t0) / n


ROWS = []


def record(profile, unit, param, prove, check, proof_wire):
    with Count() as c:
        prove()
    pc = (c.scalar_mults, c.point_adds)
    with Count() as c:
        assert check() is not False
    vc = (c.scalar_mults, c.point_adds)
    ROWS.append({
        "profile": profile, "unit": unit, "param": param, "bytes": proof_wire,
        "prove_sm": pc[0], "prove_pa": pc[1], "check_sm": vc[0], "check_pa": vc[1],
        "prove_ms": timed(prove) * 1e3, "check_ms": timed(check) * 1e3,
    })


# ---------------------------------------------------------------- profile 1
def bench_sum(n=8, w=4):
    """Secret sharing over 2^64. No group operations at all."""
    M = 2**64
    rng = random.Random(7)
    v = [rng.randrange(2**40) for _ in range(w)]
    def prove():
        s = [[rng.randrange(M) for _ in v] for _ in range(n)]
        s[0] = [(vk - sum(s[j][k] for j in range(1, n))) % M for k, vk in enumerate(v)]
        return s
    shares = prove()
    def check():
        return [sum(s[k] for s in shares) % M for k in range(w)] == v
    record("1 secure sum", f"one participant's shares, {w} values",
           f"n={n}", prove, check, 8 * w * n)


# ---------------------------------------------------------------- profile 2
def bench_ballot(n=8, m=5):
    xs, keys = [], []
    for i in range(n):
        row_x, row_k = [], []
        for k in range(m):
            x, key = b.make_key(b.ctx(GID, RID, OPENED, i, k))
            row_x.append(x)
            row_k.append(key[0])
        xs.append(row_x)
        keys.append(row_k)
    Ys = [b.y_values(keys, k) for k in range(m)]
    myY = [Ys[k][0] for k in range(m)]
    v = [int(k == 2) for k in range(m)]

    def prove():
        es = [b.make_bit(b.ctx(GID, RID, OPENED, 0, k), xs[0][k], keys[0][k], Ys[k][0], v[k])
              for k in range(m)]
        Bs = [e[0] for e in es]
        pr = b.make_sum(b.ctx(GID, RID, OPENED, 0, 255), xs[0], keys[0], myY, Bs)
        return es, Bs, pr
    es, Bs, pr = prove()

    def check():
        ok = all(b.check_bit(b.ctx(GID, RID, OPENED, 0, k), keys[0][k], Ys[k][0], es[k])
                 for k in range(m))
        return ok and b.check_sum(b.ctx(GID, RID, OPENED, 0, 255), keys[0], myY, Bs, pr)
    record("2 ballot", f"one voter's ballot, {m} options", f"n={n} m={m}",
           prove, check, wire(es) + wire(pr))


# ---------------------------------------------------------------- profile 4
def bench_veto(n=8):
    x, key = b.make_veto_key(b.ctx(GID, RID, OPENED, 0, 0))
    Xs = []
    for i in range(n):
        xi, ki = b.make_veto_key(b.ctx(GID, RID, OPENED, i, 0))
        Xs.append([ki[0] if i else key[0]])
    Y = b.y_values(Xs, 0)[0]
    prove = lambda: b.make_veto(b.ctx(GID, RID, OPENED, 0, 0), x, Y, [b"topic"])
    e = prove()
    check = lambda: b.check_veto(b.ctx(GID, RID, OPENED, 0, 0), Y, e)
    record("4 veto", "one participant's entry", f"n={n}", prove, check, wire(e))


# ---------------------------------------------------------------- profile 3
def bench_deal(m, n=4):
    keys = [d.make_key(d.ctx(GID, RID, OPENED, i, 0, 0)) for i in range(n)]
    pk = d.msum(k[1][0] for k in keys)
    deck = [(b.ID, d.card(RC, k)) for k in range(m)]
    c_ = d.ctx(GID, RID, OPENED, 0, 1, 0)
    out, proof = d.shuffle(c_, RC, deck, pk)
    record("3 deal: shuffle", f"re-encryption shuffle proof, {m} cards", f"m={m}",
           lambda: d.shuffle(c_, RC, deck, pk),
           lambda: d.check_shuffle(c_, RC, deck, out, pk, proof),
           wire(proof) + wire(out))
    if m == 52:
        A = out[0][0]
        y, Y = keys[0][0], keys[0][1][0]
        cs_ = d.ctx(GID, RID, OPENED, 0, 2, 0)
        share = d.make_share(cs_, y, Y, A)
        record("3 deal: share", "one decryption share and its proof", "per card",
               lambda: d.make_share(cs_, y, Y, A),
               lambda: d.check_share(cs_, Y, A, share), wire(share))


# ---------------------------------------------------------------- profile 5
def bench_factions(m=5, n=5, elements=True):
    keys = [d.make_key(d.ctx(GID, RID, OPENED, i, 0, 0)) for i in range(n)]
    pk = d.msum(k[1][0] for k in keys)
    c_ = d.ctx(GID, RID, OPENED, 0, 1, 0)
    if elements:
        _, ct, pr = d.contribute_element(c_, pk)
        record("5 factions: element", "one secret element contribution", "per element",
               lambda: d.contribute_element(c_, pk),
               lambda: d.check_contribution(c_, pk, ct, pr), wire(ct) + wire(pr))
    deck = [[(b.ID, d.card(RC, 3 * k + j)) for j in range(3)] for k in range(m)]
    cw = d.ctx(GID, RID, OPENED, 0, 2, 0)
    out, proof = d.shuffle_w(cw, RC, deck, pk)
    record("5 factions: shuffle", f"width-3 shuffle proof, {m} cards", f"m={m}",
           lambda: d.shuffle_w(cw, RC, deck, pk),
           lambda: d.check_shuffle_w(cw, RC, deck, out, pk, proof),
           wire(proof) + wire(out))


# ------------------------------------------------------------- standing 0xF0B3
def bench_standing(a):
    H = st.gen_h(GID, b"points")
    C = st.add_public(st.start(), 2)
    allowed = list(range(a))
    c_ = st.val_ctx(GID, b"points", 0)
    rho = st.rand_scalar()
    Cp, proof = st.prove_secret(c_, C, allowed, 1, rho, H)
    record("standing: secret", f"set-membership proof, |allowed|={a}", f"a={a}",
           lambda: st.prove_secret(c_, C, allowed, 1, rho, H),
           lambda: st.check_secret(c_, C, Cp, allowed, proof, H), wire(proof) + 32)


def bench_card(m):
    n = 3
    keys = []
    for i in range(n):
        y, k = d.make_key(d.ctx(GID, RID, OPENED, i, 0, 0))
        keys.append((y, k[0]))
    pk = d.msum(Y for _, Y in keys)
    deck = [(b.ID, d.card(RC, k)) for k in range(m)]
    for i in range(n):
        ci = d.ctx(GID, RID, OPENED, i, 1, 0)
        deck, _ = d.shuffle(ci, RC, deck, pk)
    q = 1
    A, B = deck[0]
    published = d.msum(d.mul(y, A) for i, (y, _) in enumerate(keys) if i != q)
    X = b.sub(B, published)
    Mk = b.sub(X, d.mul(keys[q][0], A))
    k = next(j for j in range(m) if d.card(RC, j) == Mk)
    cards = [d.card(RC, j) for j in range(m)]
    values = [j % 2 for j in range(m)]
    H = st.gen_h(GID, b"points")
    cc = st.card_ctx(GID, b"points", q, RID, 7, 0)
    C = st.add_public(st.start(), 2)
    rho = st.rand_scalar()
    args = (cc, C, A, X, keys[q][1], cards, values, k, keys[q][0], rho, H)
    Cp, proof = st.prove_card_increment(*args)
    record("standing: card", f"increment bound to a dealt card, {m}-card deck", f"m={m}",
           lambda: st.prove_card_increment(*args),
           lambda: st.check_card_increment(cc, C, Cp, A, X, keys[q][1], cards, values, proof, H),
           wire(proof) + 32)


def fit(xs, ys):
    """Slope and intercept of an exactly linear series, or None if it is not.

    Every cost here is linear in its parameter by construction, so this is a
    check as much as a fit: a series that does not lie on a line means the
    structure is not what the draft says it is.
    """
    slope = (ys[-1] - ys[0]) / (xs[-1] - xs[0])
    if slope != int(slope):
        return None
    slope = int(slope)
    c = ys[0] - slope * xs[0]
    return (slope, c) if all(y == slope * x + c for x, y in zip(xs, ys)) else None


def laws():
    """State each cost as a formula in its parameter."""
    groups = {}
    for r in ROWS:
        if r["param"].count("=") != 1:
            continue
        name, val = r["param"].split("=")
        groups.setdefault((r["profile"], name), []).append((int(val), r))
    out = []
    for (profile, name), pts in groups.items():
        if len(pts) < 3:
            continue
        pts.sort()
        xs = [x for x, _ in pts]
        for field, unit in (("bytes", "octets"), ("check_sm", "scalar mults to verify")):
            f = fit(xs, [r[field] for _, r in pts])
            if f:
                a, c = f
                sign = "+" if c >= 0 else "-"
                out.append(f"  {profile:<20} {unit:<24} = {a}{name} {sign} {abs(c)}")
    return out


def scenarios():
    """What a whole operation costs a member, in the games that need it.

    Totals use the measured unit costs above, multiplied by the number of
    units the game actually needs. Verification is per member, because every
    member checks everything: that is what having no server means.
    """
    by = {}
    for r in ROWS:
        by[(r["profile"], r["param"])] = r
    sh = lambda m: by[("3 deal: shuffle", f"m={m}")]
    out = []

    # A 52-card deal to four players, five cards each: every participant
    # shuffles once, then each dealt card needs a share from everyone else.
    n, dealt = 4, 20
    s = sh(52)
    share = by[("3 deal: share", "per card")]
    out.append(("52-card deal, 4 players, 5 cards each",
                n * s["bytes"] + dealt * (n - 1) * share["bytes"],
                n * s["check_sm"] + dealt * (n - 1) * share["check_sm"],
                n * s["check_ms"] + dealt * (n - 1) * share["check_ms"]))

    # Catan: buying one development card and scoring it.
    c = by[("standing: card", "m=25")]
    out.append(("Catan: one development card scored in secret",
                c["bytes"], c["check_sm"], c["check_ms"]))

    # The Resistance: five players, four secret elements, a width-3 deck.
    el = by[("5 factions: element", "per element")]
    w = by[("5 factions: shuffle", "m=5")]
    n, nelem = 5, 4
    out.append(("The Resistance: 5 players, secret roles end to end",
                n * nelem * el["bytes"] + n * w["bytes"] + n * 5 * share["bytes"],
                n * nelem * el["check_sm"] + n * w["check_sm"] + n * 5 * share["check_sm"],
                n * nelem * el["check_ms"] + n * w["check_ms"] + n * 5 * share["check_ms"]))

    # A boardroom ballot: eight voters, five options, every ballot checked.
    bal = by[("2 ballot", "n=8 m=5")]
    out.append(("Boardroom ballot: 8 voters, 5 options",
                8 * bal["bytes"], 8 * bal["check_sm"], 8 * bal["check_ms"]))

    # Power Grid: a public payment, which is the cheapest thing here.
    out.append(("Power Grid: one public payment into a hidden balance", 32, 1, 0.0))
    return out


def main():
    bench_sum()
    bench_ballot()
    bench_veto()
    for m in (5, 13, 25, 52):
        bench_deal(m)
    bench_factions()
    for m in (13, 25):
        bench_factions(m=m, elements=False)
    for a in (2, 4, 8):
        bench_standing(a)
    for m in (5, 25, 52):
        bench_card(m)

    w = max(len(r["profile"]) for r in ROWS)
    u = max(len(r["unit"]) for r in ROWS)
    print(f"{'profile':<{w}}  {'unit':<{u}}  {'bytes':>7}  "
          f"{'prove':>14}  {'check':>14}  {'prove':>9}  {'check':>9}")
    print(f"{'':<{w}}  {'':<{u}}  {'':>7}  {'[sm/pa]':>14}  {'[sm/pa]':>14}"
          f"  {'[ms]':>9}  {'[ms]':>9}")
    print("-" * (w + u + 70))
    for r in ROWS:
        print(f"{r['profile']:<{w}}  {r['unit']:<{u}}  {r['bytes']:>7}  "
              f"{str(r['prove_sm']) + '/' + str(r['prove_pa']):>14}  "
              f"{str(r['check_sm']) + '/' + str(r['check_pa']):>14}  "
              f"{r['prove_ms']:>9.2f}  {r['check_ms']:>9.2f}")
    print("\nsm = scalar multiplications, pa = point additions: counts hold for any")
    print("implementation of these equations. ms = Python over libsodium: upper bound.")

    print("\nScaling, fitted and confirmed exactly linear:")
    for line in laws():
        print(line)

    print("\nWhole operations, as the games need them. Verification is per member,")
    print("because with no server every member checks everything.")
    sc = scenarios()
    sw = max(len(n) for n, _, _, _ in sc)
    print(f"\n  {'operation':<{sw}}  {'octets':>8}  {'verify sm':>9}  {'verify ms':>9}")
    print("  " + "-" * (sw + 32))
    for name, byts, sm, ms in sc:
        print(f"  {name:<{sw}}  {byts:>8}  {sm:>9}  {ms:>9.1f}")


if __name__ == "__main__":
    main()
