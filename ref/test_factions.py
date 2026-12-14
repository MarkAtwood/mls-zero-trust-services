"""Reference check of the hidden-audience construction (profile 5).

Five participants, two spies who must find each other, one Merlin who must
read the spies and be read by nobody, two resistance members who must learn
nothing at all. No new cryptography: a width-3 deck of (role, read, write),
secret elements no participant knows, the width-3 shuffle, the existing
private deal, and one AEAD under the key each card carries.

Run: python3 -I -m unittest discover -s ref
"""
import os
import random
import sys
import hashlib
import struct
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import commitreveal as cr
import deal as d  # noqa: E402
from ballot import ID, L, add, base, mul, sub  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

GID, RID = b"group", b"run-factions"
OPENED = 7   # the epoch the run opened in, as the vectors have it
RC = d.run_ctx(GID, RID, OPENED)

# Five cards, and which secret element each reads with and writes under.
# The spies share one element, so each opens the other's post. Merlin reads
# theirs and writes under an element of its own, so it reads them and they
# do not read it. Each resistance member has an element of its own, so no
# resistance member can read another: the game turns on them not knowing.
ROLES = ["spy", "spy", "merlin", "resistance", "resistance"]
READ = [0, 0, 0, 2, 3]
WRITE = [0, 0, 1, 2, 3]
NELEM = 4


def run(n=5, roles=None, read=None, write=None, nelem=NELEM):
    """One whole run. Returns the role each participant read and the slots
    whose post it can open."""
    roles = roles or ROLES
    read = read if read is not None else READ
    write = write if write is not None else WRITE

    keys = []
    for i in range(n):
        y, k = d.make_key(d.ctx(GID, RID, OPENED, i, 0, 0))
        assert d.check_key(d.ctx(GID, RID, OPENED, i, 0, 0), k)
        keys.append((y, k[0]))
    pk = d.msum(Y for _, Y in keys)

    elements = []
    for a in range(nelem):
        cts = []
        for i in range(n):
            c_ = d.ctx(GID, RID, OPENED, i, 1, a)
            _, ct, pr = d.contribute_element(c_, pk)
            assert d.check_contribution(c_, pk, ct, pr)
            cts.append(ct)
        elements.append(d.combine_contributions(cts))

    role_card = {name: d.card(RC, k) for k, name in enumerate(sorted(set(roles)))}
    deck = [
        [(ID, role_card[roles[k]]), elements[read[k]], elements[write[k]]]
        for k in range(n)
    ]
    for i in range(n):
        c_ = d.ctx(GID, RID, OPENED, i, 2, 0)
        new, proof = d.shuffle_w(c_, RC, deck, pk)
        assert d.check_shuffle_w(c_, RC, deck, new, pk, proof)
        deck = new

    hands = []
    for k in range(n):
        opened = []
        for comp in range(3):
            A, B = deck[k][comp]
            opened.append(d.sub(B, d.msum(d.mul(y, A) for y, _ in keys)))
        role = next(r for r, M in role_card.items() if M == opened[0])
        hands.append((role, opened[1], opened[2]))

    posts = []
    for k in range(n):
        key = d.faction_key(RC, hands[k][2])
        # The plaintext is empty: whether the post opens at all is the
        # whole of its content, and the slot it sits in names its author.
        posts.append(AESGCM(key).encrypt(d.post_nonce(RC, k, hands[k][2]), b"", RC + d.u32(k)))

    seen = {}
    for k in range(n):
        key = d.faction_key(RC, hands[k][1])
        found = []
        for j, post in enumerate(posts):
            try:
                AESGCM(key).decrypt(d.post_nonce(RC, j, hands[k][1]), post, RC + d.u32(j))
                found.append(j)
            except Exception:
                pass
        seen[k] = found
    return [h[0] for h in hands], seen, posts


class HiddenAudience(unittest.TestCase):
    def setUp(self):
        self.role_of, self.seen, self.posts = run()
        self.spies = [k for k, r in enumerate(self.role_of) if r == "spy"]
        self.merlin = next(k for k, r in enumerate(self.role_of) if r == "merlin")
        self.others = [k for k, r in enumerate(self.role_of) if r == "resistance"]

    def test_the_deck_deals_the_roles_it_carried(self):
        self.assertEqual(sorted(self.role_of), sorted(ROLES))

    def test_each_spy_finds_itself_and_every_other_spy(self):
        for k in self.spies:
            self.assertEqual(self.seen[k], sorted(self.spies))

    def test_the_spies_do_not_see_merlin(self):
        for k in self.spies:
            self.assertNotIn(self.merlin, self.seen[k])

    def test_merlin_reads_the_spies_and_not_itself(self):
        self.assertEqual(self.seen[self.merlin], sorted(self.spies))
        self.assertNotIn(self.merlin, self.seen[self.merlin])

    def test_a_resistance_member_learns_nothing(self):
        for k in self.others:
            self.assertEqual(self.seen[k], [k], "only its own post opens")

    def test_every_post_is_the_same_length(self):
        self.assertEqual(len({len(p) for p in self.posts}), 1)

    def test_a_lone_faction_still_learns_its_role(self):
        # One werewolf among four villagers. It opens only its own post, so
        # it looks from the outside exactly like a villager, and the role
        # component of its card is the only thing that tells it otherwise.
        # That is why the deck carries a role at all.
        roles = ["wolf", "villager", "villager", "villager", "villager"]
        role_of, seen, _ = run(roles=roles, read=[0, 1, 2, 3, 4],
                               write=[0, 1, 2, 3, 4], nelem=5)
        wolf = next(k for k, r in enumerate(role_of) if r == "wolf")
        self.assertEqual(seen[wolf], [wolf])
        for k in range(5):
            self.assertEqual(seen[k], [k])


class WidthShuffle(unittest.TestCase):
    """The deck is shuffled as tuples, so one permutation must move the
    role, the read element and the write element of a card together. A
    permutation commitment shared across the components is what binds them;
    these check that it does."""

    def deck(self, n=5, w=3):
        keys = [d.make_key(d.ctx(GID, RID, OPENED, i, 0, 0)) for i in range(3)]
        pk = d.msum(k[1][0] for k in keys)
        return pk, [[(ID, d.card(RC, i * w + c)) for c in range(w)] for i in range(n)]

    def test_an_honest_width_three_shuffle_verifies(self):
        pk, deck = self.deck()
        c_ = d.ctx(GID, RID, OPENED, 0, 2, 0)
        out, proof = d.shuffle_w(c_, RC, deck, pk)
        self.assertTrue(d.check_shuffle_w(c_, RC, deck, out, pk, proof))

    def test_swapping_one_component_between_two_cards_is_caught(self):
        pk, deck = self.deck()
        c_ = d.ctx(GID, RID, OPENED, 0, 2, 0)
        out, proof = d.shuffle_w(c_, RC, deck, pk)
        bad = [list(card) for card in out]
        bad[0][1], bad[2][1] = bad[2][1], bad[0][1]
        self.assertFalse(d.check_shuffle_w(c_, RC, deck, bad, pk, proof))

    def test_a_different_permutation_in_one_component_is_caught(self):
        """The attack the shared commitment exists to stop: a prover that
        commits to one permutation and applies another to a component, which
        would deal a player one card's role and another card's key."""
        pk, deck = self.deck()
        c_ = d.ctx(GID, RID, OPENED, 0, 2, 0)
        n = len(deck)
        rng = random.SystemRandom()
        committed = list(range(n))
        rng.shuffle(committed)
        other = list(range(n))
        while other == committed:
            rng.shuffle(other)
        for _ in range(4):
            out, proof = self.prove_with(c_, deck, pk, [committed, other, committed])
            self.assertFalse(d.check_shuffle_w(c_, RC, deck, out, pk, proof))

    def prove_with(self, c_, deck, pk, psis):
        """The honest prover's algorithm, committing to psis[0] while each
        component d is permuted by psis[d]."""
        n, w = len(deck), len(deck[0])
        psi = psis[0]
        s = [[d.rand_scalar() for _ in range(w)] for _ in range(n)]
        out = [
            [d.reenc(deck[psis[c][i]][c], s[i][c], pk) for c in range(w)]
            for i in range(n)
        ]
        H, Hs = d.gens(RC, n)
        r = [0] * n
        C = [None] * n
        for i in range(n):
            j = psi[i]
            r[j] = d.rand_scalar()
            C[j] = add(base(r[j]), Hs[i])
        base_u = c_ + d.ser_w(deck) + d.ser_w(out) + b"".join(C)
        u = [d.h2s(b"shuffle u", base_u + d.u32(j)) for j in range(n)]
        up = [u[psi[i]] for i in range(n)]
        rh = [d.rand_scalar() for _ in range(n)]
        Ch = [H]
        for i in range(n):
            Ch.append(add(base(rh[i]), mul(up[i], Ch[i])))
        w1, w2, w3 = (d.rand_scalar() for _ in range(3))
        w4 = [d.rand_scalar() for _ in range(w)]
        wh = [d.rand_scalar() for _ in range(n)]
        wp = [d.rand_scalar() for _ in range(n)]
        T1, T2 = base(w1), base(w2)
        T3 = add(base(w3), d.msum(mul(wp[i], Hs[i]) for i in range(n)))
        T4A = [sub(d.msum(mul(wp[i], out[i][c][0]) for i in range(n)), base(w4[c]))
               for c in range(w)]
        T4B = [sub(d.msum(mul(wp[i], out[i][c][1]) for i in range(n)), mul(w4[c], pk))
               for c in range(w)]
        Th = [add(base(wh[i]), mul(wp[i], Ch[i])) for i in range(n)]
        c = d.h2s(b"shuffle c", base_u + b"".join(Ch[1:]) + pk + T1 + T2 + T3
                  + b"".join(T4A) + b"".join(T4B) + b"".join(Th))
        rbar = sum(r) % L
        v = [0] * (n + 1)
        v[n] = 1
        for i in range(n, 0, -1):
            v[i - 1] = up[i - 1] * v[i] % L
        rhat = sum(rh[i] * v[i + 1] for i in range(n)) % L
        rr = sum(r[j] * u[j] for j in range(n)) % L
        return out, dict(
            C=C, Ch=Ch[1:], c=c,
            s1=(w1 + c * rbar) % L, s2=(w2 + c * rhat) % L, s3=(w3 + c * rr) % L,
            s4=[(w4[c] + c * sum(s[i][c] * up[i] for i in range(n))) % L
                for c in range(w)],
            sh=[(wh[i] + c * rh[i]) % L for i in range(n)],
            sp=[(wp[i] + c * up[i]) % L for i in range(n)],
        )


class SecretElements(unittest.TestCase):
    def test_a_contribution_proves_knowledge_of_what_it_encrypts(self):
        keys = [d.make_key(d.ctx(GID, RID, OPENED, i, 0, 0)) for i in range(3)]
        pk = d.msum(k[1][0] for k in keys)
        c_ = d.ctx(GID, RID, OPENED, 0, 1, 0)
        _, ct, pr = d.contribute_element(c_, pk)
        self.assertTrue(d.check_contribution(c_, pk, ct, pr))
        bad = (add(ct[0], base(1)), ct[1])
        self.assertFalse(d.check_contribution(c_, pk, bad, pr))

    def test_the_element_is_the_sum_of_the_contributions(self):
        keys = [d.make_key(d.ctx(GID, RID, OPENED, i, 0, 0)) for i in range(3)]
        pk = d.msum(k[1][0] for k in keys)
        parts = [d.contribute_element(d.ctx(GID, RID, OPENED, i, 1, 0), pk) for i in range(3)]
        ct = d.combine_contributions([ct for _, ct, _ in parts])
        M = sub(ct[1], d.msum(mul(y, ct[0]) for y, _ in [(k[0], k[1][0]) for k in keys]))
        self.assertEqual(M, d.msum(base(x) for x, _, _ in parts))

    def test_no_participant_knows_the_element_from_its_own_contribution(self):
        # Each participant knows its own term and nothing else, so the
        # element is not a value any single participant can compute. That
        # is the whole reason it can serve as a faction key when a public
        # card encoding cannot.
        keys = [d.make_key(d.ctx(GID, RID, OPENED, i, 0, 0)) for i in range(3)]
        pk = d.msum(k[1][0] for k in keys)
        parts = [d.contribute_element(d.ctx(GID, RID, OPENED, i, 1, 0), pk) for i in range(3)]
        ct = d.combine_contributions([ct for _, ct, _ in parts])
        M = sub(ct[1], d.msum(mul(y, ct[0]) for y, _ in [(k[0], k[1][0]) for k in keys]))
        for x, _, _ in parts:
            self.assertNotEqual(base(x), M)


class TestTheProofContextNamesTheRoundItIsIn(unittest.TestCase):
    """ctx is defined as naming the round a proof sits in, and this profile
    puts the shuffle in round 2 where the deal profile puts it in round 1.

    Every proof here verifies against whatever round number both sides agree
    on, so a wrong round passes every other test in this file. What it would
    break is the separation ctx exists to give: round 1 carries the element
    contributions at index a, so a shuffle labelled round 1 would share a
    context with the contribution at a = 0.
    """

    def test_the_shuffle_sits_in_round_two_and_the_elements_in_round_one(self):
        element_ctx = d.ctx(GID, RID, OPENED, 0, 1, 0)
        shuffle_ctx = d.ctx(GID, RID, OPENED, 0, 2, 0)
        self.assertNotEqual(element_ctx, shuffle_ctx)
        self.assertEqual(shuffle_ctx, d.run_ctx(GID, RID, OPENED) + struct.pack(">III", 0, 2, 0))

    def test_the_shuffle_context_matches_no_element_context(self):
        """What a wrong round number would cost: the round-1 contexts are
        taken, one per element, so a shuffle labelled round 1 collides with
        the contribution at index 0."""
        shuffle_ctx = d.ctx(GID, RID, OPENED, 0, 2, 0)
        for a in range(8):
            self.assertNotEqual(shuffle_ctx, d.ctx(GID, RID, OPENED, 0, 1, a))
        self.assertEqual(d.ctx(GID, RID, OPENED, 0, 1, 0), d.ctx(GID, RID, OPENED, 0, 1, 0))


class TestTheRoundFourLabels(unittest.TestCase):
    """The post key and nonce labels, against the draft's formula.

    Both sides of a post derive from the same two labels, so an
    implementation that picks different ones is self-consistent and passes
    every round trip in this file while being unable to talk to anyone. That
    is how these two drifted from the draft in the first place.
    """

    def test_the_key_label_is_the_drafts(self):
        element = d.card(RC, 0)
        self.assertEqual(
            d.faction_key(RC, element),
            cr.expand_with_label(element, b"zt faction key", RC, 16),
        )

    def test_the_nonce_label_is_the_drafts(self):
        element = d.card(RC, 0)
        self.assertEqual(
            d.post_nonce(RC, 3, element),
            cr.expand_with_label(element, b"zt faction nonce", RC + d.u32(3), 12),
        )

    def test_a_reader_and_a_writer_derive_one_key_from_one_element(self):
        """What the labels are for: B opens A's post exactly when B's read
        element is A's write element."""
        shared, other = d.card(RC, 1), d.card(RC, 2)
        self.assertEqual(d.faction_key(RC, shared), d.faction_key(RC, shared))
        self.assertNotEqual(d.faction_key(RC, shared), d.faction_key(RC, other))

    def test_each_slot_gets_its_own_nonce(self):
        shared = d.card(RC, 1)
        self.assertNotEqual(d.post_nonce(RC, 0, shared), d.post_nonce(RC, 1, shared))

    def test_two_elements_never_share_a_key_or_a_nonce(self):
        """The nonce is keyed by the element too, so one nonce per slot is
        enough: no two writers reuse a (key, nonce) pair."""
        a, z = d.card(RC, 1), d.card(RC, 2)
        self.assertNotEqual(d.faction_key(RC, a), d.faction_key(RC, z))
        self.assertNotEqual(d.post_nonce(RC, 0, a), d.post_nonce(RC, 0, z))
