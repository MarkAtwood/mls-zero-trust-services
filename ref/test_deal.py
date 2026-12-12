"""Tests for ref/deal.py: shuffle proofs and dealing work as the draft specifies.

Run: python3 -I -m unittest discover -s ref
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import deal as d  # noqa: E402
from ballot import ID, add, base  # noqa: E402

GID, RID = b"group", b"run-deal"
RC = d.run_ctx(GID, RID)
M = 8  # deck size


def setup(n):
    keys = []
    for i in range(n):
        y, key = d.make_key(d.ctx(GID, RID, i, 0, 0))
        assert d.check_key(d.ctx(GID, RID, i, 0, 0), key)
        keys.append((y, key[0]))
    pk = d.msum(Y for _, Y in keys)
    deck = [(ID, d.card(RC, k)) for k in range(M)]
    for i in range(n):
        c_ = d.ctx(GID, RID, i, 1, 0)
        new, proof = d.shuffle(c_, RC, deck, pk)
        assert d.check_shuffle(c_, RC, deck, new, pk, proof)
        deck = new
    return keys, pk, deck


class Deal(unittest.TestCase):
    def test_shuffled_deck_is_a_permutation(self):
        keys, _, deck = setup(3)
        cards = []
        for pos, (A, B) in enumerate(deck):
            Ds = [d.make_share(d.ctx(GID, RID, i, 2, pos), y, Y, A)[0] for i, (y, Y) in enumerate(keys)]
            cards.append(d.decrypt(B, Ds, RC, M))
        self.assertEqual(sorted(cards), list(range(M)))

    def test_private_deal(self):
        keys, _, deck = setup(3)
        A, B = deck[0]
        q = 1
        public = []
        for i, (y, Y) in enumerate(keys):
            if i == q:
                continue
            sh = d.make_share(d.ctx(GID, RID, i, 2, 0), y, Y, A)
            self.assertTrue(d.check_share(d.ctx(GID, RID, i, 2, 0), Y, A, sh))
            public.append(sh[0])
        # Without q's share the card does not decrypt; with it, it does.
        self.assertIsNone(d.decrypt(B, public, RC, M))
        own = d.make_share(d.ctx(GID, RID, q, 2, 0), keys[q][0], keys[q][1], A)[0]
        self.assertIsNotNone(d.decrypt(B, public + [own], RC, M))

    def test_shuffle_proof_rejects_replaced_card(self):
        keys, pk, deck = setup(2)
        c_ = d.ctx(GID, RID, 0, 1, 0)
        new, proof = d.shuffle(c_, RC, deck, pk)
        bad = list(new)
        bad[3] = (bad[3][0], add(bad[3][1], base(1)))  # change one plaintext
        self.assertFalse(d.check_shuffle(c_, RC, deck, bad, pk, proof))

    def test_shuffle_proof_rejects_duplicated_card(self):
        keys, pk, deck = setup(2)
        c_ = d.ctx(GID, RID, 0, 1, 0)
        new, proof = d.shuffle(c_, RC, deck, pk)
        bad = list(new)
        bad[1] = d.reenc(bad[0], 5, pk)  # card 0 twice, card 1 gone
        self.assertFalse(d.check_shuffle(c_, RC, deck, bad, pk, proof))

    def test_dishonest_prover_with_wrong_card_fails(self):
        # The prover itself swaps a plaintext before computing the proof, so the
        # hashes cover the bad deck: only the proof equations can catch it.
        keys, pk, deck = setup(2)
        c_ = d.ctx(GID, RID, 0, 1, 0)
        real = d.reenc
        calls = []

        def cheat(ct, s, pk_):
            A, B = real(ct, s, pk_)
            calls.append(1)
            return (A, add(B, base(1))) if len(calls) == 1 else (A, B)

        d.reenc = cheat
        try:
            new, proof = d.shuffle(c_, RC, deck, pk)
        finally:
            d.reenc = real
        self.assertFalse(d.check_shuffle(c_, RC, deck, new, pk, proof))

    def test_shuffle_proof_bound_to_shuffler(self):
        keys, pk, deck = setup(2)
        new, proof = d.shuffle(d.ctx(GID, RID, 0, 1, 0), RC, deck, pk)
        self.assertFalse(d.check_shuffle(d.ctx(GID, RID, 1, 1, 0), RC, deck, new, pk, proof))

    def test_share_proof_rejects_wrong_share(self):
        keys, _, deck = setup(2)
        A = deck[0][0]
        y, Y = keys[0]
        D, c, z = d.make_share(d.ctx(GID, RID, 0, 2, 0), y, Y, A)
        self.assertFalse(d.check_share(d.ctx(GID, RID, 0, 2, 0), Y, A, (add(D, base(1)), c, z)))


if __name__ == "__main__":
    unittest.main()
