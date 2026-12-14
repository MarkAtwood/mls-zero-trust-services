"""Tests for ref/deal.py: shuffle proofs and dealing work as the draft specifies.

Run: python3 -I -m unittest discover -s ref
"""
import hashlib
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import deal as d  # noqa: E402
from ballot import ID, add, base  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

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


class ExceptDeal(unittest.TestCase):
    """A card dealt to every participant but one.

    The excluded participant publishes its own share in the clear; every
    other participant seals its share under the excluded participant's
    exclusion key. The point of the tests is that this is the only
    arrangement that works: the excluded participant can always compute
    its own share, so a card it must not read requires a channel it
    cannot read.
    """

    def test_the_complement_reads_the_card(self):
        keys, _, deck = setup(3)
        A, B = deck[0]
        e = 1  # the participant that must not read it
        clear = d.make_share(d.ctx(GID, RID, e, 2, 0), keys[e][0], keys[e][1], A)
        sealed = [
            d.make_share(d.ctx(GID, RID, i, 2, 0), y, Y, A)
            for i, (y, Y) in enumerate(keys)
            if i != e
        ]
        for i, (_, Y) in enumerate(keys):
            c_ = d.ctx(GID, RID, i, 2, 0)
            sh = clear if i == e else sealed[0 if i < e else 1]
            self.assertTrue(d.check_share(c_, Y, A, sh))
        # Anyone holding the sealed shares and the clear one reads it.
        self.assertIsNotNone(
            d.decrypt(B, [clear[0]] + [s[0] for s in sealed], RC, M)
        )

    def test_the_excluded_participant_cannot(self):
        keys, _, deck = setup(3)
        A, B = deck[0]
        e = 1
        own = d.make_share(d.ctx(GID, RID, e, 2, 0), keys[e][0], keys[e][1], A)[0]
        # Its own share in the clear is all it has, and it decrypts nothing.
        self.assertIsNone(d.decrypt(B, [own], RC, M))

    def test_a_share_in_the_clear_from_anyone_else_would_leak_it(self):
        # Why every other share must be sealed: with two participants'
        # shares public, the third is the excluded one's own, and a
        # three-participant deal would be readable by everyone.
        keys, _, deck = setup(3)
        A, B = deck[0]
        e = 1
        shares = [
            d.make_share(d.ctx(GID, RID, i, 2, 0), y, Y, A)[0]
            for i, (y, Y) in enumerate(keys)
        ]
        self.assertIsNotNone(d.decrypt(B, shares, RC, M))

    def test_the_commitment_catches_a_substituted_key(self):
        K = bytes(range(32))
        other = bytes(range(1, 33))
        self.assertEqual(d.key_commit(RC, 1, K), d.key_commit(RC, 1, K))
        self.assertNotEqual(d.key_commit(RC, 1, K), d.key_commit(RC, 1, other))
        # The commitment is bound to the participant it excludes, so a key
        # generated for one cannot be passed off as the key for another.
        self.assertNotEqual(d.key_commit(RC, 1, K), d.key_commit(RC, 2, K))

    def test_a_sealed_share_round_trips_under_the_derived_key(self):
        keys, _, deck = setup(3)
        A, _ = deck[0]
        K = bytes(range(32))
        sh = d.make_share(d.ctx(GID, RID, 0, 2, 0), keys[0][0], keys[0][1], A)
        body = sh[0] + sh[1].to_bytes(32, "little") + sh[2].to_bytes(32, "little")
        key, nonce = d.seal_key_nonce(RC, 1, K, 0, 2, 0)
        aead = AESGCM(key)
        ct = aead.encrypt(nonce, body, d.ctx(GID, RID, 0, 2, 0))
        self.assertEqual(aead.decrypt(nonce, ct, d.ctx(GID, RID, 0, 2, 0)), body)
        # The proof context is the additional data, so a share resealed for
        # another item does not open.
        with self.assertRaises(Exception):
            aead.decrypt(nonce, ct, d.ctx(GID, RID, 0, 2, 1))

    def test_each_item_seals_under_a_fresh_nonce(self):
        K = bytes(range(32))
        seen = set()
        for leaf in range(3):
            for item in range(4):
                key, nonce = d.seal_key_nonce(RC, 1, K, leaf, 2, item)
                seen.add(nonce)
        self.assertEqual(len(seen), 12, "a nonce is used once per leaf and item")


class Pass(unittest.TestCase):
    """A card passed from the hand that holds it to another participant.

    The card is not dealt again: every share but the holder's is already
    public from the round that dealt it, so the holder sends the one share
    the new reader lacks, and sends it to that reader alone.
    """

    def deal_to(self, keys, A, q):
        """The shares published in the clear when position 0 goes to q."""
        return [
            d.make_share(d.ctx(GID, RID, i, 2, 0), y, Y, A)[0]
            for i, (y, Y) in enumerate(keys)
            if i != q
        ]

    def test_the_recipient_reads_the_card(self):
        keys, _, deck = setup(3)
        A, B = deck[0]
        q, r = 0, 2
        public = self.deal_to(keys, A, q)
        self.assertIsNone(d.decrypt(B, public, RC, M))
        passed = d.make_share(d.ctx(GID, RID, q, 3, 0), keys[q][0], keys[q][1], A)
        self.assertTrue(d.check_share(d.ctx(GID, RID, q, 3, 0), keys[q][1], A, passed))
        self.assertIsNotNone(d.decrypt(B, public + [passed[0]], RC, M))

    def test_a_third_participant_still_cannot(self):
        keys, _, deck = setup(4)
        A, B = deck[0]
        q = 0
        public = self.deal_to(keys, A, q)
        # Everything a participant other than q sees without the passed
        # share is the public set, which is one share short.
        self.assertIsNone(d.decrypt(B, public, RC, M))

    def test_the_passer_goes_on_reading_it(self):
        # A pass adds a reader. The passer computed a share and cannot be
        # made to forget it, which is what Hearts wants and what a game
        # needing the giver to forget cannot have.
        keys, _, deck = setup(3)
        A, B = deck[0]
        q = 0
        public = self.deal_to(keys, A, q)
        own = d.make_share(d.ctx(GID, RID, q, 2, 0), keys[q][0], keys[q][1], A)[0]
        self.assertIsNotNone(d.decrypt(B, public + [own], RC, M))

    def test_a_tampered_passed_share_fails_its_proof(self):
        # The ground for a bad_share complaint: the holder cannot pass a
        # share for a different card, because the share carries a proof
        # bound to this position's ciphertext.
        keys, _, deck = setup(3)
        A, _ = deck[0]
        q = 0
        c_ = d.ctx(GID, RID, q, 3, 0)
        D, c, z = d.make_share(c_, keys[q][0], keys[q][1], A)
        self.assertTrue(d.check_share(c_, keys[q][1], A, (D, c, z)))
        self.assertFalse(d.check_share(c_, keys[q][1], A, (add(D, base(1)), c, z)))

    def test_a_share_for_another_position_does_not_verify(self):
        keys, _, deck = setup(3)
        A0, _ = deck[0]
        A1, _ = deck[1]
        q = 0
        c_ = d.ctx(GID, RID, q, 3, 0)
        sh = d.make_share(c_, keys[q][0], keys[q][1], A0)
        self.assertFalse(d.check_share(c_, keys[q][1], A1, sh))


class TestWhichHashGoesWhere(unittest.TestCase):
    """Two hashes, and the draft says which belongs where.

    Hashing to the group follows RFC 9380, whose ristretto255 suite ID is
    XMD:SHA-512, and that is fixed with the curve. Everything else follows
    the MLS cipher suite, which for suites 1 and 3 is SHA-256. The two
    differ for exactly these suites, so a single hash used throughout would
    pass every round-trip test in this file while contradicting the draft.
    """

    def test_hashing_to_the_group_uses_the_rfc_9380_suite_hash(self):
        label, data = b"card", b"\x00\x01\x02"
        self.assertEqual(
            d.h2s(label, data),
            d.scalar_from_64(
                hashlib.sha512(b"MLS ZT deal " + label + data).digest()
            ),
        )

    def test_the_components_own_hash_follows_the_cipher_suite(self):
        K = bytes(range(32))
        self.assertEqual(
            d.key_commit(RC, 3, K),
            hashlib.sha256(b"MLS ZT deal exclusion" + RC + d.u32(3) + K).digest()[:32],
        )
        key, nonce = d.seal_key_nonce(RC, 3, K, 1, 2, 0)
        base_ = RC + d.u32(3) + K
        self.assertEqual(
            key, hashlib.sha256(b"MLS ZT deal seal key" + base_).digest()[:16]
        )
        self.assertEqual(
            nonce,
            hashlib.sha256(
                b"MLS ZT deal seal nonce" + base_ + d.u32(1) + d.u32(2) + d.u32(0)
            ).digest()[:12],
        )

    def test_the_two_hashes_are_not_the_same_hash(self):
        K = bytes(range(32))
        self.assertNotEqual(
            d.key_commit(RC, 3, K),
            hashlib.sha512(b"MLS ZT deal exclusion" + RC + d.u32(3) + K).digest()[:32],
        )

    def test_every_truncation_fits_the_shortest_cipher_suite_hash(self):
        """The draft claims the hash is at least 32 bytes in every suite, so
        that KeyCommit's 32 and the largest AEAD key both fit. SHA-256 is the
        shortest of them and is exactly 32."""
        self.assertEqual(hashlib.sha256().digest_size, 32)
        key, _ = d.seal_key_nonce(RC, 0, bytes(32), 0, 0, 0, nk=32)
        self.assertEqual(len(key), 32)
