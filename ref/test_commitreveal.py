"""Tests for ref/commitreveal.py: the properties the draft claims, not just
agreement with the vectors.

Run: python3 -I -m unittest discover -s ref
"""
import collections
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import commitreveal as cr  # noqa: E402

GID, RID = b"group", b"run"


def seed(tag=b"\x01" * 32):
    return cr.run_seed(GID, RID, b"ctx", [(0, tag, b""), (1, b"\x02" * 32, b"")])


class TestCommitment(unittest.TestCase):
    def test_the_nonce_hides_a_low_entropy_value(self):
        """The reason a commitment is not just Hash(value): "rock" has three
        possible values and would fall to a dictionary of three."""
        a = cr.commitment(GID, RID, 7, 0, b"\x01" * 32, b"rock")
        b = cr.commitment(GID, RID, 7, 0, b"\x02" * 32, b"rock")
        self.assertNotEqual(a, b)

    def test_the_leaf_index_stops_a_copied_commitment(self):
        """A participant that copies another's commitment commits to a value
        it cannot open, because its own leaf index is inside the hash."""
        args = (GID, RID, 7, b"\x01" * 32, b"v")
        self.assertNotEqual(
            cr.commitment(GID, RID, 7, 0, b"\x01" * 32, b"v"),
            cr.commitment(GID, RID, 7, 1, b"\x01" * 32, b"v"),
        )

    def test_the_open_epoch_stops_a_replay_from_an_ended_run(self):
        """A run_id can be reused once its run ends; the epoch is what keeps
        the old commitment from verifying in the new run."""
        self.assertNotEqual(
            cr.commitment(GID, RID, 7, 0, b"\x01" * 32, b"v"),
            cr.commitment(GID, RID, 8, 0, b"\x01" * 32, b"v"),
        )

    def test_a_commitment_is_the_hash_length(self):
        self.assertEqual(len(cr.commitment(GID, RID, 7, 0, b"\x01" * 32, b"v")), cr.NH)


class TestRunOutput(unittest.TestCase):
    def test_one_label_per_purpose(self):
        s = seed()
        self.assertNotEqual(cr.run_output(s, b"a", b"", 32),
                            cr.run_output(s, b"b", b"", 32))

    def test_the_context_separates_too(self):
        s = seed()
        self.assertNotEqual(cr.run_output(s, b"a", b"x", 32),
                            cr.run_output(s, b"a", b"y", 32))

    def test_every_nonce_changes_the_output(self):
        """The output is unbiased if one participant is honest, which rests
        on it depending on every nonce."""
        self.assertNotEqual(seed(b"\x01" * 32), seed(b"\x03" * 32))

    def test_the_requested_length_is_bound_into_the_output(self):
        """ExpandWithLabel puts the length inside KDFLabel, so asking for 64
        bytes does not hand back the 32-byte value with more after it. An
        application that derives two values of different lengths under one
        label still gets unrelated values."""
        s = seed()
        self.assertNotEqual(cr.run_output(s, b"a", b"", 64)[:32],
                            cr.run_output(s, b"a", b"", 32))


class TestUniformIntegers(unittest.TestCase):
    def test_a_range_of_one_is_always_zero(self):
        self.assertEqual(cr.uniform(seed(), b"l", 1), 0)

    def test_results_stay_in_range(self):
        for n in (2, 3, 6, 52, 1000):
            self.assertIn(cr.uniform(seed(), b"l", n), range(n))

    def test_the_label_changes_the_draw(self):
        draws = {cr.uniform(seed(), bytes([i]), 1000) for i in range(16)}
        self.assertGreater(len(draws), 8, "16 labels should not collide this much")

    def test_the_draw_is_deterministic(self):
        self.assertEqual(cr.uniform(seed(), b"l", 52), cr.uniform(seed(), b"l", 52))

    def test_the_spread_is_not_obviously_skewed(self):
        """Not a statistical test: enough to catch a rejection bound that
        rejects everything or nothing."""
        counts = collections.Counter(
            cr.uniform(seed(), b"d" + bytes([i]), 6) for i in range(120)
        )
        self.assertEqual(set(counts) <= set(range(6)), True)
        self.assertGreaterEqual(len(counts), 4)


class TestShuffle(unittest.TestCase):
    def test_a_shuffle_is_a_permutation(self):
        for n in (2, 5, 52):
            self.assertEqual(sorted(cr.shuffle(seed(), b"l", n)), list(range(n)))

    def test_the_shuffle_is_deterministic(self):
        self.assertEqual(cr.shuffle(seed(), b"s", 52), cr.shuffle(seed(), b"s", 52))

    def test_a_different_label_gives_a_different_order(self):
        self.assertNotEqual(cr.shuffle(seed(), b"a", 52), cr.shuffle(seed(), b"b", 52))

    def test_one_item_cannot_move(self):
        self.assertEqual(cr.shuffle(seed(), b"l", 1), [0])


class TestEncoding(unittest.TestCase):
    def test_the_length_prefix_switches_form_at_64_bytes(self):
        self.assertEqual(cr.vec(b"x" * 63)[:1], bytes([63]))
        self.assertEqual(cr.vec(b"x" * 64)[:2], bytes([0x40, 64]))

    def test_the_prefix_makes_concatenation_unambiguous(self):
        """Why the transcript length-prefixes every field: without it, ("ab",
        "c") and ("a", "bc") would hash alike."""
        self.assertNotEqual(cr.vec(b"ab") + cr.vec(b"c"),
                            cr.vec(b"a") + cr.vec(b"bc"))
