"""Tests for ref/ballot.py: the ballot profile equations are sound and complete.

Run: python3 -I -m unittest discover -s ref
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ballot as b  # noqa: E402

GID, RID = b"group", b"run-1"
OPENED = 7   # the epoch the run opened in, as the vectors have it


def run_vote(votes, m):
    """votes[i] is voter i's choice: a bit when m == 1, else an option index."""
    n, slots = len(votes), m
    xs, keys = [], []
    for i in range(n):
        row_x, row_k = [], []
        for k in range(slots):
            x, key = b.make_key(b.ctx(GID, RID, OPENED, i, k))
            assert b.check_key(b.ctx(GID, RID, OPENED, i, k), key)
            row_x.append(x)
            row_k.append(key[0])
        xs.append(row_x)
        keys.append(row_k)
    Ys = [b.y_values(keys, k) for k in range(slots)]
    ballots = []
    for i, choice in enumerate(votes):
        v = [choice] if m == 1 else [int(k == choice) for k in range(m)]
        entries = [b.make_bit(b.ctx(GID, RID, OPENED, i, k), xs[i][k], keys[i][k], Ys[k][i], v[k])
                   for k in range(slots)]
        for k, e in enumerate(entries):
            assert b.check_bit(b.ctx(GID, RID, OPENED, i, k), keys[i][k], Ys[k][i], e)
        Bs = [e[0] for e in entries]
        if m > 1:
            proof = b.make_sum(b.ctx(GID, RID, OPENED, i, 255), xs[i], keys[i], [Ys[k][i] for k in range(m)], Bs)
            assert b.check_sum(b.ctx(GID, RID, OPENED, i, 255), keys[i], [Ys[k][i] for k in range(m)], Bs, proof)
        ballots.append(Bs)
    return xs, keys, Ys, ballots


class Ballot(unittest.TestCase):
    def test_masks_cancel(self):
        xs, keys, Ys, _ = run_vote([0, 1, 1, 0, 1], 1)
        acc = b.ID
        for i in range(5):
            acc = b.add(acc, b.mul(xs[i][0], Ys[0][i]))
        self.assertEqual(acc, b.ID)

    def test_yes_no_tally(self):
        _, _, _, ballots = run_vote([1, 0, 1, 1], 1)
        self.assertEqual(b.tally(ballots, 0), 3)

    def test_unanimous_no(self):
        _, _, _, ballots = run_vote([0, 0, 0], 1)
        self.assertEqual(b.tally(ballots, 0), 0)

    def test_multi_option_tally(self):
        _, _, _, ballots = run_vote([2, 0, 2, 1, 2], 3)
        self.assertEqual([b.tally(ballots, k) for k in range(3)], [1, 1, 3])

    def test_bit_proof_rejects_two(self):
        xs, keys, Ys, _ = run_vote([0, 0, 0], 1)
        c = b.ctx(GID, RID, OPENED, 0, 0)
        e = b.make_bit(c, xs[0][0], keys[0][0], Ys[0][0], 1)
        forged = (b.add(e[0], b.G),) + e[1:]  # B for v = 2 with the v = 1 proof
        self.assertFalse(b.check_bit(c, keys[0][0], Ys[0][0], forged))

    def test_bit_proof_bound_to_leaf(self):
        xs, keys, Ys, _ = run_vote([0, 0], 1)
        e = b.make_bit(b.ctx(GID, RID, OPENED, 0, 0), xs[0][0], keys[0][0], Ys[0][0], 1)
        self.assertFalse(b.check_bit(b.ctx(GID, RID, OPENED, 1, 0), keys[0][0], Ys[0][0], e))

    def test_sum_proof_rejects_two_ones(self):
        xs, keys, Ys, _ = run_vote([0, 1, 2], 3)
        i, v = 0, [1, 1, 0]
        Yi = [Ys[k][i] for k in range(3)]
        Bs = [b.make_bit(b.ctx(GID, RID, OPENED, i, k), xs[i][k], keys[i][k], Yi[k], v[k])[0] for k in range(3)]
        proof = b.make_sum(b.ctx(GID, RID, OPENED, i, 255), xs[i], keys[i], Yi, Bs)
        self.assertFalse(b.check_sum(b.ctx(GID, RID, OPENED, i, 255), keys[i], Yi, Bs, proof))

    def test_key_proof_rejects_copy(self):
        x, key = b.make_key(b.ctx(GID, RID, OPENED, 0, 0))
        self.assertFalse(b.check_key(b.ctx(GID, RID, OPENED, 1, 0), key))


if __name__ == "__main__":
    unittest.main()
