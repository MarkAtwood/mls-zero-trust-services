"""Tests for the anonymous veto profile math (ballot draft, "Anonymous Veto Profile").

Run: python3 -I -m unittest discover -s ref
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ballot as b  # noqa: E402

GID, RID = b"group", b"run-veto"
OPENED = 7   # the epoch the run opened in, as the vectors have it


def run(objections):
    n = len(objections)
    xs, Xs = [], []
    for i in range(n):
        x, key = b.make_veto_key(b.ctx(GID, RID, OPENED, i, 0))
        assert b.check_veto_key(b.ctx(GID, RID, OPENED, i, 0), key)
        xs.append(x)
        Xs.append([key[0]])
    Ys = b.y_values(Xs, 0)
    Vs = []
    for i, obj in enumerate(objections):
        e = b.make_veto(b.ctx(GID, RID, OPENED, i, 0), xs[i], Ys[i], obj)
        assert b.check_veto(b.ctx(GID, RID, OPENED, i, 0), Ys[i], e)
        Vs.append(e[0])
    return xs, Ys, Vs


class Veto(unittest.TestCase):
    def test_no_objection(self):
        self.assertFalse(b.veto_result(run([False] * 5)[2]))

    def test_one_objection(self):
        self.assertTrue(b.veto_result(run([False, False, True, False])[2]))

    def test_two_objections(self):
        self.assertTrue(b.veto_result(run([True, False, True])[2]))

    def test_proof_bound_to_voter(self):
        xs, Ys, _ = run([False, False, False])
        e = b.make_veto(b.ctx(GID, RID, OPENED, 0, 0), xs[0], Ys[0], False)
        self.assertFalse(b.check_veto(b.ctx(GID, RID, OPENED, 1, 0), Ys[0], e))

    def test_proof_rejects_unknown_exponent(self):
        # A value the voter cannot open, such as the negation of the others' sum, fails.
        xs, Ys, Vs = run([True, False, False])
        cancel = b.neg(b._sum(Vs[:2]))
        e = b.make_veto(b.ctx(GID, RID, OPENED, 2, 0), xs[2], Ys[2], False)
        self.assertFalse(b.check_veto(b.ctx(GID, RID, OPENED, 2, 0), Ys[2], (cancel,) + e[1:]))


if __name__ == "__main__":
    unittest.main()
