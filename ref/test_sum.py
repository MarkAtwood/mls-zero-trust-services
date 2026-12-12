"""Tests for the secure sum profile arithmetic (draft section "Secure Sum Profile").

Checks that the shares and totals, as the draft defines them, sum to the
inputs modulo 2^64. Share encryption is plain HPKE and is not re-tested.
Run: python3 -I -m unittest discover -s ref
"""
import random
import unittest

M = 2**64


def shares_for(v, n, i, rng):
    """Participant i's shares of vector v for n participants: s[j] for every j."""
    s = [[rng.randrange(M) for _ in v] for _ in range(n)]
    s[i] = [(vk - sum(s[j][k] for j in range(n) if j != i)) % M for k, vk in enumerate(v)]
    return s


def run_sum(inputs, rng):
    n = len(inputs)
    s = [shares_for(v, n, i, rng) for i, v in enumerate(inputs)]  # s[i][j] = s_ij
    totals = [[sum(s[i][j][k] for i in range(n)) % M for k in range(len(inputs[0]))] for j in range(n)]
    return [sum(t[k] for t in totals) % M for k in range(len(inputs[0]))], s, totals


class SecureSum(unittest.TestCase):
    def test_sum_matches(self):
        rng = random.Random(1)
        inputs = [[rng.randrange(2**40) for _ in range(5)] for _ in range(7)]
        result, _, _ = run_sum(inputs, rng)
        self.assertEqual(result, [sum(col) % M for col in zip(*inputs)])

    def test_signed_twos_complement(self):
        rng = random.Random(2)
        result, _, _ = run_sum([[(-5) % M], [3], [(-1) % M]], rng)
        self.assertEqual(result, [(-3) % M])

    def test_one_total_reveals_nothing_alone(self):
        # A single published total is a sum including shares the observer never saw;
        # changing one participant's input leaves the other participants' sent shares unchanged.
        rng_a, rng_b = random.Random(3), random.Random(3)
        _, s_a, _ = run_sum([[10], [20], [30]], rng_a)
        _, s_b, _ = run_sum([[11], [20], [30]], rng_b)
        self.assertEqual(s_a[0][1], s_b[0][1])  # what participant 1 receives from 0 is identical
        self.assertNotEqual(s_a[0][0], s_b[0][0])  # only the kept share differs


if __name__ == "__main__":
    unittest.main()
