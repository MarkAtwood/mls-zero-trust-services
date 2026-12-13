"""Reference check of the standing committed value component.

A value that outlives any one run: hidden victory points in Settlers of
Catan, destination tickets in Ticket to Ride, a stash in Mafia de Cuba.
What the component must prevent is a player raising its own hidden total
by an amount the rules do not allow, and it must do that without anyone
ever learning the total.

Run: python3 -I -m unittest discover -s ref
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import standing as st  # noqa: E402
from ballot import L, add, base, mul, sub  # noqa: E402

GID = b"group"


def setup(label=b"victory_points", leaf=3):
    return st.gen_h(GID, label), st.val_ctx(GID, label, leaf)


def cheat_with(c_, C, allowed, amount, rho, H):
    """A prover that raises the value by an amount outside the declared set,
    running the honest algorithm as though branch 0 were the true one."""
    n = len(allowed)
    D = add(mul(st.scalar_of(amount), base(1)), mul(st.scalar_of(rho), H))
    Cp = add(C, D)
    cs = [0] * n
    zs = [0] * n
    Ts = [None] * n
    w = st.rand_scalar()
    for k in range(n):
        if k == 0:
            Ts[k] = mul(w, H)
        else:
            cs[k] = st.rand_scalar()
            zs[k] = st.rand_scalar()
            Dk = sub(D, mul(st.scalar_of(allowed[k]), base(1)))
            Ts[k] = sub(mul(zs[k], H), mul(cs[k], Dk))
    c = st.h2s(b"increment", c_ + C + Cp + b"".join(Ts))
    cs[0] = (c - sum(cs[1:])) % L
    zs[0] = (w + cs[0] * st.scalar_of(rho)) % L
    return Cp, (cs, zs)


class TheCommitment(unittest.TestCase):
    def test_a_new_value_starts_at_zero_and_anyone_can_check_it(self):
        H, _ = setup()
        self.assertTrue(st.open_value(st.start(), 0, 0, H))

    def test_a_public_increment_needs_no_proof_and_no_owner(self):
        # Every member computes the same new commitment from the old one
        # and the public amount. Power Grid's money is this.
        H, _ = setup(b"money")
        C = st.add_public(st.add_public(st.start(), 10), -4)
        self.assertTrue(st.open_value(C, 6, 0, H))

    def test_an_opening_to_the_wrong_value_fails(self):
        H, c_ = setup()
        rho = st.rand_scalar()
        Cp, _ = st.prove_secret(c_, st.start(), [0, 1], 1, rho, H)
        self.assertTrue(st.open_value(Cp, 1, rho, H))
        self.assertFalse(st.open_value(Cp, 0, rho, H))
        self.assertFalse(st.open_value(Cp, 2, rho, H))

    def test_the_generator_is_hashed_so_no_member_can_open_two_ways(self):
        # A commitment binds only if nobody knows a relation between the two
        # generators. Both come from hashing, and a different label gives a
        # different generator, so values in one group do not transfer.
        self.assertNotEqual(st.gen_h(GID, b"money"), st.gen_h(GID, b"points"))
        self.assertNotEqual(st.gen_h(b"other", b"money"), st.gen_h(GID, b"money"))


class SecretIncrements(unittest.TestCase):
    """Settlers of Catan: buying a development card is public, and whether
    it was worth a victory point is not. The declared set is {0, 1}."""

    def test_an_allowed_increment_proves_itself(self):
        H, c_ = setup()
        for index in (0, 1):
            rho = st.rand_scalar()
            Cp, proof = st.prove_secret(c_, st.start(), [0, 1], index, rho, H)
            self.assertTrue(st.check_secret(c_, st.start(), Cp, [0, 1], proof, H))
            self.assertTrue(st.open_value(Cp, [0, 1][index], rho, H))

    def test_an_amount_outside_the_declared_set_cannot_be_proved(self):
        # The whole point of the component. A player that gives itself five
        # victory points instead of one has to forge every branch, and the
        # branch whose challenge it cannot choose needs the discrete
        # logarithm of G with respect to H.
        H, c_ = setup()
        C = st.start()
        for amount in (2, 5, 100, -1):
            rho = st.rand_scalar()
            Cp, proof = cheat_with(c_, C, [0, 1], amount, rho, H)
            self.assertFalse(
                st.check_secret(c_, C, Cp, [0, 1], proof, H),
                f"an increment of {amount} must not verify against {{0, 1}}",
            )

    def test_a_proof_does_not_move_to_another_prior_commitment(self):
        # Replay protection comes from the proof binding both commitments:
        # once an update is applied the prior one is gone, so the same
        # proposal cannot be applied twice.
        H, c_ = setup()
        C = st.start()
        rho = st.rand_scalar()
        Cp, proof = st.prove_secret(c_, C, [0, 1], 1, rho, H)
        self.assertTrue(st.check_secret(c_, C, Cp, [0, 1], proof, H))
        other = st.add_public(C, 7)
        self.assertFalse(st.check_secret(c_, other, Cp, [0, 1], proof, H))
        self.assertFalse(
            st.check_secret(c_, C, st.add_public(Cp, 1), [0, 1], proof, H)
        )

    def test_a_proof_does_not_move_to_another_owner(self):
        H, c_ = setup(leaf=3)
        _, other_ctx = setup(leaf=4)
        C = st.start()
        rho = st.rand_scalar()
        Cp, proof = st.prove_secret(c_, C, [0, 1], 1, rho, H)
        self.assertTrue(st.check_secret(c_, C, Cp, [0, 1], proof, H))
        self.assertFalse(st.check_secret(other_ctx, C, Cp, [0, 1], proof, H))

    def test_two_equal_increments_give_unequal_commitments(self):
        # Each update draws a fresh randomiser, so a member watching the
        # commitments cannot tell that two players gained the same amount,
        # or that one player gained the same amount twice.
        H, c_ = setup()
        C = st.start()
        first, _ = st.prove_secret(c_, C, [0, 1], 1, st.rand_scalar(), H)
        second, _ = st.prove_secret(c_, C, [0, 1], 1, st.rand_scalar(), H)
        self.assertNotEqual(first, second)


class TheBound(unittest.TestCase):
    """Why the component needs no range proof: the value starts at zero, the
    number of secret increments is public, and each is a member of a declared
    set, so the total is bounded by induction."""

    def test_a_run_of_increments_stays_inside_its_bound(self):
        H, c_ = setup()
        allowed = [0, 1]
        C, total, rand = st.start(), 0, 0
        for _ in range(6):
            rho = st.rand_scalar()
            prior = C
            C, proof = st.prove_secret(c_, prior, allowed, 1, rho, H)
            self.assertTrue(st.check_secret(c_, prior, C, allowed, proof, H))
            total += 1
            rand = (rand + rho) % L
        C = st.add_public(C, 3)
        total += 3
        lo, hi = st.bound(3, 6, allowed)
        self.assertTrue(lo <= total <= hi)
        self.assertEqual((lo, hi), (3, 9))
        self.assertTrue(st.open_value(C, total, rand, H))

    def test_the_bound_is_what_a_forfeit_pays(self):
        # A player that leaves without opening is settled at the bottom of
        # its bound, which is a number every member can compute.
        self.assertEqual(st.bound(0, 4, [0, 1])[0], 0)
        self.assertEqual(st.bound(5, 4, [0, 1])[0], 5)
        self.assertEqual(st.bound(0, 3, [-12, 12])[0], -36)


class TicketToRide(unittest.TestCase):
    """A destination ticket adds its value if the route was built and takes
    it away if it was not, and which happened is secret all game. The
    declared set is signed, which is why increments carry a sign."""

    def test_a_ticket_may_add_or_subtract_and_nothing_else(self):
        H, c_ = setup(b"tickets")
        allowed = [-12, -8, 8, 12]
        C = st.start()
        for index in range(len(allowed)):
            rho = st.rand_scalar()
            Cp, proof = st.prove_secret(c_, C, allowed, index, rho, H)
            self.assertTrue(st.check_secret(c_, C, Cp, allowed, proof, H))
            self.assertTrue(st.open_value(Cp, allowed[index], rho, H))
        for amount in (0, 10, -10, 24):
            rho = st.rand_scalar()
            Cp, proof = cheat_with(c_, C, allowed, amount, rho, H)
            self.assertFalse(st.check_secret(c_, C, Cp, allowed, proof, H))

    def test_the_update_count_hides_which_way_each_ticket_went(self):
        # One commitment with a signed set, rather than one for credits and
        # one for debits: the public count then says how many tickets a
        # player holds and not how many it failed.
        lo, hi = st.bound(0, 3, [-12, -8, 8, 12])
        self.assertEqual((lo, hi), (-36, 36))


class MafiaDeCuba(unittest.TestCase):
    """Each player takes some diamonds from the box and passes it on. Every
    take is secret, non-negative, and the takes must sum to a public total."""

    def test_takes_are_non_negative_and_sum_to_the_public_shortfall(self):
        H, c_ = setup(b"stash")
        allowed = [0, 1, 2, 3]
        taken = [2, 0, 3, 1]
        total = 0
        commitments = []
        rands = []
        for who, amount in enumerate(taken):
            _, who_ctx = setup(b"stash", leaf=who)
            rho = st.rand_scalar()
            Cp, proof = st.prove_secret(who_ctx, st.start(), allowed, allowed.index(amount), rho, H)
            self.assertTrue(st.check_secret(who_ctx, st.start(), Cp, allowed, proof, H))
            commitments.append(Cp)
            rands.append(rho)
            total += amount
        # The sum of the commitments opens to the public shortfall, which is
        # how the group checks the takes add up without learning any one.
        summed = commitments[0]
        for C in commitments[1:]:
            summed = add(summed, C)
        self.assertTrue(
            st.open_value(summed, total, sum(rands) % L, H),
            "the commitments add up to the public total",
        )
