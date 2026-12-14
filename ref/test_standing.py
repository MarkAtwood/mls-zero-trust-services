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
from ballot import ID, L, add, base, mul, sub  # noqa: E402

GID = b"group"
OPENED = 7   # the epoch the run opened in, as the vectors have it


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

    def test_a_value_raised_both_ways_is_bounded_by_both_sets(self):
        # Settlers of Catan: a set of {0, 1} for what a player awards itself
        # and a deck worth up to 2 for what it drew. One term over one set
        # is unsound, not merely loose. Three set increments and two card
        # increments reach 3 * 1 + 2 * 2 = 7, which a single term over
        # allowed caps at 5, so an honest reveal of 7 would be rejected.
        allowed = [0, 1]
        cards = [0, 0, 0, 1, 2]
        lo, hi = st.bound(0, 3, allowed, card_updates=2, card_values=cards)
        self.assertEqual((lo, hi), (0, 7))
        self.assertLess(st.bound(0, 5, allowed)[1], 7)
        # And too loose the other way, had the single term been the deck's:
        self.assertGreater(st.bound(0, 5, cards)[1], 7)

    def test_the_two_counts_partition_the_secret_increments(self):
        # card_updates is the length of used and set_updates is what is left
        # of secret_updates, so every secret increment is counted once.
        secret_updates, used = 5, 2
        lo, hi = st.bound(
            4, secret_updates - used, [0, 1],
            card_updates=used, card_values=[0, 1, 2],
        )
        self.assertEqual((lo, hi), (4, 4 + 3 * 1 + 2 * 2))

    def test_a_value_that_takes_no_cards_needs_no_card_values(self):
        # The card term drops out at a count of zero, so min and max are
        # never taken over the empty set a cardless value declares.
        self.assertEqual(st.bound(2, 3, [0, 1]), (2, 5))
        self.assertEqual(
            st.bound(2, 3, [0, 1], card_updates=0, card_values=[]), (2, 5)
        )

    def test_the_bound_is_computed_in_wide_arithmetic(self):
        # An Amount holds a magnitude below 2**63, but the terms are not so
        # limited. The comparison is between integers: two increments at the
        # top of that range pass what a signed 64-bit integer holds, three
        # pass an unsigned one, and a uint32 of them reaches 2**95.
        big = 2**63 - 1
        self.assertGreater(st.bound(0, 2, [0, big])[1], 2**63 - 1)
        self.assertGreater(st.bound(0, 3, [0, big])[1], 2**64 - 1)
        self.assertGreater(st.bound(0, 2**32 - 1, [0, big])[1], 2**94)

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


import deal as d  # noqa: E402


class IncrementBoundToTheCard(unittest.TestCase):
    """Settlers of Catan's remaining hole, closed.

    A set-membership proof says the increment was legal; it does not say it
    was the increment the dealt card is worth, so a player who drew a knight
    could still claim the victory point. This binds the two: each branch
    proves both that the dealt position holds a given card and that the
    increment is what that card is worth, and the prover can only complete
    the branch for the card it holds.
    """

    DECK = 6
    VALUES = [0, 1, 0, 0, 1, 0]
    RID = b"run-deal"
    OPENED = 7  # the epoch the deal run opened in

    def setUp(self):
        rc = d.run_ctx(GID, self.RID, OPENED)
        self.rc = rc
        keys = []
        for i in range(3):
            y, k = d.make_key(d.ctx(GID, self.RID, OPENED, i, 0, 0))
            keys.append((y, k[0]))
        pk = d.msum(Y for _, Y in keys)
        deck = [(ID, d.card(rc, k)) for k in range(self.DECK)]
        for i in range(3):
            c_ = d.ctx(GID, self.RID, OPENED, i, 1, 0)
            new, proof = d.shuffle(c_, rc, deck, pk)
            assert d.check_shuffle(c_, rc, deck, new, pk, proof)
            deck = new
        self.keys = keys
        self.deck = deck
        self.q = 1
        self.A, B = deck[0]
        # Every share but q's is published in the clear by the deal round.
        published = d.msum(
            d.mul(y, self.A) for i, (y, _) in enumerate(keys) if i != self.q
        )
        self.X = sub(B, published)
        own = d.mul(keys[self.q][0], self.A)
        card = sub(self.X, own)
        self.k = next(j for j in range(self.DECK) if d.card(rc, j) == card)
        self.cards = [d.card(rc, j) for j in range(self.DECK)]
        self.Yq = keys[self.q][1]
        self.yq = keys[self.q][0]
        self.H = st.gen_h(GID, b"victory_points")
        self.ctx = st.card_ctx(
            GID, b"victory_points", self.q, self.RID, self.OPENED, 0
        )
        self.C = st.add_public(st.start(), 2)

    def prove(self, claim, values=None, rho=None):
        return st.prove_card_increment(
            self.ctx, self.C, self.A, self.X, self.Yq, self.cards,
            values or self.VALUES, claim, self.yq,
            rho if rho is not None else st.rand_scalar(), self.H,
        )

    def check(self, Cp, proof, ctx=None, Yq=None, A=None, X=None):
        return st.check_card_increment(
            ctx or self.ctx, self.C, Cp, A or self.A, X or self.X,
            Yq or self.Yq, self.cards, self.VALUES, proof, self.H,
        )

    def test_the_card_the_prover_holds_proves_itself(self):
        rho = st.rand_scalar()
        Cp, proof = self.prove(self.k, rho=rho)
        self.assertTrue(self.check(Cp, proof))
        self.assertTrue(st.open_value(Cp, 2 + self.VALUES[self.k], rho, self.H))

    def test_claiming_another_card_fails(self):
        # The prover follows the algorithm exactly, and claims a card it does
        # not hold. The branch it treats as true needs its run key to open
        # the position to that card, which it does not.
        for j in range(self.DECK):
            if j == self.k:
                continue
            Cp, proof = self.prove(j)
            self.assertFalse(
                self.check(Cp, proof), f"claiming card {j} must not verify"
            )

    def test_claiming_a_higher_value_for_the_card_held_fails(self):
        # The case the component could not catch before: a knight claimed as
        # a victory point. It is the previous test seen from the other side,
        # and it is the reason this proof exists.
        wrong = [1] * self.DECK          # every card claimed to be worth one
        Cp, proof = st.prove_card_increment(
            self.ctx, self.C, self.A, self.X, self.Yq, self.cards, wrong,
            self.k, self.yq, st.rand_scalar(), self.H,
        )
        self.assertFalse(
            st.check_card_increment(
                self.ctx, self.C, Cp, self.A, self.X, self.Yq, self.cards,
                self.VALUES, proof, self.H,
            ),
            "an increment must match the value table the group declared",
        )

    def test_an_amount_in_no_table_entry_fails(self):
        H, A, X, Yq = self.H, self.A, self.X, self.Yq
        for amount in (2, 7, -1):
            rho = st.rand_scalar()
            D = add(mul(st.scalar_of(amount), base(1)), mul(rho, H))
            Cp = add(self.C, D)
            # Reuse an honest proof for the true card; the commitment no
            # longer matches what that proof was made about.
            _, proof = self.prove(self.k)
            self.assertFalse(self.check(Cp, proof))

    def test_another_members_run_key_does_not_work(self):
        other = self.keys[2][1]
        Cp, proof = self.prove(self.k)
        self.assertTrue(self.check(Cp, proof))
        self.assertFalse(self.check(Cp, proof, Yq=other))

    def test_the_proof_does_not_move_to_another_position(self):
        Cp, proof = self.prove(self.k)
        other_A, other_B = self.deck[1]
        published = d.msum(
            d.mul(y, other_A) for i, (y, _) in enumerate(self.keys) if i != self.q
        )
        self.assertFalse(
            self.check(Cp, proof, A=other_A, X=sub(other_B, published))
        )

    def test_the_proof_does_not_move_to_another_value(self):
        Cp, proof = self.prove(self.k)
        other_ctx = st.card_ctx(
            GID, b"money", self.q, self.RID, self.OPENED, 0
        )
        self.assertFalse(self.check(Cp, proof, ctx=other_ctx))

    def test_the_proof_does_not_move_to_another_dealt_position_index(self):
        Cp, proof = self.prove(self.k)
        other_ctx = st.card_ctx(
            GID, b"victory_points", self.q, self.RID, self.OPENED, 1
        )
        self.assertFalse(self.check(Cp, proof, ctx=other_ctx))

    def test_the_proof_does_not_move_to_a_run_that_reused_the_id(self):
        # A run_id is free again once its run ends, so the id alone names a
        # position in every run that ever bore it. The open epoch is what
        # separates them, here and in the deal the card came from.
        Cp, proof = self.prove(self.k)
        other_ctx = st.card_ctx(
            GID, b"victory_points", self.q, self.RID, self.OPENED + 1, 0
        )
        self.assertFalse(self.check(Cp, proof, ctx=other_ctx))

    def test_the_proof_says_nothing_about_which_card_it_was(self):
        # Every branch carries a challenge and two responses whatever the
        # truth, and the true branch's challenge is the one the prover could
        # not choose. A verifier sees one uniform triple per card.
        Cp, proof = self.prove(self.k)
        cs, z1, z2 = proof
        self.assertEqual(len(cs), self.DECK)
        self.assertEqual(len(z1), self.DECK)
        self.assertEqual(len(z2), self.DECK)
        self.assertTrue(all(x != 0 for x in cs), "no branch is distinguished")

    def test_the_increment_still_hides_its_amount(self):
        first, _ = self.prove(self.k)
        second, _ = self.prove(self.k)
        self.assertNotEqual(first, second, "a fresh randomiser each time")
