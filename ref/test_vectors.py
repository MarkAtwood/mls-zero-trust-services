"""Replay vectors/ through the reference implementation.

These vectors came from emls-zero-trust, an implementation written against
the drafts rather than from this code. Replaying them is what checks that
the draft, this reference and that implementation agree; where they do
agree, that is the strongest evidence available here that the
specification says what it means.

Run: python3 -I -m unittest discover -s ref
"""
import json
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import commitreveal as cr  # noqa: E402
import deal as d  # noqa: E402
import ballot as b  # noqa: E402
import standing as st  # noqa: E402
from ballot import ID, add  # noqa: E402

VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, "vectors")


def load(name):
    with open(os.path.join(VECTORS, name)) as f:
        return json.load(f)


def varint(buf, i):
    """Read a TLS opaque<V> length prefix; returns (length, offset after it)."""
    prefix = buf[i] >> 6
    if prefix == 0:
        return buf[i] & 0x3F, i + 1
    if prefix == 1:
        return ((buf[i] & 0x3F) << 8) | buf[i + 1], i + 2
    raise ValueError("only the short forms appear in these vectors")


def sc(raw):
    """A ristretto255 Scalar is 32 little-endian bytes; this module uses ints."""
    return int.from_bytes(raw, "little")


class TestCommitRevealVectors(unittest.TestCase):
    """Commitments, the run seed, derived outputs, uniform integers and
    shuffles, for the component every other service is built on."""

    def setUp(self):
        self.cases = load("commit-reveal.json")

    def test_there_are_cases_to_check(self):
        self.assertGreaterEqual(len(self.cases), 3)

    def test_every_commitment_matches_its_nonce_and_value(self):
        seen = 0
        for case in self.cases:
            gid = bytes.fromhex(case["group_id"])
            rid = bytes.fromhex(case["run_id"])
            opened = case["opened"]
            for p in case["participants"]:
                got = cr.commitment(
                    gid, rid, opened, p["leaf_index"],
                    bytes.fromhex(p["nonce"]), bytes.fromhex(p.get("value", "")),
                )
                self.assertEqual(got.hex(), p["commitment"])
                seen += 1
        self.assertGreaterEqual(seen, 3)

    def test_every_run_seed_matches_its_transcript(self):
        for case in self.cases:
            self.assertEqual(self._seed(case).hex(), case["run_seed"])

    def test_every_derived_output_matches(self):
        seen = 0
        for case in self.cases:
            seed = self._seed(case)
            for o in case.get("outputs", []):
                got = cr.run_output(
                    seed, bytes.fromhex(o["label"]), bytes.fromhex(o["context"]),
                    o["length"],
                )
                self.assertEqual(got.hex(), o["output"])
                seen += 1
        self.assertGreater(seen, 0)

    def test_every_uniform_integer_matches(self):
        seen = 0
        for case in self.cases:
            seed = self._seed(case)
            for it in case.get("integers", []):
                self.assertEqual(
                    cr.uniform(seed, bytes.fromhex(it["label"]), it["n"]), it["value"]
                )
                seen += 1
        self.assertGreater(seen, 0)

    def test_every_shuffle_matches(self):
        seen = 0
        for case in self.cases:
            if "shuffle" not in case:
                continue
            s = case["shuffle"]
            got = cr.shuffle(self._seed(case), bytes.fromhex(s["label"]), s["n"])
            self.assertEqual(got, s["order"])
            seen += 1
        self.assertGreater(seen, 0)

    @staticmethod
    def _seed(case):
        ps = sorted(case["participants"], key=lambda p: p["leaf_index"])
        return cr.run_seed(
            bytes.fromhex(case["group_id"]), bytes.fromhex(case["run_id"]),
            bytes.fromhex(case["context"]),
            [(p["leaf_index"], bytes.fromhex(p["nonce"]),
              bytes.fromhex(p.get("value", ""))) for p in ps],
        )


class TestBallotAndVetoVectors(unittest.TestCase):
    """Every key proof, every bit and sum proof, and the tally each case
    claims."""

    def setUp(self):
        self.cases = load("ballot.json")

    def test_both_profiles_are_covered(self):
        self.assertEqual({c["profile"] for c in self.cases}, {2, 4})

    def test_every_ballot_verifies_and_tallies_as_claimed(self):
        checked = 0
        for case in self.cases:
            if case["profile"] != 2:
                continue
            gid = bytes.fromhex(case["group_id"])
            rid = bytes.fromhex(case["run_id"])
            opened = case["opened"]
            options = bytes.fromhex(case["parameters"])[0]
            slots = 1 if options == 1 else options
            keys, ballots = [], []
            for hx in case["keys"]:
                raw = bytes.fromhex(hx)
                ln, i = varint(raw, 0)
                self.assertEqual(ln, slots * 96)
                keys.append([raw[i + k * 96: i + k * 96 + 32] for k in range(slots)])
            for hx in case["ballots"]:
                raw = bytes.fromhex(hx)
                ln, i = varint(raw, 0)
                self.assertEqual(ln, slots * 160)
                ballots.append([
                    (raw[i + k * 160: i + k * 160 + 32],
                     sc(raw[i + k * 160 + 32: i + k * 160 + 64]),
                     sc(raw[i + k * 160 + 64: i + k * 160 + 96]),
                     sc(raw[i + k * 160 + 96: i + k * 160 + 128]),
                     sc(raw[i + k * 160 + 128: i + k * 160 + 160]))
                    for k in range(slots)
                ])
            for v, leaf in enumerate(case["leaves"]):
                raw = bytes.fromhex(case["keys"][v])
                _, i = varint(raw, 0)
                for k in range(slots):
                    key = raw[i + k * 96: i + (k + 1) * 96]
                    self.assertTrue(
                        b.check_key(b.ctx(gid, rid, opened, leaf, k),
                                    (key[0:32], sc(key[32:64]), sc(key[64:96]))),
                        f"key proof, voter {v} slot {k}")
            for k in range(slots):
                ys = b.y_values(keys, k)
                for v, leaf in enumerate(case["leaves"]):
                    self.assertTrue(
                        b.check_bit(b.ctx(gid, rid, opened, leaf, k), keys[v][k], ys[v],
                                    ballots[v][k]),
                        f"bit proof, voter {v} slot {k}")
                got = b.tally(
                    [[ballots[v][kk][0] for kk in range(slots)]
                     for v in range(len(case["leaves"]))], k)
                self.assertEqual(got, case["tally"][k])
                checked += 1
        self.assertGreater(checked, 0)

    def test_every_veto_verifies_and_gives_the_claimed_result(self):
        checked = 0
        for case in self.cases:
            if case["profile"] != 4:
                continue
            gid = bytes.fromhex(case["group_id"])
            rid = bytes.fromhex(case["run_id"])
            opened = case["opened"]
            xs, vs = [], []
            for v, hx in enumerate(case["keys"]):
                raw = bytes.fromhex(hx)
                # a bare BallotKey, not the BallotKeys vector the ballot uses
                self.assertEqual(len(raw), 96)
                xs.append(raw[0:32])
                self.assertTrue(
                    b.check_veto_key(b.ctx(gid, rid, opened, case["leaves"][v], 0),
                                     (raw[0:32], sc(raw[32:64]), sc(raw[64:96]))),
                    f"veto key proof, voter {v}")
            ys = b.y_values([[x] for x in xs], 0)
            for v, hx in enumerate(case["choices"]):
                raw = bytes.fromhex(hx)
                self.assertEqual(len(raw), 96)
                entry = (raw[0:32], sc(raw[32:64]), sc(raw[64:96]))
                vs.append(raw[0:32])
                self.assertTrue(
                    b.check_veto(b.ctx(gid, rid, opened, case["leaves"][v], 0), ys[v], entry),
                    f"veto proof, voter {v}")
            self.assertEqual(b.veto_result(vs), case["objected"])
            checked += 1
        self.assertGreater(checked, 0)


class TestSecureSumVectors(unittest.TestCase):
    """The published totals sum to the published result, and the declared
    inputs sum to the same thing."""

    def test_totals_and_inputs_agree_with_the_result(self):
        cases = load("secure-sum.json")
        self.assertGreater(len(cases), 0)
        for case in cases:
            length = struct.unpack(">H", bytes.fromhex(case["parameters"]))[0]
            total = [0] * length
            for hx in case["totals"]:
                raw = bytes.fromhex(hx)
                ln, i = varint(raw, 0)
                self.assertEqual(ln, 8 * length)
                for k in range(length):
                    total[k] = (total[k]
                                + int.from_bytes(raw[i + 8 * k: i + 8 * k + 8], "big")
                                ) % 2**64
            want = [x % 2**64 for x in case["result"]]
            self.assertEqual(total, want)
            declared = [0] * length
            for v in case["inputs"]:
                for k in range(length):
                    declared[k] = (declared[k] + v[k]) % 2**64
            self.assertEqual(declared, want)


class TestDealVectors(unittest.TestCase):
    """Round 0 keys and all three shuffle proofs.

    These shuffles are what holds ref/deal.py to indexing the challenges
    u_j from 1, as the draft's "every sum below runs over 1 to m"
    requires. A self-consistent round trip agrees with itself whether it
    indexes from 0 or from 1, so no test inside ref/ can tell the two
    apart; a replay against vectors generated elsewhere is the only
    witness there is.

    The deal encoded here carries no except-deal feature, which shows in
    its framing rather than its cryptography: DealParameters is two bytes
    where the draft's is three, and DealKey is 96 bytes where the draft's,
    with an empty exclusion-key vector, is 97. The shuffle proofs are
    unaffected.
    """

    def setUp(self):
        self.case = load("deal.json")[0]
        self.gid = bytes.fromhex(self.case["group_id"])
        self.rid = bytes.fromhex(self.case["run_id"])
        self.opened = self.case["opened"]
        self.rc = d.run_ctx(self.gid, self.rid, self.opened)
        self.m = struct.unpack(">H", bytes.fromhex(self.case["parameters"])[:2])[0]

    def test_the_framing_carries_no_except_deal(self):
        self.assertEqual(len(bytes.fromhex(self.case["parameters"])), 2,
                         "draft DealParameters is uint16 + uint8 = 3 bytes")
        for hx in self.case["keys"]:
            self.assertEqual(len(bytes.fromhex(hx)), 96,
                             "draft DealKey with an empty keys<V> is 97 bytes")

    def test_the_round_zero_key_proofs_still_verify(self):
        for v, hx in enumerate(self.case["keys"]):
            raw = bytes.fromhex(hx)
            self.assertTrue(
                d.check_key(d.ctx(self.gid, self.rid, self.opened, self.case["leaves"][v], 0, 0),
                            (raw[0:32], sc(raw[32:64]), sc(raw[64:96]))),
                f"deal key proof, participant {v}")

    def test_the_shuffle_proofs_verify(self):
        pk = ID
        for hx in self.case["keys"]:
            pk = add(pk, bytes.fromhex(hx)[0:32])
        deck = [(ID, d.card(self.rc, k)) for k in range(self.m)]
        for v, hx in enumerate(self.case["shuffles"]):
            raw = bytes.fromhex(hx)
            i = 0
            ln, i = varint(raw, i)
            out = [(raw[i + 64 * k: i + 64 * k + 32], raw[i + 64 * k + 32: i + 64 * k + 64])
                   for k in range(ln // 64)]
            i += ln
            ln, i = varint(raw, i)
            cs = [raw[i + 32 * k: i + 32 * k + 32] for k in range(ln // 32)]
            i += ln
            ln, i = varint(raw, i)
            ch = [raw[i + 32 * k: i + 32 * k + 32] for k in range(ln // 32)]
            i += ln
            c = sc(raw[i:i + 32])
            i += 32
            s1, s2, s3, s4 = (sc(raw[i + 32 * k: i + 32 * k + 32]) for k in range(4))
            i += 128
            ln, i = varint(raw, i)
            sh = [sc(raw[i + 32 * k: i + 32 * k + 32]) for k in range(ln // 32)]
            i += ln
            ln, i = varint(raw, i)
            sp = [sc(raw[i + 32 * k: i + 32 * k + 32]) for k in range(ln // 32)]
            i += ln
            self.assertEqual(i, len(raw), "the shuffle body parses exactly")
            proof = dict(C=cs, Ch=ch, c=c, s1=s1, s2=s2, s3=s3, s4=s4, sh=sh, sp=sp)
            self.assertTrue(
                d.check_shuffle(d.ctx(self.gid, self.rid, self.opened, self.case["leaves"][v], 1, 0),
                                self.rc, deck, out, pk, proof),
                f"shuffle proof, participant {v}")
            deck = out


def signed(component_id, label, tbs):
    """SafeSignWithLabel's signed content: the label, then what it covers.

    ComponentOperationLabel wraps the component's own label, so two
    components signing the same bytes never produce the same content.
    """
    operation = cr.vec(b"MLS Component") + struct.pack(">H", component_id) + cr.vec(label)
    return cr.vec(b"MLS 1.0 " + operation) + cr.vec(tbs)


class TestPkRunSigningVectors(unittest.TestCase):
    """Every signed content of the public key run, rebuilt field by field.

    Nothing else here checks a TLS encoding against another
    implementation's. A run's signatures are where that matters most: a
    field in the wrong place still signs and still verifies against
    itself, so only a second encoder can tell. Each operation is rebuilt
    from the case's own fields rather than from the bytes it is checked
    against.
    """

    PK = 0xF0B2

    def setUp(self):
        self.cases = load("pk-run.json")

    def sender_tbs(self, case, operation, data):
        """RunSenderTBS: the group, the run, the epoch sent in, the sender."""
        return (
            cr.vec(bytes.fromhex(case["group_id"]))
            + cr.vec(bytes.fromhex(case["run_id"]))
            + struct.pack(">Q", case["sent_in"])
            + struct.pack(">I", case["sender"])
            + bytes([operation])
            + cr.vec(data)
        )

    def signed_tbs(self, case, operation, data):
        """PkSignedTBS: the run's own epoch and round, and the participant."""
        return (
            cr.vec(bytes.fromhex(case["group_id"]))
            + cr.vec(bytes.fromhex(case["run_id"]))
            + struct.pack(">Q", case["opened"])
            + struct.pack(">I", case["round"])
            + struct.pack(">I", case["leaf_index"])
            + bytes([operation])
            + cr.vec(data)
        )

    def test_the_open_is_signed_over_its_own_fields(self):
        for case in self.cases:
            with self.subTest(suite=case["cipher_suite"]):
                participants = b"".join(
                    struct.pack(">I", p) for p in case["open_participants"]
                )
                data = (
                    struct.pack(">H", case["open_profile"])
                    + cr.vec(bytes.fromhex(case["open_context"]))
                    + cr.vec(participants)
                    + cr.vec(b"")  # parameters: the sum takes none
                    + struct.pack(">Q", case["open_deadline"])
                    + cr.vec(b"")  # extensions
                )
                want = signed(self.PK, b"run sender", self.sender_tbs(case, 1, data))
                self.assertEqual(case["open_signed_content"], want.hex())

    def test_the_abort_is_signed_over_its_time_proof(self):
        for case in self.cases:
            with self.subTest(suite=case["cipher_suite"]):
                tbs = self.sender_tbs(case, 6, b"")  # an empty time_proof
                want = signed(self.PK, b"run sender", tbs)
                self.assertEqual(case["abort_signed_content"], want.hex())

    def test_a_participant_signs_its_body_commitment_and_complaint(self):
        for case in self.cases:
            for field, operation, data in (
                ("contribute", 2, bytes.fromhex(case["body"])),
                ("commit", 3, bytes.fromhex(case["commitment"])),
                ("complain", 5, bytes.fromhex(case["complaint_data"])),
            ):
                with self.subTest(suite=case["cipher_suite"], operation=field):
                    tbs = self.signed_tbs(case, operation, data)
                    want = signed(self.PK, b"pk signed", tbs)
                    self.assertEqual(case[field + "_signed_content"], want.hex())

    def test_the_two_structures_do_not_collide(self):
        """An open and a contribution never sign the same bytes, even with
        matching fields: the label differs, so the content does."""
        for case in self.cases:
            with self.subTest(suite=case["cipher_suite"]):
                self.assertNotEqual(
                    case["open_signed_content"], case["contribute_signed_content"]
                )


class TestStandingVectors(unittest.TestCase):
    """The standing value component: a generator, a commitment, a public
    increment, a set-membership proof, the bound, and the content an
    update's sender signs.

    One case, because nothing here varies with the group's cipher suite:
    the derivations are ristretto255 and the signed content is an
    encoding. Only a signature over that content would vary, and what is
    recorded is the content.

    These are what caught ref/standing.py hashing a four-byte length
    prefix where the draft says opaque<V>. Both sides of a self-consistent
    round trip agree on either, so only a second implementation could say
    which the draft meant.
    """

    def setUp(self):
        self.case = load("standing.json")[0]
        self.gid = bytes.fromhex(self.case["group_id"])
        self.label = bytes.fromhex(self.case["label"])
        self.H = st.gen_h(self.gid, self.label)

    def test_a_new_value_starts_at_the_identity(self):
        self.assertEqual(st.start(), bytes.fromhex(self.case["start"]))

    def test_the_commitment_matches_its_value_and_randomiser(self):
        r = sc(bytes.fromhex(self.case["randomiser"]))
        want = bytes.fromhex(self.case["commitment"])
        self.assertEqual(st.commit(self.case["value"], r, self.H), want)
        self.assertTrue(st.open_value(want, self.case["value"], r, self.H))

    def test_a_public_increment_moves_the_commitment_by_the_amount(self):
        C = bytes.fromhex(self.case["commitment"])
        after = st.add_public(C, self.case["public_delta"])
        self.assertEqual(after, bytes.fromhex(self.case["after_public"]))
        # And the moved commitment opens to the moved value, which is why
        # a member that cannot read a value can still pay into it.
        r = sc(bytes.fromhex(self.case["randomiser"]))
        self.assertTrue(
            st.open_value(
                after, self.case["value"] + self.case["public_delta"], r, self.H
            )
        )

    def test_the_secret_increment_proof_verifies(self):
        C = bytes.fromhex(self.case["commitment"])
        Cp = bytes.fromhex(self.case["secret_commitment"])
        cs = [sc(bytes.fromhex(h)) for h in self.case["secret_c"]]
        zs = [sc(bytes.fromhex(h)) for h in self.case["secret_z"]]
        ctx = st.val_ctx(self.gid, self.label, self.case["owner"])
        self.assertTrue(
            st.check_secret(ctx, C, Cp, self.case["allowed"], (cs, zs), self.H)
        )
        # The increment it proves is the entry the case names, and the new
        # commitment opens to the value plus that entry.
        index = self.case["secret_index"]
        rho = sc(bytes.fromhex(self.case["secret_randomiser"]))
        total = self.case["value"] + self.case["allowed"][index]
        r = sc(bytes.fromhex(self.case["randomiser"])) + rho
        self.assertTrue(st.open_value(Cp, total, r, self.H))

    def test_the_proof_does_not_verify_for_another_value(self):
        C = bytes.fromhex(self.case["commitment"])
        Cp = bytes.fromhex(self.case["secret_commitment"])
        cs = [sc(bytes.fromhex(h)) for h in self.case["secret_c"]]
        zs = [sc(bytes.fromhex(h)) for h in self.case["secret_z"]]
        other = st.val_ctx(self.gid, b"money", self.case["owner"])
        self.assertFalse(
            st.check_secret(other, C, Cp, self.case["allowed"], (cs, zs), self.H)
        )

    def test_the_bound_takes_a_term_for_each_set(self):
        lo, hi = st.bound(
            self.case["bound_public_total"],
            self.case["bound_set_updates"],
            self.case["allowed"],
            card_updates=self.case["bound_card_updates"],
            card_values=self.case["bound_card_values"],
        )
        self.assertEqual((lo, hi), (self.case["bound_lo"], self.case["bound_hi"]))

    def tbs(self, operation, prior, nxt):
        """StandingTBS: the group, the epoch sent in, the signer, the value,
        and the commitments the update moves between."""
        return (
            cr.vec(self.gid)
            + struct.pack(">Q", self.case["epoch"])
            + struct.pack(">I", self.case["owner"])
            + struct.pack(">I", self.case["owner"])
            + cr.vec(self.label)
            + bytes([operation])
            + prior
            + nxt
        )

    def test_an_update_is_signed_over_the_commitments_it_moves_between(self):
        C = bytes.fromhex(self.case["commitment"])
        Cp = bytes.fromhex(self.case["secret_commitment"])
        for field, operation, prior, nxt in (
            ("secret", 3, C, Cp),
            ("reveal", 5, C, C),
        ):
            with self.subTest(operation=field):
                want = signed(0xF0B3, b"standing update", self.tbs(operation, prior, nxt))
                self.assertEqual(self.case[field + "_signed_content"], want.hex())
