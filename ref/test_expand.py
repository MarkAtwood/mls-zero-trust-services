"""expand_message_xmd against RFC 9380's own test vectors.

Everything the profiles hash goes through this function, and until these
vectors ran, nothing here had ever been checked against anything outside
this repository: the Python reference and the Rust implementation agreed
with each other, which is no evidence at all that either agrees with RFC
9380. These are Appendix K.3 verbatim.

They also cover the only case the protocol never reaches. HashToScalar
asks for 48 bytes and HashToElement for 64, both of which fit in one
SHA-512 block, so ell is always 1 and the loop never runs in anger. The
five 128-byte cases below are the only thing that drives it.
"""

import unittest

import ballot as b

# RFC 9380 Appendix K.3, expand_message_xmd(SHA-512).
DST = b"QUUX-V01-CS02-with-expander-SHA512-256"

VECTORS = [
    ("", 32,
     "6b9a7312411d92f921c6f68ca0b6380730a1a4d982c507211a90964c394179ba"),
    ("abc", 32,
     "0da749f12fbe5483eb066a5f595055679b976e93abe9be6f0f6318bce7aca8dc"),
    ("abcdef0123456789", 32,
     "087e45a86e2939ee8b91100af1583c4938e0f5fc6c9db4b107b83346bc967f58"),
    ("q128_" + "q" * 128, 32,
     "7336234ee9983902440f6bc35b348352013becd88938d2afec44311caf8356b3"),
    ("a512_" + "a" * 512, 32,
     "57b5f7e766d5be68a6bfe1768e3c2b7f1228b3e4b3134956dd73a59b954c66f4"),
    ("", 128,
     "41b037d1734a5f8df225dd8c7de38f851efdb45c372887be655212d07251b921"
     "b052b62eaed99b46f72f2ef4cc96bfaf254ebbbec091e1a3b9e4fb5e5b619d2e"
     "0c5414800a1d882b62bb5cd1778f098b8eb6cb399d5d9d18f5d5842cf5d13d7e"
     "b00a7cff859b605da678b318bd0e65ebff70bec88c753b159a805d2c89c55961"),
    ("abc", 128,
     "7f1dddd13c08b543f2e2037b14cefb255b44c83cc397c1786d975653e36a6b11"
     "bdd7732d8b38adb4a0edc26a0cef4bb45217135456e58fbca1703cd6032cb134"
     "7ee720b87972d63fbf232587043ed2901bce7f22610c0419751c065922b48843"
     "1851041310ad659e4b23520e1772ab29dcdeb2002222a363f0c2b1c972b3efe1"),
    ("abcdef0123456789", 128,
     "3f721f208e6199fe903545abc26c837ce59ac6fa45733f1baaf0222f8b7acb04"
     "24814fcb5eecf6c1d38f06e9d0a6ccfbf85ae612ab8735dfdf9ce84c372a77c8"
     "f9e1c1e952c3a61b7567dd0693016af51d2745822663d0c2367e3f4f0bed827f"
     "eecc2aaf98c949b5ed0d35c3f1023d64ad1407924288d366ea159f46287e61ac"),
    ("q128_" + "q" * 128, 128,
     "b799b045a58c8d2b4334cf54b78260b45eec544f9f2fb5bd12fb603eaee70db7"
     "317bf807c406e26373922b7b8920fa29142703dd52bdf280084fb7ef69da78af"
     "df80b3586395b433dc66cde048a258e476a561e9deba7060af40adf30c64249c"
     "a7ddea79806ee5beb9a1422949471d267b21bc88e688e4014087a0b592b695ed"),
    ("a512_" + "a" * 512, 128,
     "05b0bfef265dcee87654372777b7c44177e2ae4c13a27f103340d9cd11c86cb2"
     "426ffcad5bd964080c2aee97f03be1ca18e30a1f14e27bc11ebbd650f305269c"
     "c9fb1db08bf90bfc79b42a952b46daf810359e7bc36452684784a64952c343c5"
     "2e5124cd1f71d474d5197fefc571a92929c9084ffe1112cf5eea5192ebff330b"),
]


class TestExpandMessageXmd(unittest.TestCase):
    def test_every_rfc_9380_vector(self):
        for msg, length, want in VECTORS:
            with self.subTest(msg=msg[:12], length=length):
                got = b.expand_message_xmd(msg.encode(), DST, length)
                self.assertEqual(got.hex(), want)

    def test_the_multi_block_cases_really_are_multi_block(self):
        """Guards the guard: if these were all one block, the loop would
        still be untested and this file would still pass."""
        self.assertEqual([n for _, n, _ in VECTORS].count(128), 5)
        self.assertGreater(128 / 64, 1)

    def test_the_lengths_the_profiles_ask_for_are_one_block(self):
        """Why the loop needs vectors of its own: neither real caller
        reaches it."""
        for length in (48, 64):
            self.assertEqual(-(-length // 64), 1)


class TestWhatExpandMessageRefuses(unittest.TestCase):
    """RFC 9380 section 5.3.1 step 2 aborts on three conditions. None is
    reachable from this document, whose only lengths are 48 and 64 under a
    fixed tag, but the function is named for the RFC's and a later caller
    should not have to find that out."""

    def test_a_tag_over_255_bytes_is_refused(self):
        with self.assertRaises(AssertionError):
            b.expand_message_xmd(b"x", b"d" * 256, 32)

    def test_an_ell_over_255_is_refused(self):
        with self.assertRaises(AssertionError):
            b.expand_message_xmd(b"x", DST, 256 * 64)

    def test_a_length_over_65535_is_refused(self):
        with self.assertRaises(AssertionError):
            b.expand_message_xmd(b"x", DST, 65536)


if __name__ == "__main__":
    unittest.main()
