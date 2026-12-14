"""Reference check of the commit-reveal component (draft section "The
Commit-Reveal Service") and the randomness services derived from it.

Everything here is the draft's own formulas for MLS cipher suite 1, whose
Hash is SHA-256 and whose KDF is HKDF-SHA256. No group operations: this
component commits with a hash and derives with a KDF, which is the whole
reason it is specified separately from the public key run component.

Run: python3 -I -m unittest discover -s ref
"""
import hashlib
import hmac
import struct

HASH = hashlib.sha256
NH = 32  # KDF.Nh, and the Hash output length; equal in every MLS suite


def vec(b):
    """TLS opaque<V> with the MLS variable-length integer prefix."""
    n = len(b)
    if n < 64:
        return bytes([n]) + b
    assert n < 16384, "only the short forms are needed here"
    return struct.pack(">H", 0x4000 | n) + b


def extract(salt, ikm):
    """KDF.Extract, which for HKDF is HMAC with the salt as the key."""
    return hmac.new(salt, ikm, HASH).digest()


def expand(prk, info, length):
    """KDF.Expand (HKDF-Expand)."""
    out, block, i = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([i]), HASH).digest()
        out += block
        i += 1
    return out[:length]


def expand_with_label(secret, label, context, length):
    """ExpandWithLabel of RFC 9420 section 8."""
    kdf_label = struct.pack(">H", length) + vec(b"MLS 1.0 " + label) + vec(context)
    return expand(secret, kdf_label, length)


def commitment(group_id, run_id, opened, leaf, nonce, value):
    """Hash(RunCommitmentInput): what a participant publishes in the commit
    phase. The nonce keeps it hiding when the value has low entropy, and the
    leaf index stops another participant from copying it."""
    return HASH(
        vec(group_id) + vec(run_id) + struct.pack(">QI", opened, leaf)
        + vec(nonce) + vec(value)
    ).digest()


def run_seed(group_id, run_id, context, inputs):
    """KDF.Extract("", RunTranscript). inputs is (leaf, nonce, value) sorted
    by leaf index, as the RunTranscript requires."""
    body = b"".join(
        struct.pack(">I", leaf) + vec(nonce) + vec(value)
        for leaf, nonce, value in inputs
    )
    return extract(b"", vec(group_id) + vec(run_id) + vec(context) + vec(body))


def run_output(seed, label, context, length):
    """RunOutput(Label, Context, Length). Every value an application derives
    takes its own label; two purposes under one label would correlate."""
    return expand_with_label(seed, b"run " + label, context, length)


def uniform(seed, label, n):
    """A uniform integer in 0..n-1, by rejection sampling. Taking the output
    modulo n without the rejection would favour small results."""
    assert 1 <= n <= 2**32
    limit = 2**64 - (2**64 % n)
    for counter in range(10000):
        v = int.from_bytes(
            run_output(seed, b"integer", vec(label) + struct.pack(">I", counter), 8),
            "big",
        )
        if v < limit:
            return v % n
    raise AssertionError("rejection sampling did not terminate")


def shuffle(seed, label, n):
    """Fisher-Yates over uniform integers, which gives a uniform shuffle."""
    items = list(range(n))
    for i in range(n - 1, 0, -1):
        j = uniform(seed, label + struct.pack(">I", i), i + 1)
        items[i], items[j] = items[j], items[i]
    return items
