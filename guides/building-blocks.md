# Building Blocks for Later Profiles

Status: guide, not a specification. It runs on the components of the
[core draft](../draft-atwood-mls-zero-trust-services.md).

The specified profiles use some of these building blocks. Later profiles
would use the rest.

**Group:** a group of prime order, chosen by the group's MLS cipher
suite as [the core
draft](../draft-atwood-mls-zero-trust-services.md) specifies:
ristretto255 or decaf448 [RFC9496] for the Edwards suites, the NIST
curve itself for the others. Hashing to the group is [RFC9380] for that
curve, and each run uses its own domain separation tag, derived from
group_id, the component ID and run_id.

The group follows the cipher suite rather than being fixed because
everything else does. Hash, the KDF, ExpandWithLabel, the AEAD and the
KEM all come from it, and a group that fixed the prime-order group
independently would make a P-256 deployment carry a ristretto255
implementation for these components and nothing else. Prime order is
the one requirement the profiles actually have, since ElGamal and the
sigma protocols are unsound without it, and every MLS cipher suite's
curve has such a group already: ristretto255 and decaf448 are precisely
the prime-order groups over the Edwards curves, whose cofactor is
otherwise 8, and the NIST curves have prime order as they stand.

Nothing in a profile depends on which it is. The Terelius-Wikstrom
shuffle proof holds in any prime-order group, and every value derived
from a card index, a candidate or a position is a hash to the group.
What does depend on it is the wire format, where Element and Scalar are
Ne and Ns bytes rather than a constant, and assurance: the decisional
Diffie-Hellman assumption is argued in whichever group the suite chose,
and the test vectors exist for ristretto255 alone.

**Proofs:** Schnorr proofs of knowledge, Chaum-Pedersen proofs of equal
discrete logarithms, and OR-compositions of them [CDS94], made
non-interactive with a transcript bound to group_id, run_id, the round
and the prover's leaf index. [I-D.irtf-cfrg-sigma-protocols] specifies
these proofs. Binding the transcript prevents a proof made for one run
from being replayed in another.

**Run keys:** In the first round of most profiles, each participant
contributes a fresh public key with a proof that it knows the private
key.

**Joint key:** The sum of all run keys is a joint ElGamal public key.
Decrypting under it needs a decryption share from every participant.
Each share comes with a Chaum-Pedersen proof that it is correct.

**Threshold joint key:** Where k of n shares must suffice, the
participants run a distributed key generation [GJKR] as the first rounds
of the profile.

**Private delivery:** A value meant for one participant is encrypted
with SafeEncryptWithLabel ([I-D.ietf-mls-extensions]) to that
participant's run key, as in [the secure sum
spec](../draft-atwood-mls-zero-trust-services.md). The ciphertext goes in a
contribution, so every member sees that it was sent and can blame a
sender who sent none. Only the recipient can read it. A recipient who
receives a bad value can reveal its run key seed to prove so.

**Pairwise keys:** Two participants derive a shared key from their run
keys by Diffie-Hellman, bound to group_id, run_id and both leaf indices.

## References

- [CDS94] Ronald Cramer, Ivan Damgaard, Berry Schoenmakers, "Proofs of Partial Knowledge and Simplified Design of Witness Hiding Protocols", CRYPTO 1994, LNCS 839, 1994.
- [GJKR] Rosario Gennaro, Stanislaw Jarecki, Hugo Krawczyk, Tal Rabin, "Secure Distributed Key Generation for Discrete-Log Based Cryptosystems", EUROCRYPT 1999, LNCS 1592, 1999.
- [I-D.ietf-mls-extensions] D.ietf-mls-extensions, <https://datatracker.ietf.org/doc/D.ietf-mls-extensions/>
- [I-D.irtf-cfrg-sigma-protocols] D.irtf-cfrg-sigma-protocols, <https://datatracker.ietf.org/doc/D.irtf-cfrg-sigma-protocols/>
- [RFC9380] RFC 9380, <https://www.rfc-editor.org/info/rfc9380>
- [RFC9496] RFC 9496, <https://www.rfc-editor.org/info/rfc9496>
