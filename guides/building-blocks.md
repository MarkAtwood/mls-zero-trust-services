# Building Blocks for Later Profiles

Status: guide, not a specification. It runs on the components of the
[core draft](../draft-atwood-mls-zero-trust-services.md).

The specified profiles use some of these building blocks. Later profiles
would use the rest.

**Group:** ristretto255 [RFC9496], with hashing to the group as in
[RFC9380]. Each run uses its own hash-to-group domain, derived from
group_id, the component ID and run_id.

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
spec](../draft-atwood-mls-zt-secure-sum.md). The ciphertext goes in a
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
