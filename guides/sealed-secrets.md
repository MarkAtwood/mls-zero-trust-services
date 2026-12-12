# Sealed Secrets: Threshold and Timed Release

Status: guide, not a specification. It runs on the components of the
[core draft](../draft-atwood-mls-zero-trust-services.md).

A secret, such as a message, a document or a key, stays sealed until
enough members agree, or until a set time.

## Threshold Release

**Function:** Seal a secret so that it opens only when k of n
participants agree.

**Construction:** Verifiable secret sharing [SHAMIR] [FELDMAN]. The
member that seals the secret is the dealer. It publishes commitments to
its polynomial in an AppDataUpdate proposal, and sends each share by
private delivery. Each participant checks its share against the
commitments and publicly complains if it fails. To open, k participants
publish their shares, and every member reconstructs the secret.

**Guarantee:** Fewer than k colluding participants learn nothing. The
dealer knows the secret.

**Limits:** A shareholder removed from the group still holds its share.
A refresh of the shares when membership changes is an open issue.

## Timed Release

**Function:** Seal a secret until a given time.

**Construction:** Three options, with different trust:

* Threshold release, where the shareholders agree to publish their
  shares at the time. This trusts that fewer than k collude to open
  early.
* A time-lock puzzle [RSW96]. Anyone can open it after a fixed
  amount of sequential computation. This trusts nobody, but the
  opening time is only approximate.
* Timelock encryption to a public beacon round [TLOCK]. This
  trusts the beacon's threshold ([the core draft, on public beacons](../draft-atwood-mls-zero-trust-services.md)).

## Uses

- Social key recovery: a member's recovery key is shared among friends
  in an MLS group. Any k of them can restore it, and fewer learn
  nothing.
- Dead man's switch: a document opens unless its owner checks in. The
  shareholders agree to publish their shares when the owner misses a
  deadline.
- Coordinated disclosure: a security advisory is sealed until the
  embargo date, or until k of n affected vendors say they are ready.
  This replaces a trusted coordinator who holds the advisory.
- Escrow of shared credentials: a team password opens only when two
  members agree.

## References

- [FELDMAN] Paul Feldman, "A Practical Scheme for Non-interactive Verifiable Secret Sharing", 28th IEEE Symposium on Foundations of Computer Science, 1987.
- [RSW96] Ronald L. Rivest, Adi Shamir, David A. Wagner, "Time-lock Puzzles and Timed-release Crypto", MIT/LCS/TR-684, 1996.
- [SHAMIR] Adi Shamir, "How to Share a Secret", Communications of the ACM 22(11), pp. 612-613, 1979.
- [TLOCK] Nicolas Gailly, Kelsey Melissaris, Yolan Romailler, "tlock: Practical Timelock Encryption from Threshold BLS", Cryptology ePrint Archive, Paper 2023/189, 2023. <https://eprint.iacr.org/2023/189>
