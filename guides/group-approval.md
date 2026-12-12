# Group Approval: k-of-n Signatures and the Two-Person Rule

Status: guide, not a specification. It runs on the components of the
[core draft](../draft-atwood-mls-zero-trust-services.md).

An action needs k of n members to agree, and outsiders can check that
they did.

## Group Signature on a Decision

**Function:** The group signs a statement that outsiders can check with
one public key, and that needs k of n members to agree.

**Construction:** FROST [RFC9591], with its key made by a distributed
key generation ([the building blocks guide](building-blocks.md)) instead
of a trusted dealer. The signature is a standard Schnorr signature.

**Limits:** The group's signing key changes when the members change,
unless the shares are refreshed.

## Uses

- Two-person rule: a deploy, a payment or the opening of sealed logs
  needs two named members to approve. The approval is a FROST signature
  that the system acting on it checks with one public key.
- Statements on behalf of the group: minutes, an open letter, or a
  release announcement, signed only when k members agree.
- Quorum proof: a signature by k of n shows that a quorum approved,
  without saying which members.

For a decision inside the group that needs no outside proof, a ballot or
an anonymous veto is simpler.

## References

- [RFC9591] RFC 9591, <https://www.rfc-editor.org/info/rfc9591>
