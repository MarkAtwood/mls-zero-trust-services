# Availability, Set Intersection and Conflict Checks

Status: guide, not a specification. It runs on the components of the
[core draft](../draft-atwood-mls-zero-trust-services.md).

Members learn which items they all hold, or how many hold each item,
without revealing the rest of their sets.

## Availability and Set Intersection

**Function:** "When are we all free?" Find the time slots every
participant has free, or how many are free in each slot.

**Construction:** For counts, run the secure sum profile ([the secure
sum spec](../draft-atwood-mls-zero-trust-services.md)) with one vector entry
per slot. For the exact intersection, use Diffie-Hellman set
intersection [MEADOWS] [KS05]. Each participant hashes its free slots to
the group. The lists pass around the participants in turn, and each
raises every element to its secret exponent. Each turn is one Commit. An
element that appears in every final list is a common slot.

**Guarantee:** Slots that are not common stay hidden, if participants
follow the protocol. Each set's size is revealed. Resistance to
participants who deviate needs the heavier protocols of [KS05].

## Conflict-of-Interest Checks

"Does any of us have a tie to this vendor, candidate or party?" Each
member's set is the list of its ties. The group intersects each member's
set with the list under review, rather than with each other's sets. A
member learns only whether there is a conflict, and with whom if the
application chooses to reveal it.

The list under review MUST be fixed before the run, for example in the
run's context. A member can always leave a tie out of its set, so this
finds conflicts members are willing to declare, without exposing the
ties that do not matter.

## References

- [KS05] Lea Kissner, Dawn Song, "Privacy-Preserving Set Operations", CRYPTO 2005, LNCS 3621, 2005.
- [MEADOWS] Catherine Meadows, "A More Efficient Cryptographic Matchmaking Protocol for Use in the Absence of a Continuously Available Third Party", IEEE Symposium on Security and Privacy 1986, 1986.
