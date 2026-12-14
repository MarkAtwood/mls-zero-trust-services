# Anonymous Broadcast, Polls and Feedback

Status: guide, not a specification. It runs on the components of the
[core draft](../draft-atwood-mls-zero-trust-services.md).

Members post to the group without revealing which member posted. Every
member sends in every round, so MLS sender authentication reveals
nothing.

## Anonymous Broadcast

**Function:** A member posts a message to the group, and no other member
can tell who posted it.

**Construction:** A dining cryptographers network [DCNET].

1. Each pair of participants shares a pairwise key.
2. In each round, every participant publishes the XOR of one pad per
   pairwise key, with its own message XORed into its slot.
3. The XOR of all published vectors is the vector of messages.

Slots are assigned secretly by a shuffle and deal, so each participant
knows only its own slot. Every participant publishes in every round, so
the MLS sender of a DC-net message reveals nothing.

**Guarantee:** The sender stays hidden among the honest participants.

**Limits:** One participant can jam a round by publishing garbage.
Finding the jammer needs an accountability step such as that of
[DISSENT]. Each round costs every participant a message as long as all
slots together.

This gives anonymity inside an unchanged MLS group. A new wire format in
the MLS private-use range could carry anonymous messages more cheaply.
That is an open issue.

## Anonymous Poll

**Function:** Each participant answers once. Answers are public. Who
gave which answer is not.

**Construction:** One round of anonymous broadcast, with one slot per
participant. Each participant's slot is its ballot, so each answers at
most once. Linkable ring signatures [LSAG] or blind tokens [RFC9474] can
enforce one answer each instead. Both need an anonymous channel to post
on, which here is the anonymous broadcast.

For yes/no or multiple choice, the boardroom ballot ([the boardroom
ballot spec](../draft-atwood-mls-zero-trust-services.md)) is cheaper.

## Uses

- Anonymous feedback inside a team, such as a retrospective or a
  review of a manager, with one message per member.
- Whistleblowing inside an organization, where the report should be
  seen to come from a member, but not from which one.
- Free-text answers to a poll, where a yes/no or multiple-choice ballot
  does not fit.

These give anonymity among the participants only. The MLS group, its
membership and the DS still see that the group exchanged messages.

## References

- [DCNET] David Chaum, "The Dining Cryptographers Problem: Unconditional Sender and Recipient Untraceability", Journal of Cryptology 1(1), pp. 65-75, 1988.
- [DISSENT] Henry Corrigan-Gibbs, Bryan Ford, "Dissent: Accountable Anonymous Group Messaging", ACM CCS 2010, 2010.
- [LSAG] Joseph K. Liu, Victor K. Wei, Duncan S. Wong, "Linkable Spontaneous Anonymous Group Signature for Ad Hoc Groups", ACISP 2004, LNCS 3108, 2004.
- [RFC9474] RFC 9474, <https://www.rfc-editor.org/info/rfc9474>
