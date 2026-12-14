# Secret Assignment: Sortition, Secret Santa and Blind Review

Status: guide, not a specification. It runs on the components of the
[core draft](../draft-atwood-mls-zero-trust-services.md).

Each participant learns its own assignment, and nobody learns the
others. All of these build on the shuffle and deal draft.

## Secret Sortition

**Function:** Choose k of n participants so that each chosen participant
knows it was chosen, and nobody else knows until it claims.

**Construction:** A shuffle and deal of n cards, k of them marked. Card
i goes to participant i. A winner claims by showing its card. [SSLE]
gives a more efficient construction for repeated elections.

## Secret Santa

**Function:** Assign each participant one other participant to give to.
Each giver learns its recipient. Nobody learns any other assignment.
Nobody draws themselves.

**Construction:** A variant of shuffle and deal, after [SANTA].

1. Each participant makes a fresh pseudonym key pair. It submits a
   card of two ciphertexts under the joint key: its pseudonym public
   key and its leaf index. It proves it knows the contents.
2. The participants shuffle the cards, as pairs, in turn.
3. The participants jointly decrypt only the pseudonym halves, in
   public. Each participant finds its own pseudonym, at position p.
4. The giver at position p receives the leaf index from the card at
   position p+1, modulo n. Each participant encrypts its decryption
   share of that leaf index to the pseudonym key at position p, and
   publishes it. Only the pseudonym owner can combine the shares.

**Guarantee:** The assignments form one cycle through all participants,
so nobody draws themselves. The cycle is uniformly random among all such
cycles. It is not uniform among all assignments without fixed points.

## Blind Review Assignment

Papers, code reviews or grant proposals are dealt to reviewers as cards,
as the applications section of the [shuffle and deal
draft](../draft-atwood-mls-zero-trust-services.md) describes. Each reviewer learns
only its own items. A reviewer with a conflict declines a card in
public, and another is dealt.

## References

- [SANTA] Sjouke Mauw, Sasa Radomirovic, Peter Y. A. Ryan, "Security Protocols for Secret Santa", Security Protocols XVIII, LNCS 7061, pp. 175-184, 2010.
- [SSLE] Dan Boneh, Saba Eskandarian, Lucjan Hanzlik, Nicola Greco, "Single Secret Leader Election", ACM Conference on Advances in Financial Technologies (AFT 2020), 2020.
