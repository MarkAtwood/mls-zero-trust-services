# Sealed-Bid Auctions

Status: guide, not a specification. It runs on the components of the
[core draft](../draft-atwood-mls-zero-trust-services.md).

Bidders submit sealed bids. Public-bid auctions need only the
commit-reveal component. Private-bid auctions keep losing bids secret.

## Public Bids

A run whose values are bids is a sealed-bid auction. After the run
completes, every member sees every bid. The application applies its
rule, such as first-price or second-price [SUGARBEET]. A tie is broken
with the run's own output, using a label for that purpose.

A bidder who does not reveal is blamed. The application decides what
happens to that bidder, for example forfeiting a deposit outside the
protocol. For an auction in which losing bids stay secret, see the
private bids section below.

## Private Bids

**Function:** Find the winner and the price. Losing bids stay secret.

**Construction:** Brandt's bidder-resolved auction [BRANDT]. Bids are
encrypted under a joint key of the bidders. The bidders compute the
result together with no auctioneer. [DDL13] shows an attack that relies
on malleable proofs. Proofs bound to the run transcript, as in [the
building blocks guide](building-blocks.md), prevent it.

**Prior art:** The Danish sugar beet auction ran a multi-party
computation among three servers [SUGARBEET]. Here the bidders themselves
compute.

## Uses

- Procurement: suppliers bid for a contract, and the group of buyers
  sees the winning bid and nothing else (private bids), or every bid at
  once (public bids).
- Allocating a scarce slot, such as a conference room or a speaking
  slot, among members with points to spend.

## References

- [BRANDT] Felix Brandt, "How to Obtain Full Privacy in Auctions", International Journal of Information Security 5(4), pp. 201-216, 2006.
- [DDL13] Jannik Dreier, Jean-Guillaume Dumas, Pascal Lafourcade, "Brandt's Fully Private Auction Protocol Revisited", AFRICACRYPT 2013, LNCS 7918, 2013.
- [SUGARBEET] Peter Bogetoft, Dan Lund Christensen, Ivan Damgaard, et al., "Secure Multiparty Computation Goes Live", Financial Cryptography 2009, LNCS 5628, 2009.
