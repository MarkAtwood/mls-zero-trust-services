# Conditional Pledges

Status: guide, not a specification. It runs on the components of the
[core draft](../draft-atwood-mls-zero-trust-services.md).

**Function:** "I will sign the open letter, join the strike, or fund the
project, if at least k others do." Members learn the count of pledges.
The pledgers' names are revealed only if the count reaches k. Below k,
nobody learns who pledged, so nobody risks being the first or the only
one to commit.

**Construction:** Each participant encrypts two values under the joint
key of the public key run component, as in the [shuffle and deal
draft](../draft-atwood-mls-zero-trust-services.md): its pledge bit v, and its signed
pledge or a blank. It proves, with an OR proof, that either v is 0 and
the second value is a blank, or v is 1. The participants add the
encrypted bits and decrypt only the sum, which is the count. If the
count is at least k, they decrypt the second values, which reveals the
pledges. Otherwise they stop.

**Guarantee:** Below the threshold, a pledge stays secret unless all
other participants collude. The count is always revealed.

**Limits:** Decryption needs every participant's share. A participant
who does not want the names revealed can refuse to decrypt, and is
blamed. A threshold joint key would let the reveal go on without it. The
count can reveal pledges by itself: a count of 0 says nobody pledged.

**Uses:** Open letters, collective action, crowdfunding thresholds, and
"I will report this if others will".
