# Equality Test and Secret Handshakes

Status: guide, not a specification. It runs on the components of the
[core draft](../draft-atwood-mls-zero-trust-services.md).

**Function:** Two members learn whether they hold the same secret, such
as a passphrase or a fact, and nothing else, even when the secret has
low entropy.

**Construction:** The socialist millionaires' protocol [BST01], as
deployed in OTR [OTR]. A password-authenticated key exchange such as
CPace [I-D.irtf-cfrg-cpace], with key confirmation, gives the same
answer. Messages go by private delivery or in the group.

**Secret handshakes:** [BALFANZ] lets two parties recognize that both
belong to a group without saying which. MLS already authenticates every
member to every other, so this adds little inside one group. Between
groups, two members can run the equality test on a value exported from a
group they both belong to.

## References

- [BALFANZ] Dirk Balfanz, Glenn Durfee, Narendar Shankar, Diana Smetters, Jessica Staddon, Hao-Chi Wong, "Secret Handshakes from Pairing-Based Key Agreements", IEEE Symposium on Security and Privacy 2003, 2003.
- [BST01] Fabrice Boudot, Berry Schoenmakers, Jacques Traore, "A Fair and Efficient Solution to the Socialist Millionaires' Problem", Discrete Applied Mathematics 111(1-2), pp. 23-36, 2001.
- [I-D.irtf-cfrg-cpace] D.irtf-cfrg-cpace, <https://datatracker.ietf.org/doc/D.irtf-cfrg-cpace/>
- [OTR] OTR Development Team, "Off-the-Record Messaging Protocol version 3", 2012. <https://otr.cypherpunks.ca/Protocol-v3-4.1.1.html>
