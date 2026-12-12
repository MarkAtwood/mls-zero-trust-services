# Mutual Matching and Threshold Reporting

Status: guide, not a specification. It runs on the components of the
[core draft](../draft-atwood-mls-zero-trust-services.md).

Members learn of a match only when all the parties to it agree, or only
when enough independent reports agree.

## Mutual Matching

**Function:** Two members each say yes or no about the other. Both learn
whether both said yes. A member who said yes to someone who said no
learns only that there was no match. Observers learn nothing.

**Construction:** Diffie-Hellman matching [MEADOWS] [HFH99]. For the
pair (i, j), let P be the hash to the group of group_id, run_id and both
leaf indices in order. Member i sends X_i = P^r_i if it says yes, or a
random element if it says no. The exchange is a commit-reveal run in
which the commitment is public and the opening goes to the other member
by private delivery. Member i then computes X_j^r_i, and j computes
X_i^r_j. Both values equal P^(r_i r_j) only if both said yes. A second
commit-reveal exchange of hashes of those values tells each member
whether they match.

**Guarantee:** The function's own output is all that leaks. To learn i's
answer, j has to say yes.

**Prior art:** Callisto [CALLISTO] deploys a related matching escrow for
reports of misconduct.

## Uses of Mutual Matching

- Mentor and mentee, co-founder or roommate matching.
- "Would you work with me on this?" between two members, where a no
  should not be seen.

## Threshold Reporting

**Function:** A member files a report that names someone. The report
stays sealed until k reports from different members name the same
person. Then all of them open. This is the information escrow of
Callisto [CALLISTO], used for reports of misconduct, where one report
alone may not be acted on but several are.

**Construction:** Each report carries a Shamir share [SHAMIR] of a key
that is derived from the named person, and the report is encrypted under
that key. Reports that name the same person carry shares of the same
key. Any k of them recover the key, and with it every report about that
person.

**Open problem:** inside a group, the people who can be named are few,
and often all members. A member could otherwise derive the key for each
of them and open every report, if nothing stops it. Callisto prevents
this with an oblivious pseudorandom function on a server. Here the group
would need a threshold oblivious pseudorandom function, keyed by the
members, with a limit on how many evaluations each member may request.

## References

- [CALLISTO] Anjana Rajan, Lucy Qin, David W. Archer, Dan Boneh, Tancrede Lepoint, Mayank Varia, "Callisto: A Cryptographic Approach to Detecting Serial Perpetrators of Sexual Misconduct", ACM COMPASS 2018, 2018.
- [HFH99] Bernardo A. Huberman, Matt Franklin, Tad Hogg, "Enhancing Privacy and Trust in Electronic Communities", 1st ACM Conference on Electronic Commerce, 1999.
- [MEADOWS] Catherine Meadows, "A More Efficient Cryptographic Matchmaking Protocol for Use in the Absence of a Continuously Available Third Party", IEEE Symposium on Security and Privacy 1986, 1986.
- [SHAMIR] Adi Shamir, "How to Share a Secret", Communications of the ACM 22(11), pp. 612-613, 1979.
