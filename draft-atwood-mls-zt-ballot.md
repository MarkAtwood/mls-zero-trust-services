---
title: Secret Ballots and Anonymous Veto for MLS Groups
abbrev: MLS Ballot and Veto
category: exp
docname: draft-atwood-mls-zt-ballot-00
submissiontype: IETF
number:
date:
v: 3
ipr: trust200902
area: Security
workgroup: Messaging Layer Security
keyword:
- MLS
- secret ballot
- Open Vote Network
author:
- fullname: Mark Atwood
  organization: Review Commit, LLC
  city: Seattle
  region: WA
  country: US
  email: mark@reviewcommit.com

normative:
  RFC9420:
  I-D.ietf-mls-extensions:
  ZTCORE:
    title: Serverless Zero-Trust Services for MLS Groups
    author:
    - name: Mark Atwood
    date: 2026
    refcontent: Work in Progress, Internet-Draft, draft-atwood-mls-zero-trust-services-00
  RFC9380:

informative:
  I-D.ietf-mimi-room-policy:
  HELIOS:
    title: 'Helios: Web-based Open-Audit Voting'
    author:
    - name: Ben Adida
    date: 2008
    refcontent: 17th USENIX Security Symposium
  KY02:
    title: Self-tallying Elections and Perfect Ballot Secrecy
    author:
    - name: Aggelos Kiayias
    - name: Moti Yung
    date: 2002
    refcontent: PKC 2002, LNCS 2274
  AVNET:
    title: A 2-Round Anonymous Veto Protocol
    author:
    - name: Feng Hao
    - name: Piotr Zielinski
    date: 2006
    refcontent: Security Protocols Workshop 2006, LNCS 5087
  OVNET:
    title: Anonymous voting by two-round public discussion
    author:
    - name: Feng Hao
    - name: Peter Y. A. Ryan
    - name: Piotr Zielinski
    date: 2010
    refcontent: IET Information Security 4(2), pp. 62-67

--- abstract

This document specifies two decision protocols for Messaging Layer
Security (MLS) groups. The first is a self-tallying secret ballot,
based on the Open Vote Network: each vote stays secret, every member
can check the tally, and there are no talliers. The second is an
anonymous veto: members learn whether anyone objected, and not who.
Both are profiles of the public key run component of the serverless
zero-trust services framework for MLS.

--- middle

# Introduction

A small group often needs a secret vote with no one trusted to count
it. The Open Vote Network {{OVNET}} is a two-round self-tallying
protocol {{KY02}} that fits an MLS group: every message is public to
the group, and no secret channels are needed. This document specifies
it as profile 2 of the public key run component of {{ZTCORE}}.

Often a group needs less than a tally. "Does anyone object?" needs only
a yes or no, and an objector may not want to be known. The anonymous
veto network {{AVNET}} answers that with the same two rounds. This
document specifies it as profile 4.

# Applications

Membership decisions:
: Admit a new member, or remove one, by a secret ballot of the current
  members. An application can require such a vote before it commits an
  Add or Remove proposal. The ballot result and its run_id can be
  carried in the Commit as an AppEphemeral proposal, so every member can
  see that the vote passed.

Policy changes:
: Change a room's rules, its moderators or its name by secret ballot.
  This fits room policy work such as {{I-D.ietf-mimi-room-policy}}.

Objections:
: Before an action, ask "does anyone object?" with an anonymous veto.
  One objection stops the action, and the objector stays anonymous.
  Examples are adding a member to a sensitive group, publishing minutes,
  or releasing a shared secret.

Elections in small bodies:
: Choose a chair, a delegate or a winning proposal among up to 32
  options.

# Conventions and Definitions

{::boilerplate bcp14-tagged}

This document uses the terms of {{ZTCORE}}, {{RFC9420}} and
{{I-D.ietf-mls-extensions}}. Data structures use the TLS presentation
language as extended by {{RFC9420}}.

# Boardroom Ballot Profile {#ballot}

## Function

Participants vote on a question. Each vote stays secret. Every member
can check the tally. There are no talliers. The construction is the
Open Vote Network {{OVNET}}, a self-tallying protocol {{KY02}}. Helios
{{HELIOS}} deploys a related homomorphic tally, but with trustees.

A member MUST reject a Commit carrying a body that fails the check
for its round, as {{ZTCORE}} requires. A participant MUST generate
every random value in this profile with a cryptographically secure
random number generator.

## Parameters

The profile number is 2.

Every round of this profile has a quorum of the number of participants:
every participant contributes to every round.

A ballot MUST NOT use a smaller quorum. A tally over some of the
ballots is not the tally, so the exception of the core draft does not
apply, and a smaller quorum would let the DS choose whose vote counts.

~~~ tls-presentation
struct {
    uint8 options;
} BallotParameters;
~~~

options is from 1 to 32. With 1, the question is yes or no, and each
voter casts one bit: 1 for yes. With m of 2 or more, each voter chooses
exactly one of m options.

Let m' be the number of slots per voter: 1 if options is 1, else m.

## Notation

The group, G, Ne, Ns, Element and Scalar are those of {{ZTCORE}}: a
group of prime order chosen by the group's MLS cipher suite, so that
this profile needs no curve the cipher suite has not already given it.
A member rejects a body in which an Element does not decode, or a
Scalar is not less than the group order.

~~~ tls-presentation
opaque Element[Ne];
opaque Scalar[Ns];

struct {
    opaque group_id<V>;
    opaque run_id<V>;
    uint32 leaf_index;
    uint8 slot;              /* 255 for the sum proof */
} ProofContext;
~~~

HashToScalar is that of {{ZTCORE}}, which takes it from {{RFC9380}} for
the cipher suite's curve, with the ASCII string "MLS ZT ballot "
prefixed to the label so that a value derived for this profile is
derived for no other. Below, "||" is concatenation, and ctx is the
serialized ProofContext of the prover for the slot in question.

Voters are numbered 0 to n-1 by their position in the participants
vector.

## Round 0: Keys

This is an open round. For each slot k, voter i picks a random nonzero
Scalar x_ik and computes X_ik = x_ik * G. It proves it knows x_ik:

~~~
r  = random Scalar
R  = r * G
c  = HashToScalar("key", ctx || X_ik || R)
z  = r + c * x_ik
~~~

~~~ tls-presentation
struct {
    Element X;
    Scalar c;
    Scalar z;
} BallotKey;

struct {
    BallotKey keys<V>;
} BallotKeys;
~~~

Check: keys has m' entries. For each, X is not the identity, and
c = HashToScalar("key", ctx || X || (z * G - c * X)).

When round 0 closes, every member computes, for each voter i and slot
k:

~~~
Y_ik = (sum of X_jk for j < i) - (sum of X_jk for j > i)
~~~

The x_ik * Y_ik then sum to zero over all voters i, for each k. If any
Y_ik is the identity, the run fails with no participant blamed. With
valid key proofs, this happens only with negligible probability.

## Round 1: Ballots

This is a sealed round. Let v_ik be voter i's vote in slot k: 0 or 1.
With m of 2 or more, exactly one v_ik is 1. For each slot k, the voter
computes

~~~
B_ik = x_ik * Y_ik + v_ik * G
~~~

and a proof that v_ik is 0 or 1. With X = X_ik, Y = Y_ik, B = B_ik,
v = v_ik and u = 1 - v:

~~~
c_u, z_u  = random Scalars
R1_u = z_u * G - c_u * X
R2_u = z_u * Y - c_u * (B - u * G)
r    = random Scalar
R1_v = r * G
R2_v = r * Y
c    = HashToScalar("bit", ctx || X || Y || B ||
                    R1_0 || R2_0 || R1_1 || R2_1)
c_v  = c - c_u
z_v  = r + c_v * x_ik
~~~

With m of 2 or more, the voter also proves that the votes sum to one.
Let D = (sum over k of B_ik) - G. Then D = sum over k of x_ik * Y_ik:

~~~
r_k  = random Scalar, for each k
R_k  = r_k * G
R_D  = sum over k of r_k * Y_ik
c    = HashToScalar("sum", ctx || X_i0 || ... || Y_i0 || ... ||
                    D || R_0 || ... || R_D)
z_k  = r_k + c * x_ik
~~~

In the sum proof, ctx has slot 255, and "X_i0 || ..." means all m
keys in slot order, as do the Y and R lists.

~~~ tls-presentation
struct {
    Element B;
    Scalar c0;
    Scalar c1;
    Scalar z0;
    Scalar z1;
} BallotEntry;

struct {
    Scalar c;
    Scalar z<V>;
} BallotSumProof;

struct {
    BallotEntry entries<V>;
    optional<BallotSumProof> sum_proof;
} Ballot;
~~~

Check, at reveal: entries has m' entries. sum_proof is present if and
only if m is 2 or more, and then z has m entries. For each slot, with
j in {0, 1}:

~~~
R1_j = z_j * G - c_j * X
R2_j = z_j * Y - c_j * (B - j * G)
c_0 + c_1 = HashToScalar("bit", ctx || X || Y || B ||
                         R1_0 || R2_0 || R1_1 || R2_1)
~~~

And for the sum proof:

~~~
R_k  = z_k * G - c * X_ik
R_D  = (sum over k of z_k * Y_ik) - c * D
c    = HashToScalar("sum", ctx || X_i0 || ... || Y_i0 || ... ||
                    D || R_0 || ... || R_D)
~~~

## Result

For each slot k, every member computes T_k, the sum over all voters of
B_ik. T_k equals t_k * G, where t_k is the number of voters with a 1 in
slot k. The member finds t_k by trying 0 to n. If none matches, the
run fails. With valid proofs this cannot happen.

With options 1, the result is t_0 yes votes and n - t_0 no votes.
Otherwise it is the count for each option.


# Anonymous Veto Profile {#veto}

## Function

Participants learn whether at least one of them objected. They do not
learn who objected, or how many. The construction is the anonymous
veto network {{AVNET}}.

A member MUST reject a Commit carrying a body that fails the check
for its round, as {{ZTCORE}} requires. A participant MUST generate
every random value in this profile with a cryptographically secure
random number generator.

## Parameters

The profile number is 4. The parameters field is empty. Every round
has a quorum of the number of participants, and MUST NOT use a smaller
one: a veto that counted only some participants' choices could miss the
objection it exists to find.

## Notation

As in {{ballot}}, except that HashToScalar uses the prefix
"MLS ZT veto ", and every proof context has slot 0.

## Round 0: Keys

This is an open round. Each voter i contributes one BallotKey, as in
round 0 of {{ballot}} with one slot, holding X_i = x_i * G and its
proof. When the round closes, members compute Y_i as in {{ballot}}. If
any Y_i is the identity, the run fails with no participant blamed.

## Round 1: Choices

This is a sealed round. Voter i sets e = x_i if it does not object. If
it objects, it sets e to a random nonzero Scalar. It computes
V_i = e * Y_i and proves it knows e:

~~~
r = random Scalar
c = HashToScalar("veto", ctx || Y_i || V_i || r * Y_i)
z = r + c * e
~~~

~~~ tls-presentation
struct {
    Element V;
    Scalar c;
    Scalar z;
} VetoChoice;
~~~

Check, at reveal: V is not the identity, and
c = HashToScalar("veto", ctx || Y_i || V || (z * Y_i - c * V)).

## Result

Every member computes S, the sum of all V_i. If no voter objected, the
x_i * Y_i sum to zero and S is the identity. The result is "no
objection" if S is the identity, and "objection" otherwise. An
objection makes S the identity only with negligible probability.

# Security Considerations

## Boardroom Ballot

The construction is that of {{OVNET}}. Its ballot secrecy rests on the
decisional Diffie-Hellman assumption in the group the cipher suite
selected, as {{ZTCORE}} defines it, and its proofs on the random oracle
model.

A vote stays secret unless all other voters collude. The tally itself
can reveal votes: with two voters, or a unanimous result, each voter
learns how the others voted. Who voted is public.

Every proof binds the group, the run, the voter's leaf index and the
slot. A voter cannot copy another voter's key or ballot, and a proof
from one run is useless in another. The key proofs stop a voter from
choosing its key as a function of other voters' keys.

Each slot has its own key. With one key for all slots, the difference
of two of a voter's B values would reveal the difference of its votes.

Round 1 is sealed, so the last voter cannot see a partial tally before
it votes. The last voter to reveal can still see the tally first and
refuse to reveal. That aborts the run with that voter blamed, as
described in {{ZTCORE}}. A voter that stops after round 0 also blocks
the tally. This version has no recovery round.

A voter can prove how it voted by revealing x_ik. The profile is
therefore not resistant to coercion or vote buying.


## Anonymous Veto

The anonymous veto has the same assumptions as the ballot. A voter's
choice stays secret unless all other voters collude. The result
reveals only whether anyone objected.

The proof in round 1 shows that the voter knows the exponent of V_i
with base Y_i. A voter therefore cannot choose V_i to cancel another
voter's objection, which would need the exponents of the other voters'
values. The sealed round also stops a voter from choosing after seeing
the others.

A voter that does not follow the protocol can only cause an objection.
A group that uses the veto accepts that any one member can block the
action, which is the purpose of a veto. The voter that withholds its
reveal is blamed, so a member cannot block without being seen to block.

# IANA Considerations

This document has no IANA actions. {{ZTCORE}} assigns profile
numbers 2 and 4 of its public key run component to the two profiles in
this document.

--- back

# Open Issues

1. The ballot has no recovery when a voter stops after round 0. Should
   a later version add the recovery round from the literature?
2. Should approval voting (any number of options) be a parameter?


# Acknowledgments
{:numbered="false"}

Neither protocol specified here is this document's. The Open Vote
Network {{OVNET}}, the anonymous veto network {{AVNET}} and the
self-tallying property they rest on {{KY02}} are all prior work. This
document only states them as profiles of the public key run component
of {{ZTCORE}}.
