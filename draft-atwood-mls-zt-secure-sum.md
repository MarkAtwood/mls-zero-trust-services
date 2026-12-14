---
title: Secure Sum for MLS Groups
abbrev: MLS Secure Sum
category: exp
docname: draft-atwood-mls-zt-secure-sum-00
submissiontype: IETF
number:
date:
v: 3
ipr: trust200902
area: Security
workgroup: Messaging Layer Security
keyword:
- MLS
- secure aggregation
- secret sharing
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
  RFC9180:

informative:
  BONAWITZ:
    title: Practical Secure Aggregation for Privacy-Preserving Machine Learning
    author:
    - name: Keith Bonawitz
    - name: Vladimir Ivanov
    - name: Ben Kreuter
    - name: Antonio Marcedone
    - name: H. Brendan McMahan
    - name: Sarvar Patel
    - name: Daniel Ramage
    - name: Aaron Segal
    - name: Karn Seth
    date: 2017
    refcontent: ACM CCS 2017
  BWWC:
    title: Accessible Privacy-Preserving Web-Based Data Analysis for Assessing and Addressing Economic Inequalities
    author:
    - name: Andrei Lapets
    - name: Frederick Jansen
    - name: Kinan Dak Albab
    - name: Rawane Issa
    - name: Lucy Qin
    - name: Mayank Varia
    - name: Azer Bestavros
    date: 2018
    refcontent: ACM COMPASS 2018

--- abstract

This document specifies a secure sum for Messaging Layer Security
(MLS) groups. Participants learn the sum of private vectors of numbers,
and no participant learns another's vector unless all others collude.
It is a profile of the public key run component of the serverless
zero-trust services framework for MLS.

--- middle

# Introduction

Groups often want a total or an average without anyone revealing their
own number: salaries, ratings, availability. This document specifies a
secure sum by additive secret sharing, as deployed for pay-gap studies
{{BWWC}} and at scale for federated learning {{BONAWITZ}}. It runs as
profile 1 of the public key run component of {{ZTCORE}}.

# Applications

Pay equity and benchmarking:
: Each member contributes its salary, and a 1 in a count entry. The
  result gives the total and the count, and so the average. For a gap
  analysis, the vector has one salary entry and one count entry per
  category, and each member fills only its own category. {{BWWC}}
  reports a deployed study of this kind.

Histograms and medians:
: Each member contributes a vector with a 1 in the bucket of its value
  and 0 elsewhere. The result is a histogram, from which the median
  bucket follows. This profile does not check that a vector has a
  single 1, so a member can add weight to a bucket. For a vote, use a
  ballot instead.

Availability:
: One entry per time slot, 1 if the member is free. The result counts
  the free members in each slot.

Private surveys:
: Ratings, such as a team health check, where only the totals matter.

Counting pledges:
: Each member contributes 1 if it pledges. A guide describes how to
  reveal the pledgers' names only when the count reaches a threshold.

# Conventions and Definitions

{::boilerplate bcp14-tagged}

This document uses the terms of {{ZTCORE}}, {{RFC9420}} and
{{I-D.ietf-mls-extensions}}. Data structures use the TLS presentation
language as extended by {{RFC9420}}.

# Secure Sum Profile {#sum}

## Function

Participants learn the sum of private vectors of numbers, such as
salaries, ratings or free time slots. No participant learns another's
vector, unless all other participants collude.

A member MUST reject a Commit carrying a body that fails the check
for its round, as {{ZTCORE}} requires. A participant MUST generate
every random value in this profile with a cryptographically secure
random number generator.

## Parameters

The profile number is 1.

Every round of this profile has a quorum of the number of participants:
every participant contributes to every round.

~~~ tls-presentation
struct {
    uint16 length;
} SumParameters;
~~~

length is the number of entries in each vector, from 1 to 1024. Each
entry is an unsigned 64-bit integer, and all arithmetic is modulo
2^64. The application chooses its inputs so that the sum does not
wrap. For signed values it uses two's complement. For an average it
divides the sum by the number of participants.

## Rounds

Round 0 is an open round, round 1 is an open round, and round 2 is a
sealed round.

### Round 0: Run Keys

Each participant generates a random seed of KDF.Nh bytes, and derives
an HPKE key pair from it with the DeriveKeyPair function
({{RFC9180}}) of the KEM of the group's cipher suite. It keeps the
seed until the run ends. Its body is the public key:

~~~ tls-presentation
struct {
    HPKEPublicKey run_key;
} SumKey;
~~~

Check: the key decodes as a public key of the KEM, and no other slot in
the round holds the same key.

A run key is used instead of the LeafNode encryption key because a
member replaces its LeafNode key, and deletes the old private key,
whenever it updates its leaf.

### Round 1: Shares

Let n be the number of participants, and v_i the vector of
participant i. Participant i chooses a uniformly random vector s_ij for
each other participant j, and computes its own share:

~~~
s_ii = v_i - (sum of s_ij over all j != i)    (modulo 2^64)
~~~

It encrypts each s_ij to j's run key:

~~~ tls-presentation
struct {
    opaque group_id<V>;
    opaque run_id<V>;
    uint32 sender;           /* leaf index */
    uint32 recipient;        /* leaf index */
} SumShareContext;

share_ij = SafeEncryptWithLabel(run_key_j, ComponentID, "sum share",
                                SumShareContext, encoded s_ij)

struct {
    HPKECiphertext shares<V>;
} SumShares;
~~~

The encoded s_ij is its entries, each as 8 bytes in network byte order.
The shares vector holds one HPKECiphertext for each other participant,
in the order of the participants vector.

Check: the vector has n-1 entries.

### Round 2: Totals

Participant j decrypts each share sent to it. It computes its total:

~~~
t_j = s_jj + (sum of s_ij over all i != j)    (modulo 2^64)
~~~

Its body, in this sealed round, is:

~~~ tls-presentation
struct {
    uint64 totals<V>;
} SumTotal;
~~~

Check, at reveal: the vector has length entries.

## Complaints

If a share to participant j fails to decrypt, or decrypts to the wrong
number of bytes, j complains against its sender. It does so instead of
committing in round 2. The evidence is its seed:

~~~ tls-presentation
struct {
    opaque seed<V>;
} SumComplaintEvidence;
~~~

Check: round 1 is closed. DeriveKeyPair(seed) gives the public key in
j's round 0 slot. Decrypting the accused's share for j with that
private key fails, or gives a plaintext that is not 8 * length bytes.
If the share decrypts correctly, the complaint is invalid, and so is
the Commit that carries it.

## Result

The result is the vector whose entry k is the sum, modulo 2^64, of
entry k of every participant's total.


# Security Considerations

The shares sent by participant i are uniformly random, except i's own
share, which it never sends. Any set of participants that does not
include every participant except i therefore learns nothing about v_i
beyond the result. The result itself can reveal an input: with two
participants, each learns the other's vector.

Round 2 is sealed. Without that, the last participant to publish its
total could learn the sum first and shift it to any value.

The profile does not check inputs. A participant can contribute any
vector. An application that needs bounded inputs needs range proofs,
which a later profile could add.

A complaint reveals the complainer's seed. Anyone can then read every
share sent to the complainer. The run aborts, so no totals are
published, and each share alone is uniformly random.


# IANA Considerations

This document has no IANA actions. {{ZTCORE}} assigns
profile number 1 of its public key run component to this
profile.

--- back

# Open Issues

1. Should a later profile add range proofs on inputs?


# Acknowledgments
{:numbered="false"}

The construction is credited where it is introduced. This document
owes its shape to the public key run component of {{ZTCORE}}, which
carries the rounds, the ordering and the checks so that a profile has
only to say what a body contains and how the result is computed.
