---
title: Shuffle and Deal for MLS Groups
abbrev: MLS Shuffle and Deal
category: exp
docname: draft-atwood-mls-zt-deal-00
submissiontype: IETF
number:
date:
v: 3
ipr: trust200902
area: Security
workgroup: Messaging Layer Security
keyword:
- MLS
- mental poker
- verifiable shuffle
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
  RFC9496:

informative:
  BARNETTSMART:
    title: Mental Poker Revisited
    author:
    - name: Adam Barnett
    - name: Nigel P. Smart
    date: 2003
    refcontent: Cryptography and Coding 2003, LNCS 2898
  CHVOTE:
    title: CHVote Protocol Specification
    author:
    - name: Rolf Haenni
    - name: Reto E. Koenig
    - name: Philipp Locher
    - name: Eric Dubuis
    date: 2017
    refcontent: Cryptology ePrint Archive, Paper 2017/325
    target: https://eprint.iacr.org/2017/325
  TW10:
    title: Proofs of Restricted Shuffles
    author:
    - name: Bjoern Terelius
    - name: Douglas Wikstroem
    date: 2010
    refcontent: AFRICACRYPT 2010, LNCS 6055

--- abstract

This document specifies how members of a Messaging Layer Security
(MLS) group shuffle a deck that no member can order, and deal cards
that only their recipients can see. This is mental poker, with
verifiable shuffles. It is a profile of the public key run component of
the serverless zero-trust services framework for MLS.

--- middle

# Introduction

Card games, secret sortition, Secret Santa and secret slot assignment
all need a deck that no participant can see into, and cards that only
their holders can read. This document specifies that as profile 3 of
the public key run component of {{ZTCORE}}.

# Applications

Secret assignment:
: Assign m items, such as papers to reviewers or tasks to members, so
  that each participant learns only its own items. The deck holds one
  card per item, and each card is dealt privately. An application that
  must avoid conflicts, such as a reviewer drawing its own paper, lets
  the holder decline a card. The card is then shown in public, and a
  new card is dealt.

Secret sortition:
: Choose k of n participants so that each learns whether it was chosen,
  and nobody else knows until it claims. The deck holds k marked cards
  and n - k blank ones, and card i is dealt to participant i. A winner
  claims by showing its card.

Secret slots:
: Give each participant a secret slot number, as anonymous broadcast
  needs. Card i dealt to participant i is its slot.

Card and board games:
: Any game whose hidden state is a deck, a hand or a pool of tiles.

# Conventions and Definitions

{::boilerplate bcp14-tagged}

This document uses the terms of {{ZTCORE}}, {{RFC9420}} and
{{I-D.ietf-mls-extensions}}. Data structures use the TLS presentation
language as extended by {{RFC9420}}.

# Shuffle and Deal Profile {#deal}

## Function

Participants shuffle a deck so that no participant knows the order.
They then deal cards from it. A card dealt to one participant is seen
by that participant only. A card dealt in public is seen by all. This
is mental poker. Secret sortition, Secret Santa and secret slot
assignment build on it.

The construction is that of {{BARNETTSMART}}: a deck of ElGamal
ciphertexts under a joint key, shuffled in turn by every participant
with a proof of a correct shuffle. The shuffle proof is that of
{{TW10}}, in the form given by {{CHVOTE}}, written here additively.

A member MUST reject a Commit carrying a body that fails the check
for its round, as {{ZTCORE}} requires. A participant MUST generate
every random value in this profile with a cryptographically secure
random number generator.

## Parameters

The profile number is 3.

Every round of this profile has a quorum of the number of participants:
every participant contributes to every round.

Every deal needs a decryption share from every participant, so a
participant that stops ends the run. A threshold variant would set a
smaller quorum in its deal rounds; it is left to a later profile, and
discussed in the open issues.

~~~ tls-presentation
struct {
    uint16 cards;
} DealParameters;
~~~

cards is the deck size m, from 2 to 1024. Cards are numbered 0 to m-1.
The application gives each number its meaning, such as a suit and a
rank.

## Notation

The group is ristretto255 {{RFC9496}}, written additively. G is its
generator. An Element is a 32-byte encoding from the Encode function
of {{RFC9496}}. A Scalar is a 32-byte little-endian integer less than
the group order. A member rejects a body in which an Element does not
decode, or a Scalar is not less than the group order.

~~~ tls-presentation
opaque Element[32];
opaque Scalar[32];
~~~

The run context is

~~~
RunCtx = group_id || run_id
~~~

with each field encoded as `opaque<V>`. HashToScalar(label, data) is
the Scalar obtained, as in Section 4.4 of {{RFC9496}}, from the SHA-512
hash of "MLS ZT deal ", the label and data, concatenated.
HashToElement(label, data) is the Element obtained by the element
derivation of Section 4.3.4 of {{RFC9496}} from the SHA-512 hash of
"MLS ZT deal ", the label and data, concatenated. uint32(i) is i as 4
bytes in network byte order.

A proof context for the participant at leaf index l, in round t, about
item index x, is:

~~~
ctx = RunCtx || uint32(l) || uint32(t) || uint32(x)
~~~

The encoding of card k, and the commitment generators, are:

~~~
M_k = HashToElement("card", RunCtx || uint32(k))
H   = HashToElement("gen",  RunCtx || uint32(0))
H_i = HashToElement("gen",  RunCtx || uint32(i)),  i = 1 .. m
~~~

A ciphertext is a pair (A, B) of Elements. It encrypts M under the
joint key PK if A = s * G and B = M + s * PK for some Scalar s.
Re-encrypting (A, B) with a Scalar s gives (A + s * G, B + s * PK).

~~~ tls-presentation
struct {
    Element A;
    Element B;
} Ciphertext;
~~~

## Round 0: Keys

This is an open round. Each participant picks a random nonzero Scalar
y, and publishes Y = y * G with a proof that it knows y:

~~~
r = random Scalar
c = HashToScalar("key", ctx || Y || r * G)
z = r + c * y
~~~

Here ctx has round 0 and index 0.

~~~ tls-presentation
struct {
    Element Y;
    Scalar c;
    Scalar z;
} DealKey;
~~~

Check: Y is not the identity, and
c = HashToScalar("key", ctx || Y || (z * G - c * Y)).

When round 0 closes, every member computes the joint key PK, the sum of
all Y. The starting deck is (identity, M_k) for k = 0 to m-1. Members
compute it; no participant sends it.

## Round 1: Shuffles

This is a turn round. Each participant in turn takes the deck left by
the participant before it, or the starting deck, and publishes a
shuffled deck with a proof. Input j is (A_j, B_j), for j = 1 to m.

The participant picks a uniformly random permutation psi of 1 to m, and
random Scalars s_1 to s_m. Output i is input psi(i), re-encrypted with
s_i. It then proves the shuffle. In ctx, the round is 1 and the index
is 0. Every sum below runs over 1 to m.

1. Commit to the permutation. For each i, with j = psi(i), pick a
   random Scalar r_j and set C_j = r_j * G + H_i.

2. Compute the challenges, for each input j:

   ~~~
   U   = ctx || inputs || outputs || C_1 || ... || C_m
   u_j = HashToScalar("shuffle u", U || uint32(j))
   ~~~

   where inputs and outputs are all ciphertexts, A then B, in order.
   Let u'_i = u_psi(i).

3. Build the commitment chain. Let Ch_0 = H. For each i, pick a random
   Scalar rh_i and set `Ch_i = rh_i * G + u'_i * Ch_(i-1)`.

4. Pick random Scalars w1, w2, w3, w4, and wh_i and wp_i for each i.
   Compute, where (At_i, Bt_i) is output i:

   ~~~
   T1  = w1 * G
   T2  = w2 * G
   T3  = w3 * G + sum(wp_i * H_i)
   T4A = sum(wp_i * At_i) - w4 * G
   T4B = sum(wp_i * Bt_i) - w4 * PK
   Th_i = wh_i * G + wp_i * Ch_(i-1)
   c = HashToScalar("shuffle c", U || Ch_1 || ... || Ch_m ||
         PK || T1 || T2 || T3 || T4A || T4B ||
         Th_1 || ... || Th_m)
   ~~~

5. Compute the responses. Let `v_m = 1`, and `v_(i-1) = u'_i * v_i`
   for i from m down to 1.

   ~~~
   s1  = w1 + c * sum(r_j)
   s2  = w2 + c * sum(rh_i * v_i)
   s3  = w3 + c * sum(r_j * u_j)
   s4  = w4 + c * sum(s_i * u'_i)
   sh_i = wh_i + c * rh_i
   sp_i = wp_i + c * u'_i
   ~~~

~~~ tls-presentation
struct {
    Element C<V>;
    Element Ch<V>;           /* Ch_1 .. Ch_m */
    Scalar c;
    Scalar s1;
    Scalar s2;
    Scalar s3;
    Scalar s4;
    Scalar sh<V>;
    Scalar sp<V>;
} ShuffleProof;

struct {
    Ciphertext deck<V>;
    ShuffleProof proof;
} DealShuffle;
~~~

Check: deck, C, Ch, sh and sp each have m entries. Then, with the input
deck as above and u_j computed as in step 2:

~~~
Cbar = sum(C_j) - sum(H_i)
Chat = Ch_m - (product of all u_j) * H
Ctil = sum(u_j * C_j)
Ap   = sum(u_j * A_j)
Bp   = sum(u_j * B_j)
T1   = s1 * G - c * Cbar
T2   = s2 * G - c * Chat
T3   = s3 * G + sum(sp_i * H_i) - c * Ctil
T4A  = sum(sp_i * At_i) - s4 * G - c * Ap
T4B  = sum(sp_i * Bt_i) - s4 * PK - c * Bp
Th_i = sh_i * G + sp_i * Ch_(i-1) - c * Ch_i
~~~

The proof is valid if c equals the hash of step 4 computed with these
values.

When round 1 closes, the last participant's deck is the shuffled deck.
Position p, from 0 to m-1, is its entry p.

## Deal Rounds

Rounds 2 and later are open rounds, called deal rounds. In each, every
participant contributes the same list of targets, and its decryption
shares for them.

~~~ tls-presentation
struct {
    uint32 position;
    uint32 recipient;        /* 0xFFFFFFFF means public */
} DealTarget;

struct {
    Element D;
    Scalar c;
    Scalar z;
} DealShare;

struct {
    DealTarget target;
    optional<DealShare> share;
} DealItem;

struct {
    DealItem items<V>;
} DealRound;
~~~

A participant with key pair (y, Y) computes its share for position p,
whose ciphertext is (A, B), and proves it correct:

~~~
D = y * A
r = random Scalar
c = HashToScalar("share", ctx || Y || A || D || r * G || r * A)
z = r + c * y
~~~

Here ctx has the participant's leaf index, the deal round number and
index p. A participant includes a share for every target except one
dealt privately to itself. A recipient never publishes its share for a
card dealt to it privately. It computes that share itself.

Check, for each body in a deal round:

1. If another body in the round is already stored, the list of targets
   is the same, in the same order.
2. Each position is less than m and appears once.
3. Each recipient is a participant's leaf index, or 0xFFFFFFFF.
4. No target deals privately a position that an earlier deal round
   dealt privately, or dealt in public.
5. A share is present if and only if the recipient is not the
   contributor.
6. Each share verifies: with R1 = z * G - c * Y and
   R2 = z * A - c * D, c = HashToScalar("share", ctx || Y || A || D ||
   R1 || R2).

When a deal round closes, each member decrypts, for each target it may
read, M = B - (sum of all participants' D). That is every public
target, and every target dealt privately to the member itself, using
its own share. The card is the k with M_k = M. The member passes the
cards it learned, and the list of targets, to the application. With
valid proofs, some k always matches.

A deal round in which the targets list is empty ends the run.

A card dealt privately can later be shown, by a deal round that deals
the same position in public. Its holder then publishes its share too.


# Security Considerations

The deck order stays hidden from any set of participants that leaves
out at least one honest shuffler, under the decisional Diffie-Hellman
assumption. The shuffle proof shows that each shuffle is a permutation
and re-encryption of its input, under the discrete logarithm
assumption in the random oracle model {{TW10}}. The generators come
from hashing, so no participant knows a relation between them.

A card dealt privately to participant q stays hidden from every other
set of participants, because decryption needs q's share. This holds
even if all others collude.

Check 4 prevents a leak. If a position were dealt privately to q and then to r,
the shares published in the two rounds together would include every
participant's share. Every member could then read the card.

A participant that does not contribute to a deal round blocks the
game, and is blamed when the run aborts. A threshold joint key would
let the game go on without it, but would let a threshold of colluders
read any card. That is left to a later profile.

The state grows by about 2m elements and 2m scalars per shuffle, and
about 100 bytes per share. For a 52-card deck and six participants the
shuffles take about 60 kilobytes.

A cheaper variant uses commutative encryption with no shuffle proofs.
Each participant reveals its keys at the end, and every member then
checks every shuffle. Cheating is caught only after the game. Every
card must then be encoded as a quadratic residue. Otherwise an
encrypted card leaks its Legendre symbol, which is the known flaw in
the original commutative-encryption protocol. This document does not
specify that variant.

# IANA Considerations

This document has no IANA actions. {{ZTCORE}} assigns
profile number 3 of its public key run component to this
profile.

--- back

# Open Issues

1. Should a threshold joint key be a parameter, so a game can go on
   without a participant who stops? The component now carries a quorum
   per round, which is what such a variant needs from it: its deal
   rounds would close on k shares. What is left is the distributed key
   generation that makes k shares sufficient, and the collusion bound
   it brings, since a threshold key is secret against fewer than k
   participants rather than against all but one.
2. Should members keep only the last shuffled deck in the group
   state, to save space?


# Acknowledgments
{:numbered="false"}

TODO.
