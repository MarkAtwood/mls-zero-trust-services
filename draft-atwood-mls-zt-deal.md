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
  RFC9380:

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
that only their recipients can see. A card can also be dealt to every
participant except one, which is how a game seats a card facing out,
and a participant can pass a card it holds to another. This is mental
poker, with verifiable shuffles. It is a profile of the public key run
component of the serverless zero-trust services framework for MLS.

--- middle

# Introduction

Card games, secret sortition, Secret Santa and secret slot assignment
all need a deck that no participant can see into, and cards that only
their holders can read. This document specifies that as profile 3 of
the public key run component of {{ZTCORE}}.

Two games want the opposite of a private card. Hanabi and Indian Poker
seat a card so that its holder is the one participant who cannot read
it. Others move a card between hands: Hearts passes three cards before
play, and the player that passed them still knows what they were. Both
are dealt by the same construction, and {{deals}} and {{pass}} specify
them.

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

Cards facing out:
: Give each participant a card that every other participant reads and
  it does not, as Hanabi and Indian Poker do. The card is dealt with
  the to_all_but_one kind of {{deals}}, excluding its holder.

Passing a held card:
: Move a card from one hand to another, as Hearts does before play.
  The holder passes it with {{pass}}. A pass adds a reader rather than
  moving the card: the passer goes on knowing what it passed, which is
  what Hearts wants.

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
    uint8 except_deals;
} DealParameters;
~~~

cards is the deck size m, from 2 to 1024. Cards are numbered 0 to m-1.
The application gives each number its meaning, such as a suit and a
rank.

except_deals is 1 if the run deals any card to every participant but
one, and 0 if it does not. Only such a deal needs the exclusion keys
that round 0 then carries, so a run that deals only to one participant
or in public sets it to 0 and sends none. A member rejects any other
value, and rejects 1 when there are fewer than three participants:
with two, every participant but one is the other one, which to_one
already deals to.

## Notation

The group, G, Ne, Ns, Element and Scalar are those of {{ZTCORE}}: a
group of prime order chosen by the group's MLS cipher suite, so that
this profile needs no curve the cipher suite has not already given it.
A member rejects a body in which an Element does not decode, or a
Scalar is not less than the group order.

~~~ tls-presentation
opaque Element[Ne];
opaque Scalar[Ns];
~~~

The run context is

~~~
RunCtx = group_id || run_id
~~~

with each field encoded as `opaque<V>`. HashToScalar and
HashToElement are those of {{ZTCORE}}, which takes them from
{{RFC9380}} for the cipher suite's curve, with "MLS ZT deal " prefixed
to the label so that a value derived for this profile is derived for no
other. uint32(i) is i as 4 bytes in network byte order.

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

The exclusion key of the participant at leaf index e is a random
32-byte secret K_e, held by every other participant and not by e. Its
commitment, and the key and nonce that seal a share under it, are:

~~~
base  = RunCtx || uint32(e) || K

KeyCommit(e, K) = Hash("exclusion", base)[0..31]
key             = Hash("seal key", base)[0..Nk-1]
nonce           = Hash("seal nonce", base || uint32(l) ||
                       uint32(t) || uint32(x))[0..Nn-1]
~~~

Here Hash(label, data) is the SHA-512 hash of "MLS ZT deal ", the label
and data, concatenated; Nk and Nn are the key and nonce sizes of the
AEAD of the group's cipher suite; and l, t and x are the leaf index,
round and item index of the share being sealed, as in its proof
context, so that no nonce is used twice. Sealing a DealShare under K_e
encrypts its serialization with that AEAD, that key and that nonce,
with the share's proof context as additional authenticated data.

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
    uint32 recipient;
    opaque encrypted_key<V>;
} ExclusionShare;

struct {
    uint32 excluded;
    opaque commitment[32];
    ExclusionShare shares<V>;
} ExclusionKey;

struct {
    Element Y;
    Scalar c;
    Scalar z;
    ExclusionKey keys<V>;
} DealKey;
~~~

keys is empty when except_deals is 0.

When except_deals is 1, every participant needs an exclusion key, and
each has exactly one generator: for the participant with the lowest
leaf index the generator is the participant with the second lowest,
and for every other participant it is the participant with the lowest.
A generator picks a random K for each participant e it generates for,
publishes KeyCommit(e, K), and sends K to each participant in the
complement of e other than itself:

~~~
encrypted_key = SafeEncryptWithLabel(leaf_key, ComponentID,
                                    "deal exclusion key",
                                    RunCtx || uint32(e), K)
~~~

leaf_key is that participant's leaf HPKE public key in the epoch the
proposal is sent in. The generator sends K to neither e nor itself; it
holds its own copy.

Check: Y is not the identity, and
c = HashToScalar("key", ctx || Y || (z * G - c * Y)). Further, keys is
empty unless except_deals is 1 and the contributor is a generator, in
which case it holds one entry for each participant the contributor
generates for, in leaf index order, and each entry's shares hold one
entry for each participant other than its excluded participant and the
contributor, sorted by recipient with no duplicates.

A participant that unseals an exclusion key whose KeyCommit does not
match the published commitment complains, as {{complaints}} says. It
MUST do so before using the key.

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

## Deal Rounds {#deals}

Rounds 2 and later are open rounds. Each is a deal round or a pass
round ({{pass}}), and the first body stored in it says which. In a
deal round every participant contributes the same list of targets, and
its decryption shares for them.

~~~ tls-presentation
enum {
    reserved(0),
    deal(1),
    pass(2),
    (255)
} RoundKind;

enum {
    reserved(0),
    to_public(1),
    to_one(2),
    to_all_but_one(3),
    (255)
} DealKind;

struct {
    uint32 position;
    DealKind kind;
    uint32 leaf;         /* the recipient, or the participant that
                            cannot read; 0xFFFFFFFF for to_public */
} DealTarget;

struct {
    Element D;
    Scalar c;
    Scalar z;
} DealShare;

struct {
    DealTarget target;
    optional<DealShare> share;   /* in the clear */
    opaque sealed_share<V>;      /* sealed under an exclusion key */
} DealItem;

struct {
    RoundKind kind;              /* deal */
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
index p. Which field carries that share depends on the target's kind:

to_public:
: Every participant fills share. Every member reads the card.

to_one:
: Every participant except the recipient fills share. The recipient
  fills neither field and computes its own share, which is the one
  share nobody else has, and is why the card is its alone.

to_all_but_one:
: The participant named by leaf fills share, in the clear: its own
  share tells it nothing it did not already hold. Every other
  participant fills sealed_share with its share sealed under that
  participant's exclusion key, and leaves share absent. Every
  participant but the one named then reads the card.

Check, for each body in a deal round:

1. If another body in the round is already stored, the kind and the
   list of targets are the same, in the same order.
2. Each position is less than m and appears once.
3. Each target's leaf is a participant's leaf index, except that it is
   0xFFFFFFFF when the kind is to_public. A kind of to_all_but_one
   appears only when except_deals is 1.
4. A position that an earlier deal round dealt appears again only
   with the kind to_public. Dealing it a second time to a reader would
   leak it: the shares published by the two rounds would together be
   every participant's share, and every member could then read the
   card. Showing it is the one safe repeat, and {{pass}} is how a card
   reaches a second reader.
5. Each item fills exactly the one of share and sealed_share that its
   target's kind requires, and leaves the other absent or empty.
6. Each share in the clear verifies: with R1 = z * G - c * Y and
   R2 = z * A - c * D, c = HashToScalar("share", ctx || Y || A || D ||
   R1 || R2).

A member outside the complement cannot check a sealed share, and does
not try. A participant in the complement checks each share it unseals
by the same check 6, and complains if one fails ({{complaints}}).

When a deal round closes, each member decrypts, for each target it may
read, M = B - (sum of all participants' D). That is every to_public
target; every to_one target dealt to the member itself, using its own
share; and every to_all_but_one target that does not name the member,
using the shares it unseals with that participant's exclusion key
together with that participant's share in the clear. The card is the k
with M_k = M. The member passes the cards it learned, and the list of
targets, to the application. With valid proofs, some k always matches.

A deal round in which the targets list is empty ends the run.

A card dealt to one participant, or to all but one, can later be shown,
by a deal round that deals the same position to_public. Every
participant then publishes its share in the clear, including any that
held the card.

## Pass Rounds {#pass}

A pass round gives a card that one participant holds to another.
Hearts needs it: each player chooses three cards from its hand and
passes them before play begins.

Check 4 of {{deals}} forbids dealing the position again, so a pass
does not deal it. Every share but the holder's is already in the group
state in the clear, from the round that dealt the card. The holder
therefore sends the one share the new reader lacks, and sends it to
that reader alone.

~~~ tls-presentation
struct {
    uint32 position;
    uint32 recipient;
    opaque sealed_share<V>;
} PassItem;

struct {
    RoundKind kind;          /* pass */
    PassItem items<V>;
} PassRound;
~~~

A participant passes position p with

~~~
sealed_share = SafeEncryptWithLabel(leaf_key, ComponentID,
                                    "deal pass", ctx, share)
~~~

where share is its own DealShare for p, computed as in {{deals}}, ctx
is its proof context with the pass round number and the item index, and
leaf_key is the recipient's leaf HPKE public key in the epoch the
proposal is sent in.

Check, for each body in a pass round:

1. If another body in the round is already stored, its kind is pass.
   The lists of items are not compared: in a pass round each
   participant chooses its own.
2. Each position was dealt to the contributor by an earlier deal
   round, or passed to the contributor by an earlier pass round, and
   appears once in this body.
3. Each recipient is a participant's leaf index, and is not the
   contributor.
4. sealed_share is not empty.

A participant with nothing to pass contributes an empty list of items.
The round still needs a body from every participant to close.

When a pass round closes, each recipient unseals the shares addressed
to it, checks each by check 6 of {{deals}}, reads those cards, and
passes them and their positions to the application. A recipient that
finds a share which does not verify complains ({{complaints}}).

A pass adds a reader. It does not move the card: the participant that
passed it computed a share and goes on being able to read it. That is
what Hearts wants, where a player remembers what it passed. A game
that needs the passer to forget cannot have it from this profile.

This profile does not make the choice of what to pass simultaneous.
Every body in a pass round is in the group state as it arrives, so a
participant that contributes later can see which positions it is being
passed, and can unseal them, before choosing its own. A game that
needs the choices to be simultaneous, as Hearts does, commits to its
positions with the commit-reveal component of {{ZTCORE}} before the
pass round, and the pass round then carries only the delivery.

## Complaints {#complaints}

Every value a deal round publishes in the clear is checked by every
member, so nothing in {{deals}} needs a complaint: a body that fails a
check is rejected and never stored. A sealed value is different. Only
its reader can check it, so a participant that seals a share which does
not verify, or an exclusion key that does not match its commitment, is
caught by nobody else.

~~~ tls-presentation
enum {
    reserved(0),
    bad_share(1),
    bad_exclusion_key(2),
    (255)
} DealComplaintKind;

struct {
    DealComplaintKind kind;
    uint32 round;
    uint32 item;
    select (DealComplaint.kind) {
        case bad_share:         DealShare share;
        case bad_exclusion_key: opaque key[32];
    };
} DealComplaint;
~~~

The evidence of a complaint is a DealComplaint. A member checks one by
unsealing nothing: it takes the value the complainer published and
checks it against what the accused's slot holds.

bad_share:
: The accused's slot in that round holds an item at that index whose
  reader is the complainer, and check 6 of {{deals}} fails for the
  share given.

bad_exclusion_key:
: The accused's slot in round 0 holds an exclusion key whose shares
  name the complainer at that index, and KeyCommit of the key given
  does not match the commitment published with it.

If the check holds the run aborts and the accused is blamed. If it
does not, the complaint is rejected, and the run goes on.

A complaint publishes the value it complains about, which is the cost
of making one. For a bad share the cost falls on a complainer that is
wrong: a share that does verify is the share that completes the card,
so every member can then read the card the complainer was passed. A
complainer that is right has published a share that decrypts nothing,
and the run ends anyway.


# Security Considerations

The deck order stays hidden from any set of participants that leaves
out at least one honest shuffler, under the decisional Diffie-Hellman
assumption. The shuffle proof shows that each shuffle is a permutation
and re-encryption of its input, under the discrete logarithm
assumption in the random oracle model {{TW10}}. The generators come
from hashing, so no participant knows a relation between them.

A card dealt to participant q stays hidden from every other set of
participants, because decryption needs q's share. This holds even if
all others collude.

A card dealt to every participant but one is hidden from that one only
because something is kept from it, and that is a stronger requirement
than it sounds. The excluded participant is a member of the group and
reads everything the group state holds, and it can compute its own
share. So if every other share were in the group state in the clear it
could read the card, and no arrangement of public values avoids this:
whatever the complement can compute from the group state, the excluded
participant can compute too. An except deal therefore needs a channel
that the complement reads and the excluded participant does not. The
exclusion key is that channel, and it is why a card dealt to all but
one costs a key per participant while a card dealt to one costs
nothing beyond the deal.

Each exclusion key has one generator, which could send different keys
to different members of the complement, or send the key to the
excluded participant. The commitment catches the first: a complement
member checks KeyCommit before using the key, and complains if it does
not match, so a generator that equivocates is blamed and the run ends.
Nothing catches the second, and nothing needs to. A complement member
that wants the excluded participant to know its card can simply tell
it the card. An except deal keeps a card from a participant that
follows the protocol and reads the group state; it cannot keep it from
a participant that one of its readers chooses to tell. That is the
bargain Hanabi makes at a table, and the protocol makes the same one.

A sealed share is the only value in this profile that one member can
check and another cannot, which is why {{complaints}} exists and why
nothing before this needed it. A holder that seals a share which does
not verify has not stolen anything: it has refused to pass the card,
in a way its recipient can prove.

A pass adds a reader rather than moving a card, as {{pass}} says. A
participant that has held a card can read it for the rest of the run,
and a game whose rules depend on the giver forgetting cannot be built
on this profile.

A recipient MUST retain the leaf HPKE private key of the epoch in
which a sealed share or an exclusion key was sent to it until it has
unsealed that value. Ordinary MLS operation deletes that key when the
member next updates its leaf, and a member that has deleted it cannot
read what was sent, which ends the run as surely as a participant that
stopped.

Check 4 prevents a leak. If a position were dealt privately to q and then to r,
the shares published in the two rounds together would include every
participant's share. Every member could then read the card.

A participant that does not contribute to a deal round blocks the
game, and is blamed when the run aborts. A threshold joint key would
let the game go on without it, but would let a threshold of colluders
read any card. That is left to a later profile.

The state grows by about 2m elements and 2m scalars per shuffle, and
about 100 bytes per share. For a 52-card deck and six participants the
shuffles take about 60 kilobytes. Exclusion keys cost one commitment
and n - 2 HPKE ciphertexts per participant, once, for n participants.
A card dealt to all but one costs the same n - 1 shares as a card dealt
to one, sealed rather than in the clear, plus the AEAD overhead on each.
A pass costs one HPKE ciphertext.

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
3. Should a target be able to name an arbitrary set of readers, rather
   than one participant, all of them, or all but one? The construction
   is the same with a key per set. Nothing in the survey of games
   behind this profile asks for it: the sets those games read with are
   a hand, a hand facing out, and the table.
4. Should a position be returnable to the deck and shuffled again, as
   the court deck of Coup needs? The shuffle proof over the returned
   positions alone is the same proof over a shorter list, but the
   returned positions must then be dealt a second time, which check 4
   of {{deals}} forbids. Either the check needs an exception for a
   position that was shuffled again, or such a deck needs fresh
   positions and a deck large enough to hold them.
5. Should a pass be able to remove the passer as a reader? Not by this
   construction: the passer computed a share and cannot be made to
   forget it. A game that needs it would have to deal the card again
   from a reshuffled deck, which is open issue 4.


# Acknowledgments
{:numbered="false"}

The shuffle and the proofs it rests on are prior work, credited where
each is introduced. This document states them as a profile of the
public key run component of {{ZTCORE}}, whose rounds and checks it
reuses rather than restates.
