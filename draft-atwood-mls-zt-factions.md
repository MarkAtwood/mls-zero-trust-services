---
title: Hidden Audiences for MLS Groups
abbrev: MLS Hidden Audiences
category: exp
docname: draft-atwood-mls-zt-factions-00
submissiontype: IETF
number:
date:
v: 3
ipr: trust200902
area: Security
workgroup: Messaging Layer Security
keyword:
- MLS
- hidden roles
- secret factions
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
  ZTDEAL:
    title: Shuffle and Deal for MLS Groups
    author:
    - name: Mark Atwood
    date: 2026
    refcontent: Work in Progress, Internet-Draft, draft-atwood-mls-zt-deal-00

informative:
  TW10:
    title: Proofs of Restricted Shuffles
    author:
    - name: Bjoern Terelius
    - name: Douglas Wikstroem
    date: 2010
    refcontent: AFRICACRYPT 2010, LNCS 6055
  HANDSHAKE:
    title: Secret Handshakes from Pairing-Based Key Agreements
    author:
    - name: Dirk Balfanz
    - name: Glenn Durfee
    - name: Narendar Shankar
    - name: Diana Smetters
    - name: Jessica Staddon
    - name: Hao-Chi Wong
    date: 2003
    refcontent: IEEE Symposium on Security and Privacy 2003

--- abstract

This document specifies how members of a Messaging Layer Security (MLS)
group give each other secret roles, and how the holders of one role find
each other without anyone else learning who they are. The audience for a
message is itself the secret. It is a profile of the public key run
component of the serverless zero-trust services framework for MLS, and
it is built from the shuffle and deal profile with no new cryptographic
assumption.

--- middle

# Introduction

A private deal sends a card to a participant the group can name. Some
applications need the opposite: a message whose audience is a set the
group must not be able to name, and whose members do not know each other
until the protocol tells them.

Hidden-role games are the clearest case. In The Resistance and in
Werewolf a few of the players are given a secret side, and those players
must learn who their fellows are while everyone else learns nothing.
Avalon adds a player who reads that audience without belonging to it.
Outside games, the same shape is a committee whose members must find one
another without the membership being published, or a set of auditors who
must coordinate without being identifiable.

This is the problem that {{HANDSHAKE}} calls a secret handshake, and
pairing-based constructions for it need a credential authority this
framework does not have. This document takes a different route and needs
no new assumption: it deals every participant a key along with its role,
arranging the deck so that the participants who must find each other are
dealt the same key, and then has everyone publish one indistinguishable
ciphertext under the key they were dealt. Whose ciphertext a participant
can open is its audience. This document specifies that as profile 5 of
the public key run component of {{ZTCORE}}.

The whole construction is the shuffle and deal of {{ZTDEAL}} with three
additions: a deck whose cards are tuples rather than single ciphertexts,
card values that no participant knows, and a round in which everybody
posts. The shuffle proof, the deal and the key generation are those of
{{ZTDEAL}} unchanged.

# Applications

Hidden roles that know each other:
: Give k of n participants a secret role, and let the k find each other
  while the rest learn nothing. The Resistance, Werewolf, Mafia and
  Secret Hitler are this. The deck gives the k cards one shared element.

A role that reads an audience it is not in:
: Avalon's Merlin knows who the spies are and must not be known to them.
  Its card reads with the spies' element and writes under one of its own.

Hidden roles that do not know each other:
: Most roles are like this, including the majority side of every game
  above. Each such card gets an element of its own, so its holder can
  read nobody, which is what the game needs.

A committee that must not be published:
: Members learn who else is on the committee and no one else does. The
  group can still prove that the committee has the size it was declared
  to have, because the shape of the deck is public.

# Conventions and Definitions

{::boilerplate bcp14-tagged}

This document uses the terms of {{ZTCORE}}, {{ZTDEAL}}, {{RFC9420}} and
{{I-D.ietf-mls-extensions}}. Data structures use the TLS presentation
language as extended by {{RFC9420}}. The group is that of
{{ZTCORE}}, chosen by the group's MLS cipher suite. Element, Scalar,
Hash, HashToScalar,
HashToElement, RunCtx, the proof context ctx, Ciphertext, re-encryption
and the card encoding M_k are those of {{ZTDEAL}}.

Nk and Nn are the key and nonce sizes of the AEAD of the group's cipher
suite.

# Hidden Audience Profile {#factions}

## Function

Each participant is dealt one card. A card carries a role, which its
holder reads and nobody else does, and two secret elements: the one its
holder reads with, and the one its holder writes under. Participants
that must find each other are dealt the same element; participants that
must find nobody are each dealt an element of their own.

A card value cannot be a public card encoding. Every member computes
M_k, so a key derived from one is a key every member holds. The elements
in this profile are therefore contributed jointly and known to no
participant, while the shape of the deck -- how many cards carry which
role, and which of them share an element -- stays public and checkable.

A member MUST reject a Commit carrying a body that fails the check for
its round, as {{ZTCORE}} requires. A participant MUST generate every
random value in this profile with a cryptographically secure random
number generator.

## Parameters

The profile number is 5.

Every round of this profile has a quorum of the number of participants:
every participant contributes to every round. A participant that stops
ends the run, as in {{ZTDEAL}}.

~~~ tls-presentation
struct {
    opaque name<V>;
} RoleName;

struct {
    uint8 role;              /* index into roles */
    uint16 read;             /* element this card reads with */
    uint16 write;            /* element this card writes under */
} FactionCard;

struct {
    uint16 elements;         /* how many secret elements, q */
    RoleName roles<V>;
    FactionCard cards<V>;
} FactionParameters;
~~~

roles names the roles the deck deals, and a card's role is an index into
it. cards is the deck, one card per participant, and a member rejects
parameters in which their counts differ. elements is q, from 1 to 1024,
and a member rejects a card whose read or write is not less than q.

The parameters are the public shape of the run. Anyone reading them
knows that two cards carry the role "spy" and share one element, and
that three carry "resistance" and share none. What the parameters do not
say, and nothing says, is which participant is dealt which card.

## Rounds

| Round | Kind | Contents |
|---|---|---|
| 0 | open | Run keys, as {{ZTDEAL}} |
| 1 | open | Contributions to the q secret elements |
| 2 | turn | Shuffles of the deck |
| 3 | open | The deal, as {{ZTDEAL}} |
| 4 | open | One post per participant |
{: title="Rounds of the hidden audience profile"}

## Round 0: Keys

Round 0 is the key round of {{ZTDEAL}} unchanged: each participant
publishes Y with a proof that it knows y, and when the round closes
every member computes the joint key PK as the sum of all Y.

## Round 1: Elements {#elements}

This is an open round. Each participant contributes one encryption of a
random element for each of the q elements, in order, with a proof that
it knows both the plaintext's discrete logarithm and the encryption
randomness.

~~~ tls-presentation
struct {
    Ciphertext ct;
    Scalar c;
    Scalar za;
    Scalar zb;
} ElementContribution;

struct {
    ElementContribution contributions<V>;
} ElementRound;
~~~

A participant computes its contribution to element a as:

~~~
x = random Scalar
s = random Scalar
A = s * G
B = x * G + s * PK
u = random Scalar
w = random Scalar
T1 = w * G
T2 = u * G + w * PK
c  = HashToScalar("element", ctx || PK || A || B || T1 || T2)
za = u + c * x
zb = w + c * s
~~~

Here ctx has the participant's leaf index, round 1 and index a.

Check, for each body in round 1: it holds exactly q contributions, and
for each, with T1 = zb * G - c * A and
T2 = (za * G + zb * PK) - c * B,
c = HashToScalar("element", ctx || PK || A || B || T1 || T2).

When round 1 closes, every member computes the ciphertext of element a
as the sum of the a-th contribution of every participant, componentwise.
The plaintext of that ciphertext is the sum of the contributed
plaintexts. Every member can compute the ciphertext; no participant can
compute the plaintext, because it knows one term of the sum and the rest
are encrypted.

## Round 2: Shuffles {#shuffles}

This is a turn round. The starting deck is computed by every member and
sent by no participant. Card k, for k = 0 to n-1, is the tuple

~~~
( (identity, M_r), C_read, C_write )
~~~

where r is cards[k].role, M_r is the card encoding of {{ZTDEAL}} for the
role index r, and C_read and C_write are the ciphertexts of the elements
cards[k].read and cards[k].write from {{elements}}. A deck of n cards of
width w = 3 is therefore 3n ciphertexts, and two cards that share an
element start as equal ciphertexts in that component.

Each participant in turn shuffles the deck as in Section "Round 1:
Shuffles" of {{ZTDEAL}}, whose proof is that of {{TW10}}, with these
differences and no others:

* A card is a tuple of w ciphertexts, and the permutation psi moves
  whole cards. Output card i is card psi(i), each of whose components is
  re-encrypted under its own random Scalar s_i_d.
* The terms T4A, T4B and the response s4 are computed once per
  component, over that component's ciphertexts, each with a blinding
  w4_d of its own. Writing out_i_d for component d of output card i, and
  wp_i and up_i for the announcement and the permuted challenge of
  {{ZTDEAL}}, the per-component terms are:

~~~
T4A_d = (sum over i of wp_i * out_i_d.A) - w4_d * G
T4B_d = (sum over i of wp_i * out_i_d.B) - w4_d * PK
s4_d  = w4_d + c * (sum over i of s_i_d * up_i)
~~~

* The challenge c takes all w of T4A and then all w of T4B, in component
  order, where the width-one proof takes one of each; and the
  serializations of the input and output decks run over every component
  of every card in order.
* The verifier recomputes T4A_d and T4B_d from s4_d and that component's
  input ciphertexts, and accepts only if the challenge matches.

Everything else is computed once and shared across the components: the
permutation commitment C, the challenges u, the commitment chain Ch, the
terms T1, T2, T3 and Th, and the responses s1, s2, s3, sh and sp.
Sharing them is not an optimization. It is what binds every component to
one permutation, and {{security}} says what goes wrong without it.

## Round 3: The Deal

This is the deal round of {{ZTDEAL}}, with every card dealt to one
participant. A card of width w occupies w positions, numbered k * w + d
for component d of card k, and the round names all w positions of each
card with the same recipient and the kind to_one.

Check, in addition to the checks of {{ZTDEAL}}: the targets name every
position of every card exactly once; the w positions of a card name the
same recipient; and each participant is the recipient of exactly one
card.

When the round closes, each participant decrypts its own card. Its role
is the r whose M_r equals the first component; a member rejects a run in
which no role matches. The second and third components are the elements
it reads with and writes under. The application is told the role. The
elements are not the application's business: they are keys.

## Round 4: Posts {#posts}

This is an open round. Every participant publishes one post, which is an
AEAD ciphertext under the key its card writes with, over an empty
plaintext.

~~~ tls-presentation
struct {
    opaque post<V>;
} PostRound;
~~~

For a participant whose slot in this round is slot and whose write
element is E:

~~~
key   = Hash("faction key", RunCtx || E)[0..Nk-1]
nonce = Hash("faction nonce", RunCtx || uint32(slot))[0..Nn-1]
aad   = RunCtx || uint32(slot)
post  = AEAD(key, nonce, aad, empty)
~~~

The plaintext is empty because whether a post opens at all is the whole
of its content, and the slot it sits in already names the participant
that wrote it. The nonce takes the slot, so two participants that write
under the same element never use one nonce twice.

Check, for each body in round 4: post is the length of an AEAD
ciphertext over an empty plaintext for the group's cipher suite. A
member cannot check anything else about a post, and does not try: a post
it cannot open is indistinguishable from random to it, which is the
point.

When round 4 closes, each participant derives the key of its read
element in the same way and tries to open the post in every slot,
including its own. The slots that open are its audience. It passes their
leaf indices to the application.

A participant whose read and write elements are the same opens its own
post. One whose read element differs from its write element, as Avalon's
Merlin has, does not. Neither fact is visible to anyone else.

# Security Considerations {#security}

The security of the shuffle, the deal and the joint key is that of
{{ZTDEAL}}, which this profile uses unchanged except for the width of
the deck. What follows is what this profile adds.

**A public card cannot be a key.** The card encoding of {{ZTDEAL}} is a
hash, so every member computes every M_k. A faction key derived from one
would be held by every member, including the participants it is meant to
exclude. This is why {{elements}} exists, and it is the whole reason this
profile is not simply a deal of role cards.

**Why the contributions carry a proof of knowledge.** Without one, the
last participant to contribute to an element can force its value. The
ciphertexts are homomorphic, so that participant can set its
contribution to an encryption of the identity minus the sum of the
others' ciphertexts, which it can compute without knowing their
plaintexts. The element would then be the identity, a value every member
knows, and the faction key derived from it would be public. The proof of
knowledge of x stops this: a participant cannot prove knowledge of the
discrete logarithm of a value it derived by subtracting ciphertexts it
cannot open.

**Why the role and the keys are shuffled together.** A participant's
role and its elements must come from the same card. If a prover could
commit to one permutation and apply another to a component, it could
deal a participant one card's role and another card's key: a participant
told it is on the majority side while holding the minority's key, which
every member of that minority would then count as one of their own. The
permutation commitment, its challenges and the commitment chain are
shared across the components for exactly this reason, and a prover that
applies a different permutation to any component fails the check.

**What the posts reveal.** Every slot in round 4 carries a post of the
same length, and every participant contributes one, so neither
contributing nor the size of what is contributed says anything about a
role. A participant learns which slots share its read element and
nothing else: it cannot tell whether a post it failed to open was
written under one element or another, nor how many distinct elements the
posts it could not open were written under.

**What a reader can do.** A participant that holds an element can both
read and write with it unless its card separates the two. This is why a
card carries a read element and a write element rather than one element:
a role that must read an audience without being taken for a member of it
needs an element to write under that nobody reads. A participant whose
read and write elements are the same can post as a member of its
audience, which for a faction that knows itself is correct and for a
reader like Merlin would not be.

**A faction of one learns nothing from the channel.** Its element is its
own, so the only post it opens is its own, which is what a participant
with no audience sees. Such a participant learns its role from the role
component of its card and from nothing else. A deck in which every
faction has at least two members could omit the role component, but this
profile does not: a participant that cannot tell its own role from a
participant with no fellows is a participant that cannot play.

**What this profile does not do.** It does not keep a faction member
from telling an outsider: any participant can publish what it was dealt,
and no protocol can stop it. It does not prove non-membership. A
participant that was not dealt the spy element cannot demonstrate that,
because the only evidence is the absence of a key, and absence is not
evidence a verifier can check. Where an application needs an accusation
to carry weight, it needs a proof of non-possession, which is an open
issue of this document and of {{ZTCORE}}.

**Collusion.** All participants together know every element, as all
participants together know the joint key's secret. A coalition of fewer
than all of them knows no element it was not dealt.

**State size.** Round 1 costs q ciphertexts and q proofs per
participant, about 200 bytes each. The deck is 3n ciphertexts and each
shuffle is about three times the size of a width-one shuffle over n
cards. Round 4 costs one AEAD tag per participant. For ten participants
and six elements the whole run is a few tens of kilobytes, dominated by
the shuffles.

# IANA Considerations

This document has no IANA actions. {{ZTCORE}} assigns profile number 5
of its public key run component to this profile.

--- back

# Open Issues

1. Proof of non-possession. An application in which a participant is
   accused of holding a hidden role has no way for the accused to
   demonstrate otherwise. A construction would have to prove that a
   dealt ciphertext does not encrypt a given element, without revealing
   what it does encrypt, and without the prover being able to lie in the
   other direction.
2. Should the role component be optional? A deck in which every faction
   has at least two members gives each participant its role implicitly,
   because the posts it opens name its fellows. Dropping the component
   would cut the deck from width three to width two.
3. Reusing the channel. An application that needs the same audience over
   several rounds, as Werewolf does every night, can reuse the key with a
   fresh nonce per round. A participant removed from the group keeps the
   key it was dealt, so an application that removes participants needs
   either a new run or a re-keying round this document does not specify.
4. Whether the shuffle should carry its width in the run's parameters
   rather than being fixed at three by the card format, so that a future
   profile can share the same shuffle round.

# Acknowledgments
{:numbered="false"}

The constructions are credited where they are introduced. This
document states them as a profile of the public key run component of
{{ZTCORE}}.
