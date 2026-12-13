---
title: Standing Committed Values for MLS Groups
abbrev: MLS Standing Values
category: exp
docname: draft-atwood-mls-zt-standing-00
submissiontype: IETF
number:
date:
v: 3
ipr: trust200902
area: Security
workgroup: Messaging Layer Security
keyword:
- MLS
- commitments
- hidden score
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
  RFC9496:

informative:
  PEDERSEN:
    title: Non-Interactive and Information-Theoretic Secure Verifiable Secret Sharing
    author:
    - name: Torben Pryds Pedersen
    date: 1991
    refcontent: CRYPTO 1991, LNCS 576
  CDS94:
    title: "Proofs of Partial Knowledge and Simplified Design of Witness Hiding Protocols"
    author:
    - name: Ronald Cramer
    - name: Ivan Damgaard
    - name: Berry Schoenmakers
    date: 1994
    refcontent: CRYPTO 1994, LNCS 839

--- abstract

This document specifies a Messaging Layer Security (MLS) application
component that holds a value belonging to a member which no other member
can read: a balance, a score, a stock. The value is raised by public
amounts that need no proof, and by secret amounts each of which carries a
proof that it is one the group declared legal. It is opened at the end,
and anyone can check the opening against every change made along the way.
Unlike the services built on the public key run component, it is not a
run: it has no rounds and no end, and it outlives the epochs it is
changed in.

--- middle

# Introduction

The services of {{ZTCORE}} are runs. A run opens, its rounds close in
order, and it produces a result, after which it is finished. That shape
fits a shuffle, a ballot and a sum, and it does not fit a balance.

A balance is a value a member keeps. Settlers of Catan gives a player
victory points that the other players must not count until the game ends.
Ticket to Ride gives a player destination tickets that add to its score
if it built the route and take away from it if it did not, and which of
those happened stays secret all game. Power Grid gives a player money
that nobody else counts. Outside games, it is any running total that is
private to its holder and must still be auditable: an allowance, a quota,
a position.

None of these can be a run. The value is created once and changed many
times over many epochs, members join and leave while it stands, and there
is no round in which it closes. This document therefore specifies a third
application component rather than a fifth profile. It holds a Pedersen
commitment {{PEDERSEN}} per value, raises it homomorphically, and proves
each secret change is legal with a proof of partial knowledge
{{CDS94}}.

The design rests on one observation that removes most of the cost. A
commitment that starts at zero and is only ever raised by amounts from a
declared set has a total bounded by the number of raises, and the number
of raises is public. There is no need for a range proof, and no need for
a proof that the value is not negative.

# Applications

A hidden score:
: Each member holds a total that only it can read, and the group checks
  at the end that each total is the sum of the changes that were made to
  it. Settlers of Catan's victory points.

A hidden balance:
: As above, where most changes are public. A member paid in public and
  spending in public has a balance nobody can read, at the cost of no
  proof at all, because the commitment is homomorphic.

A secret contribution to a public total:
: Several members each raise their own value in secret, and the group
  checks that the values sum to an amount it knows, without learning any
  one of them. The commitments add up; so do the openings.

A quota or allowance:
: A value the group raises in public and the holder spends in secret,
  where the holder must show at the end that it never spent more than it
  had.

# Conventions and Definitions

{::boilerplate bcp14-tagged}

This document uses the terms of {{ZTCORE}}, {{RFC9420}} and
{{I-D.ietf-mls-extensions}}. Data structures use the TLS presentation
language as extended by {{RFC9420}}. The group is ristretto255
{{RFC9496}}, written additively, with Element and Scalar as {{ZTDEAL}}
defines them.

HashToScalar(label, data) is the Scalar obtained, as in Section 4.4 of
{{RFC9496}}, from the SHA-512 hash of "MLS ZT standing ", the label and
data, concatenated. HashToElement(label, data) is the Element obtained by
the element derivation of Section 4.3.4 of {{RFC9496}} from the SHA-512
hash of the same. uint32(i) and uint64(i) are i in network byte order.

# The Standing Value Component {#component}

## Component Data

~~~ tls-presentation
struct {
    uint8 negative;          /* 0 or 1 */
    uint64 magnitude;
} Amount;

struct {
    Amount allowed<V>;       /* the legal secret increments */
} IncrementSet;

enum {
    reserved(0),
    forfeit(1),
    retain(2),
    (255)
} OnDeparture;

struct {
    uint32 owner;          /* leaf index of the owning member */
    opaque label<V>;       /* what it counts */
    Element commitment;
    Amount public_total;   /* the public increments, summed */
    uint32 secret_updates; /* how many secret increments applied */
    IncrementSet allowed;
    OnDeparture on_departure;
    uint64 epoch;          /* epoch of the last change */
} StandingValue;

struct {
    StandingValue values<V>;
} StandingValueList;
~~~

The data field of the component's entry in the app_data_dictionary is a
StandingValueList, sorted by owner and then by label, with no duplicate
pair. A member rejects an Amount whose negative is not 0 or 1, or whose
magnitude is at least 2^63, and an IncrementSet that is empty, holds more
than 64 entries, or is not sorted ascending with no duplicates.

public_total and secret_updates are in the clear and are what make the
value auditable while it is still secret: {{bound}} shows that they bound
it.

## Notation

The commitment generators for a value are G, the group generator, and

~~~
H = HashToElement("gen", group_id || label)
~~~

with group_id and label each encoded as `opaque<V>`. A commitment to the
value v with the randomiser r is

~~~
C = v * G + r * H
~~~

where a negative v or r is the Scalar of its magnitude, negated.

H depends on the label and not on the owner, so that the commitments of
different members with the same label can be added. {{sum}} needs that,
and nothing needs a per-owner generator.

The proof context of a value is

~~~
ctx = group_id || label || uint32(owner)
~~~

with group_id and label each encoded as `opaque<V>`.

## Operations

~~~ tls-presentation
enum {
    reserved(0),
    create(1),
    public_increment(2),
    secret_increment(3),
    open(4),
    (255)
} StandingOperation;

struct {
    IncrementSet allowed;
    OnDeparture on_departure;
} StandingCreate;

struct {
    Element commitment;      /* the new commitment */
    Scalar c<V>;             /* one per entry in allowed */
    Scalar z<V>;             /* one per entry in allowed */
} StandingSecret;

struct {
    Amount value;
    Scalar randomiser;
} StandingOpen;

struct {
    StandingOperation operation;
    uint32 owner;
    opaque label<V>;
    select (StandingUpdate.operation) {
        case create:           StandingCreate create;
        case public_increment: Amount delta;
        case secret_increment: StandingSecret secret;
        case open:             StandingOpen open;
    };
    opaque signature<V>;
} StandingUpdate;
~~~

An AppDataUpdate proposal for this component carries one StandingUpdate.
Signatures use SafeSignWithLabel with the component's ComponentID:

~~~ tls-presentation
struct {
    opaque group_id<V>;
    uint64 epoch;            /* the epoch the proposal is sent in */
    uint32 sender;           /* leaf index of the signer */
    uint32 owner;
    opaque label<V>;
    StandingOperation operation;
    Element prior;           /* the commitment this replaces */
    Element next;            /* the commitment it leaves */
} StandingTBS;

signature = SafeSignWithLabel(signature_private_key, ComponentID,
                              "standing update", StandingTBS)
~~~

For create, prior is the identity. For open, next equals prior. A member
rejects a proposal whose prior is not the value's current commitment,
which is what keeps a proposal from being applied twice: once it has been
applied, the commitment it names is gone.

### create

Creates a value at zero. commitment is the identity Element, which
commits to zero with a zero randomiser, so every member can check the
starting point without being told anything. public_total is zero,
secret_updates is zero, and epoch is the epoch of the Commit that applies
it.

A member rejects a create for a pair of owner and label that already
exists, or whose owner is not a member of the group.

### public_increment

Adds a public amount. Every member computes the new commitment:

~~~
C' = C + d * G
~~~

for the Amount d, and adds d to public_total. There is no proof, and the
owner takes no part: the commitment is homomorphic, so a value can be
paid into by a member that cannot read it.

Any member may send a public_increment. Whether the amount is the one the
application's rules call for is the application's question, not this
component's, and {{authority}} says why that division is the right one.

### secret_increment

Raises the value by an amount the owner does not disclose, and proves
that the amount is one of the entries in allowed. Only the owner may send
one; a member rejects a secret_increment whose sender is not the owner.

Writing D for C' - C, the owner knows an index t and a randomiser rho
with D = allowed[t] * G + rho * H, and proves it as a proof of partial
knowledge over the entries of allowed. For each entry k let

~~~
D_k = D - allowed[k] * G
~~~

so that D_k is rho * H exactly when k is t. The owner picks a random
Scalar w, and for every k other than t picks random Scalars c_k and z_k
and computes the announcement backwards:

~~~
T_k = z_k * H - c_k * D_k        for k != t
T_t = w * H
~~~

It then closes the proof with the challenge over all of them:

~~~
Tcat = T_0 || T_1 || ... || T_n-1
c    = HashToScalar("increment", ctx || C || C' || Tcat)
c_t  = c - (sum of c_k for k != t)
z_t  = w + c_t * rho
~~~

The proposal carries C', every c_k and every z_k, in the order of
allowed.

Check: the lengths of c and z both equal the length of allowed; and with
T_k recomputed as z_k * H - c_k * D_k for every k,

~~~
(sum of all c_k) = HashToScalar("increment", ctx || C || C' || Tcat)
~~~

A member that accepts it sets the commitment to C' and adds one to
secret_updates.

### open

Reveals the value and its randomiser. A member checks that

~~~
commitment = value * G + randomiser * H
~~~

and that value lies within the bound of {{bound}}. Only the owner may
send an open; a member rejects one whose sender is not the owner. An
opened value stays in the list, so that a later reader can check it
against the changes recorded against it.

## The Bound {#bound}

A value created by create and changed only by the operations above
satisfies

~~~
public_total + secret_updates * min(allowed)
    <= value <=
public_total + secret_updates * max(allowed)
~~~

by induction on the updates: the value starts at zero, each
public_increment moves both the value and public_total by the same
amount, and each secret_increment moves the value by a member of allowed
and secret_updates by one.

Every term on the left and the right is in the component's state, so
every member can compute the bound of a value it cannot read. This is why
this component has no range proof and no proof of non-negativity: an
application that needs the value to stay in a range declares an allowed
set and a count of updates that put it there.

## Secret Contributions to a Public Total {#sum}

An application in which several members each raise their own value in
secret, and the total is public, checks the total without opening any
one. The commitments add: if C_i commits to v_i with r_i, then the sum of
the C_i commits to the sum of the v_i with the sum of the r_i. The
members publish their randomisers, or a sum of them agreed out of band,
and every member checks the sum of the commitments against the public
total.

This works only because H depends on the label and not on the owner.

# Members That Leave {#departure}

A value belongs to a member, and only that member can open it. A member
that leaves the group without opening leaves a value nobody can read.

on_departure says what the group does then, and it is declared at create
so that it cannot be argued about afterwards:

forfeit:
: The value is settled at the bottom of its bound, which is the number
  every member can compute from {{bound}}. The group can finish without
  the member, which is the only reason to choose anything else.

retain:
: The commitment stays as it is, unopened. The group cannot finish any
  computation that needs the value, and the application must say what
  happens instead.

An application that settles anything of consequence SHOULD choose
forfeit. A member that can strand the group by leaving has a move, and a
member with a bad position has a reason to use it.

# Security Considerations

The commitment is that of {{PEDERSEN}}. It is binding under the discrete
logarithm assumption and hiding unconditionally. H comes from hashing, so
no member knows its discrete logarithm with respect to G, and no member
can open a commitment to two different values.

The proof of a secret increment is a proof of partial knowledge
{{CDS94}}. A prover that knows the randomiser for one entry of allowed
can complete the proof; a prover whose increment is not in allowed must
forge every branch, and the challenges sum to the hash, so it can choose
all but one of them. The branch it cannot choose needs the discrete
logarithm of G with respect to H. The proof does not say which entry was
used, which is the whole point: the group learns that the increase was
legal and not what it was.

Each secret increment draws a fresh randomiser, so two increases of the
same amount give unequal commitments. Without that, a member watching the
state could tell that two members gained the same amount, or that one
member gained the same amount twice.

A proposal binds the commitment it replaces and the commitment it leaves,
both in the signed content and in the challenge of the proof. It
therefore cannot be replayed against a different prior commitment, nor in
a later epoch, because by then the prior commitment has moved on. The
proof context binds the owner and the label, so a proof made for one
value does not verify for another, and a member cannot reuse another
member's proof.

**What this component does not do.** It proves that a secret increment is
a member of a declared set. It does not prove that the increment is the
one the application's rules call for. Settlers of Catan declares the set
{0, 1} and the component stops a player awarding itself five points; it
does not stop a player who drew a knight from claiming the point, because
nothing here links the increment to the card that was dealt. Linking them
is possible with the same machinery -- a proof of partial knowledge over
the deck, each branch proving both that the dealt position holds a
particular card and that the increment is the amount that card is worth
-- and it is the first open issue of this document. Until it exists, an
application that needs the link gets it by opening the dealt cards at the
end and checking the increments against them, which is detection rather
than prevention, as {{ZTCORE}} describes that trade.

**Public increments are not this component's business.** {{authority}}
gives the reasoning. The short form is that a public increment is in the
clear and attributable, so every member can see an illegitimate one and
the application can reject it; a secret increment is hidden, so only a
proof can bound it. Putting the application's rules in the component
would mean the component knowing what a game owes a player, which it
cannot.

**State size.** A value costs an Element, two counters, and its declared
set. A public increment costs an Amount and no proof. A secret increment
costs two Scalars per entry in allowed, so 64 bytes times the size of the
set: about 128 bytes for Catan's {0, 1} and about 1.5 kilobytes for a
set of twenty-four signed ticket values. An open costs an Amount and a
Scalar.

# Where the Rules Live {#authority}

This component enforces exactly one thing: that a change the group cannot
see is a change the group agreed to allow. Everything else is left to the
application, and the line is drawn where visibility is.

A public increment is visible. Every member sees the amount, sees who
proposed it, and can decide whether the rules allowed it. A component
check would add nothing a member could not do, and would require the
component to know the rules.

A secret increment is not visible, and no member can check it. That is
the one case where a cryptographic proof buys something that an
application check cannot, so that is the one case this component proves.

An application MUST therefore reject a Commit carrying a public increment
its rules do not allow, in the same way it rejects any other proposal it
does not want. A member that applies such a Commit has accepted the
amount.

# IANA Considerations

This document asks IANA to add one entry to the MLS Component Types
registry:

| Value | Name | Message(s) | Recommended | Reference |
|---|---|---|---|---|
| TBD3 | zero_trust_standing_value | GC,SK | N | RFC XXXX |
{: title="New MLS component type"}

Until IANA assigns a value, implementations use 0xF0B3, in the
private-use range (0x8000 to 0xFFFF) of that registry.

--- back

# Open Issues

1. Linking an increment to a dealt card. The construction is a proof of
   partial knowledge over the deck of {{ZTDEAL}}: branch k proves both
   that the owner's decryption share for its dealt position is the one
   that opens it to card k, and that the increment is what card k is
   worth. Both are proofs of equality of discrete logarithms, so the
   branch is their conjunction and the proof is their disjunction over
   the deck. Its size is linear in the deck, which for a deck of
   development cards is small. This would turn Settlers of Catan's hidden
   points from detection into prevention.
2. Whether a value should be able to change owner. Nothing here moves a
   value from one member to another, because the randomiser is the
   owner's and no one else can open the commitment afterwards. A
   transfer would need the old owner to hand the randomiser to the new
   one, which the new owner cannot verify until it opens.
3. Whether the group should be able to prove that a member's value was
   never opened, as distinct from never created.
4. Whether an application that wants a value private to a subgroup
   rather than to one member can use the same component with a joint
   randomiser, and what happens when one holder of that randomiser
   leaves.

# Acknowledgments
{:numbered="false"}

TODO.
