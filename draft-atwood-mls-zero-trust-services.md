---
title: Serverless Zero-Trust Services for MLS Groups
abbrev: MLS Zero-Trust Services
category: exp
docname: draft-atwood-mls-zero-trust-services-00
submissiontype: IETF
number:
date:
v: 3
ipr: trust200902
area: Security
workgroup: Messaging Layer Security
keyword:
- MLS
- commit-reveal
- multi-party computation
- randomness beacon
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
  RFC9496:
  RFC9380:
  SEC1:
    title: "SEC 1: Elliptic Curve Cryptography, Version 2.0"
    author:
    - org: Certicom Research
    date: 2009
    target: https://www.secg.org/sec1-v2.pdf

informative:
  BLUM:
    title: 'Coin Flipping by Telephone: A Protocol for Solving Impossible Problems'
    author:
    - name: Manuel Blum
    date: 1983
    refcontent: ACM SIGACT News 15(1), pp. 23-27
  CLEVE:
    title: Limits on the Security of Coin Flips when Half the Processors Are Faulty
    author:
    - name: Richard Cleve
    date: 1986
    refcontent: 18th ACM Symposium on Theory of Computing (STOC), pp. 364-369
  DRAND:
    title: 'drand: Distributed Randomness Beacon'
    author:
      org: League of Entropy
    date: 2026
    target: https://docs.drand.love/
  I-D.irtf-cfrg-bls-signature:
  NISTBEACON:
    title: 'A Reference for Randomness Beacons: Format and Protocol Version 2'
    author:
    - name: John Kelsey
    - name: Luis T. A. N. Brandao
    - name: Rene Peralta
    - name: Harold Booth
    date: 2019
    refcontent: NISTIR 8213 (Draft)
  RFC10049:
  RFC9381:
  RFC9591:
  RFC9750:
  SCRAPE:
    title: 'SCRAPE: Scalable Randomness Attested by Public Entities'
    author:
    - name: Ignacio Cascudo
    - name: Bernardo David
    date: 2017
    refcontent: ACNS 2017, LNCS 10355
  TLOCK:
    title: 'tlock: Practical Timelock Encryption from Threshold BLS'
    author:
    - name: Nicolas Gailly
    - name: Kelsey Melissaris
    - name: Yolan Romailler
    date: 2023
    refcontent: Cryptology ePrint Archive, Paper 2023/189
    target: https://eprint.iacr.org/2023/189
  VDF:
    title: Verifiable Delay Functions
    author:
    - name: Dan Boneh
    - name: Joseph Bonneau
    - name: Benedikt Buenz
    - name: Ben Fisch
    date: 2018
    refcontent: CRYPTO 2018, LNCS 10991
  ZT-BALLOT:
    title: Secret Ballots and Anonymous Veto for MLS Groups
    author:
    - name: Mark Atwood
    date: 2026
    refcontent: Work in Progress, Internet-Draft, draft-atwood-mls-zt-ballot-00
  ZT-DEAL:
    title: Shuffle and Deal for MLS Groups
    author:
    - name: Mark Atwood
    date: 2026
    refcontent: Work in Progress, Internet-Draft, draft-atwood-mls-zt-deal-00
  ZT-STANDING:
    title: Standing Committed Values for MLS Groups
    author:
    - name: Mark Atwood
    date: 2026
    refcontent: Work in Progress, Internet-Draft, draft-atwood-mls-zt-standing-00
  ZT-FACTIONS:
    title: Hidden Audiences for MLS Groups
    author:
    - name: Mark Atwood
    date: 2026
    refcontent: Work in Progress, Internet-Draft, draft-atwood-mls-zt-factions-00
  ZT-RANDOM:
    title: Shared Randomness for MLS Groups
    author:
    - name: Mark Atwood
    date: 2026
    refcontent: Work in Progress, Internet-Draft, draft-atwood-mls-zt-randomness-00
  ZT-SUM:
    title: Secure Sum for MLS Groups
    author:
    - name: Mark Atwood
    date: 2026
    refcontent: Work in Progress, Internet-Draft, draft-atwood-mls-zt-secure-sum-00

--- abstract

Many group services are run by a trusted server: picking a committee,
choosing what to audit, counting a secret vote, computing an average
salary, holding a secret until enough members agree to open it. A
group that uses Messaging Layer Security (MLS) has no party that all
members trust for this. The Delivery Service is untrusted, and any
member may cheat.

This document adds two application components to MLS, so that group
members can run such services themselves with no server. The
commit-reveal component fixes every participant's input before any is
seen, and yields random output that no participant controls. The public
key run component carries rounds of signed contributions that every
member checks, for services built on public key cryptography. Companion
documents specify services on these components, and one specifies a
third component for state that is not a run at all. Neither component
needs a change to MLS.

--- middle

# Introduction

An MLS group {{RFC9420}} gives its members confidential, authenticated
messages and agreement on group state. It does not give them a party
they all trust to compute something on their behalf.

Many common services need such a party. Examples are choosing a
committee or an audit sample, admitting a member by secret vote,
asking whether anyone objects, computing an average salary without
revealing any one salary, holding a security advisory under embargo,
and approving an action only when k of n members agree. Games of
chance need the same things. Today an application runs these on a
server, and the members trust the server for the result. That trust contradicts the MLS threat model, in which
the Delivery Service (DS) is untrusted {{RFC9750}}.

Cryptographers have published protocols for most of these services
over forty years, and few are deployed. The protocols assume an
authenticated broadcast channel on which every party sees the same
messages, and a set of authenticated participants. An MLS group
provides both. This document maps the protocols onto MLS.

This document calls a service "zero-trust" when no single party can
choose or predict its result, and every member can check the result.
It calls a service "serverless" when the group members run it over MLS
with no extra infrastructure. {{model}} defines the model.

This document specifies only what MLS needs: two application
components. The commit-reveal component ({{commit-reveal}}) fixes every
participant's input before any is seen, and yields random output that
no participant controls. The public key run component
({{building-blocks}}) carries rounds of signed contributions that every
member checks, for services that need public key cryptography.

Companion documents specify services on these components: shared
randomness {{ZT-RANDOM}}, a secure sum {{ZT-SUM}}, a boardroom secret
ballot and an anonymous veto {{ZT-BALLOT}}, and shuffle and deal
{{ZT-DEAL}}. Guides outside the IETF process describe further
constructions.

## Why the MLS Exporter Is Not Enough

MLS already gives members a shared secret value per epoch: the
exporter ({{Section 8.5 of RFC9420}}). It is unpredictable to anyone
outside the group. It is not fair among members.

The member that sends a Commit chooses the fresh randomness for the
next epoch. That member can compute the next exporter value before
anyone else. It can also make many candidate Commits and send the one
whose exporter value it prefers. The epoch_authenticator has the same
property. A shared random value that a member must not control needs
input from every member that cares about the result.

# Conventions and Definitions

{::boilerplate bcp14-tagged}

This document uses the terms of {{RFC9420}} and
{{I-D.ietf-mls-extensions}}, including Commit, epoch, LeafNode,
GroupContext, AppDataUpdate proposal and component. Data structures
use the TLS presentation language as extended by {{RFC9420}}.

Service:
: A computation that group members run together, defined as an MLS
  application component.

Run:
: One execution of a service.

Participant:
: A member that contributes input to a run. A member that is not a
  participant may see the result, but gets no guarantee about it.

Honest participant:
: A participant that follows this document and keeps its secrets
  secret.

# Serverless Zero-Trust Services {#model}

## Trust Model

A zero-trust service makes these assumptions:

* The DS is untrusted. It may drop, delay or reorder messages. It
  cannot forge or alter them.
* The Authentication Service is trusted only to bind credentials to
  members, as in {{RFC9420}}.
* Any participant other than the honest one may misbehave in any way,
  and may collude with others and with the DS.

Each service states which guarantees hold under these assumptions. The
usual form is: "if at least one participant is honest, then ...".
Some services need a stronger assumption, such as
"fewer than k participants collude". Those services say so.

No service can stop the DS, or a participant, from refusing to
continue. A service therefore defines what happens when a run stops,
and whom the members blame. {{CLEVE}} shows that a participant that
stops at the right moment can bias any such protocol a little, if most
participants may cheat. The services in this document make that bias
visible and attributable. {{external}} describes an optional way to
remove it with a public beacon.

## Mechanism

Each service is an application component, with a component ID, as
defined in {{I-D.ietf-mls-extensions}}. A service uses three MLS
mechanisms.

Agreement through Commits:
: A service keeps its state in the app_data_dictionary extension of the
  GroupContext. The state changes only through AppDataUpdate proposals
  in a Commit. All members who accept the Commit therefore hold the same
  state. A participant cannot show one input to some members and a
  different input to others.

Authentication through signatures:
: Each input from a participant is signed with that participant's
  LeafNode signature key, using SafeSignWithLabel
  ({{Section 4.3 of I-D.ietf-mls-extensions}}). Any member may carry a
  signed input into a Commit. Every member checks who made it.

Validation by every member:
: Each member runs the service's validation rules on each AppDataUpdate
  proposal for the service. A Commit that breaks a rule is invalid, as
  {{Section 4.7 of I-D.ietf-mls-extensions}} requires. A member that
  sends such a Commit gains nothing, because the other members reject it.

A group enables a service by listing its component ID in the
app_components component of the GroupContext
({{Section 5 of I-D.ietf-mls-extensions}}). Each member that supports
the service lists the component ID in its LeafNode.

# The Commit-Reveal Service {#commit-reveal}

## Overview

In a commit-reveal run, each participant contributes a value. No
participant sees another's value until every value is fixed. The run
also yields a shared random output that no participant controls. The
method is that of {{BLUM}}.

~~~
  Open            Commit phase              Reveal phase
   |                   |                         |
   |  AppDataUpdate:   |  AppDataUpdate:         |  AppDataUpdate:
   |  open(id, ctx,    |  commitment from each   |  reveal from each
   |   participants,   |  participant, signed    |  participant
   |   deadline)       |                         |
   v                   v                         v
 +------+   all     +--------+     all      +----------+
 | OPEN | --------> | SEALED | -----------> | COMPLETE |
 +------+ committed +--------+   revealed   +----------+
    |                   |                values and output
    | deadline passed   | deadline passed
    v                   v
 +----------------------------+
 | ABORTED (blame computed)   |
 +----------------------------+
~~~
{: title="Commit-reveal states"}

1. A member opens the run. The open message names the purpose of the
   run, the participants, the largest value allowed and a deadline.

2. Each participant picks a random nonce and its value. It sends a
   signed hash of both, called its commitment. When the group state
   holds a commitment from every participant, the run is sealed.

3. After the seal, each participant reveals its nonce and value. When
   the group state holds every nonce and value, the run is complete.
   Each member gets the list of values and derives the same output from
   the nonces.

No participant learns anything about another's value or the output
before the seal. After the seal, no participant can change its input.

## Component Data

The commit-reveal component keeps one RunState for each run that is
open or sealed. The data field of the component's entry in the
app_data_dictionary is a RunList.

~~~ tls-presentation
struct {
    uint32 leaf_index;
    SignaturePublicKey signature_key;
    opaque commitment<V>;    /* empty until committed */
    opaque nonce<V>;         /* empty until revealed */
    opaque value<V>;         /* empty until revealed */
} RunParticipant;

struct {
    uint16 extension_type;
    opaque extension_data<V>;
} RunExtension;

struct {
    opaque run_id<V>;
    uint64 opened;           /* epoch the run was opened in */
    opaque context<V>;
    uint32 max_value_length;
    uint64 deadline;
    RunExtension extensions<V>;
    RunParticipant participants<V>;
} RunState;

struct {
    RunState runs<V>;
} RunList;
~~~

The participants vector is sorted by leaf_index, with no duplicates.
opened is the epoch in which the Commit that opened the run was sent,
before that Commit is applied. A run is sealed when every participant
has a non-empty commitment. A participant has revealed when its nonce
is non-empty.

The signature_key is the participant's LeafNode signature key at the
time the run was opened. Recording it means a later Update by the
participant does not change which key signs the commitment. It also
means a new member that later takes over a removed participant's leaf
index cannot commit in that participant's place.

## Update Messages

Each AppDataUpdate proposal for the commit-reveal component carries one
RunUpdate in its update field.

~~~ tls-presentation
enum {
    reserved(0),
    open(1),
    commit(2),
    reveal(3),
    abort(4),
    (255)
} RunOperation;

struct {
    opaque context<V>;
    uint32 participants<V>;  /* leaf indices; empty means all */
    uint32 max_value_length;
    uint64 deadline;         /* seconds since 1970-01-01 UTC */
    RunExtension extensions<V>;
} RunOpen;

struct {
    uint32 leaf_index;
    opaque commitment<V>;
    opaque signature<V>;
} RunCommitment;

struct {
    uint32 leaf_index;
    opaque nonce<V>;
    opaque value<V>;
} RunReveal;

struct {
    RunOperation operation;
    opaque run_id<V>;
    select (RunUpdate.operation) {
        case open:   RunOpen open;
        case commit: RunCommitment commitments<V>;
        case reveal: RunReveal reveals<V>;
        case abort:  opaque time_proof<V>;
    };
} RunUpdate;
~~~

One Commit can carry several RunUpdate proposals. The component
applies them in the order the Commit lists them, as
{{Section 4.7 of I-D.ietf-mls-extensions}} specifies. If any one is
invalid, the Commit is invalid.

## Opening a Run

Any member may open a run. It chooses a run_id that no run in the
RunList uses. A random value of 16 bytes is RECOMMENDED.

The context names what the run decides, for example "who presents
first, meeting of 2026-12-14". The application defines its format. The
opener MUST set the context before any participant commits. A
participant MUST check that the context describes the question it
expects to be answered. Otherwise the opener could open several runs
and apply whichever output it likes to the question.

The participants vector lists the leaf indices of the participants. If
it is empty, every member of the group is a participant. "Member" here
means the members in the ratchet tree of the epoch in which the Commit
is sent, before the Commit is applied.

max_value_length bounds the length of each value. It is 0 for a run
that only produces random output.

A member processing an open update:

1. Rejects it if run_id is already in the RunList.
2. Rejects it if a listed leaf index is not a member, or appears twice.
3. Rejects it if the participants number fewer than two.
4. Rejects it if extensions holds a duplicate extension_type, or an
   extension_type it does not support ({{extensions}}).
5. Adds a RunState with opened set to the current epoch and the
   extensions copied from the update. For each participant, it copies
   the leaf index and the LeafNode signature key from the ratchet tree,
   and leaves the other fields empty.

## Commit Phase

Each participant generates a nonce of KDF.Nh bytes from a
cryptographically secure random number generator. It MUST NOT reuse
the nonce in any other run. It chooses its value, no longer than
max_value_length. It computes its commitment:

~~~ tls-presentation
struct {
    opaque group_id<V>;
    opaque run_id<V>;
    uint64 opened;
    uint32 leaf_index;
    opaque nonce<V>;
    opaque value<V>;
} RunCommitmentInput;

commitment = Hash(RunCommitmentInput)
~~~

Hash is the hash function of the group's cipher suite. The nonce keeps
the commitment hiding even when the value has low entropy, such as one
of "rock", "paper" and "scissors". The participant signs the
commitment:

~~~ tls-presentation
struct {
    opaque group_id<V>;
    opaque run_id<V>;
    uint64 opened;
    uint32 leaf_index;
    opaque commitment<V>;
} RunCommitmentTBS;

signature = SafeSignWithLabel(signature_private_key,
                              ComponentID, "run commitment",
                              RunCommitmentTBS)
~~~

ComponentID is the component ID of the commit-reveal service. In both
structures, opened is the value in the run's RunState.

The participant sends the signed RunCommitment to the group. It can
send an AppDataUpdate proposal, or a Commit that includes one, or an
application message that any member then copies into a proposal. How
it gets into a Commit does not matter, since every member checks the
signature.

A member processing a commit update, for each RunCommitment:

1. Rejects it if the run is not in the RunList, or is sealed.
2. Rejects it if leaf_index is not a participant, or the participant
   already has a commitment.
3. Rejects it if the commitment is not KDF.Nh bytes long.
4. Rejects it if the signature does not verify with the signature_key
   recorded for that participant.
5. Stores the commitment.

## Reveal Phase

A participant MUST NOT reveal until it has accepted a Commit after
which the run is sealed. Once it has, it SHOULD send its RunReveal at
once.

A member processing a reveal update, for each RunReveal:

1. Rejects it if the run is not in the RunList.
2. Rejects it if the run was not sealed before the Commit that carries
   the reveal. A reveal in the same Commit as the last commitment is
   invalid.
3. Rejects it if leaf_index is not a participant, or the participant
   has already revealed.
4. Rejects it if the nonce is not KDF.Nh bytes long, or the value is
   longer than max_value_length.
5. Rejects it if Hash(RunCommitmentInput) with the revealed nonce and
   value does not equal the stored commitment.
6. Stores the nonce and value.

A reveal needs no signature. Only the participant that made a
commitment can know a nonce and value that match it.

When every participant has revealed, the run is complete. Each member
derives the output as in {{output}}. It then removes the RunState from
the RunList and passes to the application the run_id, the context, the
value of each participant and the output. The epoch of the Commit that
completed the run is the epoch of the result.

An honest participant does not depend on other members to carry its
reveal. If its reveal is not in a Commit within a short time, it
SHOULD send a Commit with the reveal itself.

## Aborting a Run {#abort}

A member MUST NOT send an abort update until the deadline has passed.
Members do not share a clock, so this document gives two ways to tell.

With a time proof:
: The time_proof field carries signed evidence that the deadline has
  passed, from a source the group has agreed on in advance.
  {{external-time}} describes such sources. A member accepts the abort
  if the proof verifies and shows a time after the deadline. All
  members reach the same decision.

With local clocks:
: The time_proof field is empty. A member MUST NOT send such an abort
  until its own clock is past the deadline by a margin. A margin of 60
  seconds is RECOMMENDED. A member processing it rejects it if its own
  clock is not past the deadline. If member clocks differ by less than
  the margin, honest members accept every honest abort.

A group that has agreed on a time source MUST reject an abort without
a time proof.

A member that accepts an abort removes the RunState and tells the
application the run failed. It also passes the set of blamed
participants:

* If the run was not sealed, the blamed participants are those with
  no commitment. No value has been revealed, so this abort cannot bias
  any result.
* If the run was sealed, the blamed participants are those that have
  not revealed.

## Deriving the Output {#output}

~~~ tls-presentation
struct {
    uint32 leaf_index;
    opaque nonce<V>;
    opaque value<V>;
} RunInput;

struct {
    opaque group_id<V>;
    opaque run_id<V>;
    opaque context<V>;
    RunInput inputs<V>;      /* sorted by leaf_index */
} RunTranscript;

run_seed = KDF.Extract("", RunTranscript)

RunOutput(Label, Context, Length) =
    ExpandWithLabel(run_seed, "run " + Label, Context, Length)
~~~

KDF and ExpandWithLabel are those of the group's cipher suite
({{Section 8 of RFC9420}}). An application derives each value it needs
with its own Label. It MUST NOT use one Label for two purposes.

The output depends on every nonce. Each nonce is random and was fixed
before any was revealed. The output is therefore unpredictable and
unbiased if at least one participant is honest, except for the abort
bias of {{abort-bias}}.

# The Public Key Run Component {#building-blocks}

Many services need more than hashing and signing. Their
participants publish keys, ciphertexts and proofs, and every member must
check each one before accepting the Commit that carries it. The
commit-reveal component cannot do this: its values are opaque, and
members check only that each reveal matches its hash.

This document therefore defines a second component, the public key run
component. It holds the round structure and the checks that the
services share. Each service is a profile of it. A profile names its
rounds and gives the check for each contribution. This keeps the number
of component IDs at two, and the shared checks are written once.

This section specifies the component. Each profile is specified in
its own document. {{iana}} lists them.

## The Group {#group}

Every profile works in a group of prime order, because ElGamal and the
sigma protocols the profiles use are unsound without one. The group is
not a constant of this document. It follows the group's MLS cipher
suite, as Hash, the KDF, ExpandWithLabel, the AEAD and the KEM already
do, so that a group needs no curve its cipher suite has not already
given it.

| Cipher suite | Prime-order group | Ne | Ns |
|---|---|---|---|
| 0x0001, 0x0003 | ristretto255 {{RFC9496}} | 32 | 32 |
| 0x0002 | NIST P-256 | 33 | 32 |
| 0x0004, 0x0006 | decaf448 {{RFC9496}} | 56 | 56 |
| 0x0005 | NIST P-521 | 67 | 66 |
| 0x0007 | NIST P-384 | 49 | 48 |

G is the group's generator, written additively, and the order is q. An
Element is an Ne-byte encoding of a group element and a Scalar an
Ns-byte encoding of an integer mod q; for the NIST groups an Element is
the compressed form of {{SEC1}}. Decoding rejects any octet string that
is not a valid encoding, and in the NIST groups it rejects the identity.

HashToElement is `hash_to_curve` of {{RFC9380}}, with the suite ID that
document gives for the curve. HashToScalar is its `hash_to_field` with
m = 1 and the target field taken as the integers modulo the group order
q, not the curve's base field; a scalar reduced modulo the base field
would be biased as a scalar and wrong for every proof here. Both use the
`expand_message` variant of the suite ID, which is XMD with the cipher
suite's hash for the Edwards and NIST curves except decaf448, where
{{RFC9380}} specifies XOF with SHAKE256.

Each run uses its own domain separation tag, derived from group_id, the
component ID and run_id, so a point or scalar derived for one run cannot
be replayed in another.

A profile is specified once and holds in any of these groups. Nothing in
a profile depends on the curve: the proofs are sigma protocols over a
prime-order group, and every value a profile derives from a card index,
a candidate or a position is a hash to the group.

Two consequences are worth stating. The security of every profile rests
on the decisional Diffie-Hellman assumption in whichever of these groups
the cipher suite selected, so a group that chooses a cipher suite
chooses that assumption with it. And the test vectors accompanying these
documents are generated for ristretto255, the group of cipher suites
0x0001 and 0x0003; an implementation on another suite verifies against
the same procedure with that suite's group and has no vectors yet.

## Component Data

~~~ tls-presentation
struct {
    uint32 leaf_index;
    SignaturePublicKey signature_key;
} PkParticipant;

struct {
    opaque commitment<V>;    /* sealed rounds only */
    opaque body<V>;          /* empty until contributed */
} PkSlot;

struct {
    uint64 opened;           /* epoch the round was appended in */
    uint32 quorum;           /* bodies needed to close the round */
    PkSlot slots<V>;         /* one per participant, same order */
} PkRound;

struct {
    uint16 profile;
    opaque run_id<V>;
    uint64 opened;           /* as in RunState */
    opaque context<V>;
    opaque parameters<V>;
    uint64 deadline;
    RunExtension extensions<V>;
    PkParticipant participants<V>;
    PkRound rounds<V>;       /* last one is current */
} PkRunState;

struct {
    PkRunState runs<V>;
} PkRunList;
~~~

The data field of the component's entry in the app_data_dictionary is
a PkRunList. The participants vector is sorted by leaf_index, with no
duplicates. The last entry in rounds is the current round.

A round is closed when at least quorum of its slots have a non-empty
body. The profile sets quorum when the round is appended ({{quorum}}).
A round's opened is the epoch of the Commit that appended it, before
that Commit is applied; for the first round it equals the run's opened.

## Profiles

A profile defines:

* its profile number and the format of its parameters;
* how many rounds it has, and the kind and quorum of each round;
* the format of the body in each round, and the check a member runs on
  each body;
* the complaints it allows, and how a member checks one; and
* how members compute the result when the last round closes.

The kinds of round are:

Open round:
: Every participant contributes one body, in any order.

Turn round:
: Participants contribute one at a time, in the order of the
  participants vector. A body may depend on the bodies before it in the
  same round.

Sealed round:
: Every participant first contributes a commitment to its body. Once
  the round's quorum of commitments is reached, each of those
  participants opens its commitment. A participant therefore cannot
  choose its body after seeing another's.

### Quorum {#quorum}

Each round has a quorum: the number of bodies that close it. The
profile gives the quorum when the round is appended, from the number of
participants and the run's parameters, and the component records it in
the round. A profile whose round needs every participant sets the
quorum to the number of participants, which is the only value the
profiles in {{iana}} use.

A smaller quorum lets a run finish without every participant. Threshold
constructions need it: k of n members approving an action, recovering a
shared secret from k shares, or decrypting under a threshold key when
some participant has stopped. Without it, one participant that stops
ends every such run, which defeats the point of a threshold.

A quorum below the number of participants has a cost. The round closes
on the first qualifying bodies to reach the group state, and the DS
chooses which Commit carries them and in what order. So the DS, not the
group, effectively chooses which participants' bodies count. A profile
MUST NOT use a quorum below the number of participants unless every
qualifying subset of bodies yields the same result. Threshold
decryption and secret recovery have that property: any k shares
reconstruct the same value. A tally does not, so a ballot sets its
quorum to the number of participants.

### Extensions {#extensions}

The extensions field of a run carries values that a later document
defines, so that such a document need not define a new component. The
opener sets them, and they do not change for the life of the run.

A member MUST reject an open update whose extensions hold a duplicate
extension_type, or an extension_type the member does not support. So a
run with an extension only opens in a group whose members all
understand it; a member that would otherwise ignore the extension
cannot apply a different rule from the rest. An opener that is wrong
about what the group supports learns so when its Commit is rejected.
How a group states which extension types its members support is an open
issue.

This document defines no extension types.

## Update Messages

Each AppDataUpdate proposal for the component carries one PkUpdate.

~~~ tls-presentation
enum {
    reserved(0),
    open(1),
    contribute(2),
    commit(3),
    reveal(4),
    complain(5),
    abort(6),
    (255)
} PkOperation;

struct {
    uint16 profile;
    opaque context<V>;
    uint32 participants<V>;  /* leaf indices; empty means all */
    opaque parameters<V>;
    uint64 deadline;         /* seconds since 1970-01-01 UTC */
    RunExtension extensions<V>;
} PkOpen;

struct {
    uint32 leaf_index;
    opaque data<V>;          /* body, or commitment */
    opaque signature<V>;
} PkSigned;

struct {
    uint32 leaf_index;
    opaque nonce<V>;
    opaque body<V>;
} PkReveal;

struct {
    uint32 leaf_index;       /* the complainer */
    uint32 accused;          /* leaf index of the accused */
    opaque evidence<V>;
    opaque signature<V>;
} PkComplaint;

struct {
    PkOperation operation;
    opaque run_id<V>;
    select (PkUpdate.operation) {
        case open:       PkOpen open;
        case contribute: PkSigned bodies<V>;
        case commit:     PkSigned commitments<V>;
        case reveal:     PkReveal reveals<V>;
        case complain:   PkComplaint complaint;
        case abort:      opaque time_proof<V>;
    };
} PkUpdate;
~~~

Signatures use SafeSignWithLabel with the component's ComponentID:

~~~ tls-presentation
struct {
    opaque group_id<V>;
    opaque run_id<V>;
    uint64 opened;           /* from the PkRunState */
    uint32 round;            /* index into rounds */
    uint32 leaf_index;
    PkOperation operation;
    opaque data<V>;
} PkSignedTBS;

signature = SafeSignWithLabel(signature_private_key,
                              ComponentID, "pk signed", PkSignedTBS)
~~~

For a complaint, data is the TLS serialization of the accused leaf
index followed by the evidence.

## Processing

Open:
: As in {{commit-reveal}}, with these changes. A member rejects the
  update if it does not know the profile, or if the parameters do not
  decode as the profile requires. The new PkRunState has one round,
  with an empty slot for each participant, with opened set to the
  current epoch, and with the quorum the profile gives for it. A member
  rejects the update if that quorum is zero or exceeds the number of
  participants.

Contribute:
: For each PkSigned, a member rejects it if: the current round is
  sealed; the leaf_index is not a participant; that participant's slot
  in the current round already has a body; it is a turn round and an
  earlier slot has no body; the signature does not verify with the
  signature_key recorded at open; or the profile's check fails. It then
  stores the body.

Commit:
: As for contribute, except that the round must be sealed, the slot
  must have no commitment, and the data must be KDF.Nh bytes. The
  member stores the commitment. A member rejects the update if the
  round already holds the quorum of commitments, so that the
  participants that open their commitments are fixed when the seal is
  reached.

Reveal:
: A member rejects a PkReveal if the current round is not sealed, if
  the round held fewer than the quorum of commitments before this
  Commit, if the slot has no commitment, if the slot already has a
  body, if the nonce is not KDF.Nh bytes, or if Hash(PkSealInput) does
  not equal the stored commitment. It then runs the profile's check,
  rejects the reveal if it fails, and stores the body.

~~~ tls-presentation
struct {
    opaque group_id<V>;
    opaque run_id<V>;
    uint64 opened;
    uint32 round;
    uint32 leaf_index;
    opaque nonce<V>;
    opaque body<V>;
} PkSealInput;
~~~

Complain:
: A member rejects the complaint if the complainer or the accused is
  not a participant, if the signature does not verify, or if the
  profile's complaint check fails. If it accepts the complaint, the run
  aborts, and the accused is the only participant blamed.

Abort:
: As in {{abort}}. The blamed participants are those whose slot in the
  current round has no body. In a sealed round that has not reached its
  quorum of commitments, they are those with no commitment. A run only
  reaches its deadline with the quorum unmet, so every blamed
  participant was needed.

When a Commit closes the current round, the member runs the profile's
round-close step, which may fail the run. If the round was the last,
the member computes the result, passes it to the application with the
run_id and the context, and removes the PkRunState. Otherwise it
appends a new round with empty slots, with opened set to the current
epoch and the quorum the profile gives for it, rejecting the Commit if
that quorum is zero or exceeds the number of participants.

Updates in one Commit apply in order, each to the state the earlier
ones left. A Commit that closes a round MUST NOT also carry a body,
commitment or reveal for the next round. This keeps every round's
inputs fixed before any member sees the next round's.

# Using Public Beacons and Signed Time {#external}

Some public services publish signed time or signed random values.
They are not zero-trust in the sense of this document, because they
add a party the group must trust. Used as below, they add liveness
and fairness without letting that party choose any result.

## Signed Time {#external-time}

A time proof for an abort ({{abort}}) removes the need for members'
clocks to agree. Usable sources:

drand:
: A drand network {{DRAND}} publishes, for each numbered round, a
  threshold BLS signature {{I-D.irtf-cfrg-bls-signature}}. A round's
  signature cannot exist before the round's time, unless a threshold of
  the network's members collude. The round number gives the time. The
  signature verifies offline against the network's public key, which
  never changes. A deadline can be stated as a round number, and the
  time proof is that round's signature.

Roughtime:
: A Roughtime server {{RFC10049}} signs the time together with a nonce
  the client chose. The member uses as nonce a hash of the abort
  update without its time proof. Trust in one server can be reduced by
  querying several in a chain.

The group agrees on the source, and its public keys, in the run's
context or in group state.

## Removing the Abort Bias with Timelock Encryption {#tlock-mode}

A participant can withhold its reveal after seeing the output
({{abort-bias}}). Timelock encryption to a future drand round
{{TLOCK}} removes that choice:

1. After the seal, each participant publishes its nonce and value,
   encrypted to a drand round r that is after the deadline.
2. After round r, any member decrypts every participant's input and
   carries it into a Commit as a reveal. No participant can withhold.
3. A ciphertext that is missing, fails to decrypt, or does not match its
   commitment, makes the run abort with its author blamed. If the drand
   network is honest, the author made that choice before anyone could
   know the output.

The ciphertexts come after the seal, not with the commitments. A
participant that saw the other ciphertexts before committing could
otherwise, with help from the drand network, decrypt them and choose
its own value.

If the drand network is honest, no participant can bias the output. If
the network colludes with a participant, the run is no worse than the
ordinary commit-reveal run: that participant can see the output early
and withhold its ciphertext, and is blamed for it. The network can
stall a run by never publishing round r. The group then falls back to
the ordinary reveal phase.

This mode is an open issue for a later version. Every ciphertext must
be committed before round r is published, and members cannot check
that without a clock. It also needs pairing-based cryptography that
MLS cipher suites do not include.

## Public Random Values

A drand round, or a pulse of a randomness beacon such as NIST's
{{NISTBEACON}}, can serve as the output of a draw directly. The group
then trusts that beacon for the result. Mixing a beacon value into the
RunTranscript adds no protection against members, and lets the beacon
operator, if it colludes with the last revealer, see the result first.
This document therefore does not mix them in.

# Security Considerations

## Commit-Reveal Guarantees

Assume the hash function behaves as a random oracle, and that one
participant is honest. Then no other party learns anything about any
value or the output before the run is sealed. After the seal, every
input is fixed. Each member that accepts the completing Commit gets the
same values and output. Every member can check every input.

Members that are not participants get the same results with no
guarantee, since all participants could collude. A member that cares
about a result needs to be a participant.

## Bias by Aborting {#abort-bias}

The last participant to reveal can compute the result before anyone
else. If it does not like the result, it can withhold its reveal and
let the run abort. {{CLEVE}} shows that no protocol of this kind avoids
this when most participants may be dishonest.

This document makes the abort attributable. The blamed participant is
the one that did not reveal. An application MUST define what an abort
after the seal means. It SHOULD NOT open a new run for the same
purpose without the blamed participants: that gives them a second
draw. Possible policies are to treat the abort as a loss for the
blamed participants, or to fall back to a fixed default outcome.

Ways to remove this bias include the timelock mode of {{tlock-mode}},
publicly verifiable secret sharing {{SCRAPE}}, and verifiable delay
functions {{VDF}}.

## Wrong Blame

A participant that sends its reveal on time can still be blamed if the
DS drops all of its messages until the deadline. The blame means "no
reveal was committed before the deadline". It does not prove the
participant cheated. A committer can also leave out a reveal it has
seen. An honest participant limits that by sending its own Commit.

## The Opener

The opener chooses the context, the participants, the value length
and the deadline. Every participant sees them before it commits. A
participant that disagrees does not commit, and the run aborts with no
bias. The opener has no other influence on the result.

## The Committer

The member that sends a Commit chooses which commitments and reveals
it includes. It cannot alter them, because every member checks
signatures and hashes. It cannot add input of its own beyond its own
commitment. Its freedom to choose the epoch secret does not matter
here, because the output does not depend on any MLS key schedule
value.

## Equivocation

A participant cannot give different commitments to different members.
Each commitment becomes group state only through a Commit, and all
members who accept the Commit hold the same state.

## Copying a Commitment

A participant could copy another participant's commitment. The
commitment input includes the leaf index, so the copier cannot open
it. The run then aborts with the copier blamed.

## Confidentiality

Commitments and reveals are in proposals and in the GroupContext. A
group that sends Commits as PublicMessage exposes them, and therefore
all results, to the DS. A group that needs results kept from the DS
MUST send its Commits and proposals as PrivateMessage.

## Public Key Run Profiles

The public key run component checks signatures, round order and
sealed-round commitments, with the same guarantees as the commit-reveal
component. Everything else depends on the profile. Each profile's
document gives its own security analysis.

## Quorum and the Delivery Service

A round whose quorum is the number of participants closes only when
every participant has contributed, so which bodies count is not a
choice anyone makes.

A smaller quorum gives that choice to the DS. The round closes on the
first qualifying bodies to reach the group state, and the DS decides
which Commit it delivers and in what order. It can therefore exclude
any minority of participants it likes, as long as the rest reach the
quorum, and it can do so without dropping a message visibly: delaying
is enough. The excluded participants are not blamed, because the round
closed.

This is why {{quorum}} requires that every qualifying subset of bodies
yield the same result. Where that holds, the DS's choice does not
change the outcome, only who did the work. Where it does not hold, the
DS would be choosing the outcome, which is the trust this document
exists to remove.

A quorum below the number of participants also weakens
confidentiality in a construction whose secrecy rests on one honest
participant withholding a share. A threshold key is secret against
fewer than k participants, not against any n-1 of them. A profile that
lowers the quorum states the collusion bound its guarantees need, as
{{model}} requires.

## Clocks

Without a time proof, the deadline needs member clocks to agree within
the margin. A member whose clock is far behind rejects honest aborts.
The group then forks: some members accept the abort Commit and some do
not. Members SHOULD keep their clocks synchronized. A group can avoid
the risk by agreeing on a time source ({{external-time}}).

# IANA Considerations {#iana}

IANA is requested to add the following entries to the "MLS Component
Types" registry defined in {{Section 7.5 of I-D.ietf-mls-extensions}}:

| Value | Name | Where | Recommended | Reference |
|---|---|---|---|---|
| TBD1 | zero_trust_commit_reveal | GC,SK | N | RFC XXXX |
| TBD2 | zero_trust_public_key_run | GC,SK,HP | N | RFC XXXX |
{: title="New MLS component types"}

{{ZT-STANDING}} asks for a third, zero_trust_standing_value.

Until IANA assigns values, implementations use 0xF0B1 for
zero_trust_commit_reveal, 0xF0B2 for zero_trust_public_key_run and
0xF0B3 for zero_trust_standing_value, in the private-use range (0x8000
to 0xFFFF) of the MLS Component Types registry.

Profiles of the public key run component are numbered by this
document:

| Profile | Name | Reference |
|---|---|---|
| 0 | reserved | RFC XXXX |
| 1 | secure_sum | {{ZT-SUM}} |
| 2 | boardroom_ballot | {{ZT-BALLOT}} |
| 3 | shuffle_and_deal | {{ZT-DEAL}} |
| 4 | anonymous_veto | {{ZT-BALLOT}} |
| 5 | hidden_audience | {{ZT-FACTIONS}} |
{: title="Public key run profiles"}

A later version will decide whether profiles need an IANA registry.

--- back

# Design Rationale

Why commitments are signed:
: The AppDataUpdate processing in {{I-D.ietf-mls-extensions}} gives the
  component the update field but not the sender of the proposal. A
  signature makes the commitment check the same whoever carries it.

Why the signature key is recorded at open:
: Leaf indices are reused after a member is removed. Recording the key
  ties each slot to the member who held it when the run opened.

Why commitments and signatures bind the open epoch:
: A run_id can be reused once its run ends. Without the epoch, a
  signed commitment from the ended run would verify in the new run, so
  a participant could replay another participant's old commitment and
  then choose its own value knowing the value behind it. With the
  epoch bound, it does not verify in a run opened in a later epoch.

Why the output does not mix in the MLS exporter:
: Any key schedule value of the completing epoch is chosen by the
  member that sends the completing Commit, after it has seen every
  reveal. Mixing it in would let that member bias the output.

Why two components:
: The commit-reveal component checks only hashes and signatures, so it
  stays small and can be specified in full now. The public key services
  all need the same kinds of checks: proofs, ordered rounds and
  encrypted shares. One component with profiles writes those checks
  once. One component per service would repeat them, and would need a
  code point for each.

Why a third component is not a profile:
: Everything these two components hold is a run: it opens, its rounds
  close in order, it produces a result, and it is finished. A value a
  member keeps across many epochs is none of those things, so
  {{ZT-STANDING}} is a component rather than a profile. A profile that
  tried to hold standing state would have to keep a run open for as long
  as the state lasts, and a run that never closes has no result and
  nothing to blame a participant for.

Why every run has a nonce:
: A beacon needs random input, and a simultaneous reveal needs hiding
  for low-entropy values. One nonce does both, so one service covers
  both uses.

Why a round carries a quorum:
: Whether a round is closed is the component's rule, not the profile's,
  because the component decides when to run the profile's round-close
  step and what an abort blames. A profile therefore cannot relax it.
  Every threshold construction needs it relaxed: k of n approving an
  action, recovering a secret from k shares, or decrypting under a
  threshold key when a participant has stopped. With unanimity fixed in
  the component, one participant that stops ends every such run, so the
  threshold buys nothing. Recording the quorum the profile chose, in the
  round, keeps the rule in one place and lets every member and every
  abort agree on it.

Why a round records the epoch it opened in:
: A run has one deadline, however many rounds it has, so a participant
  that stalls in an early round cannot be aborted until the whole run's
  deadline passes. The longer the run, the worse that gets. A deadline
  per round needs a point to measure from, and the epoch the round was
  appended in is the only one every member agrees on. This version does
  not define per-round deadlines; recording the epoch now means a later
  version can, without a new component.

Why runs carry extensions:
: Two changes this document anticipates -- recording participants'
  credentials so blame survives their departure, and keeping only a hash
  of a large run's state in the GroupContext -- both change what a run
  holds. Without an extension point, each needs a new component ID, and
  every implementation has to add one. A member rejects a run carrying
  an extension it does not know, so the group never splits over one.

Why no one-round mode:
: A one-round beacon is possible if each participant publishes a key
  for a verifiable random function {{RFC9381}} before the input is
  known. It still has the bias of {{abort-bias}}. MLS LeafNode
  signatures are not a substitute: Ed25519 signatures and FROST
  {{RFC9591}} signatures are not unique, so a signer can choose among
  many valid signatures.

# Open Issues

1. Should a single Commit be allowed to both seal and complete a run?
   This version forbids it, to keep the rule that no reveal is sent
   before the seal.
2. Should the run_id be derived from the epoch, so the opener cannot
   choose it?
3. Should the run state record credentials too, so the application can
   show who was blamed after the member leaves? This is a candidate for
   a run extension ({{extensions}}).
4. Group size: the state grows by about 100 bytes per participant plus
   the values. Should large groups keep only a hash in the
   GroupContext?
5. Should the public key run component reuse the commit-reveal
   component's state for its sealed rounds, or keep its own copy of the
   same rules?
6. Should profiles get an IANA registry? Run extension types
   ({{extensions}}) need one as soon as this document or another defines
   a type, and the two registries raise the same question.
7. Per-round deadlines. A round records the epoch it opened in, so a
   deadline could be stated as an offset from it, or as a drand round
   number per round. The open question is what a member measures
   against, since members have no shared clock and the epoch gives an
   order but not a time. One answer is to carry a time proof with the
   Commit that appends a round.
8. Should a profile be allowed to raise a round's quorum once the round
   is open, so that a run can wait for every participant and fall back
   to a threshold at a deadline? That needs the deadline question
   above, and lets a run's rules change while it is open.
9. How a group states which run extension types ({{extensions}}) its
   members support. Candidates are the required_capabilities extension,
   a capability of the component, or leaving it to the application.
10. Anonymous messages: keep DC-nets inside the component model, or
    define an anonymous-sender wire format in the MLS private-use range.
    This is the only construction that might need an MLS change.
11. The time proof format for drand and Roughtime.
12. The timelock mode needs pairing-based cryptography outside MLS
    cipher suites.
13. Test vectors for the groups of the NIST-curve cipher suites
    ({{group}}). The procedure is the same and only ristretto255 has
    vectors.

# Acknowledgments
{:numbered="false"}

This work rests on the application component model of
{{I-D.ietf-mls-extensions}}. Without a place for a service to keep
state that every member checks as part of processing a Commit, none of
what is specified here would have anywhere to live.

None of the cryptography is this document's. Each construction is
credited where it is used, and the work here is mostly a matter of
choosing which existing result to reach for and binding it to MLS
group state so that the binding is checked rather than assumed.
