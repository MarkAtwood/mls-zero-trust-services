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
  I-D.ietf-mls-extensions:
  RFC9180:
  RFC9380:
  RFC9420:
  RFC9496:
  SEC1:
    title: "SEC 1: Elliptic Curve Cryptography, Version 2.0"
    author:
    - org: Certicom Research
    date: 2009
    target: https://www.secg.org/sec1-v2.pdf

informative:
  AVNET:
    title: A 2-Round Anonymous Veto Protocol
    author:
    - name: Feng Hao
    - name: Piotr Zieliński
    date: 2006
    refcontent: Security Protocols Workshop 2006, LNCS 5087
  BARNETTSMART:
    title: Mental Poker Revisited
    author:
    - name: Adam Barnett
    - name: Nigel P. Smart
    date: 2003
    refcontent: Cryptography and Coding 2003, LNCS 2898
  BLUM:
    title: 'Coin Flipping by Telephone: A Protocol for Solving Impossible Problems'
    author:
    - name: Manuel Blum
    date: 1983
    refcontent: ACM SIGACT News 15(1), pp. 23-27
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
  CDS94:
    title: "Proofs of Partial Knowledge and Simplified Design of Witness Hiding Protocols"
    author:
    - name: Ronald Cramer
    - name: Ivan Damgård
    - name: Berry Schoenmakers
    date: 1994
    refcontent: CRYPTO 1994, LNCS 839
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
  CLEVE:
    title: Limits on the Security of Coin Flips when Half the Processors Are Faulty
    author:
    - name: Richard Cleve
    date: 1986
    refcontent: 18th ACM Symposium on Theory of Computing (STOC), pp. 364-369
  COPPERSMITH:
    title: Cheating at Mental Poker
    author:
    - name: Don Coppersmith
    date: 1986
    refcontent: CRYPTO 1985, LNCS 218, pp. 104-107
    target: https://doi.org/10.1007/3-540-39799-X_10
  DRAND:
    title: 'drand: Distributed Randomness Beacon'
    author:
      org: drand project
    date: 2026
    target: https://docs.drand.love/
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
  HELIOS:
    title: 'Helios: Web-based Open-Audit Voting'
    author:
    - name: Ben Adida
    date: 2008
    refcontent: 17th USENIX Security Symposium
  I-D.irtf-cfrg-bls-signature:
  KY02:
    title: Self-tallying Elections and Perfect Ballot Secrecy
    author:
    - name: Aggelos Kiayias
    - name: Moti Yung
    date: 2002
    refcontent: PKC 2002, LNCS 2274
  LIPTON:
    title: How to Cheat at Mental Poker
    author:
    - name: Richard J. Lipton
    date: 1981
    refcontent: AMS Short Course on Cryptography
  MCCORRY:
    title: A Smart Contract for Boardroom Voting with Maximum Voter Privacy
    author:
    - name: Patrick McCorry
    - name: Siamak F. Shahandashti
    - name: Feng Hao
    date: 2017
    refcontent: Financial Cryptography 2017, LNCS 10322, pp. 357-375
    target: https://doi.org/10.1007/978-3-319-70972-7_20
  NISTBEACON:
    title: 'A Reference for Randomness Beacons: Format and Protocol Version 2'
    author:
    - name: John Kelsey
    - name: Luís T. A. N. Brandão
    - name: René Peralta
    - name: Harold Booth
    date: 2019
    refcontent: NIST IR 8213 (Initial Public Draft)
  OVNET:
    title: Anonymous voting by two-round public discussion
    author:
    - name: Feng Hao
    - name: Peter Y. A. Ryan
    - name: Piotr Zieliński
    date: 2010
    refcontent: IET Information Security 4(2), pp. 62-67
  PEDERSEN:
    title: Non-Interactive and Information-Theoretic Secure Verifiable Secret Sharing
    author:
    - name: Torben Pryds Pedersen
    date: 1991
    refcontent: CRYPTO 1991, LNCS 576
  RFC10049:
  RFC3797:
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
  TW10:
    title: Proofs of Restricted Shuffles
    author:
    - name: Björn Terelius
    - name: Douglas Wikström
    date: 2010
    refcontent: AFRICACRYPT 2010, LNCS 6055
  VDF:
    title: Verifiable Delay Functions
    author:
    - name: Dan Boneh
    - name: Joseph Bonneau
    - name: Benedikt Bünz
    - name: Ben Fisch
    date: 2018
    refcontent: CRYPTO 2018, LNCS 10991

--- abstract

Many group services are run by a trusted server: picking a committee,
choosing what to audit, counting a secret vote, computing an average
salary, shuffling and dealing cards, holding a secret until enough
members agree to open it, keeping a score that only its owner can read.
A group that uses Messaging Layer Security (MLS) has no party that all
members trust for this. The Delivery Service is untrusted, and any
member may cheat.

This document adds three application components to MLS, so that group
members can run such services themselves with no server. The
commit-reveal component fixes every participant's input before any is
seen, and yields random output that no participant controls. The public
key run component carries rounds of signed contributions that every
member checks, and this document defines five profiles of it: a secure
sum, a self-tallying secret ballot, an anonymous veto, a shuffle and
deal, and a hidden audience. The standing value component holds a value
belonging to one member that no other member can read, and is not a run
at all. None of the three needs a change to MLS.

--- middle

# Introduction

An MLS group {{RFC9420}} gives its members confidential, authenticated
messages and agreement on group state. It does not give them a party
they all trust to compute something on their behalf.

Many common services need such a party. Examples are choosing a
committee or an audit sample, admitting a member by secret vote, asking
whether anyone objects, computing an average salary without revealing
any one salary, holding a security advisory under embargo, and approving
an action only when k of n members agree. Games of chance need the same
things. Today an application runs these on a server, and the members
trust the server for the result. That trust contradicts the MLS threat
model, in which the Delivery Service (DS) is untrusted {{RFC9750}}.

Cryptographers have published protocols for most of these services
over forty years, and few are deployed. The protocols assume an
authenticated broadcast channel on which every party sees the same
messages, and a set of authenticated participants. An MLS group
provides both. This document maps the protocols onto MLS.

This document calls a service "zero-trust" when no single party can
choose or predict its result, and every member can check the result.
It calls a service "serverless" when the group members run it over MLS
with no extra infrastructure. {{model}} defines the model.

This document specifies only what MLS needs: three application
components. The commit-reveal component ({{commit-reveal}}) fixes every
participant's input before any is seen, and yields random output that
no participant controls. The public key run component
({{building-blocks}}) carries rounds of signed contributions that every
member checks, for services that need public key cryptography.

The standing value component ({{component}}) holds a value belonging to
one member that no other member can read, across as many epochs as the
value lasts. It is not a run.

The rest of this document specifies the services built on the first two:
shared randomness {{randomness}}, a secure sum {{sum}}, a boardroom
secret ballot and an anonymous veto {{ballot}}, shuffle and deal
{{deal}}, and a hidden audience {{factions}}. Guides outside the IETF
process describe further constructions.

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

## Who May Change a Service's State {#sender}

Two names for a leaf index appear in these components, and they mean
different things. A field named leaf_index names a participant of a run:
whose slot a body fills, who committed, who is accused. A field named
sender names the member that signed the operation and sent the proposal
carrying it, which is not a slot and need not be a participant at all. An
open, an abort, a settle and every StandingUpdate take a sender; a
commitment, a reveal, a body and a complaint take a leaf_index.

A component is handed the update field of an AppDataUpdate proposal and
not the sender of the proposal that carried it. Everything these three
components accept is therefore signed, and the signature is what says who
sent it. This is the reason the commitments of {{commit-reveal}} are
signed, and it reaches every operation: an operation this document
defines carries either a signature over the operation or an entry whose
own signature binds it.

{{Section 4.7 of I-D.ietf-mls-extensions}} allows an AppDataUpdate
proposal to be sent by an external sender and to be carried in an
external Commit, and leaves it to the application to say whether that is
allowed for a component. For these three components it is not. A member
MUST reject an AppDataUpdate proposal for any of them that is sent by an
external sender or carried in an external Commit. The signature rules
already refuse both, because a signer must be a member of the group in
the epoch the Commit is sent and an external sender is not a member in
any epoch, while the sender of an external Commit is not a member of the
epoch the Commit is sent in. The requirement is stated as well as
implied, so that an implementation does not have to derive it.

That a member must sign an open does not make a run it opens legitimate.
Any member may open a run ({{commit-reveal}}), so the signature says only
which member did, which is what lets a group hold it to account and what
keeps a non-member from opening one at all. A participant still checks
the context against the question it expects to answer.

A service's state is replicated into every member's GroupContext and
carried in every Welcome, so a group that lets any member open a run lets
any member grow it. An application MUST bound the state of each component
it enables, by bounding the number of runs a RunList or a PkRunList may
hold, or the number of values a StandingValueList may hold, or both. A
member rejects an open that would exceed the bound, and rejects a create
the same way. The bound belongs to the application because what is
reasonable follows from what the application does; a group with no bound
of its own SHOULD use 16, counting runs for a run component and values for
{{component}}.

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
    uint32 sender;           /* leaf index of the opener */
    opaque context<V>;
    uint32 participants<V>;  /* leaf indices; empty means all */
    uint32 max_value_length;
    uint64 deadline;         /* seconds since 1970-01-01 UTC */
    RunExtension extensions<V>;
    opaque signature<V>;
} RunOpen;

struct {
    uint32 sender;           /* leaf index of the member aborting */
    opaque time_proof<V>;
    opaque signature<V>;
} RunAbort;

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
        case abort:  RunAbort abort;
    };
} RunUpdate;
~~~

An open and an abort are signed by the member that sends them:

~~~ tls-presentation
struct {
    opaque group_id<V>;
    opaque run_id<V>;
    uint64 epoch;            /* the epoch the proposal is sent in,
                                not the run's opened */
    uint32 sender;           /* leaf index of the signer */
    uint8 operation;         /* numbered by the signing component */
    opaque data<V>;
} RunSenderTBS;

signature = SafeSignWithLabel(signature_private_key, ComponentID,
                              "run sender", RunSenderTBS)
~~~

For an open, data is the TLS serialization of the fields of the RunOpen
between sender and signature: context, participants, max_value_length,
deadline and extensions. For an abort, it is the time_proof. A member
rejects either operation if sender is not a member of the group in the
epoch the Commit carrying it is sent, or if the signature does not verify
with that member's LeafNode signature key in that epoch.

A commit and a reveal are not signed this way, because each entry they
carry is already bound to a participant: a RunCommitment by its own
signature, and a RunReveal by the commitment it opens. An open and an
abort carry nothing of the kind, and {{sender}} says what rests on
signing them.

One Commit can carry several RunUpdate proposals. The component
applies them in the order the Commit lists them, as
{{Section 4.7 of I-D.ietf-mls-extensions}} specifies. If any one is
invalid, the Commit is invalid.

## Opening a Run

Any member may open a run, and signs it as {{commit-reveal}} defines. It
chooses a run_id that no run in the RunList uses. A random value of 16
bytes is RECOMMENDED.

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
2. Rejects it if sender is not a member of the group, or if the
   signature does not verify with that member's LeafNode signature key
   in the epoch the Commit is sent.
3. Rejects it if a listed leaf index is not a member, or appears twice.
4. Rejects it if the participants number fewer than two.
5. Rejects it if extensions holds a duplicate extension_type, or an
   extension_type it does not support ({{extensions}}).
6. Rejects it if the RunList already holds the bound of {{sender}}.
7. Adds a RunState with opened set to the current epoch and the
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

A member MUST NOT send an abort update until the deadline has passed. An
abort is signed by the member that sends it, as {{commit-reveal}}
defines, and a member rejects one whose sender is not a member of the
group or whose signature does not verify. Members do not share a clock,
so this document gives two ways to tell.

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

# Randomness Services {#randomness}

The commit-reveal component ({{commit-reveal}}) gives MLS group members a
random output that no participant controls, if at least one
participant is honest. This document specifies how to turn that output
into the values applications use: integers in a range, shuffled lists
and public sortitions.

## Shared Randomness Beacon {#beacon}

A commit-reveal run ({{commit-reveal}}) with max_value_length 0 is a
randomness beacon. Its output is RunOutput, as {{output}} defines it,
with an application label. The rest of this document derives values
from that output. Every member MUST derive values as this document
specifies. Otherwise members disagree on the result.

### Uniform Integers

To draw an integer in the range 0 to n-1, for n from 1 to 2^32:

1. For counter = 0, 1, 2, ...:
   1. Let v be RunOutput("integer", L || uint32(counter), 8), read
      as an unsigned 64-bit big-endian integer. L is the application's
      label, encoded as `opaque<V>`.
   2. If v < 2^64 - (2^64 mod n), return v mod n.

The rejection in step 2 makes every result equally likely. Taking
v mod n without it would favor small results.

### Shuffles {#beacon-shuffles}

To shuffle a list of n items, apply the Fisher-Yates shuffle. For i
from n-1 down to 1, draw j as a uniform integer in 0 to i, with label
L || uint32(i), and swap items i and j.

## Public Sortition

To choose k of n candidates in public, such as a moderator, a speaker
order or a jury, the group shuffles the candidate list with a beacon.
The first k entries are chosen. The candidates need not be the
participants, but a candidate who wants a guarantee should be one.

A draw whose result only the winner learns needs the shuffle and deal
profile {{deal}}.

## Applications

### Committee and Jury Selection

A group often picks a committee, a panel or a jury from a list of
volunteers. {{RFC3797}} does this for the IETF Nominating Committee
from public lottery results. Anyone can check that selection, but it
depends on an outside draw. A public sortition run among the volunteers,
or among observers named in advance, gives the same check with no
outside source.

The run's context MUST identify the candidate list, for example by its
hash. Otherwise the list could be changed after the output is known.

### Random Audits

An auditor checks a random sample of items: expense reports, commits,
log entries, paper ballots. The list of items MUST be fixed in the
run's context before the run opens. The audited party can be a
participant. It cannot bias the sample, and it cannot predict the
sample before the run is sealed. The sample is the first k items of a
shuffle of the list.

### Fair Rotation

A rotation for on-call duty, chores or reviews is a shuffle of the
members. One run can order a whole schedule. An application derives
the order for each period with a label that includes the period
number. When the members change, the application starts a new run
rather than editing the old order.

### Duties in an MLS Group

Some MLS tasks are best done by one member at a time: sending the next
Commit, or publishing a fresh GroupInfo for external joiners. When
several members commit at once, all but one Commit is lost and must be
redone. A group can draw an order of members for such duties, so that
only one member acts at a time. The draw itself needs Commits, so it
pays off when one draw orders many later duties. The order only
reduces collisions. Members MUST NOT rely on it for security.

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
of component IDs down to one for every service that needs public key
cryptography, and the shared checks are written once.

This section specifies the component. The sections that follow specify
its profiles, and {{iana}} lists them.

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

HashToScalar is `hash_to_field` of {{RFC9380}} with m = 1 and the target
field taken as the integers modulo the group order q, not the curve's
base field; a scalar reduced modulo the base field would be biased as a
scalar and wrong for every proof here.

HashToElement is `hash_to_curve` of {{RFC9380}} for the three NIST
groups, which are hash-to-curve suites of that document and carry its
suite IDs. ristretto255 and decaf448 are not suites and have no suite
ID. For those two it is `hash_to_ristretto255` (Appendix B of
{{RFC9380}}) and `hash_to_decaf448` (Appendix C), each of which expands
the message to a length the appendix fixes and then applies the group's
own one-way map: 64 bytes for ristretto255 and 112 for decaf448. An
implementation that expands to the wrong length hashes to the right
group and agrees with nobody.

Where this document needs an identifier for a group it uses the one
{{RFC9380}} requires when an identifier is needed, which for the two
groups without a suite ID is constructed as its Section 8.10 describes:

| Prime-order group | Identifier |
|---|---|
| ristretto255 | ristretto255_XMD:SHA-512_R255MAP_RO_ |
| decaf448 | decaf448_XOF:SHAKE256_D448MAP_RO_ |
| NIST P-256 | P256_XMD:SHA-256_SSWU_RO_ |
| NIST P-384 | P384_XMD:SHA-384_SSWU_RO_ |
| NIST P-521 | P521_XMD:SHA-512_SSWU_RO_ |

The `expand_message` variant is the one the identifier names, and that
hash is fixed with the curve rather than taken from the cipher suite:
XMD with SHA-512 for ristretto255, XOF with SHAKE256 for decaf448, and
XMD with the cipher suite's own hash for the NIST curves, where the two
coincide. A group on cipher suite 0x0001 or 0x0003 therefore hashes to
the group with SHA-512 while its cipher suite hash is SHA-256.

Each use takes its own domain separation tag:

~~~
DST = "MLS-ZT-v1-" || Label || "-with-" || SuiteID
~~~

where Label is the ASCII label given where the value is derived, such as
"deal-card" or "ballot-bit", and SuiteID is the group's identifier from
the table above. Every label that reaches a tag, which is every label
this document gives to HashToScalar or HashToElement, is lowercase ASCII
words joined by hyphens, so that a tag is one identifier with no space in
it, as every tag in {{RFC9380}} is. The labels this document gives to
SafeSignWithLabel, SafeEncryptWithLabel and ExpandWithLabel, such as "pk
signed" and "zt deal seal key", are not tags and do not follow that rule:
each is carried as a length-prefixed field of the structure that holds
it, which is the protection described next. The tag is a fixed ASCII
string. It
carries no group_id, no run_id and nothing else a member chooses, so it
cannot exceed the 255 bytes `expand_message` allows and never reaches
the oversize-tag rule of {{Section 5.3.3 of RFC9380}}. What separates one
run from another is carried in the message instead, which is where a
variable-length value belongs. Each profile says what it puts there:
the ballot and the veto hash their ProofContext ({{ballot}}), the deal
and the hidden audience hash a RunCtx of their own ({{deal}}), and
{{component}} hashes neither, because a standing value is not a run.
Each of those binds the epoch its run opened in, so a value derived in
one run is derived in no other even if a later run reuses its run_id.

Putting the label in the tag rather than in front of the message is what
makes the derivation unambiguous. `expand_message` appends the tag's
length to it, so no label can be read as the start of another; a label
concatenated onto the message has no such protection, and a later label
that extends an existing one would silently collide with it.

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

The data field of the component's entry in the app_data_dictionary is a
PkRunList. RunExtension and RunAbort are structures the commit-reveal
component defines ({{commit-reveal}}); both components use them. An abort
is the same act in both, so it is the same structure, carrying a
signature that differs only in the ComponentID its label names. The
participants vector is sorted by leaf_index, with no duplicates. The last
entry in rounds is the current round.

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
    uint32 sender;           /* leaf index of the opener */
    uint16 profile;
    opaque context<V>;
    uint32 participants<V>;  /* leaf indices; empty means all */
    opaque parameters<V>;
    uint64 deadline;         /* seconds since 1970-01-01 UTC */
    RunExtension extensions<V>;
    opaque signature<V>;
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
        case abort:      RunAbort abort;
    };
} PkUpdate;
~~~

An open and an abort are signed as in {{commit-reveal}}, with
RunSenderTBS, this component's ComponentID and the label "run sender".
Because the structure is shared, its operation field is a bare uint8,
numbered by the component that defines the operation: here the
PkOperation, 1 for an open and 6 for an abort, where in {{commit-reveal}}
it is the RunOperation, 1 and 4. The two components never confuse one
signature for another, because the ComponentID in the label differs.

For an open, data is the TLS serialization of the fields of the PkOpen
between sender and signature: profile, context, participants, parameters,
deadline and extensions. For an abort, it is the time_proof. A member
rejects either operation if sender is not a member of the group in the
epoch the Commit carrying it is sent, or if the signature does not verify
with that member's LeafNode signature key in that epoch. {{sender}} says
what rests on it.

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
: As in {{commit-reveal}}, with these changes, and including its check of
  sender, of the signature and of the bound of {{sender}}. A member
  rejects the update if it does not know the profile, or if the
  parameters do not decode as the profile requires. The new PkRunState
  has one round, with an empty slot for each participant, with opened
  set to the current epoch, and with the quorum the profile gives for
  it. A member rejects the update if that quorum is zero or exceeds the
  number of participants.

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

## Requirements on Every Profile {#profile-requirements}

A member MUST reject a Commit carrying a body that fails the check for
its round. A participant MUST generate every random value in any profile
of this component with a cryptographically secure random number
generator.

# Secure Sum Profile {#sum}

Groups often want a total or an average without anyone revealing their
own number: salaries, ratings, availability. This document specifies a
secure sum by additive secret sharing, as deployed for pay-gap studies
{{BWWC}} and at scale for federated learning {{BONAWITZ}}. It runs as
profile 1 of the public key run component ({{building-blocks}}).

## Function

Participants learn the sum of private vectors of numbers, such as
salaries, ratings or free time slots. No participant learns another's
vector, unless all other participants collude.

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

## Complaints {#sum-complaints}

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

# Boardroom Ballot Profile {#ballot}

A small group often needs a secret vote with no one trusted to count
it. The two-round self-tallying protocol {{KY02}} of {{OVNET}}, later
known as the Open Vote Network {{MCCORRY}}, fits an MLS group: every
message is public to the group, and no secret channels are needed. This
document specifies it as profile 2 of the public key run component
({{building-blocks}}).

Often a group needs less than a tally. "Does anyone object?" needs only
a yes or no, and an objector may not want to be known. The anonymous
veto network {{AVNET}} answers that with the same two rounds. This
document specifies it as profile 4.

## Function

Participants vote on a question. Each vote stays secret. Every member
can check the tally. There are no talliers. The construction is that of
{{OVNET}}, a self-tallying protocol {{KY02}}. Helios
{{HELIOS}} deploys a related homomorphic tally, but with trustees.

## Parameters

The profile number is 2.

Every round of this profile has a quorum of the number of participants:
every participant contributes to every round.

A ballot MUST NOT use a smaller quorum. A tally over some of the
ballots is not the tally, so the exception of {{quorum}} does not
apply, and a smaller quorum would let the DS choose whose vote counts.

~~~ tls-presentation
struct {
    uint8 options;
} BallotParameters;
~~~

options is m, the number of options, from 1 to 32. With m of 1, the
question is yes or no, and each voter casts one bit: 1 for yes. With m
of 2 or more, each voter chooses exactly one of m options.

Let m' be the number of slots per voter: 1 if m is 1, else m.

## Notation

The group, G, Ne, Ns, Element and Scalar are those of {{group}}: a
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
    uint64 opened;           /* epoch of the run's PkRunState */
    uint32 leaf_index;
    uint8 slot;              /* 255 for the sum proof */
} ProofContext;
~~~

HashToScalar is that of {{group}}, which takes it from {{RFC9380}} for
the cipher suite's curve. Every label in this profile takes the prefix
"ballot-", so that the domain separation tag of a value derived here
names this profile and no other. Below, "||" is concatenation, and ctx
is the serialized ProofContext of the prover for the slot in question.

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

## Parameters

The profile number is 4. The parameters field is empty. Every round
has a quorum of the number of participants, and MUST NOT use a smaller
one: a veto that counted only some participants' choices could miss the
objection it exists to find.

## Notation

As in {{ballot}}, except that every label takes the prefix "veto-"
rather than "ballot-", and every proof context has slot 0.

## Round 0: Keys

This is an open round. Each voter i contributes X_i = x_i * G and its
proof, computed as in round 0 of {{ballot}} with one slot. The body is a
BallotKey itself and not the BallotKeys vector the ballot uses, because
this profile has one slot and never more. When the round closes, members
compute Y_i as in {{ballot}}. If any Y_i is the identity, the run fails
with no participant blamed.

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

# Shuffle and Deal Profile {#deal}

Card games, secret sortition, Secret Santa and secret slot assignment
all need a deck that no participant can see into, and cards that only
their holders can read. This document specifies that as profile 3 of the
public key run component ({{building-blocks}}).

Two games want the opposite of a private card. Hanabi and Indian Poker
seat a card so that its holder is the one participant who cannot read
it. Others move a card between hands: Hearts passes three cards before
play, and the player that passed them still knows what they were. Both
are dealt by the same construction, and {{deals}} and {{pass}} specify
them.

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

The group, G, Ne, Ns, Element and Scalar are those of {{group}}: a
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
RunCtx = group_id || run_id || uint64(opened)
~~~

with group_id and run_id each encoded as `opaque<V>`, and opened the
epoch of the run's PkRunState. A run_id may be reused once its run has
ended, so without the epoch the card encodings, the generators and every
proof context of the ended run would be those of the new one: its
starting deck would be the same deck, and a participant could replay the
shuffle it published before. The epoch makes every value in a run fresh.
HashToScalar and HashToElement are those of {{group}}, which takes them
from {{RFC9380}} for the cipher suite's curve. Every label in this
profile takes the prefix "deal-", so that the domain separation tag of a
value derived here names this profile and no other. uint32(i) is i as 4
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

The exclusion key of the participant at leaf index e is a random
32-byte secret K_e, held by every other participant and not by e. Its
commitment, and the key and nonce that seal a share under it, are:

~~~
base  = RunCtx || uint32(e)

KeyCommit(e, K) = ExpandWithLabel(K, "zt deal exclusion", base, 32)
key             = ExpandWithLabel(K, "zt deal seal key", base, Nk)
nonce           = ExpandWithLabel(K, "zt deal seal nonce",
                                  base || uint32(l) || uint32(t) ||
                                  uint32(x), Nn)
~~~

ExpandWithLabel is that of the group's cipher suite
({{Section 8 of RFC9420}}), keyed by the exclusion key itself. It is
used here rather than a hash of a label and its arguments because it
already length-prefixes its label and its context, so no label can be
read as the start of another and no argument can be read as the end of
the one before it. KeyCommit binds K under the collision resistance of
that KDF, which is what a complement member checks before using a key
it was sent.

Nk and Nn are the key and nonce sizes of the AEAD of the group's cipher
suite; and l, t and x are the leaf index, round and item index of the
share being sealed, as in its proof context, so that no nonce is used
twice. Sealing a DealShare under K_e encrypts its serialization with
that AEAD, that key and that nonce, with the share's proof context as
additional authenticated data.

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
s_i. It then proves the shuffle. In ctx, the round is the index of the
round the shuffle is in, which is 1 in this profile and 2 in
{{factions}}, and the index is 0. Every sum below runs over 1 to m.

1. Commit to the permutation. For each i, with j = psi(i), pick a
   random Scalar r_j and set C_j = r_j * G + H_i.

2. Compute the challenges, for each input j:

   ~~~
   U   = ctx || inputs || outputs || C_1 || ... || C_m
   u_j = HashToScalar("shuffle-u", U || uint32(j))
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
   c = HashToScalar("shuffle-c", U || Ch_1 || ... || Ch_m ||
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
passed, and can unseal them, before choosing its own. A game that needs
the choices to be simultaneous, as Hearts does, commits to its positions
with the commit-reveal component ({{commit-reveal}}) before the pass
round, and the pass round then carries only the delivery.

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

# Hidden Audience Profile {#factions}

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
the public key run component ({{building-blocks}}).

The whole construction is the shuffle and deal of {{deal}} with three
additions: a deck whose cards are tuples rather than single ciphertexts,
card values that no participant knows, and a round in which everybody
posts. The shuffle proof, the deal and the key generation are those of
{{deal}} unchanged.

## Notation

The group is that of {{group}}, chosen by the group's MLS cipher suite.
Element, Scalar, Hash, HashToScalar, HashToElement, RunCtx, the proof
context ctx, Ciphertext, re-encryption and the card encoding M_k are
those of {{deal}}.

Nk and Nn are the key and nonce sizes of the AEAD of the group's cipher
suite.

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

## Parameters

The profile number is 5.

Every round of this profile has a quorum of the number of participants:
every participant contributes to every round. A participant that stops
ends the run, as in {{deal}}.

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
| 0 | open | Run keys, as {{deal}} |
| 1 | open | Contributions to the q secret elements |
| 2 | turn | Shuffles of the deck |
| 3 | open | The deal, as {{deal}} |
| 4 | open | One post per participant |
{: title="Rounds of the hidden audience profile"}

## Round 0: Keys

Round 0 is the key round of {{deal}}: each participant publishes Y with
a proof that it knows y, and when the round closes every member computes
the joint key PK as the sum of all Y.

This profile deals every card to_one, so it needs no exclusion keys and
has no except_deals parameter to gate them. The keys field of every
DealKey is empty, and a member rejects a body in which it is not.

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

where r is cards[k].role, M_r is the card encoding of {{deal}} for the
role index r, and C_read and C_write are the ciphertexts of the elements
cards[k].read and cards[k].write from {{elements}}. A deck of n cards of
width w = 3 is therefore 3n ciphertexts, and two cards that share an
element start as equal ciphertexts in that component.

Each participant in turn shuffles the deck as in Section "Round 1:
Shuffles" of {{deal}}, whose proof is that of {{TW10}}, with these
differences and no others:

* A card is a tuple of w ciphertexts, and the permutation psi moves
  whole cards. Output card i is card psi(i), each of whose components is
  re-encrypted under its own random Scalar s_i_d.
* The terms T4A, T4B and the response s4 are computed once per
  component, over that component's ciphertexts, each with a blinding
  w4_d of its own. Writing out_i_d for component d of output card i, and
  wp_i and up_i for the announcement and the permuted challenge of
  {{deal}}, the per-component terms are:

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
one permutation, and {{factions-security}} says what goes wrong without
it.

## Round 3: The Deal

This is the deal round of {{deal}}, with every card dealt to one
participant. A card of width w occupies w positions, numbered k * w + d
for component d of card k, and the round names all w positions of each
card with the same recipient and the kind to_one.

Check, in addition to the checks of {{deal}}: the targets name every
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
key   = ExpandWithLabel(E, "zt faction key", RunCtx, Nk)
nonce = ExpandWithLabel(E, "zt faction nonce",
                        RunCtx || uint32(slot), Nn)
aad   = RunCtx || uint32(slot)
post  = AEAD(key, nonce, aad, empty)
~~~

ExpandWithLabel is that of the group's cipher suite, keyed by the
element E itself, as in {{deal}}.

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

# The Standing Value Component {#component}

The services above are runs. A run opens, its rounds close in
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
{{CDS94}}. The same kind of proof, taken over a deck rather than over a
set of amounts, binds an increment to a card that was dealt face down, so
that a player can be made to score what it drew rather than what it would
like to have drawn.

The design rests on one observation that removes most of the cost. A
commitment that starts at zero and is only ever raised by amounts from a
declared set has a total bounded by the number of raises, and the number
of raises is public. There is no need for a range proof, and no need for
a proof that the value is not negative.

## Component Data

~~~ tls-presentation
struct {
    uint8 negative;          /* 0 or 1 */
    uint64 magnitude;
} Amount;

struct {
    Amount allowed<V>;       /* the legal secret increments */
} IncrementSet;

struct {
    opaque run_id<V>;        /* a shuffle and deal run */
    uint64 opened;           /* that run's open epoch */
    uint32 position;
} CardUse;

enum {
    reserved(0),
    forfeit(1),
    retain(2),
    (255)
} OnDeparture;

struct {
    uint32 owner;          /* leaf index of the owning member */
    opaque label<V>;       /* what it counts */
    Credential owner_credential;  /* the owner's, at create */
    Element commitment;
    Amount public_total;   /* the public increments, summed */
    uint32 secret_updates; /* how many secret increments applied */
    IncrementSet allowed;
    Amount card_values<V>; /* what each card is worth */
    CardUse used<V>;       /* the positions already claimed */
    OnDeparture on_departure;
    uint8 revealed;        /* 0, or 1 once a reveal has applied */
    Amount revealed_value; /* the value, exactly, once revealed */
    uint8 settled;         /* 0, or 1 once settle has applied */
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

owner_credential is the credential in the LeafNode at leaf owner in the
epoch the create was applied. It is what ties the value to the member that
owns it rather than to a leaf index, which MLS reuses: the leaf of a
removed member is blank, and {{Section 12.1.1 of RFC9420}} gives it to
the next member added. Without it, a member added at a departed owner's
leaf would be that value's owner to this component. A member therefore
rejects a secret_increment, a card_increment or a reveal unless the
credential in the LeafNode at leaf owner in the current epoch is
byte-identical to owner_credential. The component compares the encoded
credential and nothing else; an application whose members re-credential
while they hold a value MUST say what equality means for it, by the rule
of {{authority}}, and until it does a re-credentialled owner settles
under {{departure}} and creates again.

settled is 0 for a value that is still live and 1 once {{settle}} has
applied. A member rejects every operation on a value whose settled is 1.

revealed is 0 until a {{reveal}} applies and 1 afterwards, and
revealed_value is what that reveal disclosed, kept current by every
public_increment that follows it. A revealed value is therefore known
exactly, to every member and to every member that joins later, and a
member rejects a secret_increment or a card_increment on one: the owner
has disclosed the value, and letting it raise the value in secret again
would make revealed_value a claim about the past rather than a fact about
the present. Both fields are zero while revealed is 0.

card_values is empty unless the value takes increments bound to a dealt
card ({{card}}), and used lists the positions those increments came from,
each with the open epoch of the run it was dealt in, because a run_id may
be reused once its run has ended. Both are in the clear.

## Notation

The group is that of {{group}}, chosen by the group's MLS cipher suite,
with Element and Scalar as {{deal}} defines them.

HashToScalar and HashToElement are those of {{group}}, which takes them
from {{RFC9380}} for the cipher suite's curve. Every label in this
component takes the prefix "standing-", so that the domain separation
tag of a value derived here names this component and no other.
uint32(i) and uint64(i) are i in network byte order.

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
different members with the same label can be added. {{standing-sum}}
needs that, and nothing needs a per-owner generator.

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
    card_increment(4),
    reveal(5),
    settle(6),
    (255)
} StandingOperation;

struct {
    IncrementSet allowed;
    Amount card_values<V>;   /* empty without card increments */
    OnDeparture on_departure;
} StandingCreate;

struct {
    Element commitment;      /* the new commitment */
    Scalar c<V>;             /* one per entry in allowed */
    Scalar z<V>;             /* one per entry in allowed */
} StandingSecret;

struct {
    opaque run_id<V>;        /* the deal run the card came from */
    uint32 position;
    Element commitment;      /* the new commitment */
    Scalar c<V>;             /* one per card in the deck */
    Scalar z1<V>;            /* one per card in the deck */
    Scalar z2<V>;            /* one per card in the deck */
} StandingCard;

struct {
    Amount value;
    Scalar randomiser;
} StandingReveal;

struct {
    StandingOperation operation;
    uint32 sender;         /* leaf index of the signer */
    uint32 owner;
    opaque label<V>;
    select (StandingUpdate.operation) {
        case create:           StandingCreate create;
        case public_increment: Amount delta;
        case secret_increment: StandingSecret secret;
        case card_increment:   StandingCard card;
        case reveal:           StandingReveal reveal;
        case settle:           struct{};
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

The update carries sender because the component is given the update and
not the sender of the proposal that held it, for the reason the design
rationale gives for signing a commitment. A member rejects a proposal
whose sender is not a member of the group, whose epoch is not the epoch
in which the Commit carrying it is sent, or whose signature does not
verify with the sender's LeafNode signature key in that epoch.

For create, prior and next are both the identity, which is what a create
leaves. For reveal and settle, next equals prior. A member rejects a
proposal whose prior is not the value's current commitment, which is what
keeps a proposal from being applied twice: once it has been applied, the
commitment it names is gone.

Updates in one Commit apply in order, each to the state the earlier ones
left, as they do in {{building-blocks}}. The prior chain depends on it:
two increments to one value may ride the same Commit, and the second
names the commitment the first left.

Every check in this component reads the group as it stands in the epoch
the Commit carrying the update is sent in, before that Commit is applied.
That is the epoch the signature covers, and it is the epoch in which a
member of the group, a LeafNode and a credential are read. A Commit that
removes a member therefore does not make a settle valid in that same
Commit, because leaf owner is not yet blank when the settle is checked;
the first Commit after the removal can carry one.

### create

Creates a value at zero. commitment is the identity Element, which
commits to zero with a zero randomiser, so every member can check the
starting point without being told anything. public_total is zero,
secret_updates is zero, used is empty, revealed, revealed_value and
settled are zero, card_values is as the create gives it, and
owner_credential is the credential in the LeafNode at leaf owner in the
epoch the create is checked in. epoch is the epoch of the Commit that
applies it, which is the next one. Because
{{card}} requires card_values to match the deck size of the run a card
comes from, a value takes cards from runs of one deck size only.

Any member may send a create, as any member may send a
public_increment. It is in the clear, so whether this member should be
creating this value, with these rules, is the application's question
rather than the component's, by the rule of {{authority}}.

A member rejects a create for a pair of owner and label that already
exists, including one whose settled is 1, or whose owner is not a member
of the group, or one that would take the StandingValueList past the bound
of {{sender}}.

### settle {#settle}

Applies on_departure to a value whose owner has gone, and is the only
operation that may be sent by a member that is not the owner and changes
a value the group cannot read.

A member rejects a settle unless leaf owner is blank in the current
epoch, or is past the end of the ratchet tree, or the credential in the
LeafNode at leaf owner is not byte-identical to owner_credential. In
every case the member that created the value no longer holds its leaf, so
no further operation on the value could be authentic.

On accepting it, a member sets settled to 1 and then, by on_departure:

forfeit:
: The value is the bottom of its bound as {{bound}} gives it, which every
  member computes from state it already has. The commitment is left as it
  is; it cannot be opened to the settled value, and nothing afterwards
  needs it to be.

retain:
: Nothing else changes. The commitment stays as it is, unopened, and the
  application decides what the group does without the value.

Neither applies to a value whose revealed is 1. Such a value is already
known exactly, so a member sets settled to 1 and changes nothing else,
whatever on_departure says. Forfeiting it would replace a disclosed
value, proven against its commitment, with the bottom of a bound that is
a weaker statement about the same quantity; the bound exists to say
something about a value nobody can read, and this one has been read.

Any member may send a settle, and the sender signs it as it signs any
other operation. Nothing is secret in it and nothing is chosen by the
sender: whether it is valid, and what it does, follow from the state and
from on_departure.

A settled value stays in the list, as a revealed one does, so that what
was recorded against it stays auditable. An application that no longer
needs it removes it the way it removes anything else from the
app_data_dictionary, which is outside this component.

### public_increment

Adds a public amount. Every member computes the new commitment:

~~~
C' = C + d * G
~~~

for the Amount d, and adds d to public_total. If revealed is 1 the member
adds d to revealed_value as well, which it can because both are in the
clear. A member rejects a public_increment that would take the magnitude
of public_total, or of revealed_value, to 2^63 or more, so that the bound
of {{bound}} stays computable.

There is no proof, and the owner takes no part: the commitment is
homomorphic, so a value can be paid into by a member that cannot read it,
and by one that can.

Any member may send a public_increment. Whether the amount is the one the
application's rules call for is the application's question, not this
component's, and {{authority}} says why that division is the right one.

### secret_increment

Raises the value by an amount the owner does not disclose, and proves
that the amount is one of the entries in allowed. Only the owner may send
one; a member rejects a secret_increment whose sender is not the owner,
or whose value has revealed set to 1.

Writing D for C' - C and a for the number of entries in allowed, the
owner knows an index t and a randomiser rho with
D = allowed[t] * G + rho * H, and proves it as a proof of partial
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
Tcat = T_0 || T_1 || ... || T_(a-1)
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

### card_increment {#card}

Raises the value by what a dealt card is worth, and proves that it is that
card's worth, without saying which card it is. Only the owner may send
one; a member rejects a card_increment whose sender is not the owner, or
whose value has revealed set to 1.

{{bound}} bounds a secret increment but does not tie it to anything.
Settlers of Catan declares the set {0, 1} and buys a development card from
a deck dealt by {{deal}}; the set stops a player awarding itself five
points, and nothing in a secret_increment stops a player who drew a knight
from claiming the point. This operation is what ties the increment to the
card.

It rests on a fact about {{deal}}'s deal: for a position dealt to one
participant, every decryption share but that participant's is in the group
state in the clear. Writing (A, B) for the position's ciphertext and
Dpub for the sum of the published shares,

~~~
X = B - Dpub
~~~

is a public Element, and the card at that position is k exactly when the
owner's own share equals X - M_k, where M_k is the card encoding of
{{deal}}. So "my card is k" is a statement about the owner's run key,
and "my increment is what card k is worth" is a statement about the
commitment. The proof is the disjunction over the deck of their
conjunction.

Let Yq be the owner's run key in that deal run, m the deck size, values
the card_values declared at create, and D = C' - C. The owner knows its
run key yq, the index t of the card it holds, and the randomiser rho. It
picks random Scalars w1 and w2, and for every k other than t picks random
Scalars c_k, z1_k and z2_k and computes that branch's announcements
backwards:

~~~
T1_k = z1_k * G - c_k * Yq
T2_k = z1_k * A - c_k * (X - M_k)
T3_k = z2_k * H - c_k * (D - values_k * G)
~~~

For the branch t it computes them forwards:

~~~
T1_t = w1 * G
T2_t = w1 * A
T3_t = w2 * H
~~~

and closes the proof over all of them:

~~~
Tcat = T1_0 || .. || T1_m-1 || T2_0 || .. || T2_m-1 ||
       T3_0 || .. || T3_m-1
c    = HashToScalar("card-increment",
                    ctx || C || C' || A || X || Yq || Tcat)
c_t  = c - (sum of c_k for k != t)
z1_t = w1 + c_t * yq
z2_t = w2 + c_t * rho
~~~

Here ctx is the card proof context:

~~~
ctx = group_id || label || uint32(owner) ||
      run_id || uint64(opened) || uint32(position)
~~~

with group_id, label and run_id each encoded as `opaque<V>`, and opened
the epoch the named run was opened in, which the component reads from
that run's PkRunState rather than from the proposal. {{deal}} binds its
own derivations to the same epoch for the same reason: a run_id may be
reused once its run has ended, and without the epoch a context here would
be the context of every run that ever bore the id.

Check:

1. card_values is not empty, and its length is the deck size of the named
   run, which a member takes from that run's DealParameters.
2. The lengths of c, z1 and z2 all equal that deck size.
3. The named run is in the PkRunList, is a run of profile 3, dealt
   position to_one to the value's owner, and has closed that deal round.
   A run that has ended is not in the list, and its state is gone with
   it, so a card is claimed while the run that dealt it is still open.
4. Yq is the run key the owner published in round 0 of that run, and A, B
   and the published shares are the ones that run's state holds.
5. The triple of run_id, that run's opened and position is not already
   in used.
6. With T1_k, T2_k and T3_k recomputed from c_k, z1_k and z2_k by the
   three equations above, the sum of all c_k equals
   HashToScalar("card-increment", ctx || C || C' || A || X || Yq || Tcat).

A member that accepts it sets the commitment to C', adds one to
secret_updates, and appends the run, its opened and the position to used.
{{bound}} says what a card increment does to the bound: used is how many
of a value's secret increments came from a card, and card_values is the
set they came from.

Check 5 is this component's business rather than the application's, by the
rule of {{authority}}: a position is public, so a member can see a second
claim on it, but the component can also decide it without knowing a single
rule of the game, and a double claim is not a thing to leave to an
application's diligence.

### reveal {#reveal}

Discloses the value and its randomiser. A member checks that

~~~
commitment = value * G + randomiser * H
~~~

and that value lies within the bound of {{bound}}. Only the owner may
send a reveal; a member rejects one whose sender is not the owner, and
rejects a reveal of a value whose revealed is already 1.

A member that accepts it sets revealed to 1 and revealed_value to value.
The commitment is left as it is, so next equals prior. Recording the
value is what makes a reveal something the component's state holds rather
than something only the Commit that carried it says: a member that joins
afterwards is sent the group's state and not its history, and without the
record it could not tell a revealed value from a secret one. {{settle}}
is where that matters most.

A revealed value stays in the list, so that a later reader can check it
against the changes recorded against it, and public_increment keeps
revealed_value current. A secret_increment and a card_increment are
rejected from here on, so revealed_value is the value for as long as the
value exists.

This operation is named for what it does to the value and not for what it
does to a commitment, so that `open` means one thing in all three
components of this document: the beginning of a run. Opening a commitment
is what this operation does, and `reveal` is what the other two
components call the same act ({{commit-reveal}}, {{building-blocks}}).

## The Bound {#bound}

A value created by create and changed only by the operations above
satisfies

~~~
public_total + set_updates  * min(allowed)
             + card_updates * min(card_values)
    <= value <=
public_total + set_updates  * max(allowed)
             + card_updates * max(card_values)
~~~

where card_updates is the number of entries in used and set_updates is
secret_updates minus card_updates. Both operations that raise a value in
secret add one to secret_updates, and only a card_increment appends to
used, so the two counts partition them. A term whose count is zero
contributes nothing and its min and max are not taken, which is what
makes the bound well defined for a value whose card_values is empty.

The two terms are needed because a value may take both kinds of secret
increment, and most values that take cards do: allowed is non-empty in
every create, and a create that declares card_values declares allowed as
well. One term over one set would be wrong in both directions. Settlers
of Catan declaring allowed as {0, 1} over a deck worth up to 2 would have
an upper bound of one point per increment, which a player that drew two
cards worth 2 exceeds honestly, and a reveal of that player's true value
would be rejected by every member.

The bound follows by induction on the updates: the value starts at zero;
each public_increment moves the value and public_total by the same
amount; each secret_increment moves the value by a member of allowed and
set_updates by one; and each card_increment moves it by a member of
card_values, which {{card}} proves, and card_updates by one.

A value whose revealed is 1 is not bounded but known: revealed_value is
its value, and {{reveal}} keeps it so.

Every term on the left and the right is in the component's state, so
every member can compute the bound of a value it cannot read. This is why
this component has no range proof and no proof of non-negativity: an
application that needs the value to stay in a range declares an allowed
set and a count of updates that put it there.

The comparison is between integers and not between Amounts. An Amount
holds a magnitude below 2^63, but the terms themselves are not so
limited: secret_updates is a uint32, so a product here reaches 2^95, and
two increments at the top of the Amount range already pass what a signed
64-bit integer holds. A member MUST compute the bound in arithmetic wide
enough not to wrap. Comparing a revealed value against a bound no Amount
can reach is not an error; it is the ordinary case for a value whose
allowed set is wide.

## Secret Contributions to a Public Total {#standing-sum}

An application in which several members each raise their own value in
secret, and the total is public, checks the total without opening any
one. The commitments add: if C_i commits to v_i with r_i, then the sum of
the C_i commits to the sum of the v_i with the sum of the r_i. The
members publish their randomisers, or a sum of them agreed out of band,
and every member checks the sum of the commitments against the public
total.

This works only because H depends on the label and not on the owner.

## Members That Leave {#departure}

A value belongs to a member, and only that member can reveal it. A member
that leaves the group without revealing leaves a value nobody can read. A
member that reveals first leaves nothing in doubt, which is why
{{settle}} does nothing to a revealed value but mark it settled.

on_departure says what the group does then, and it is declared at create
so that it cannot be argued about afterwards. {{settle}} is the operation
that applies it, and {{settle}} gives what each choice does:

forfeit:
: The value becomes the bottom of its bound. The group can finish without
  the member, which is the only reason to choose anything else.

retain:
: The commitment stays as it is, unopened. The group cannot finish any
  computation that needs the value, and the application must say what
  happens instead.

An application that settles anything of consequence SHOULD choose
forfeit. A member that can strand the group by leaving has a move, and a
member with a bad position has a reason to use it.

A departure settles nothing by itself.
{{Section 4.7 of I-D.ietf-mls-extensions}} runs a component's logic only
for a Commit that carries an AppDataUpdate for it, so this component is
never asked to run on the Commit that removes a member. That is why settle
is an operation rather than something the component does on its own, and
why a value sits unsettled until some member sends one. Any member may,
and what it does is fixed by state the whole group can see.

## Where the Rules Live {#authority}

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
component. Everything else depends on the
profile, and each profile's analysis follows in a subsection of its
own.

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

## Randomness Services

The output of a run is unpredictable and unbiased if one participant
is honest, except for the abort bias described in {{abort-bias}}. The
derivations here preserve that: rejection sampling keeps integers
uniform, and Fisher-Yates over uniform integers gives a uniform shuffle.

Each derivation uses an application label. An application that used one
label for two purposes would correlate them.

Members that are not participants get the same result, with no
guarantee. A candidate in a sortition who wants a guarantee needs to be
a participant.

## Secure Sum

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

## Ballot and Veto

### Boardroom Ballot

The construction is that of {{OVNET}}. Its ballot secrecy rests on the
decisional Diffie-Hellman assumption in the group the cipher suite
selected, as {{group}} defines it, and its proofs on the random oracle
model.

A vote stays secret unless all other voters collude. The tally itself
can reveal votes: with two voters, or a unanimous result, each voter
learns how the others voted. Who voted is public.

Every proof binds the group, the run, the epoch the run opened in, the
voter's leaf index and the slot. A voter cannot copy another voter's key
or ballot, and a proof from one run is useless in another, including a
later run that reuses an ended run's run_id, which is what the epoch is
there for. The key proofs stop a voter from
choosing its key as a function of other voters' keys.

Each slot has its own key. With one key for all slots, the difference
of two of a voter's B values would reveal the difference of its votes.

Round 1 is sealed, so the last voter cannot see a partial tally before
it votes. The last voter to reveal can still see the tally first and
refuse to reveal. That aborts the run with that voter blamed, as
described in {{abort}}. A voter that stops after round 0 also blocks the
tally. This version has no recovery round.

A voter can prove how it voted by revealing x_ik. The profile is
therefore not resistant to coercion or vote buying.

### Anonymous Veto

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

## Shuffle and Deal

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

Check 4 prevents a leak. If a position were dealt privately to q and
then to r, the shares published in the two rounds together would include
every participant's share. Every member could then read the card.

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
card must then be encoded as a quadratic residue, and the prime chosen
so that p-1 has no small odd prime factor. Otherwise an encrypted card
leaks its Legendre symbol, the flaw {{LIPTON}} found in the original
commutative-encryption protocol; encoding the cards as quadratic
residues closes only that case, because {{COPPERSMITH}} generalised the
attack to the r-th power residue character for any small prime r
dividing p-1. This document does not
specify that variant.

## Hidden Audience {#factions-security}

The security of the shuffle, the deal and the joint key is that of
{{deal}}, which this profile uses unchanged except for the width of
the deck. What follows is what this profile adds.

**A public card cannot be a key.** The card encoding of {{deal}} is a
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

**A participant can keep itself out of its own audience.** A member
checks only that a post is the right length, so a participant can
contribute random bytes rather than a post under the element it was
dealt. It still opens the posts of the participants that share its read
element, and none of them opens its. Nothing detects this. Closing it
needs the dual of the proof of non-possession below: a proof that a post
was formed under an element its writer was dealt. In most applications it
is self-harm, because a faction that cannot find its own members gains
nothing by hiding from them; where being unfindable is worth more than
finding, it is an attack this profile does not stop.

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
issue ({{open-issues}}).

**Collusion.** All participants together know every element, as all
participants together know the joint key's secret. A coalition of fewer
than all of them knows no element it was not dealt.

**State size.** Round 1 costs q ciphertexts and q proofs per
participant, about 200 bytes each. The deck is 3n ciphertexts and each
shuffle is about three times the size of a width-one shuffle over n
cards. Round 4 costs one AEAD tag per participant. For ten participants
and six elements the whole run is a few tens of kilobytes, dominated by
the shuffles.

## Standing Values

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
both in the signed content and in the challenge of the proof, so it
cannot be replayed against a different prior commitment. What stops it
being replayed in a later epoch is the epoch in StandingTBS, which a
member checks against the Commit carrying the proposal. The prior
commitment is not what does that: a proposal that was never applied --
dropped, or carried in a Commit that lost a race -- leaves the prior
commitment exactly where it was, and only the signed epoch keeps it from
being sent again. The proof context binds the owner and the label, so a
proof made for one value does not verify for another, and a member
cannot reuse another member's proof.

**Why a reveal is recorded and not just sent.** A component reads the
group's state, and a member that joins is sent that state and not the
Commits that built it. A reveal that only changed the commitment would
change nothing at all, since it leaves the commitment alone: the value
would look secret to everyone who arrived afterwards. The cost of
recording it is one flag and one Amount, and what it buys is that
{{settle}} cannot forfeit a value the owner has already proven.
Forfeiting replaces a value with the bottom of its bound, which is a
weaker statement about the same quantity, and there is no reading of
on_departure under which the group wants the weaker one.

**Why a reveal ends the secret increments.** Once revealed_value is in
the state, something has to keep it true. A public_increment can, because
every member sees the amount and adds it. A secret increment cannot, and
allowing one would leave revealed_value a claim about an epoch that has
passed, which is worse than not recording it: a reader would have a
number that looks current and is not. An owner that wants to raise a
value in secret again creates another value.

**Why used carries the run's open epoch.** A run_id may be reused once
its run has ended, which is why RunCtx and every proof context of
{{deal}} carry the epoch the run opened in. The same argument reaches
this component, which names a run from outside it: without the epoch, a
position claimed in an ended run would block the same position in the run
that next bore the id, and the proof context of the one would be the
proof context of the other.

**What a secret increment does not do.** It proves that the increment is a
member of a declared set, and nothing more. It does not prove that the
increment is the one the application's rules call for: Settlers of Catan
declares the set {0, 1}, and that stops a player awarding itself five
points but not a player who drew a knight from claiming the point.
{{card}} is the operation that closes this, and an application whose
increments come from a dealt card SHOULD use it rather than
secret_increment. An application whose increments do not come from a
dealt card -- a member deciding in secret how much of a known total to
take -- has nothing to bind them to, and a declared set is the most that
can be said.

**Why the card proof binds what it binds.** The owner's run key yq is
fixed by Yq, which that deal run published, so yq * A is a fixed Element,
so X - M_k holds for exactly one k. A prover can therefore complete the
first two statements of a branch only for the card it actually holds, and
the third statement of that branch forces the increment to what the
declared table says that card is worth. Every other branch needs the
discrete logarithm of G with respect to H, or of Yq, and the challenges
sum to the hash, so the prover chooses all but one of them. The proof is
witness indistinguishable: a verifier sees one challenge and two responses
per card whatever the truth, and learns neither the card nor the amount.

The proof binds A, X and Yq in its challenge, so it does not verify
against another position, another deal run, or another member's run key,
and its context binds the owner, the label and the position, so a proof
made for one value does not verify for another. What the component checks
beyond the proof is that the run and the position are real, that the
position was dealt to_one to this owner, and that the position has not
been claimed before.

The owner's own decryption share is never published, so the card stays
secret while the increment is proved. That is the difference between this
and opening the cards at the end: it is prevention rather than detection,
and the card need never be shown at all.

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

# IANA Considerations {#iana}

IANA is requested to add the following entries to the "MLS Component
Types" registry defined in {{Section 7.5 of I-D.ietf-mls-extensions}}:

| Value | Name | Where | Recommended | Reference |
|---|---|---|---|---|
| TBD1 | zero_trust_commit_reveal | GC,SK | N | RFC XXXX |
| TBD2 | zero_trust_public_key_run | GC,SK,HP | N | RFC XXXX |
| TBD3 | zero_trust_standing_value | GC,SK | N | RFC XXXX |
{: title="New MLS component types"}

Until IANA assigns values, implementations use 0xF0B1 for
zero_trust_commit_reveal, 0xF0B2 for zero_trust_public_key_run and
0xF0B3 for zero_trust_standing_value, in the private-use range (0x8000
to 0xFFFF) of the MLS Component Types registry.

Profiles of the public key run component are numbered by this
document:

| Profile | Name | Reference |
|---|---|---|
| 0 | reserved | RFC XXXX |
| 1 | secure_sum | RFC XXXX |
| 2 | boardroom_ballot | RFC XXXX |
| 3 | shuffle_and_deal | RFC XXXX |
| 4 | anonymous_veto | RFC XXXX |
| 5 | hidden_audience | RFC XXXX |
{: title="Public key run profiles"}

Each is specified in the section named for it: {{sum}}, {{ballot}},
{{veto}}, {{deal}} and {{factions}}.

Whether these numbers need a registry of their own is open
({{open-issues}}). This document defines every profile it numbers, so
nothing here needs one; a registry would be for profiles defined by
other documents, which is when a registry earns its keep.

--- back

# Design Rationale

Why commitments are signed:
: The AppDataUpdate processing in {{I-D.ietf-mls-extensions}} gives the
  component the update field but not the sender of the proposal. A
  signature makes the commitment check the same whoever carries it.

Why an open and an abort are signed too:
: The same argument reaches them, and nothing else in those two
  operations does. A commitment and a reveal are bound to a participant
  without a signature over the operation, the first by its own signature
  and the second by the commitment it opens; an open and an abort carry
  no such entry, so without a signature the component cannot tell a
  member from anyone else who can get a proposal into a Commit. Since
  {{Section 4.7 of I-D.ietf-mls-extensions}} lets an external sender send
  an AppDataUpdate and lets one ride an external Commit, "anyone else"
  includes parties this document trusts least, the Delivery Service among
  them. Requiring a signature from a member of the epoch refuses both
  without a separate rule, and leaves a record of which member opened a
  run.

Why a departure needs an operation:
: {{Section 4.7 of I-D.ietf-mls-extensions}} runs a component's logic
  only for a Commit that carries an AppDataUpdate for that component, so
  a component never sees the Commit that removes a member and cannot act
  on a departure by itself. A standing value therefore needs settle, an
  operation any member may send once the owner's leaf no longer holds the
  owner. What a component lacks is the occasion, not the information: it
  reads the tree when it validates an update, which is how a run records
  a participant's signature key at open, and how a settle is checked
  against the credential at leaf owner. It is simply never asked to run
  on the Commit that would matter.

Why a standing value records its owner's credential:
: A run defends against leaf reuse by recording each participant's
  signature key at open, which works because a run is short. A standing
  value lasts as long as the group, and a member replaces its LeafNode
  signature key and deletes the old private key as a matter of course, so
  a key recorded at create would stop verifying for the owner itself. A
  credential changes only when a member is re-credentialled, which is an
  event the application knows about, so it is the thing to record.

Why the signature key is recorded at open:
: Leaf indices are reused after a member is removed. Recording the key
  ties each slot to the member who held it when the run opened.

Why commitments, signatures and proof contexts bind the open epoch:
: A run_id can be reused once its run ends. Without the epoch, a
  signed commitment from the ended run would verify in the new run, so
  a participant could replay another participant's old commitment and
  then choose its own value knowing the value behind it. The same
  argument reaches the proofs, which is why RunCtx and ProofContext
  carry the epoch as well: a deal's card encodings and generators come
  from RunCtx alone, so without it a reused run_id would deal from the
  very same starting deck, and a participant could republish the
  shuffle it published before. With the epoch bound, nothing from the
  ended run is a value of the new one.

Why the output does not mix in the MLS exporter:
: Any key schedule value of the completing epoch is chosen by the
  member that sends the completing Commit, after it has seen every
  reveal. Mixing it in would let that member bias the output.

Why the runs are two components:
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
  {{component}} is a component rather than a profile. A profile that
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

# Open Issues {#open-issues}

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
6. Should profiles get an IANA registry? This document defines all
   five profiles it numbers, so none is needed for them; the question is
   whether one is wanted before another document defines a sixth. Run
   extension types ({{extensions}}) need one as soon as this document or
   another defines a type, and the two registries raise the same
   question.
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

## Secure sum

1. Should a later profile add range proofs on inputs?

## Ballot and veto

1. The ballot has no recovery when a voter stops after round 0. Should
   a later version add the recovery round from the literature?
2. Should approval voting (any number of options) be a parameter?

## Shuffle and deal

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

## Hidden audience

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
5. Whether a post should carry a proof that it was formed under an
   element its writer was dealt. Without one a participant can post
   random bytes and stay out of its own audience. Such a proof would
   have to show that the writer holds the element behind an AEAD key
   without saying which element. It is the dual of the proof of
   non-possession above, and no easier.

## Standing values

1. Whether a card proof should be able to name several positions at once.
   A player holding four development cards proves four increments, each
   linear in the deck. One proof over a subset of positions would be
   shorter than four proofs, and would also hide how many of the four were
   worth anything, which four separate updates do not.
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

This work rests on the application component model of
{{I-D.ietf-mls-extensions}}. Without a place for a service to keep
state that every member checks as part of processing a Commit, none of
what is specified here would have anywhere to live.

None of the cryptography is this document's. Each construction is
credited where it is used: the Open Vote Network and the anonymous veto
network behind the ballot profiles, the shuffle and its proofs behind
the deal, and the secret sharing behind the sum. The work here is
mostly a matter of choosing which existing result to reach for and
binding it to MLS group state so that the binding is checked rather
than assumed.
