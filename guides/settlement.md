# Settlement

Status: not a guide to building anything. These documents specify no
handling of money, tokens or any ledger, and none is planned. This file
records what an outside adjudicator would need, so that decisions taken
now are not found later to have ruled it out. Nothing here should be
implemented, and the test for every line in it is whether it keeps a
door open rather than whether it builds something.

## The thing that is not specified

The components settle secrecy completely and settle nothing else. A deal
is fair, a ballot is secret, a standing value is hidden and provable.
None of them makes anything happen when a participant sees a bad card
and disconnects. The run aborts, the abort is attributed, and the
attribution has nowhere to go: the group knows who stopped, and the
knowledge stays in the group.

That is the gap an outside adjudicator would fill. It is a settlement
problem and not a cryptographic one, which is why none of these
documents addresses it and why none of them needs to.

## What is already open, at no cost

An MLS group is authenticated members, ordered epochs and signed state
transitions. Whatever adjudicates later, the useful property is that
blame is already computed in a form an outsider could check.

Attribution is deterministic. [The core
draft](../draft-atwood-mls-zero-trust-services.md) fixes the blamed set
by a written rule rather than by judgement, so every member reaches the
same one from the group state. The rule differs by component, which an
outside reader has to know: for a commit-reveal run it is the
participants with no commitment if the run was not sealed and those
that have not revealed if it was, and for a public key run it is those
whose slot in the current round has no body, or those with no
commitment in a sealed round that never reached its quorum.

The deadline is externally signed. A time proof carries evidence from a
source the group agreed on in advance, so "the deadline passed" is a
fact a reader outside the group can check without trusting a member.

Neither was built for this and both are the right shape for it. No
change is needed to keep them so; it is worth knowing they are there.

## What would foreclose it

Three decisions could quietly shut the door, and only one of them is
live.

**Assuming one cipher suite.** MLS signs with the scheme of the group's
cipher suite, and the registry is Ed25519, Ed448, P-256, P-384 and
P-521. Of those, only the NIST curves are ones a common EVM can check,
and a P-256 verification precompile is in progress. So a group on cipher
suite 0x0002 would have members whose own MLS signatures an outside
adjudicator could verify directly, and a group on 0x0001 would not.
Nothing in these documents assumes a suite, and nothing should start
to. That is the whole of the requirement.

**Fixing the group.** This one is closed. The profiles once fixed
ristretto255, which no EVM can check without field arithmetic in
bytecode; the group now follows the MLS cipher suite, so a group on
cipher suite 0x0002 works in P-256 and a group on 0x0007 in P-384, both
of which an EVM has precompiles for. That was done because fixing the
group was inconsistent with everything else the profiles take from the
cipher suite, not for this, and it forecloses little either way:
verifying proofs on a ledger is the expensive path and an outcome signed
by every participant the cheap one. See
[building-blocks](building-blocks.md).

**Leaving the outcome unattested.** A run derives an output that every
member computes. If nothing in the application ever has participants
sign "this run ended thus", there is nothing an outsider could be shown
later. An attested outcome is useful to an application whether or not
anything outside ever reads it, so this costs nothing to keep open.

## The general object is not a ledger thing

The framing above treats an adjudicator as the thing that might be
foreclosed, which understates it. What a ledger contract would need is
not specific to ledgers at all: a statement about a run that a reader
outside the group can check against public information, without joining,
without reading application messages and without trusting a member. An
auditor wants that. So does an insurer, a regulator, a court, and a
second group. A contract is one reader among them and the least
demanding, since it cannot exercise judgement.

Put that way the object is small, because most of it is specified
already. [The core
draft](../draft-atwood-mls-zero-trust-services.md) defines RunTranscript
-- group_id, run_id, context and every participant's input sorted by
leaf index -- and derives every output from it by a pure function. An
outside reader holding a transcript can recompute the output and check
it against a claimed result, with no cryptography beyond the cipher
suite's KDF. The canonical form, the sort order and the derivation are
all written down.

Two things are missing and both are narrow. The transcript is never
signed as a unit: members commit and reveal inside MLS, and nothing says
"the participants assert this transcript". And nothing tells an outside
reader which key belongs to which leaf index, though MLS already has an
object that conveys membership to a non-member in GroupInfo and its
ratchet tree.

Whether that is worth specifying is a question for someone who wants it,
and the MLS working group is not doing it: its current work is
extensions, partial clients, post-quantum cipher suites, virtual
clients, ratchet tree options and targeted messages, none of which
attests anything outward. The observation recorded here is only that the
gap is two fields wide rather than a document wide, and that the general
form is worth preferring over a ledger-shaped one if anybody writes it.
A document tied to one consumer would import that consumer's baggage and
would age with it.

## What is not foreclosed and needs no thought

A credential binding to an outside key, since MLS credentials are
pluggable and a custom credential can carry whatever an application
needs. Escrow, challenge windows, dispute rules and every other
mechanism of the adjudicator itself, since they live entirely outside
the group and depend on nothing in these documents.

## Two things that would be mistakes

Taking randomness from a ledger. A block hash is grindable by whoever
produces the block, and the commit-reveal beacon of the core draft is
strictly better. The presence of a ledger is not a reason to weaken the
beacon.

Treating blame as forfeiture. The components attribute an abort to a
leaf, which works because the group persists and a named member answers
for it. Converting that into an economic penalty is a policy question:
it needs evidence that persuades someone who was never in the group,
and a rule for a member blamed for a network failure rather than a
choice. The core draft's abort discussion is an input to such a rule and
is not one.
