---
title: Shared Randomness for MLS Groups
abbrev: MLS Shared Randomness
category: exp
docname: draft-atwood-mls-zt-randomness-00
submissiontype: IETF
number:
date:
v: 3
ipr: trust200902
area: Security
workgroup: Messaging Layer Security
keyword:
- MLS
- randomness beacon
- sortition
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

informative:
  RFC3797:
  ZT-DEAL:
    title: Shuffle and Deal for MLS Groups
    author:
    - name: Mark Atwood
    date: 2026
    refcontent: Work in Progress, Internet-Draft, draft-atwood-mls-zt-deal-00

--- abstract

This document specifies how members of a Messaging Layer Security
(MLS) group draw shared random values, uniform integers, shuffles and
public sortitions from a commit-reveal run. No member can predict or
bias the result alone. The runs use the commit-reveal component of the
serverless zero-trust services framework for MLS.

--- middle

# Introduction

The commit-reveal component of {{ZTCORE}} gives MLS group members a
random output that no participant controls, if at least one
participant is honest. This document specifies how to turn that output
into the values applications use: integers in a range, shuffled lists
and public sortitions.

# Conventions and Definitions

{::boilerplate bcp14-tagged}

This document uses the terms of {{ZTCORE}}, {{RFC9420}} and
{{I-D.ietf-mls-extensions}}. Data structures use the TLS presentation
language as extended by {{RFC9420}}.

# Shared Randomness Beacon {#beacon}

A commit-reveal run ({{ZTCORE}}) with max_value_length 0 is a
randomness beacon. Its output is RunOutput, as {{ZTCORE}} defines it,
with an application label. The rest of this document derives values
from that output. Every member MUST derive values as this document
specifies. Otherwise members disagree on the result.

## Uniform Integers

To draw an integer in the range 0 to n-1, for n from 1 to 2^32:

1. For counter = 0, 1, 2, ...:
   1. Let v be RunOutput("integer", L || uint32(counter), 8), read
      as an unsigned 64-bit big-endian integer. L is the application's
      label, encoded as `opaque<V>`.
   2. If v < 2^64 - (2^64 mod n), return v mod n.

The rejection in step 2 makes every result equally likely. Taking
v mod n without it would favor small results.

## Shuffles

To shuffle a list of n items, apply the Fisher-Yates shuffle. For i
from n-1 down to 1, draw j as a uniform integer in 0 to i, with label
L || uint32(i), and swap items i and j.

# Public Sortition

To choose k of n candidates in public, such as a moderator, a speaker
order or a jury, the group shuffles the candidate list with a beacon.
The first k entries are chosen. The candidates need not be the
participants, but a candidate who wants a guarantee should be one.

A draw whose result only the winner learns needs the shuffle and deal
profile {{ZT-DEAL}}.


# Applications

## Committee and Jury Selection

A group often picks a committee, a panel or a jury from a list of
volunteers. {{RFC3797}} does this for the IETF Nominating Committee
from public lottery results. Anyone can check that selection, but it
depends on an outside draw. A public sortition run among the volunteers,
or among observers named in advance, gives the same check with no
outside source.

The run's context MUST identify the candidate list, for example by its
hash. Otherwise the list could be changed after the output is known.

## Random Audits

An auditor checks a random sample of items: expense reports, commits,
log entries, paper ballots. The list of items MUST be fixed in the
run's context before the run opens. The audited party can be a
participant. It cannot bias the sample, and it cannot predict the
sample before the run is sealed. The sample is the first k items of a
shuffle of the list.

## Fair Rotation

A rotation for on-call duty, chores or reviews is a shuffle of the
members. One run can order a whole schedule. An application derives
the order for each period with a label that includes the period
number. When the members change, the application starts a new run
rather than editing the old order.

## Duties in an MLS Group

Some MLS tasks are best done by one member at a time: sending the next
Commit, or publishing a fresh GroupInfo for external joiners. When
several members commit at once, all but one Commit is lost and must be
redone. A group can draw an order of members for such duties, so that
only one member acts at a time. The draw itself needs Commits, so it
pays off when one draw orders many later duties. The order only
reduces collisions. Members MUST NOT rely on it for security.

# Security Considerations

The output of a run is unpredictable and unbiased if one participant
is honest, except for the abort bias described in {{ZTCORE}}. The
derivations here preserve that: rejection sampling keeps integers
uniform, and Fisher-Yates over uniform integers gives a uniform shuffle.

Each derivation uses an application label. An application that used one
label for two purposes would correlate them.

Members that are not participants get the same result, with no
guarantee. A candidate in a sortition who wants a guarantee needs to be
a participant.

# IANA Considerations

This document has no IANA actions.

--- back


# Acknowledgments
{:numbered="false"}

The commit-reveal construction is not this document's; it is credited
in {{ZTCORE}}, which also provides the component these services run
on, and which carries the abort bias and what to do about it so that
this document does not have to.
