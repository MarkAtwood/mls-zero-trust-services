# What These Services Are For

Status: guide, not a specification. Everything here is a use for
something the [specification](../draft-atwood-mls-zero-trust-services.md)
defines normatively, and nothing here changes what an implementation
must do.

Uses of the randomness services are in the specification rather than
here, because three of them carry requirements on the application.

## The secure sum

Pay equity and benchmarking:
: Each member contributes its salary, and a 1 in a count entry. The
  result gives the total and the count, and so the average. For a gap
  analysis, the vector has one salary entry and one count entry per
  category, and each member fills only its own category. the Boston Women's Workforce Council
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

## The boardroom ballot and the anonymous veto

Membership decisions:
: Admit a new member, or remove one, by a secret ballot of the current
  members. An application can require such a vote before it commits an
  Add or Remove proposal. The ballot result and its run_id can be
  carried in the Commit as an AppEphemeral proposal, so every member can
  see that the vote passed.

Policy changes:
: Change a room's rules, its moderators or its name by secret ballot.
  This fits room policy work such as the MIMI room policy work.

Objections:
: Before an action, ask "does anyone object?" with an anonymous veto.
  One objection stops the action, and the objector stays anonymous.
  Examples are adding a member to a sensitive group, publishing minutes,
  or releasing a shared secret.

Elections in small bodies:
: Choose a chair, a delegate or a winning proposal among up to 32
  options.

## The shuffle and deal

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
  the to_all_but_one kind of the deal rounds, excluding its holder.

Passing a held card:
: Move a card from one hand to another, as Hearts does before play.
  The holder passes it with the pass rounds. A pass adds a reader rather than
  moving the card: the passer goes on knowing what it passed, which is
  what Hearts wants.

Card and board games:
: Any game whose hidden state is a deck, a hand or a pool of tiles.

## The hidden audience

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

## Standing values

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

A score that follows a hidden card:
: A member is dealt a card only it can read, and the card is worth
  something. The member proves it scored what the card is worth without
  showing the card. Settlers of Catan's development cards.
