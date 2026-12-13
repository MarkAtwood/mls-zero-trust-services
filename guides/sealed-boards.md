# Sealed Boards

Status: guide, not a specification. It runs on the components of the
[core draft](../draft-atwood-mls-zero-trust-services.md).

**Function:** Games in which each player holds hidden state and reveals
parts of it, such as Battleship.

**Construction:** A commit-reveal variant with one commitment per cell.
Each cell commitment hashes the run identifiers, the cell index, a nonce
and the cell contents. A player answers a query by revealing one cell.
At the end, every player reveals every cell, and every member checks
that the board followed the rules. A player whose board breaks them is
blamed.

## Which games need it

Fewer than one would guess, and the reason is worth stating because it
bears on every game construction here. A game played by people around a
table has no referee. Its rules must therefore be checkable by the
players themselves, so hidden information in a well-designed game is
almost always information whose *use* reveals it.

Root is a worked case. The Woodland Alliance keeps a face-down stack of
supporters, and spending them is what pays for spreading sympathy and
for a revolt. The stack looks like state that gates a move without
revealing itself, which would need a proof. It is not: supporters are
spent by discarding them face up, so the payment carries its own suit
and count into the public discard. What stays secret is the stack at
rest, and no rule turns on that. The Alliance's Outrage is sharper
still -- it takes a card from the hand of whoever provoked it, and that
player must show the card is of the matching suit. Four people can play
Root with nothing but the board in front of them, which is the same
thing as saying every move is client-verifiable.

What is left is this guide's case: a question whose *answer* depends on
hidden state and does not reveal it. "Hit or miss" is the whole of it.
A Battleship player answers from a board no one else can read, and the
answer discloses one cell rather than the board, so there is nothing to
check until the end.

That difference sets what a construction has to provide. Where paying
reveals, nothing is needed: the move is checked when it is made, by
everyone, from public state. Where answering does not reveal,
verification is necessarily deferred -- commitments now, full reveal at
the end, blame for a board that broke the rules -- and a player who
abandons the game rather than reveal is handled as an abort.

A game that needs neither, because its hidden state gates an
irreversible public effect without ever revealing, would need a proof
accompanying each move: the actor demonstrates the move was legal
against its commitments without opening them. The combination is rare
enough in published games that none of the corpus behind this work
required it. It is worth building when a game does, and not before.
