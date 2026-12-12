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
