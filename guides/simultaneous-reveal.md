# Simultaneous Reveal

Status: guide, not a specification. It runs on the components of the
[core draft](../draft-atwood-mls-zero-trust-services.md).

A run with a positive max_value_length makes each participant's value
public at the same moment. Examples are rock-paper-scissors, sealed
guesses, sealed estimates, and "everyone name a number". No participant
can choose its value after seeing another's.

The last participant to reveal sees all other values first. It cannot
change its own value. It can only refuse to reveal, and it is then
blamed ([the core draft, on abort
bias](../draft-atwood-mls-zero-trust-services.md)).

## Sealed Predictions and Registered Reports

A member commits now to a prediction, an analysis plan or an estimate,
and reveals it later. The commitment is in the group state, so every
member sees when it was made. A time proof from a public time source, as
the core draft describes for aborts, can date the commitment for readers
outside the group. Several members can commit at once, so nobody can
copy another's forecast.
