# All-or-Nothing Signing

Status: guide, not a specification. It runs on the components of the
[core draft](../draft-atwood-mls-zero-trust-services.md).

Signers often want each signature to count only if everyone signs. This
is the fair exchange problem. With no trusted party, it has no complete
solution [EGL85].

A commit-reveal run gives a practical form. Each participant's value is
its signature over a statement that includes the group_id, the run_id
and this condition: "valid only together with the signatures of all
participants of this run". The run carries the signatures. If the run
completes, the RunTranscript holds every signature and is the signed
document. If the run aborts, a revealed signature is invalid by its own
terms.

This relies on whoever checks the document honoring the condition.
Concurrent signatures [CKP04] give the same effect with no such
reliance, at the cost of a non-standard signature scheme.

## References

- [CKP04] Liqun Chen, Caroline Kudla, Kenneth G. Paterson, "Concurrent Signatures", EUROCRYPT 2004, LNCS 3027, 2004.
- [EGL85] Shimon Even, Oded Goldreich, Abraham Lempel, "A Randomized Protocol for Signing Contracts", Communications of the ACM 28(6), pp. 637-647, 1985.
