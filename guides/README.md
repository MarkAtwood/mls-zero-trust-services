# Constructions on the MLS zero-trust components

The [specification](../draft-atwood-mls-zero-trust-services.md) defines
three MLS application components -- commit-reveal (0xF0B1), public key
run (0xF0B2) and standing value (0xF0B3) -- and five profiles of the
public key run. Anything that needs interop is specified there. The
rest are guides here, to be promoted into the specification when
someone needs them.

[applications.md](applications.md) is what the specified services are
for, with no specification in it.

## Specified

| Construction | Section | Component | Uses |
|---|---|---|---|
| Beacon, integers, shuffles, public sortition | Randomness Services | commit-reveal | committee and jury selection, random audits, fair rotation, MLS duty order |
| Secure sum | Secure Sum Profile | public key run, profile 1 | pay equity, histograms, availability counts, private surveys |
| Secret ballot | Boardroom Ballot Profile | public key run, profile 2 | membership and policy votes, elections |
| Anonymous veto | Anonymous Veto Profile | public key run, profile 4 | "does anyone object?" |
| Shuffle and deal | Shuffle and Deal Profile | public key run, profile 3 | secret assignment, secret sortition, card games |
| Hidden audience | Hidden Audience Profile | public key run, profile 5 | secret roles, a committee that must not be published |
| Standing value | The Standing Value Component | standing value | hidden scores and balances, quotas, secret contributions to a public total |

## Guides

| Guide | Component | Uses | Prior art | Deployed |
|---|---|---|---|---|
| [simultaneous-reveal](simultaneous-reveal.md) | commit-reveal | sealed guesses, sealed predictions, registered reports | Blum | no |
| [all-or-nothing-signing](all-or-nothing-signing.md) | commit-reveal | joint contracts, joint statements | Even-Goldreich-Lempel; concurrent signatures | no |
| [auctions](auctions.md) | commit-reveal; public key run | procurement, slot allocation | Brandt; Danish sugar beet auction | yes, with servers |
| [set-intersection](set-intersection.md) | public key run | scheduling, conflict-of-interest checks | Meadows; Kissner-Song | contact discovery |
| [equality-test](equality-test.md) | none | "do we hold the same secret?", secret handshakes | Boudot et al.; Balfanz et al. | OTR |
| [matching](matching.md) | public key run | mentoring and co-founder matching, threshold reporting | Huberman et al.; Callisto | Callisto |
| [secret-assignment](secret-assignment.md) | public key run (deal) | secret sortition, Secret Santa, blind review | Boneh et al.; Mauw et al. | no |
| [anonymous-messaging](anonymous-messaging.md) | public key run | anonymous feedback, whistleblowing, free-text polls | Chaum DC-nets; Dissent | no |
| [conditional-pledges](conditional-pledges.md) | public key run | open letters, collective action, crowdfunding thresholds | assurance contracts | no |
| [sealed-secrets](sealed-secrets.md) | public key run; commit-reveal | social key recovery, dead man's switch, disclosure embargo, credential escrow | Shamir; Feldman; Rivest-Shamir-Wagner; tlock | wallets, drand timelock |
| [group-approval](group-approval.md) | public key run | two-person rule, group statements, quorum proof | FROST, RFC 9591 | some wallets |
| [sealed-boards](sealed-boards.md) | public key run | hidden-state games | Blum | no |
| [settlement](settlement.md) | none | what an outside adjudicator would need; nothing specified | state channels; force-move | no |

Shared notes for later profiles: [building-blocks](building-blocks.md),
which also records why the prime-order group follows the MLS cipher
suite rather than being fixed.
