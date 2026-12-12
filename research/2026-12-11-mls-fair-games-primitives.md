# MLS for fair games: known primitives (survey for an I-D)

2026-12-11. Scope: coin flip, dice, drawing straws, secret ballot, mental
poker, run inside an MLS group. No prior MLS draft on this was found
(searched datatracker and the web). The nearest is draft-xue-distributed-mls,
which imports exported randomness for PCS, not fairness.

## 1. What MLS already gives us (and what it does not)

Sources: specs/rfc9420.txt, specs/rfc9750.txt,
specs/draft-ietf-mls-extensions-11.txt, specs/draft-ietf-mls-targeted-messages-02.txt.

| MLS feature | Use in games | Limits |
|---|---|---|
| MLS-Exporter (9420 §8.5), SafeExportSecret (ext §4.4) | Shared seed that outsiders and the DS cannot predict | **Not fair among members.** The committer picks the path/commit secret, so it knows the epoch secret first and can grind (try many Commits, send the one it likes). Fine only when no member is an adversary. |
| epoch_authenticator | Public-to-members value that both sides can compare | Same committer bias |
| Commit + transcript hash | Agreement: all members process the same Commit | This is the key gift. It gives consistent broadcast (no equivocation). A member cannot show different commitments to different peers. |
| AppEphemeral proposal (ext §4.8) | Carry commitments, reveals, ballots, shuffles "in a Commit" so everyone sees the same bytes | One committer per epoch; proposals by reference need a later Commit |
| AppDataUpdate (ext §4.7) | Game state in GroupContext (e.g. a hash of the deck or the ballot box); new joiners get it | Size; ext suggests storing a hash |
| Application PSK (ext §4.5) | Force agreement on a value without sending it | Ties to an epoch change |
| Leaf signature keys, SafeSign (ext §4.3) | Every move is attributable. Abort is **identifiable**: you know who stalled. | Non-repudiation within the group is a privacy trade-off |
| Leaf HPKE keys, SafeEncrypt (ext §4.2); targeted messages | Private channel to one member: deal a card, send a decryption share | Leaf HPKE keys rotate on Update/Commit |
| LeafNode app_data_dictionary | Publish a per-member game public key (VRF, ElGamal share) | Changes with leaf updates |
| PrivateMessage sender-data encryption | Hides the sender from the DS | Does not hide the sender from members. Ballot secrecy must come from crypto, not framing. |
| DS ordering (9750 §5.2) | Total order of Commits | Application messages are not totally ordered; a malicious DS can delay or drop them |

Takeaway: MLS supplies an authenticated, consistent broadcast channel,
private point-to-point channels and long-term member keys. These are exactly
the "setup" that MPC game protocols assume. Do not use the exporter alone for
contested randomness.

## 2. Known primitives, by game

### Coin flip, dice, shared random value

- **Blum commit-reveal** (Blum 1981, "Coin flipping by telephone").
  Each member commits H(r_i || nonce), then all reveal; the output is
  H(r_1..r_n). Two rounds. Fits MLS well: commitments go in one AppEphemeral
  Commit, reveals in the next.
- **Last-revealer abort** is the known flaw. Cleve (STOC 1986) shows that
  no r-round protocol with a dishonest majority avoids Ω(1/r) bias. The
  remedies:
  - Identifiable abort plus policy: MLS signatures say who withheld, and the
    group treats it as a forfeit. This is the practical answer for chat.
  - Threshold or PVSS beacons such as SCRAPE, HydRand and RandHound. Each
    member secret-shares r_i, so a quitter's value is still recovered. Cost is
    O(n²) and it needs an honest majority.
  - Unique threshold signatures, as in drand: a threshold BLS signature on
    (group_id, epoch, game_id). Uniqueness means no grinding. It needs a DKG,
    but MLS gives the broadcast channel for one.
  - VDFs (Boneh et al. 2018; Wesolowski; Pietrzak): output = VDF(H(commits)),
    so nobody learns the result before the reveal deadline. There is no
    IETF/CFRG VDF spec.
- **VRF shortcut** (RFC 9381 ECVRF). If each member has a VRF key published
  *before* the input is known (LeafNode app data), then
  out = H(VRF_1(x) || .. || VRF_n(x)), with x = a fresh exporter value,
  is one round and cannot be ground. Only abort bias remains. Uniqueness
  matters: Ed25519 signatures are **not** unique (the verifier cannot force
  deterministic nonces), so do not use MLS signatures as a VRF. FROST (RFC
  9591) is also not unique.
- **Uniform mapping** from bytes to [1..k]: use rejection sampling or
  hash_to_field with excess bits (RFC 9380 §5). Avoid a plain modulo.

### Draw straws (random permutation or assignment)

- **Public draw:** seed from the coin-flip protocol, then Fisher-Yates.
- **Secret draw** (each member learns only their own straw): a special case
  of mental poker, i.e. deal n cards from a shuffled deck. A lighter
  alternative is anonymous-shuffle or DC-net style slot reservation.

### Secret ballot

- **Open Vote Network** (Hao, Ryan and Zieliński 2010). Two rounds, self-
  tallying, no talliers, all messages public to the group. This is the
  natural fit for an MLS group (the "boardroom" setting).
  - Round 1: each member publishes g^{x_i} with a Schnorr PoK. This could be
    a LeafNode or AppEphemeral.
  - Round 2: each member publishes g^{x_i y_i} g^{v_i} with a disjunctive (CDS)
    proof that v_i ∈ {0,1}. The y_i terms cancel, so g^{Σv} is left. Find the
    tally with a small discrete log.
  - Known issues: the last voter can see the partial tally (fix with a commit
    round first); one abstainer blocks the tally (recovery round); who voted is
    public, how they voted is secret.
- **Homomorphic ElGamal + threshold decryption** (Cramer, Gennaro and
  Schoenmakers 1997; Helios). Better when there is a set of trustees.
- **Mixnets / verifiable shuffle** (Neff 2001; Bayer-Groth 2012) for
  write-in or ranked ballots.
- **Blind-signature voting tokens** (Chaum; RFC 9474 RSA blind sigs; Privacy
  Pass) for anonymity from members. Needs an anonymous submission path, which
  MLS does not give (members see the sender).
- **Prio/VDAF** (specs/draft-irtf-cfrg-vdaf-22) for private aggregation with
  two non-colluding aggregators. That is a poor fit for a peer group, but
  worth citing.

### Mental poker

- **SRA** (Shamir, Rivest and Adleman 1979): commutative encryption. Leaks
  quadratic residuosity (Lipton 1981). Historical only.
- **Crépeau** (1986/87) was the first full-security protocol, but it is
  impractical.
- **Barnett-Smart** (2003): threshold ElGamal deck, each player re-masks and
  shuffles with a ZK shuffle proof, and cards are dealt by private
  decryption shares. This is the modern baseline. Variants include
  Wei-Wang, Kurosawa et al., and recent zk-shuffle work (Bayer-Groth proofs).
  MLS mapping: shuffles plus proofs go in AppEphemeral, and decryption shares
  go by targeted message or SafeEncrypt to the leaf HPKE key.
- **Open problem:** fairness under abort and collusion. Literature on
  "fair MPC with penalties" (Bentov and Kumaresan 2014) uses money. For
  chat, identifiable abort is the realistic tool.

### Generic fallback

General MPC (GMW, SPDZ) with **identifiable abort** (Ishai, Ostrovsky and
Zikas 2014) covers any game, but it is heavyweight.

## 3. IETF/CFRG building blocks to cite

| Need | Spec |
|---|---|
| Commitments, uniform sampling | RFC 9380 (hash_to_field, expand_message) |
| Unique per-member randomness | RFC 9381 ECVRF |
| Unique threshold beacon | draft-irtf-cfrg-bls-signature (specs/ has -07) plus a DKG (none standardized) |
| Group key / encryption | RFC 9180 HPKE (via MLS SafeEncrypt) |
| Threshold signing of a result | RFC 9591 FROST (not unique, so not for randomness) |
| Anonymous tokens | RFC 9474, RFC 9497 OPRF / Privacy Pass |
| Aggregation | draft-irtf-cfrg-vdaf |
| Prime-order group for ElGamal/ZK | ristretto255 (RFC 9496) |
| ZK proofs (Schnorr, CDS OR-proofs) | draft-irtf-cfrg-sigma-protocols / fiat-shamir (CFRG, in progress) |

Not standardized anywhere: VDFs, DKG, verifiable shuffles, mental-poker
protocols, OV-Net.

## 4. Implications for the draft

1. Say plainly that the exporter or epoch_authenticator is **not** fair
   randomness among members, because the committer can grind it.
2. Build one primitive: **commit-reveal beacon over AppEphemeral**, with
   identifiable abort. Add an optional VRF one-round mode. Coin, dice and
   public straws are profiles of it.
3. Secret ballot = OV-Net profile on ristretto255, with a commit round for
   fairness.
4. Mental poker and secret straws = Barnett-Smart profile. This needs a
   verifiable-shuffle proof spec, which is the biggest missing piece.
5. Threat model section: honest-majority versus dishonest-majority, the DS as
   a network adversary (drop and delay), and Cleve's bound.

## 5. Private-use extension points (we may extend MLS)

Private ranges: RFC 9420 extension, proposal, credential and wire-format
types 0xF000-0xFFFF; mls-extensions ComponentID 0x8000-0xFFFF.
OpenMLS and mls-kmp already have AppEphemeral, AppDataUpdate
and the component framework, so components need no MLS code changes.

What fits in components (private ComponentIDs), with no new MLS types:

- Beacon commitments, reveals and forfeits: AppEphemeral.
- Game state, such as the deck hash, the ballot box hash and the "game open"
  flag: AppDataUpdate. Its application validity hook lets every member
  reject a Commit that breaks the game rules, for example one that changes
  the deck mid-hand.
- Per-member game keys (VRF, ElGamal share): LeafNode app_data_dictionary.
- Card dealing and decryption shares: SafeEncrypt to the leaf HPKE key, or
  targeted messages.

Where a real MLS-level private extension earns its place:

1. **Anonymous-sender application message** (new private WireFormat). It is
   needed only for ballots that cannot use OV-Net, such as write-ins or
   hiding abstention. The message is encrypted under a key derived from the
   exporter, with no leaf signature. It is authorized by a membership proof:
   a ring signature over the leaf keys, or a one-time blind token issued per
   poll. The DS already cannot see the sender; this change hides the sender
   from members too. Risks: spam and replay inside the group, and a loss of
   attribution by design.
2. **Fallback proposal type** (0xF000+) carrying opaque game data, for peers
   that have only RFC 9420. It does what AppEphemeral does. Use it only if we
   must interoperate with peers that have no mls-extensions.
3. Probably not needed: a custom cipher suite, or mixing game randomness into
   the key schedule. Game randomness should stay out of the MLS key schedule.

Design rule found while working this through: in VRF mode the member's VRF
key must be in the group in an epoch **before** the input epoch. Otherwise
a committer can add a sybil leaf in the same Commit that fixes the input, and
grind over that sybil's key. If the keys predate the input, grinding the
commit secret gains nothing, because the other members' VRF outputs stay
unpredictable to the committer.

No clock in MLS: a forfeit is a proposal that peers accept by local
timeout. Peers that disagree on the timeout fork the group. The draft must
give a rule, such as "forfeit is valid only after N later epochs, or after a
signed notice from the timed-out member".
