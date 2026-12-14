# MLS zero-trust services

How MLS group members run services that usually need a trusted server,
with no server and no trusted party.

## Documents

- `draft-atwood-mls-zero-trust-services.md`: the core draft. Only the
  MLS additions: the trust model, the commit-reveal component (0xF0B1)
  and the public key run component (0xF0B2), aborts and time proofs,
  IANA. Private-use code points until assignment.
- `draft-atwood-mls-zt-randomness.md`: beacon, uniform integers,
  shuffles, public sortition, and their uses.
- `draft-atwood-mls-zt-secure-sum.md`: profile 1.
- `draft-atwood-mls-zt-ballot.md`: profile 2, Open Vote Network
  ballot, and profile 4, anonymous veto.
- `draft-atwood-mls-zt-deal.md`: profile 3, mental poker with
  Terelius-Wikstrom shuffle proofs; a card dealt to one participant,
  to all of them, or to every one but its holder; and a card passed
  from the hand that holds it to another.
- `draft-atwood-mls-zt-factions.md`: profile 5, secret roles and the
  audience that is itself a secret, built from profile 3 with a deck of
  tuples and values no participant knows.
- `draft-atwood-mls-zt-standing.md`: a third component (0xF0B3), for a
  value a member keeps across epochs: a hidden balance or score, raised
  in public with no proof, in secret with one, and from a face-down card
  with a proof that binds the increment to the card dealt.
- `guides/`: guides for constructions not yet specified, with a
  catalogue in `guides/README.md`.

Background survey: `research/2026-12-11-mls-fair-games-primitives.md`
(its `specs/` paths name local copies of the cited drafts and RFCs).

Test vectors from emls-zero-trust are in `vectors/`. The except deal and
the pass of the deal profile, all of profile 5, and the standing value
component have reference checks in `ref/` and no vectors yet,
emls-zero-trust not having implemented them.

## Reference checks

`ref/` holds a Python check of the profile math (ballot, veto, deal,
hidden audiences and standing values over libsodium's ristretto255,
which is the group of cipher suites 0x0001 and 0x0003,
secure sum arithmetic):

    python3 -I -m unittest discover -s ref

## Building

    ./build.sh                 # all of them
    ./build.sh draft-atwood-mls-zt-ballot   # or just one
    idnits draft-atwood-mls-zero-trust-services-00.xml

Output is named with the `-00` suffix the submission tools expect; the
markdown keeps the unversioned name, because the source is what gets
edited and the version belongs to what is submitted. `VERSION=01
./build.sh` for the next revision.

The build is two steps because kramdown-rfc 1.7.43 emits the v2 RFCXML
vocabulary (`<texttable>`, `<list>`, `<spanx>`) whatever `v: 3` in the
front matter or `-3` on the command line says, so `xml2rfc --v2v3` does
the upgrade afterwards. Check it with a minimal document containing a
table if you suspect the toolchain has changed.

Every draft now comes back from idnits with one warning and two
comments, all three of them expected and none of them fixable here: the
normative reference to draft-ietf-mls-extensions, which resolves when
that draft publishes; the non-ASCII letters in cited authors' names,
which are their names; and the `<?line?>` processing instructions
kramdown-rfc emits for error reporting.

Kramdown also warns about "no link definition for link ID" on
subscripts written as `[k]` or `[t]` in prose. It falls back to literal
text, so `cards[k].role` comes out intact; the warnings are noise, not
corruption.
