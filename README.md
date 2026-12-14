# MLS zero-trust services

How members of an MLS group run services that usually need a trusted
server, with no server and no trusted party.

A group that uses Messaging Layer Security has nobody it all trusts.
The Delivery Service relays messages and is assumed hostile; any member
may cheat. That rules out the usual way of counting a secret vote,
picking a committee, averaging salaries or dealing cards, which is to
let a server do it and believe the answer.

These are the protocols that let the members do it themselves, so that
every member can check the result and no member can steer it:

- draw a committee, a jury, an audit sample or an on-call order, from
  randomness no participant controls;
- add up private numbers and learn only the total: pay equity, a
  histogram, how many people are available;
- hold a secret ballot that the voters themselves tally, and ask "does
  anyone object?" so that an objection is unattributable;
- shuffle and deal a deck so that each card is known only to the member
  holding it, pass a held card, or turn a card face up to everyone but
  its holder;
- give members secret roles, where even the set of members sharing a
  role is hidden from everyone outside it;
- keep a per-member value that no other member can read -- a score, a
  balance, an allowance -- and raise it with a proof that it was raised
  by the right amount.

Nothing here changes MLS. Everything is carried in application
components under the MLS extensions draft, so it runs on an
unmodified stack.

## The specification

`draft-atwood-mls-zero-trust-services.md`, 80 pages. Three MLS
application components and five profiles of one of them, with
private-use code points until IANA assigns:

| | | |
|---|---|---|
| Commit-reveal | 0xF0B1 | fixes every input before any is seen, and yields randomness no participant controls |
| Public key run | 0xF0B2 | rounds of signed contributions that every member checks |
| Standing value | 0xF0B3 | a value belonging to one member that no other member can read |

The five profiles of the public key run: a secure sum (1), an Open Vote
Network ballot (2), a shuffle and deal (3) built on Terelius-Wikstrom
shuffle proofs, an anonymous veto (4), and a hidden audience (5) built
on profile 3 with a deck of tuples.

## Reading it

Start with the Introduction and section 3, Serverless Zero-Trust
Services: eight pages that set out the trust model and what the
Delivery Service can still do to you. After that the components stand
on their own, and the profiles depend only on section 6.

`guides/applications.md` is what the services are for, in plain terms,
with no specification in it. `guides/README.md` catalogues constructions
that are not specified here, with their prior art.

Background survey: `research/2026-12-11-mls-fair-games-primitives.md`
(its `specs/` paths name local copies of the cited drafts and RFCs).

## Reference checks

`ref/` holds a Python check of the specification's math -- the
commit-reveal component and the randomness services over SHA-256 and
HKDF, and the ballot, veto, deal, hidden audience and standing value
math over libsodium's ristretto255, which is the group of cipher suites
0x0001 and 0x0003, plus secure sum arithmetic:

    python3 -I -m unittest discover -s ref

`vectors/` holds test vectors from emls-zero-trust, an implementation
written against the drafts rather than from this code.
`ref/test_vectors.py` replays them on every run, which is the only check
here that any of this is right rather than merely self-consistent: a
round trip through one implementation passes whatever convention it
picked. Three divergences have been found that way, all of them
invisible to every other test. `vectors/README.md` records what each
file covers.

The except-deal and the pass of the deal profile, all of profile 5, and
the standing value component have reference checks and no vectors,
emls-zero-trust not having implemented them.

## Building

    ./build.sh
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

idnits returns one warning and two comments, all three expected and
none of them fixable here: the normative reference to
draft-ietf-mls-extensions, which resolves when that draft publishes;
the non-ASCII letters in cited authors' names, which are their names;
and the `<?line?>` processing instructions kramdown-rfc emits for error
reporting.

Kramdown also warns about "no link definition for link ID" on
subscripts written as `[k]` or `[t]` in prose. It falls back to literal
text, so `cards[k].role` comes out intact; the warnings are noise, not
corruption.
