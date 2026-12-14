#!/usr/bin/env bash
# Build every draft: markdown in, submission-ready XML, text and HTML out.
#
# There was no build script, and the committed XML had drifted from what the
# current toolchain produces: 37 of the 41 idnits warnings across the seven
# drafts were the v2 RFCXML vocabulary (<texttable>, <list>, <spanx>), which
# nothing in the markdown asks for.
#
# The two-step pipeline is the fix, and the reason it is two steps is a
# toolchain limit rather than a choice: kramdown-rfc 1.7.43 emits v2 tables and
# lists whatever `v: 3` in the front matter or -3 on the command line says, so
# xml2rfc --v2v3 does the upgrade afterwards. Checked by generating a minimal
# document with `v: 3` and a table and seeing <texttable> come out.
#
# Output is named with the -00 version suffix the submission tools expect; the
# markdown keeps the unversioned name, because the source is the thing being
# edited and the version belongs to what is submitted. Bump VERSION for -01.
#
# Usage: ./build.sh [draft-name ...]   (default: all of them)
set -euo pipefail
cd "$(dirname "$0")"

VERSION=${VERSION:-00}

drafts=("$@")
if [[ ${#drafts[@]} -eq 0 ]]; then
  mapfile -t drafts < <(ls draft-atwood-mls-*.md | sed 's/\.md$//')
fi

for draft in "${drafts[@]}"; do
  out="${draft}-${VERSION}"
  echo "==> $draft"

  # -3 gets v3 sections; the rest of the vocabulary is upgraded below.
  kramdown-rfc -3 "${draft}.md" > "${out}.xml.tmp"

  # --v2v3 rewrites the v2 elements kramdown-rfc still emits and adds
  # version="3" to <rfc>. It is idempotent on input that is already v3.
  xml2rfc --v2v3 "${out}.xml.tmp" -o "${out}.xml" --quiet
  rm -f "${out}.xml.tmp"

  xml2rfc --text "${out}.xml" -o "${out}.txt" --quiet
  xml2rfc --html "${out}.xml" -o "${out}.html" --quiet

  echo "    ${out}.{xml,txt,html}"
done

echo
echo "To check: idnits <name>-${VERSION}.xml"
