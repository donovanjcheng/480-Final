#!/usr/bin/env bash
# Package exactly the committed source; rehearse from the archive before publishing.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
if [[ -n "$(git status --porcelain)" ]]; then
    echo "Commit source changes before building a release." >&2
    exit 1
fi
short=$(git rev-parse --short HEAD)
name="healthcare-ot-verifier-$short"
mkdir -p dist
stage=$(mktemp -d dist/.release-XXXXXXXX)
trap 'rm -r -- "$stage"' EXIT
stage=$(realpath "$stage")
mkdir "$stage/$name"
git archive HEAD | tar -x -C "$stage/$name"
git rev-parse HEAD > "$stage/$name/REVISION"
.venv/bin/python -m pip wheel --no-deps --wheel-dir "$stage/$name/wheels" "$stage/$name"
# Keep only tracked source plus the wheel and revision, not backend intermediates.
mkdir "$stage/publish"
git archive HEAD --prefix="$name/" | tar -x -C "$stage/publish"
cp -r "$stage/$name/wheels" "$stage/$name/REVISION" "$stage/publish/$name/"
(cd "$stage/publish" && zip -qr "$stage/$name.zip" "$name")
unzip -q "$stage/$name.zip" -d "$stage/check"
(
    cd "$stage/check/$name"
    python3 -m venv .venv
    PIP_NO_INDEX=1 .venv/bin/python -m pip install --no-deps wheels/*.whl
    .venv/bin/python -m unittest discover -s tests
    make demo
    mkdir corpus
    tar -xzf evaluation/held-out.tar.gz -C corpus
    .venv/bin/python evaluation/score.py corpus replay
    cmp replay/scores.json evaluation/first-pass.json
)
(cd "$stage" && sha256sum "$name.zip" > "$name.zip.sha256")
mv "$stage/$name.zip" "$stage/$name.zip.sha256" "$root/dist/"
printf 'Verified release: %s/dist/%s.zip\n' "$root" "$name"
