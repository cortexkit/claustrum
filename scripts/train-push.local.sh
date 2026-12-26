# shellcheck shell=bash
# Sourced by train-push.sh before a push. These checks take seconds and need no build, but
# on GitHub they come after minutes of setup and stop the whole train.
cargo fmt --all --check >/dev/null || refuse "formatting: run cargo fmt --all"
bash scripts/check-cortexkit-layout.sh || refuse "check-cortexkit-layout.sh failed"
python3 scripts/tests/test_public_ids.py || refuse "Use only synthetic Fonso IDs in public files"
for check in check-ckdev-execution check-doc-status check-file-size check-fixture-line-endings \
  check-outside-path-deps check-path-rendering endpoint-hosts threshold-controls; do
  python3 "scripts/$check.py" >/dev/null || refuse "$check.py failed"
done
