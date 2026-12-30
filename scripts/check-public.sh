#!/bin/sh
# Fails if anything personal or secret is about to be published. Run before every push.
set -u
cd "$(dirname "$0")/.."

if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    files=$(git ls-files --cached --others --exclude-standard)
else
    echo "Not a git repository; checking everything except ignored build and notes folders."
    files=$(find . -type f -not -path './target/*' -not -path './reports/*' \
        -not -path './research_notes/*' -not -path './.git/*' -not -name '.DS_Store' \
        -not -path './.cargo/config.toml' | sed 's|^\./||')
fi

status=0
me=$(id -un)
fail() {
    echo "FAIL: $1"
    status=1
}

check() {
    label=$1
    pattern=$2
    found=$(echo "$files" | tr '\n' '\0' | xargs -0 grep -InE "$pattern" 2>/dev/null \
        | grep -v '^scripts/check-public.sh:' | grep -v 'YOU' | grep -v '/Users/x' \
        | grep -v "github\.com/$me")
    if [ -n "$found" ]; then
        fail "$label"
        echo "$found" | cut -c1-140 | head -10
    fi
}

check "home-folder path" '/Users/[A-Za-z0-9._-]+|/home/[A-Za-z0-9._-]+/|[A-Z]:\\Users\\'
check "email address" '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.(com|org|net|io|dev|in)'
check "private key" 'BEGIN [A-Z ]*PRIVATE KEY'
check "access token" 'gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-'

# The project's own public address may contain your account name.
check "your user name" "$me"

for name in .env config.json hash-cache.jsonl last-scan.json .DS_Store; do
    if echo "$files" | grep -qE "(^|/)$name$"; then
        fail "personal file would be published: $name"
    fi
done
if echo "$files" | grep -qE '^(target|reports|research_notes)/|^\.cargo/config\.toml$'; then
    fail "a local-only folder would be published"
fi

if [ "$status" -eq 0 ]; then
    echo "Clean: $(echo "$files" | wc -l | tr -d ' ') files checked, nothing personal found."
fi
exit $status
