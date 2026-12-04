#!/bin/sh
# Copyright 2026 Binerals Ltd
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# The secrets workflow's step (.github/workflows/secrets.yml, job `secrets`), run as GitHub runs it: its `run:`
# block in bash, in a throwaway repository holding a made-up token and a made-up generic key, against a mock FlawRook
# (python3). It proves what leaves the step: each secret's rule, file, line, commit and length; no part of a secret in
# the request, the log or a file the step leaves; the gate and its words. A leak mutant (the step without --redact,
# keeping .Secret) must be caught by the same checks, or the test fails. Needs bash, git, jq, curl, python3 and a gitleaks
# binary (FLAWROOK_GITLEAKS, used as the step uses it on a runner that has one). Nothing goes online.
# Each new secret's annotation and the job's summary, never a secret in either. secrets.yml has no history scan.
# The workflow's own two inputs, flawrook-url and fail-on, and that the step reads them.
#   FLAWROOK_GITLEAKS=/path/to/gitleaks test/secrets-test.sh
set -u
cd "$(dirname "$0")/.." || exit 1
: "${FLAWROOK_GITLEAKS:?set FLAWROOK_GITLEAKS to a gitleaks binary}"
for tool in bash git jq curl python3; do command -v $tool >/dev/null || { echo "no $tool" >&2; exit 1; }; done
checks=0
fails=0
ok() { checks=$((checks + 1)); echo "  ok $1"; }
bad() { checks=$((checks + 1)); fails=$((fails + 1)); echo "  FAIL $1"; }

WORK=$(mktemp -d "${TMPDIR:-/tmp}/flawrook-secrets-test.XXXXXX") || exit 1
MOCK_PID=
cleanup() {
  [ -n "$MOCK_PID" ] && { kill "$MOCK_PID" 2>/dev/null; wait "$MOCK_PID" 2>/dev/null; }
  rm -rf "$WORK"
}
trap cleanup EXIT

# The step's run block, its indentation removed (the step named below; its block ends at the next step).
step() {
  awk '/- name: Ask FlawRook to check this change for secrets/ { s = 1 } s && /^        run: \|$/ { r = 1; next }
    r && /^      - / { exit } r { sub(/^          /, ""); print }' "$1"
}
step .github/workflows/secrets.yml >"$WORK/step.sh"
[ -s "$WORK/step.sh" ] || { echo "no secrets step in .github/workflows/secrets.yml" >&2; exit 1; }
# The leak mutant: no --redact, and jq keeps the Secret.
sed -e 's/ git --redact / git /' -e 's/length: (.EndColumn - .StartColumn + 1)}/length: (.EndColumn - .StartColumn + 1), secret: .Secret}/' \
  "$WORK/step.sh" >"$WORK/mutant.sh"
cmp -s "$WORK/step.sh" "$WORK/mutant.sh" && { echo "the mutant didn't change the step" >&2; exit 1; }

# Made-up secrets, built at run time; never real ones.
TOKEN="ghp_$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 36)"
GENERIC=$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 32)
REPO="$WORK/repo"
git() { command git -C "$REPO" -c user.email=dev@example.test -c user.name=Dev "$@"; }
mkdir -p "$REPO" && GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 command git -C "$REPO" init -q -b main
echo shop >"$REPO/README.md"
git add . && git commit -q -m base
BASE=$(git rev-parse HEAD)
printf 'image: shop\ngithub:\n  token: %s\n' "$TOKEN" >"$REPO/values.yaml"
printf 'export const api_key = "%s"\n' "$GENERIC" >"$REPO/config.ts"
git add . && git commit -q -m head
HEAD=$(git rev-parse HEAD)

# The mock FlawRook: it keeps each body and answers as the API does (generic-api-key P3, any other rule P2).
cat >"$WORK/mock.py" <<'EOF'
import http.server, json, os, sys
bodies = sys.argv[1]
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        with open(bodies, 'ab') as f:
            f.write(raw + b'\n')
        items = [dict(f, priority='p3' if f['rule'] == 'generic-api-key' else 'p2') for f in json.loads(raw)['findings']]
        n = lambda p: sum(1 for i in items if i['priority'] == p)
        out = json.dumps({'run': 'run1', 'kind': 'secrets', 'summary': {'new': {'p1': 0, 'p2': n('p2'), 'p3': n('p3'), 'p4': 0}, 'existing': 0, 'fixed': 0}, 'new': items, 'existing': [], 'fixed': [], 'url': 'https://app.example.test/repositories/r1?run=run1'}).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(out)))
        self.end_headers()
        self.wfile.write(out)
s = http.server.HTTPServer(('127.0.0.1', 0), H)
print(s.server_address[1], flush=True)
s.serve_forever()
EOF
python3 "$WORK/mock.py" "$WORK/bodies" >"$WORK/port" 2>/dev/null &
MOCK_PID=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do [ -s "$WORK/port" ] && break; sleep 1; done
PORT=$(head -n 1 "$WORK/port")
[ -n "$PORT" ] || { echo "the mock FlawRook didn't start" >&2; exit 1; }

# run <script> <name> [VAR=value ...]: the step in the repository, as GitHub runs it; its exit status in $WORK/<name>.status.
run() {
  script=$1 name=$2
  shift 2
  : >"$WORK/bodies"
  rm -f "$REPO/flawrook-secrets.json"
  mkdir -p "$WORK/tmp-$name"
  : >"$WORK/summary-$name"
  (cd "$REPO" && env -i PATH="$PATH" HOME="$WORK" RUNNER_TEMP="$WORK/tmp-$name" FLAWROOK_GITLEAKS="$FLAWROOK_GITLEAKS" GITHUB_STEP_SUMMARY="$WORK/summary-$name" \
    FLAWROOK_URL="http://127.0.0.1:$PORT" FLAWROOK_TOKEN=flr_test-token FLAWROOK_FAIL_ON=p1,p2 \
    GITHUB_SERVER_URL=https://github.com GITHUB_REPOSITORY=dating/frontend DEFAULT_BRANCH=main REF_NAME=feature/login \
    HEAD_SHA="$HEAD" BASE_SHA="$BASE" CHANGE_ID=7 "$@" bash -e "$script") >"$WORK/$name.log" 2>&1
  echo $? >"$WORK/$name.status"
}
status() { cat "$WORK/$1.status"; }
has() { grep -q -- "$2" "$WORK/$1.log"; }
# leaked <name>: a secret, or a part of one, in the request, the log or a file the step left.
leaked() {
  part=$(printf '%s' "$TOKEN" | cut -c5-20)
  cat "$WORK/bodies" "$WORK/$1.log" "$WORK/summary-$1" "$REPO/flawrook-secrets.json" 2>/dev/null | grep -q -e "$TOKEN" -e "$part" -e "$GENERIC" && return 0
  for f in "$REPO"/* "$REPO"/.[!.]*; do
    [ -e "$f" ] || continue
    case "${f##*/}" in .git | README.md | values.yaml | config.ts | flawrook-secrets.json) ;; *) return 0 ;; esac
  done
  for f in "$WORK/tmp-$1"/* "$WORK/tmp-$1"/.[!.]*; do [ -e "$f" ] && return 0; done
  return 1
}
keys() { jq -c '[keys, (.findings | map(keys) | unique)]' "$WORK/bodies" 2>/dev/null | head -n 1; }

echo "the workflow's inputs"
inputs=$(awk '/^    inputs:$/ { i = 1; next } i && /^    [a-z]/ { exit } i && /^      [a-z-]+:$/ { sub(/^ +/, ""); sub(/:$/, ""); print }' .github/workflows/secrets.yml | tr '\n' ' ')
if [ "$inputs" = "flawrook-url fail-on " ]; then ok "secrets.yml takes two inputs: flawrook-url and fail-on"; else bad "its inputs: $inputs"; fi
# shellcheck disable=SC2016 # GitHub's expressions, matched as written
if grep -qF 'FLAWROOK_FAIL_ON: ${{ inputs.fail-on }}' .github/workflows/secrets.yml && grep -qF 'FLAWROOK_URL: ${{ inputs.flawrook-url }}' .github/workflows/secrets.yml; then
  ok "the workflow reads its own fail-on input, and flawrook-url"
else
  bad "the step's env reads other inputs"
fi

echo "the secrets step, as GitHub runs it"
KEYS='[["base","change_id","commit","default_branch","findings","ref","repo"],[["commit","file","length","line","rule"]]]'
run "$WORK/step.sh" default
if [ "$(status default)" = 1 ]; then ok "a new P2 secret fails the job (exit 1)"; else bad "exit $(status default), not 1: $(tail -n 3 "$WORK/default.log")"; fi
if [ "$(keys)" = "$KEYS" ]; then ok "the request takes the seven fields, each finding the five"; else bad "the request's keys: $(keys)"; fi
pat=$(jq -c '.findings[] | select(.rule == "github-pat") | [.file, .line, .length, .commit == "'"$HEAD"'"]' "$WORK/bodies" 2>/dev/null)
if [ "$pat" = '["values.yaml",3,40,true]' ]; then ok "github-pat: values.yaml line 3, 40 characters, the head commit"; else bad "github-pat: $pat"; fi
if [ "$(jq -r '[.base, .change_id, .repo, .ref] | join(" ")' "$WORK/bodies")" = "$BASE 7 github.com/dating/frontend feature/login" ]; then
  ok "the range's base, the pull request's number, the repository and the ref"
else
  bad "the request's fields"
fi
if has default "set the workflow input fail-on to none to report secrets without failing the job"; then ok "the failing line names the input that turns the gate off"; else bad "the failing line's words"; fi
if has default "FlawRook: new P2 secret, github-pat (40 characters) in values.yaml:3, commit"; then ok "each new secret's line"; else bad "the secret's line"; fi
if leaked default; then bad "a secret, or a part of one, left the step"; else ok "no secret, nor a part of one, in the request, the log or a file left"; fi

run "$WORK/step.sh" none FLAWROOK_FAIL_ON=none
if [ "$(status none)" = 0 ] && has none "fail-on is none, so the job goes on"; then ok "fail-on none reports and goes on"; else bad "none: exit $(status none)"; fi
run "$WORK/step.sh" p1 FLAWROOK_FAIL_ON=p1
if [ "$(status p1)" = 0 ] && has p1 "no new P1 secrets in this change"; then ok "p1: a P2 secret is reported, not failed"; else bad "p1: exit $(status p1)"; fi
run "$WORK/step.sh" down FLAWROOK_URL=http://127.0.0.1:9
if [ "$(status down)" = 0 ] && has down "::warning::FlawRook: the change was not checked for secrets (no connection)"; then
  ok "no FlawRook: a warning, the job goes on"
else
  bad "down: exit $(status down)"
fi
run "$WORK/step.sh" untoken FLAWROOK_TOKEN=
if [ "$(status untoken)" = 0 ] && has untoken "FLAWROOK_TOKEN is not set"; then ok "no token: a warning"; else bad "no token: exit $(status untoken)"; fi
run "$WORK/step.sh" push BASE_SHA=0000000000000000000000000000000000000000 CHANGE_ID=
if [ "$(jq -r '[.base, .change_id] | map(tostring) | join(" ")' "$WORK/bodies")" = "null null" ]; then ok "a branch's first push: the head commit alone"; else bad "the first push's base"; fi
run "$WORK/step.sh" bad FLAWROOK_FAIL_ON=p2
if [ "$(status bad)" = 1 ] && has bad 'fail-on is "p2"'; then ok "an unknown fail-on fails the job in its words"; else bad "unknown fail-on: exit $(status bad)"; fi

echo "each new secret's annotation and the job's summary"
if has default "::error file=values.yaml,line=3,title=github-pat::A key was committed here: revoke it with its provider and replace it"; then ok "a P2 is an error annotation on its file and line"; else bad "the P2's annotation"; fi
if has default "::warning file=config.ts,line=1,title=generic-api-key::A key was committed here: revoke it with its provider and replace it"; then ok "a P3 is a warning annotation"; else bad "the P3's annotation"; fi
short=$(printf '%s' "$HEAD" | cut -c1-7)
if grep -qF "| P2 | github-pat | values.yaml | 3 | $short | 40 characters |" "$WORK/summary-default" && grep -qF "| P3 | generic-api-key | config.ts | 1 | $short |" "$WORK/summary-default"; then
  ok "the job's summary lists each new secret: priority, rule, file, line, commit and length"
else
  bad "the summary: $(head -c 300 "$WORK/summary-default")"
fi
if run "$WORK/step.sh" nohistory HISTORY=true && [ "$(keys)" = "$KEYS" ] && ! has nohistory "history"; then
  ok "no history scan: a HISTORY variable changes nothing, the request has no history field"
else
  bad "history: $(keys) $(tail -n 2 "$WORK/nohistory.log")"
fi

echo "the leak mutant (no --redact, .Secret kept) is caught"
run "$WORK/mutant.sh" mutant
if leaked mutant || [ "$(keys)" != "$KEYS" ]; then ok "the checks catch a step that leaks"; else bad "a leaking step passed the checks"; fi

echo "$checks checks, $fails failed"
[ "$fails" = 0 ]
