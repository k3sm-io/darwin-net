#!/usr/bin/env bash
#
# darwin-net proxy-transport-override acceptance gate — pkg/proxy/doc.go's transport-override
# feeder paragraph must describe reality, not the pre-M11 gap it once did.
#
# What it checks: pkg/proxy/doc.go's "Published identity vs live transport"
# section used to close with "The feeder is the k3sm assembler (from the guest
# agent's Health lease report) and it does not exist yet, so no override is
# installed today." That premise is stale: k3sm's provider now runs
# transportFeed.observe (pkg/provider/transportoverride.go), invoked from
# observeTransport on every runtime status observation, and it pushes
# RoutingTable.SetTransportOverrides with the whole published-to-live map. This
# gate is docs-only: it asserts the stale phrase is gone, the corrected text
# names both the feeder and the seam it feeds, and the named k3sm symbol it now
# cites is a real, non-test definition in the sibling k3sm tree — so a future
# rename on either side reds this gate instead of leaving the doc to drift
# again.
#
#   proxy-transport-override.1  BLOCKING  the exact stale phrase "and it does not exist yet" is
#                     absent from pkg/proxy/doc.go.
#   proxy-transport-override.2  BLOCKING  doc.go names the feeder call (transportFeed.observe or
#                     observeTransport) AND the seam it feeds
#                     (SetTransportOverrides).
#   proxy-transport-override.3  BLOCKING  the sibling k3sm tree exists at the expected path, and
#                     pkg/provider/transportoverride.go there defines the named
#                     symbol as real (non-test) code.
#   proxy-transport-override.4  BLOCKING  this gate parses (`bash -n`).
#
# Fails before the change: on the pre-fix doc.go, proxy-transport-override.1 fails (the stale phrase is
# present) and proxy-transport-override.2 fails (neither the feeder call nor the seam name appears
# in that paragraph's replacement text).
#
# Usage: bash hack/acceptance/proxy-transport-override.sh
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
DOC="$ROOT/pkg/proxy/doc.go"
K3SM_ROOT="$(cd "$ROOT/.." && pwd)/k3sm"
OVERRIDE_SRC="$K3SM_ROOT/pkg/provider/transportoverride.go"

echo "==> proxy-transport-override acceptance (doc.go transport-override feeder; repo: $ROOT)"

PASS=0
FAIL=0
ladder() { if [ "$1" = ok ]; then echo "PASS  $2"; PASS=$((PASS + 1)); else echo "FAIL  $2"; FAIL=$((FAIL + 1)); fi; }
die() {
	echo "FAIL  $1" >&2
	echo
	echo "==> proxy-transport-override: $PASS passed, $((FAIL + 1)) failed"
	exit 1
}

[ -f "$DOC" ] || die "proxy-transport-override.0 $DOC does not exist"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/proxy-transport-override.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

# ==== proxy-transport-override.1 — the stale phrase is gone ====================================
if grep -qF -- "and it does not exist yet" "$DOC"; then
	ladder no "proxy-transport-override.1 the stale phrase 'and it does not exist yet' is still present in $DOC"
else
	ladder ok "proxy-transport-override.1 the stale phrase 'and it does not exist yet' is absent from $DOC"
fi

# ==== proxy-transport-override.2 — doc.go names the feeder call and the seam it feeds =========
if grep -qE 'transportFeed\.observe|observeTransport' "$DOC"; then
	ladder ok "proxy-transport-override.2a doc.go names the feeder call (transportFeed.observe or observeTransport)"
else
	ladder no "proxy-transport-override.2a doc.go names neither transportFeed.observe nor observeTransport"
fi
if grep -q 'SetTransportOverrides' "$DOC"; then
	ladder ok "proxy-transport-override.2b doc.go names the seam it feeds (SetTransportOverrides)"
else
	ladder no "proxy-transport-override.2b doc.go does not name SetTransportOverrides"
fi

# ==== proxy-transport-override.3 — the cited k3sm symbol is real, non-test code ================
# A missing sibling tree is a hard failure, never a silent pass: this gate's
# whole point is to catch drift against k3sm, and a skip would defeat that.
if [ ! -d "$K3SM_ROOT" ]; then
	die "proxy-transport-override.3 expected the sibling k3sm tree at $K3SM_ROOT (none found) — this gate cannot verify the cited symbol without it"
fi
ladder ok "proxy-transport-override.3a sibling k3sm tree found at $K3SM_ROOT"

if [ ! -f "$OVERRIDE_SRC" ]; then
	die "proxy-transport-override.3 expected $OVERRIDE_SRC (none found) — the cited transport-override feeder no longer lives where doc.go says it does"
fi
ladder ok "proxy-transport-override.3b $OVERRIDE_SRC exists"

case "$OVERRIDE_SRC" in
*_test.go) die "proxy-transport-override.3c $OVERRIDE_SRC is a _test.go file; doc.go must cite a real definition, not a test" ;;
esac
if grep -qE 'func \(f \*transportFeed\) observe\(' "$OVERRIDE_SRC"; then
	ladder ok "proxy-transport-override.3c transportFeed.observe is defined in $OVERRIDE_SRC"
else
	ladder no "proxy-transport-override.3c no 'func (f *transportFeed) observe(' definition found in $OVERRIDE_SRC"
fi
if grep -qE 'func \(r \*runtimedRuntime\) observeTransport\(' "$OVERRIDE_SRC"; then
	ladder ok "proxy-transport-override.3d observeTransport is defined in $OVERRIDE_SRC"
else
	ladder no "proxy-transport-override.3d no 'func (r *runtimedRuntime) observeTransport(' definition found in $OVERRIDE_SRC"
fi

# ==== proxy-transport-override.4 — this gate parses ============================================
if bash -n "$HERE/proxy-transport-override.sh" 2>"$WORK/parse.log"; then
	ladder ok "proxy-transport-override.4 this gate parses (bash -n)"
else
	sed 's/^/      /' "$WORK/parse.log"
	ladder no "proxy-transport-override.4 this gate does not parse"
fi

echo
echo "==> proxy-transport-override: $PASS passed, $FAIL failed"
if [ "$FAIL" -eq 0 ]; then
	echo "proxy-transport-override: OK"
	exit 0
fi
exit 1
