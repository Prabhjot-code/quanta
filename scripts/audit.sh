#!/usr/bin/env bash
# Quanta external-audit reproduction script (AUDIT.md §2).
# Runs every suite, every demo, and checks the demo transcripts for the
# attack-rejection markers an auditor should see.  Exits non-zero on any
# failure.  No network, no dependencies.
set -u
cd "$(dirname "$0")/.."

fail=0
step() { printf '\n== %s ==\n' "$1"; }

step "Test suites"
for suite in test_quanta test_aggregation test_profiles test_testnet test_ct test_da test_dex test_pow test_audit; do
    if timeout 600 python3 -m unittest "$suite" > "/tmp/${suite}.out" 2>&1; then
        printf '%-18s OK   (%s tests)\n' "$suite" \
            "$(grep -o 'Ran [0-9]* test' "/tmp/${suite}.out" | tail -1 | cut -d' ' -f2)"
    else
        printf '%-18s FAIL\n' "$suite"
        tail -25 "/tmp/${suite}.out"
        fail=1
    fi
done

step "Demos"
for demo in demo demo2 demo3 demo4 demo5; do
    if timeout 600 python3 "$demo.py" > "${demo}_output.txt" 2>&1; then
        printf '%-8s OK\n' "$demo"
    else
        printf '%-8s FAIL\n' "$demo"
        tail -15 "${demo}_output.txt"
        fail=1
    fi
done

step "Transcript markers (attacks rejected, audit recomputes)"
check() {  # file, marker, description
    if grep -q "$2" "$1" 2>/dev/null; then
        printf '  OK   %s\n' "$3"
    else
        printf '  MISS %s  [%s]\n' "$3" "$1"
        fail=1
    fi
}
check demo_output.txt  "✓ rejected"                  "attacks rejected (demo1)"
check demo_output.txt  "conservation.*✓"             "conservation audit"
check demo2_output.txt "operator signature invalid"   "rogue cert rejected (demo2)"
check demo2_output.txt "audit log recompute: ok=True" "exit audit recompute"
check demo3_output.txt "every node, every root"       "node consensus (devnet)"
check demo3_output.txt "rejected by all 3 nodes"      "rogue cert rejected (devnet)"
check demo4_output.txt "swap conservation proof failed" "non-conserving swap rejected (DEX)"
check demo4_output.txt "nullifier-binding proof failed" "corrupted binding proof rejected (DEX)"
check demo5_output.txt "insufficient proof of work" "no-work block rejected (PoW)"
check demo5_output.txt "difficulty 6 != expected 10"  "difficulty lie rejected (PoW)"
check demo5_output.txt "block prev-hash mismatch"     "wrong-parent block rejected (PoW)"

step "Summary"
if [ "$fail" -eq 0 ]; then
    echo "AUDIT REPRODUCTION: ALL GREEN"
else
    echo "AUDIT REPRODUCTION: FAILURES ABOVE"
fi
exit "$fail"
