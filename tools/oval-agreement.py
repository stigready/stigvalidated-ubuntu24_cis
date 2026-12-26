#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 StigReady
"""Compare CINC (generated profile) and OpenSCAP verdicts, rule by rule

    tools/oval-agreement.py --oscap results.xml --cinc cinc.json [--json out.json]

Both must have evaluated the SAME datastream on the SAME machine. OpenSCAP is the oracle for
the evaluator: a rule where the two disagree is a stigvalidated defect first.

The comparator accepts one XCCDF TestResult with one result per rule ID. XCCDF 1.2 permits
repeated rule IDs for multi-check or multi-instance rules. Those reports are refused here
because a single CINC control verdict cannot distinguish the separate XCCDF results.

Verdicts are normalised to pass | fail | notapplicable | error | notchecked. A CINC control
that failed because its resource could not evaluate (error, unimplemented construct,
construction failure) is `error`, never `fail` -- conflating them would hide evaluator gaps
behind real findings. A failed control is `fail` only when every failed result is the generated
control's own matcher saying the rule is not compliant ("expected `OVAL rule <id>.compliant?` to be
truthy, got false"; older RSpec: "to return true") and carries no exception. Anything else that
failed (an exception in a describe block or the control body, another matcher) is `error`.

Exit 0 only if every rule both tools evaluated agrees, the comparison is non-empty and covers at least --min-compared-ratio of the
non-stand-in controls. An `error` or `unknown` verdict on EITHER side is never agreement: two
tools failing to evaluate a rule is not two tools agreeing about it. A rule OpenSCAP did not
report at all is counted and listed; it cannot be compared, and enough of them fail the run.

Agreement must be about something. `notapplicable` on both sides is concordance, but it says nothing about whether the
evaluator can tell a pass from a fail: a guest whose platform checks all misfire (wrong datastream, wrong CPE) would
agree on every rule and test nothing. So the run also fails unless the rules both tools DECIDED (pass=pass or
fail=fail) are at least --min-decided-ratio of the rules compared (default 0.5), and always when that number is 0.
Real lane runs decide about 90% (rhel-9 stig, 2026-11-19: 385 of 423 hardened, 383 of 423 unhardened).
"""
from __future__ import annotations

import argparse
import collections
import json
import re
import sys
import xml.etree.ElementTree as ET

X = "{http://checklists.nist.gov/xccdf/1.2}"
PREFIX = "xccdf_org.ssgproject.content_rule_"
XCCDF_RESULT_VALUES = {"pass", "fail", "error", "unknown", "notapplicable", "notchecked",
                       "notselected", "informational", "fixed"}
CINC_ERROR_MARKERS = ("OVAL evaluated", "construction failed", "not implemented",
                      "platform check errored", "neither pass nor fail", "evaluator crashed")
UNEVALUATED = {"error", "unknown"}
# The one failure message that is a real finding: the generated control's `it { should be_compliant }` on false.
COMPLIANT_FALSE = re.compile(r"\Aexpected `OVAL rule \S+\.compliant\?` to (?:be truthy|return true), got false\Z")


def oscap_verdicts(path: str) -> dict[str, str]:
    # The ARF is our own scan output. expat does not fetch external entities and limits entity amplification
    # (>= 2.4.1), so the stdlib parser is safe here and the script stays stdlib-only.
    root = ET.parse(path).getroot()  # nosemgrep: python.lang.security.use-defused-xml-parse.use-defused-xml-parse
    results = list(root.iter(f"{X}TestResult"))
    if len(results) != 1:
        raise ValueError(f"expected one OpenSCAP TestResult, found {len(results)}")
    test_result = results[0]
    rule_results = test_result.findall(f"{X}rule-result")
    if len(rule_results) != sum(1 for _ in test_result.iter(f"{X}rule-result")):
        raise ValueError("OpenSCAP rule-result must be a direct child of TestResult")
    out = {}
    for rr in rule_results:
        rid = rr.get("idref", "").removeprefix(PREFIX)
        if not rid or rid in out:
            raise ValueError(f"missing or repeated OpenSCAP rule ID {rid!r}")
        verdicts = rr.findall(f"{X}result")
        if len(verdicts) != 1:
            raise ValueError(f"OpenSCAP rule {rid!r}: expected one result, found {len(verdicts)}")
        result = verdicts[0]
        value = (result.text or "").strip()
        if len(result) or value not in XCCDF_RESULT_VALUES:
            raise ValueError(f"OpenSCAP rule {rid!r}: expected a scalar XCCDF result value")
        out[rid] = value
    return out


def unique_cinc_members(pairs: list[tuple[str, object]]) -> dict[str, object]:
    members = {}
    for name, value in pairs:
        if name in members:
            raise ValueError(f"repeated CINC JSON member {name!r}")
        members[name] = value
    return members


def cinc_verdicts(path: str) -> dict[str, tuple[str, str]]:
    with open(path) as report:
        data = json.load(report, object_pairs_hook=unique_cinc_members)
    out = {}
    for prof in data.get("profiles", []):
        for c in prof.get("controls", []):
            rs = c.get("results") or []
            msgs = " | ".join((r.get("message") or r.get("skip_message") or "") for r in rs)
            st = [r.get("status") for r in rs]
            if not rs:
                v = "error"
            elif all(s == "skipped" for s in st):
                v = "notchecked" if "STAND-IN" in msgs else "notapplicable"
            elif any(s == "failed" for s in st):
                real = all("exception" not in r and COMPLIANT_FALSE.match(r.get("message") or "")
                           for r in rs if r.get("status") == "failed")
                v = "fail" if real and not any(m in msgs for m in CINC_ERROR_MARKERS) else "error"
            elif all(s == "passed" for s in st):
                v = "pass"
            else:
                v = "error"
            rid = c.get("id")
            if not rid or rid in out:
                raise ValueError(f"missing or repeated CINC control ID {rid!r}")
            out[rid] = (v, msgs[:300])
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--oscap", required=True)
    ap.add_argument("--cinc", required=True)
    ap.add_argument("--json")
    ap.add_argument("--parity", help="the profile's parity.json: also report what the agreement does NOT cover "
                    "(rules the SSG profile selects that the role does not apply, i.e. no control here)")
    ap.add_argument("--min-compared-ratio", type=float, default=0.9,
                    help="fail if compared / (controls - stand-ins) is below this (default 0.9)")
    ap.add_argument("--min-decided-ratio", type=float, default=0.5,
                    help="fail if the rules agreed as pass or fail are below this share of the rules compared "
                         "(default 0.5); a run that decides nothing always fails")
    a = ap.parse_args()
    # A scan that produced no results file is a failed comparison with a reason, not a crash.
    for label, path in (("OpenSCAP", a.oscap), ("CINC", a.cinc)):
        try:
            open(path).close()
        except OSError as e:
            print(f"FAIL: no {label} results to compare ({e.strerror}: {path})")
            return 1
    try:
        o, c = oscap_verdicts(a.oscap), cinc_verdicts(a.cinc)
    except (OSError, ValueError, ET.ParseError) as e:
        print(f"FAIL: invalid comparison evidence ({e})")
        return 1
    pj = json.load(open(a.parity)) if a.parity else {}
    # Rules the generator knows OpenSCAP does not score: XCCDF conflicts/requires deselect them, or
    # the SSG profile never selects them. Reported apart, with the reason; `unreported` stays for real surprises.
    known_not_scored = pj.get("applied_not_scored") or {}
    pairs = collections.Counter()
    agree, disagree, unreported, standins, not_scored = [], [], [], [], []
    for rid, (cv, msg) in sorted(c.items()):
        ov = o.get(rid)
        if ov is None or ov == "notselected":
            if rid in known_not_scored:
                not_scored.append({"rule": rid, "why": known_not_scored[rid], "cinc": cv})
            else:
                unreported.append(rid)
            continue
        # A stand-in is untested BY DESIGN (no OVAL check to translate; counted in parity.json
        # and ratcheted). Reported with OpenSCAP's verdict, never counted as agreement -- and
        # never as a disagreement, which would make the gate permanently red on a known gap.
        if cv == "notchecked" and "STAND-IN" in msg:
            standins.append({"rule": rid, "oscap": ov})
            continue
        pairs[(ov, cv)] += 1
        same = ov == cv and ov not in UNEVALUATED
        (agree if same else disagree).append({"rule": rid, "oscap": ov, "cinc": cv, "cinc_message": msg})
    compared = len(agree) + len(disagree)
    testable = len(c) - sum(1 for _, (cv, m) in c.items() if cv == "notchecked" and "STAND-IN" in m)
    ratio = compared / testable if testable else 0.0
    print(f"compared {compared} of {testable} non-stand-in controls ({ratio:.0%})")
    # Agreement is concordance, not compliance: fail=fail and skip=skip agree too.
    by_verdict = collections.Counter(d["cinc"] for d in agree)
    decided = by_verdict.get("pass", 0) + by_verdict.get("fail", 0)
    decided_ratio = decided / compared if compared else 0.0
    print("agreeing verdicts: " + ", ".join(f"{k} {v}" for k, v in sorted(by_verdict.items())) +
          f"  (only {by_verdict.get('pass', 0)} are passes)")
    scope = None
    if a.parity:
        sel, owed = pj.get("profile_selects"), len(pj.get("selected_not_applied") or [])
        if sel:
            scope = {"profile_selects": sel, "not_applied_so_not_compared": owed,
                     "compared_of_selected": f"{compared}/{sel}"}
            if pj.get("profile_selects_effective") is not None:
                scope["profile_selects_effective"] = pj["profile_selects_effective"]
            print(f"scope: the SSG profile selects {sel} rules; {owed} have no control (role does not apply "
                  f"them) and are outside this comparison; compared {compared}/{sel} ({compared / sel:.0%})")
    print(f"controls: {len(c)}   compared: {compared}   agree: {len(agree)}   "
          f"disagree: {len(disagree)}   not scored by OpenSCAP (known): {len(not_scored)}   "
          f"not reported by OpenSCAP: {len(unreported)}   "
          f"stand-ins (untested): {len(standins)}")
    print("oscap -> cinc counts:")
    for (ov, cv), n in sorted(pairs.items(), key=lambda x: -x[1]):
        print(f"  {'  ' if ov == cv else '!!'} {ov:>14} -> {cv:<14} {n}")
    for d in disagree:
        print(f"  DISAGREE {d['rule']}: oscap={d['oscap']} cinc={d['cinc']}  {d['cinc_message'][:160]}")
    for x in standins:
        print(f"  STAND-IN {x['rule']}: untested here; OpenSCAP says {x['oscap']}")
    for x in not_scored:
        print(f"  NOT SCORED {x['rule']}: CINC-only, OpenSCAP does not score it ({x['why']}); CINC says {x['cinc']}")
    if unreported:
        print(f"  not reported by OpenSCAP: {', '.join(unreported[:20])}{' ...' if len(unreported) > 20 else ''}")
    if a.json:
        json.dump({"compared": compared, "testable": testable, "agree": len(agree), "agree_by_verdict": dict(by_verdict),
                   "agree_fail_rules": sorted(d["rule"] for d in agree if d["cinc"] == "fail"),
                   "decided": decided, "scope": scope, "disagree": disagree,
                   "unreported": unreported, "not_scored": not_scored, "standins": standins, "pairs": {f"{k[0]}->{k[1]}": v for k, v in pairs.items()}},
                  open(a.json, "w"), indent=2)
    if compared == 0:
        print("FAIL: nothing was compared")
        return 1
    if ratio < a.min_compared_ratio:
        print(f"FAIL: only {ratio:.0%} of non-stand-in controls were compared "
              f"(floor {a.min_compared_ratio:.0%}); the rest were not reported by OpenSCAP")
        return 1
    if decided == 0 or decided_ratio < a.min_decided_ratio:
        print(f"FAIL: only {decided} of {compared} compared rules ({decided_ratio:.0%}) were decided pass or fail on "
              f"both sides (floor {a.min_decided_ratio:.0%}); agreeing that rules do not apply tests nothing")
        return 1
    return 0 if not disagree else 1


if __name__ == "__main__":
    sys.exit(main())
