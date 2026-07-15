"""Manual-baseline experiment tool (work-plan activity O4, RQ4 manual side).

Runs the researcher's manual remediation experiment over the SAME seeded
sample the O4 harness timed (4 B, 3 C, 3 D development pairs, loaded from
`cdpi.eval.rq4.sample_pairs`), with the O1.5 labelling tool's discipline:

Presentation (blind, display only)
----------------------------------
Pairs are presented one at a time in a seeded SHUFFLE of the sample: the
sample order itself is category-blocked (4 B, then 3 C, then 3 D), so
presentation position would encode the category the operator must
diagnose. The shuffle is deterministic from the run seed, so display
indices are stable across resumed sessions. Each pair shows the full
cisco.cfg plus the mechanical cloud-rule summary, through the labelling
tool's masked renderer (the real pair id is anonymised because its first
letter IS the category, and the intent-bearing cloud strings are
suppressed). The tool reads ONLY cisco.cfg and aws_export.json; no
ground-truth or annotation artefact in the pair directory is ever opened,
and nothing under `results/` is read while the experiment runs (a
tripwire test enforces both).

Known unblinded pairs
---------------------
A pair whose masked content has ever been seen beside its real id cannot
count as a blind diagnosis. B08 was displayed in full next to its id
during the O4 harness smoke test, so it is listed in UNBLINDED_PAIRS and
its record is stamped blind=false (the O1.5 discipline); --check reports
such pairs separately. Any other pair seen unmasked must be added there.

Timing (internal, honest)
-------------------------
The clock starts when the pair is displayed and stops when the fix is
submitted; wall-clock timestamps are recorded. A pause command exists for
genuine interruptions: each pause is logged with a reason, and the
excluded time is shown in the record. Elapsed minutes are net of pauses.

Fix entry
---------
The operator supplies a diagnosis (category, involved rules) and the
corrective fix, either as a full replacement artefact pasted in (cisco.cfg
or aws_export.json) or as structured edits (remove / narrow / reorder plus
a rule identifier from the mechanical rule listing). Everything is written
to `manual_experiment/<pair_id>/manual_fix.json`; a pasted artefact is
saved beside it.

Discipline
----------
Resumable across sessions: quitting saves progress, and a completed pair
is IMMUTABLE - it is never re-presented, re-opened or re-timed.

--check (only once all pairs are complete)
------------------------------------------
Applies each recorded fix to the pair's CPM (pasted artefacts are
re-parsed; structured edits are applied to the parsed model), judges it
with the EXISTING verification engine via `cdpi.eval.rq4.judge_policies`
(the O4 oracle; no parallel checker), and reports per pair: resolved or
unresolved, whether the claimed category matched the engine's finding,
and the manual time against the harness's tool time. It then writes
`results/manual_times.csv` itself, so nothing is hand-transcribed;
`python scripts/evaluate_o4.py report` consumes it unchanged. The
`fix_matches_tool` column is "y" only when the fix resolved AND the
claimed category matched.

Seal discipline (CLAUDE.md constraint 7): the sample enumerates the
development partition only; the sealed partition is never named or read.
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import time
from pathlib import Path
from statistics import median
from typing import Callable, Dict, List, Optional, Sequence, Tuple

_HERE = Path(__file__).resolve().parent
_SRC = _HERE.parent / "src"
for _p in (str(_SRC), str(_HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import label_corpus as lc                                    # noqa: E402
from cdpi.cpm import CPMPolicy, CPMRule, PORT_MIN, PORT_MAX  # noqa: E402
from cdpi.engine import verify_policies                      # noqa: E402
from cdpi.engine.graph_pass import is_materialised_deny      # noqa: E402
from cdpi.eval import rq4                                    # noqa: E402
from cdpi.parsers.aws import AwsSgParser                     # noqa: E402
from cdpi.parsers.cisco import CiscoAclParser                # noqa: E402

QUIT = object()
EOF_TOKEN = "EOF"
RECORD_NAME = "manual_fix.json"
STEP = "o4-manual-baseline"
CHECK_CSV = "check_report.csv"
CHECK_FIELDS = ["pair_id", "category", "category_claimed",
                "engine_categories", "category_match", "resolved",
                "fix_mode", "blind", "manual_minutes", "tool_seconds",
                "time_reduction", "note"]

# Pairs whose masked content has been seen beside their real id and so
# cannot count as blind diagnoses (module docstring). B08 was displayed
# in full during the O4 harness smoke test on 2026-07-15.
UNBLINDED_PAIRS = frozenset({"B08"})

PRESENTATION_RULE = (
    "The sampled pairs are presented in a seeded shuffle of the sample "
    "(random.Random(seed*100000 + 41000), Fisher-Yates via "
    "random.shuffle): the sample order is category-blocked, so raw "
    "position would encode the category being diagnosed. Deterministic "
    "from the run seed, so display indices are stable across resumed "
    "sessions."
)

InputFn = Callable[[str], str]
OutputFn = Callable[..., None]
NowFn = Callable[[], str]
ClockFn = Callable[[], float]


def _utc_now() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat()


# ===========================================================================
# Sample and per-pair record state
# ===========================================================================
def load_sample(corpus_root, seed: int = rq4.SAMPLE_SEED) -> List[Path]:
    """The O4 sample, in the exact order the harness timed it."""
    return rq4.sample_pairs(corpus_root, seed)


def presentation_order(sample: Sequence[Path],
                       seed: int = rq4.SAMPLE_SEED) -> List[Path]:
    """The order pairs are shown in: a seeded shuffle of the sample, per
    PRESENTATION_RULE, so presentation position does not encode the
    category. The salt is distinct from the corpus, partition and sample
    streams."""
    order = list(sample)
    random.Random(seed * 100_000 + 41_000).shuffle(order)
    return order


def record_path(exp_root, pid: str) -> Path:
    return Path(exp_root) / pid / RECORD_NAME


def save_record(exp_root, pid: str, record: dict,
                artefact_name: Optional[str] = None,
                artefact_text: Optional[str] = None) -> Path:
    """Persist one completed pair. A completed pair is immutable: any
    attempt to save over an existing record raises."""
    target = Path(exp_root) / pid
    path = target / RECORD_NAME
    if path.exists():
        raise FileExistsError(
            f"{pid} is already completed; a finished pair is never "
            f"reopened or re-timed")
    target.mkdir(parents=True, exist_ok=True)
    if artefact_name and artefact_text is not None:
        (target / artefact_name).write_text(artefact_text, encoding="utf-8")
    path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return path


def _load_policies(pair_dir: Path):
    onprem = CiscoAclParser(
        (pair_dir / "cisco.cfg").read_text(encoding="utf-8")).policies()
    cloud = AwsSgParser(json.loads(
        (pair_dir / "aws_export.json").read_text(encoding="utf-8"))).policies()
    return onprem, cloud


# ===========================================================================
# Mechanical rule listing (for structured edits) and edit application
# ===========================================================================
class EditError(ValueError):
    """A recorded structured edit that cannot be applied mechanically."""


def _working_lists(onprem, cloud):
    """Number the operator-editable rules (O<n> on-prem, C<n> cloud, in
    parse order; the materialised implicit denies are not editable) and
    return (index, work): index maps key -> (side, policy_idx, rule); work
    holds per-policy [key-or-None, rule] entries in rule order."""
    index: Dict[str, tuple] = {}
    work: Dict[str, list] = {"onprem": [], "cloud": []}
    for side, policies, prefix in (("onprem", onprem, "O"),
                                   ("cloud", cloud, "C")):
        counter = 0
        for pi, pol in enumerate(policies):
            entries = []
            for rule in pol.rules:
                if is_materialised_deny(rule):
                    entries.append([None, rule])
                else:
                    counter += 1
                    key = f"{prefix}{counter}"
                    index[key] = (side, pi, rule)
                    entries.append([key, rule])
            work[side].append(entries)
    return index, work


def build_rule_index(onprem, cloud) -> Dict[str, tuple]:
    index, _work = _working_lists(onprem, cloud)
    return index


def _cidrs(blocks) -> str:
    return ",".join(sorted(str(b) for b in blocks))


def describe_rule(key: str, rule: CPMRule) -> str:
    """Mechanical CPM view of one rule: no provenance strings, names or
    descriptions, so nothing category-bearing can leak."""
    if (rule.port_start, rule.port_end) == (PORT_MIN, PORT_MAX):
        ports = "all"
    elif rule.port_start == rule.port_end:
        ports = str(rule.port_start)
    else:
        ports = f"{rule.port_start}-{rule.port_end}"
    return (f"    {key:<5}{rule.domain.value:<8}{rule.direction.value:<9}"
            f"{rule.action.value:<8}{rule.protocol.value:<6}"
            f"{_cidrs(rule.src)} -> {_cidrs(rule.dst)}  ports {ports}")


def render_rule_listing(index: Dict[str, tuple], output_fn: OutputFn) -> None:
    output_fn("  editable rules (mechanical view; O<n> = on-prem ACL in "
              "match order, C<n> = cloud SG):")
    output_fn(f"    {'ID':<5}{'DOMAIN':<8}{'DIR':<9}{'ACTION':<8}"
              f"{'PROTO':<6}SRC -> DST")
    for key, (_side, _pi, rule) in index.items():
        output_fn(describe_rule(key, rule))


def _parse_blocks(text: str, key: str, side: str) -> Optional[frozenset]:
    text = (text or "").strip()
    if not text:
        return None
    import ipaddress
    blocks = set()
    for token in text.split(","):
        try:
            net = ipaddress.ip_network(token.strip(), strict=False)
        except ValueError as exc:
            raise EditError(f"{key}: bad {side} CIDR {token.strip()!r}: {exc}")
        blocks.add(net)
    return frozenset(blocks)


def _parse_ports(text: str, key: str) -> Optional[Tuple[int, int]]:
    text = (text or "").strip()
    if not text:
        return None
    lo, _, hi = text.partition("-")
    try:
        start, end = int(lo), int(hi or lo)
    except ValueError:
        raise EditError(f"{key}: bad port range {text!r} "
                        f"(use LOW-HIGH or a single port)")
    return start, end


def _subset_of(new_blocks, old_blocks) -> bool:
    return all(any(n.subnet_of(o) for o in old_blocks) for n in new_blocks)


def _narrowed(rule: CPMRule, edit: dict, key: str) -> CPMRule:
    """Build the narrowed rule, refusing anything that widens: narrowing
    is the only legal move (reference card ground rules), so a 'narrow'
    whose new identity or ports leave the original space is an error."""
    import dataclasses
    src = _parse_blocks(edit.get("src", ""), key, "source")
    dst = _parse_blocks(edit.get("dst", ""), key, "destination")
    ports = _parse_ports(edit.get("ports", ""), key)
    if src is None and dst is None and ports is None:
        raise EditError(f"{key}: narrow needs a new source, destination "
                        f"or port range")
    if src is not None and not _subset_of(src, rule.src):
        raise EditError(f"{key}: new source is not inside the rule's "
                        f"current source (narrowing only, never widening)")
    if dst is not None and not _subset_of(dst, rule.dst):
        raise EditError(f"{key}: new destination is not inside the rule's "
                        f"current destination (narrowing only)")
    if ports is not None and not (rule.port_start <= ports[0]
                                  <= ports[1] <= rule.port_end):
        raise EditError(f"{key}: new port range {ports[0]}-{ports[1]} is "
                        f"not inside {rule.port_start}-{rule.port_end} "
                        f"(narrowing only)")
    try:
        return dataclasses.replace(
            rule,
            src=src if src is not None else rule.src,
            dst=dst if dst is not None else rule.dst,
            port_start=ports[0] if ports is not None else rule.port_start,
            port_end=ports[1] if ports is not None else rule.port_end)
    except ValueError as exc:                  # CPM validation (e.g. ANY ports)
        raise EditError(f"{key}: {exc}")


def _with_order(rule: CPMRule, order: int) -> CPMRule:
    """Clone at a new list position; parsers keep order == list position,
    an invariant both engine passes rely on (as in the O3 shadow pass)."""
    import dataclasses
    return dataclasses.replace(rule, order=order)


def apply_structured_edits(onprem, cloud, edits: Sequence[dict]):
    """Apply recorded structured edits to the pair's parsed CPM. Edits are
    applied in sequence; rule ids refer to the ORIGINAL listing. Returns
    (patched_onprem, patched_cloud, touched_sides); raises EditError on
    anything that cannot be applied mechanically."""
    onprem, cloud = list(onprem), list(cloud)
    index, work = _working_lists(onprem, cloud)
    touched = set()

    def locate(key: str):
        if key not in index:
            raise EditError(f"unknown rule id {key!r}")
        side, pi, _rule = index[key]
        entries = work[side][pi]
        for pos, (k, _r) in enumerate(entries):
            if k == key:
                return side, pi, entries, pos
        raise EditError(f"rule {key} was already removed by an earlier edit")

    for edit in edits:
        action = str(edit.get("action", "")).lower()
        key = str(edit.get("rule", "")).upper()
        side, pi, entries, pos = locate(key)
        touched.add(side)
        if action == "remove":
            del entries[pos]
        elif action == "narrow":
            entries[pos][1] = _narrowed(entries[pos][1], edit, key)
        elif action == "reorder":
            if side != "onprem":
                raise EditError(f"{key}: reorder applies to the ordered "
                                f"on-prem ACL only")
            before = str(edit.get("before", "")).upper()
            entry = entries.pop(pos)
            if before == "TOP":
                entries.insert(0, entry)
            else:
                if before not in index:
                    raise EditError(f"{key}: unknown reorder target "
                                    f"{before!r}")
                bside, bpi, _brule = index[before]
                if (bside, bpi) != (side, pi):
                    raise EditError(f"{key}: reorder target {before} is "
                                    f"not in the same ACL")
                target_pos = next((i for i, (k, _r) in enumerate(entries)
                                   if k == before), None)
                if target_pos is None:
                    raise EditError(f"{key}: reorder target {before} "
                                    f"was removed")
                entries.insert(target_pos, entry)
        else:
            raise EditError(f"unknown edit action {action!r}")

    def rebuild(policies, side):
        out = []
        for pi, pol in enumerate(policies):
            rules = tuple(_with_order(r, i)
                          for i, (_k, r) in enumerate(work[side][pi]))
            out.append(CPMPolicy(pol.name, pol.domain, rules))
        return out

    return (rebuild(onprem, "onprem"), rebuild(cloud, "cloud"),
            tuple(sorted(touched)))


# ===========================================================================
# Interactive prompts (all I/O injected, as in the labelling tool)
# ===========================================================================
def _ask(input_fn: InputFn, output_fn: OutputFn, prompt: str, choices: set,
         extras: Optional[Dict[str, Callable[[], None]]] = None,
         allow_quit: bool = False):
    extras = extras or {}
    while True:
        ans = input_fn(prompt).strip().lower()
        if ans in extras:
            extras[ans]()
            continue
        if allow_quit and ans == "q":
            return QUIT
        if ans in choices:
            return ans
        keys = sorted(choices) + sorted(extras) + (["q"] if allow_quit else [])
        output_fn(f"  please enter one of: {', '.join(keys)}")


def _pause(state: dict, input_fn: InputFn, output_fn: OutputFn,
           now_fn: NowFn, clock_fn: ClockFn) -> None:
    """Log a genuine interruption: reason, wall-clock start, and the
    excluded seconds (the clock keeps running; pauses are subtracted)."""
    reason = input_fn("  pause reason: ").strip() or "(none given)"
    started = now_fn()
    t0 = clock_fn()
    input_fn("  paused - press Enter to resume: ")
    seconds = clock_fn() - t0
    state["pauses"].append({"reason": reason, "started_utc": started,
                            "seconds": round(seconds, 3)})
    total = sum(p["seconds"] for p in state["pauses"])
    output_fn(f"  resumed; {seconds:.1f}s excluded from the clock "
              f"(total excluded {total:.1f}s)")


def _text_warning(name: str, text: str) -> Optional[str]:
    """Mechanical sanity check on a pasted artefact, so a paste slip is
    caught while the clock still runs (submitting anyway is allowed)."""
    if not text.strip():
        return "the pasted replacement is empty"
    if name == "aws_export.json":
        try:
            json.loads(text)
        except ValueError as exc:
            return f"the pasted JSON does not parse: {exc}"
    return None


def _collect_edit(index: Dict[str, tuple], input_fn: InputFn,
                  output_fn: OutputFn,
                  extras: Dict[str, Callable[[], None]]) -> dict:
    while True:
        action = _ask(input_fn, output_fn,
                      "Edit action (remove/narrow/reorder; l=list rules, "
                      "p=pause): ",
                      {"remove", "narrow", "reorder"}, extras)
        key = input_fn("Rule id (e.g. O2 or C1): ").strip().upper()
        if key not in index:
            output_fn(f"  unknown rule id {key!r}; 'l' lists the rules")
            continue
        side, _pi, rule = index[key]
        if action == "remove":
            return {"action": "remove", "rule": key}
        if action == "narrow":
            edit = {"action": "narrow", "rule": key,
                    "src": input_fn("New source CIDR(s), comma separated "
                                    "(blank = keep): ").strip(),
                    "dst": input_fn("New destination CIDR(s), comma "
                                    "separated (blank = keep): ").strip(),
                    "ports": input_fn("New port range LOW-HIGH or single "
                                      "port (blank = keep): ").strip()}
            try:
                _narrowed(rule, edit, key)     # validate now, apply at check
            except EditError as exc:
                output_fn(f"  invalid narrow: {exc}")
                continue
            return edit
        if side != "onprem":
            output_fn("  reorder applies to on-prem rules only")
            continue
        before = input_fn("Move before rule id (or 'top'): ").strip().upper()
        if before != "TOP" and before not in index:
            output_fn(f"  unknown rule id {before!r}")
            continue
        return {"action": "reorder", "rule": key, "before": before}


def _collect_fix(pair_dir: Path, input_fn: InputFn, output_fn: OutputFn,
                 extras: Dict[str, Callable[[], None]]):
    """Prompt for the corrective fix. Returns a fix dict (text fixes carry
    the pasted body under 'text', stripped before the record is written)
    or the QUIT sentinel."""
    mode = _ask(input_fn, output_fn,
                "Fix entry: (t)ext replacement artefact, (s)tructured "
                "edits, (n)o fix; j=raw JSON, r=redisplay, p=pause, "
                "q=quit: ",
                {"t", "s", "n"}, extras, allow_quit=True)
    if mode is QUIT:
        return QUIT
    if mode == "n":
        return {"mode": "none"}

    if mode == "t":
        art = _ask(input_fn, output_fn,
                   "Which artefact does your fix replace: (c)isco.cfg or "
                   "(a)ws_export.json? ",
                   {"c", "a"}, extras)
        name = "cisco.cfg" if art == "c" else "aws_export.json"
        output_fn(f"Paste the full replacement {name}; finish with a line "
                  f"containing only {EOF_TOKEN}.")
        lines: List[str] = []
        while True:
            line = input_fn("")
            if line.strip() == EOF_TOKEN:
                break
            lines.append(line)
        text = "\n".join(lines) + ("\n" if lines else "")
        warning = _text_warning(name, text)
        if warning:
            output_fn(f"  WARNING: {warning}")
            again = _ask(input_fn, output_fn,
                         "  (s)ubmit anyway or (r)e-enter the fix? ",
                         {"s", "r"})
            if again == "r":
                return _collect_fix(pair_dir, input_fn, output_fn, extras)
        return {"mode": "text", "artefact": name, "text": text}

    # structured edits against the mechanical rule listing
    onprem, cloud = _load_policies(pair_dir)
    index = build_rule_index(onprem, cloud)

    def listing():
        render_rule_listing(index, output_fn)

    edit_extras = {"l": listing, "p": extras["p"]}
    listing()
    edits = [_collect_edit(index, input_fn, output_fn, edit_extras)]
    while True:
        more = _ask(input_fn, output_fn,
                    "Add another edit? (y/n; l=list rules, p=pause): ",
                    {"y", "n"}, edit_extras)
        if more == "n":
            break
        edits.append(_collect_edit(index, input_fn, output_fn, edit_extras))
    return {"mode": "structured", "edits": edits}


# ===========================================================================
# One pair: display -> clock on -> diagnose + fix -> submit -> clock off
# ===========================================================================
def run_one_pair(pair_dir: Path, display_index: int, total: int, exp_root,
                 input_fn: InputFn, output_fn: OutputFn, now_fn: NowFn,
                 clock_fn: ClockFn, width: int = lc.DEFAULT_WIDTH):
    """Present one pair and collect the timed manual fix. Returns the saved
    record, or the QUIT sentinel (nothing written, clock discarded)."""
    pid = lc.pair_id(pair_dir)
    if record_path(exp_root, pid).exists():   # defence in depth; caller filters
        raise FileExistsError(
            f"{pid} is already completed; a finished pair is never "
            f"reopened or re-timed")
    anon = f"{display_index:02d}"

    lc.display_pair(pair_dir, display_index, total, output_fn, width)
    started_utc = now_fn()
    t_start = clock_fn()
    state = {"pauses": []}

    def show_json():
        masked = lc.mask_export_for_display(json.loads(
            (pair_dir / "aws_export.json").read_text(encoding="utf-8")))
        output_fn("  --- raw cloud JSON (masked) ---")
        output_fn(lc.mask_pair_id_in_text(
            json.dumps(masked, indent=2), pid, anon))
        output_fn("  --- end raw JSON ---")

    def redisplay():
        lc.display_pair(pair_dir, display_index, total, output_fn, width)

    extras = {"j": show_json, "r": redisplay,
              "p": lambda: _pause(state, input_fn, output_fn, now_fn,
                                  clock_fn)}

    category = _ask(input_fn, output_fn,
                    "Your diagnosis - category (a/b/c/d; j=raw JSON, "
                    "r=redisplay, p=pause, q=quit): ",
                    {"a", "b", "c", "d"}, extras, allow_quit=True)
    if category is QUIT:
        return QUIT
    involved = input_fn("Involved rules (free text): ").strip()

    while True:
        fix = _collect_fix(pair_dir, input_fn, output_fn, extras)
        if fix is QUIT:
            return QUIT
        confirm = _ask(input_fn, output_fn,
                       "Submit this fix and stop the clock? (y/n; "
                       "p=pause): ",
                       {"y", "n"}, extras)
        if confirm == "y":
            break

    t_stop = clock_fn()
    finished_utc = now_fn()
    gross = t_stop - t_start
    paused = sum(p["seconds"] for p in state["pauses"])
    net = max(0.0, gross - paused)
    record = {
        "pair_id": pid,                        # real id, off-screen until now
        "display_index": display_index,
        "category_claimed": str(category).upper(),
        "involved_rules": involved,
        "fix": {k: v for k, v in fix.items() if k != "text"},
        "started_utc": started_utc,
        "finished_utc": finished_utc,
        "gross_seconds": round(gross, 3),
        "paused_seconds": round(paused, 3),
        "net_seconds": round(net, 3),
        "elapsed_minutes": round(net / 60.0, 3),
        "pauses": state["pauses"],
        "blind": pid not in UNBLINDED_PAIRS,
        "step": STEP,
    }
    save_record(exp_root, pid, record,
                artefact_name=fix.get("artefact"),
                artefact_text=fix.get("text"))
    output_fn(f"saved pair {display_index} of {total}: "
              f"{net / 60.0:.2f} min on the clock "
              f"({paused:.0f}s paused and excluded)")
    return record


def run_experiment(corpus_root, exp_root, seed: int = rq4.SAMPLE_SEED,
                   input_fn: InputFn = input, output_fn: OutputFn = print,
                   now_fn: NowFn = _utc_now,
                   clock_fn: ClockFn = time.perf_counter,
                   width: int = lc.DEFAULT_WIDTH) -> int:
    """The experiment session: presents the pending sampled pairs strictly
    in sample order. Returns the number of pairs completed this session.
    Ctrl+C or 'q' exits cleanly; completed pairs are already saved."""
    sample = load_sample(corpus_root, seed)
    order = presentation_order(sample, seed)
    total = len(order)
    pending = [(i, p) for i, p in enumerate(order, 1)
               if not record_path(exp_root, lc.pair_id(p)).exists()]
    output_fn(f"O4 manual baseline experiment: {len(pending)} pair(s) to "
              f"fix, {total - len(pending)} already completed (a completed "
              f"pair is never re-presented or re-timed).")
    output_fn("presentation order is a seeded shuffle of the sample, so "
              "position does not encode the category.")
    output_fn("prompt commands: j=raw cloud JSON, r=redisplay, p=pause "
              "(logged, excluded from the clock), q=quit (saves progress).")
    if not pending:
        output_fn("all pairs are complete; run --check to judge the fixes "
                  "and write manual_times.csv.")
        return 0
    done = 0
    try:
        for index, pair in pending:
            outcome = run_one_pair(pair, index, total, exp_root, input_fn,
                                   output_fn, now_fn, clock_fn, width)
            if outcome is QUIT:
                output_fn("quitting; progress saved, resume anytime. the "
                          "abandoned pair's clock is discarded and it will "
                          "be presented afresh.")
                break
            done += 1
    except KeyboardInterrupt:
        output_fn("\ninterrupted; progress saved, resume anytime. the "
                  "in-progress pair's clock is discarded.")
        return done
    if done and done == len(pending):
        output_fn(f"experiment complete: all {total} pairs fixed. run "
                  f"--check to judge the fixes and write manual_times.csv.")
    return done


# ===========================================================================
# --check: judge every recorded fix with the existing engine
# ===========================================================================
def _judge_record(pair_dir: Path, exp_root, record: dict):
    """Judge one recorded fix. Returns (FixCheck-or-None, engine_categories,
    note) where a None check means the fix could not be applied at all."""
    pid = lc.pair_id(pair_dir)
    category = pid[:1].upper()
    onprem_o, cloud_o = _load_policies(pair_dir)
    verdict_o = verify_policies(onprem_o, cloud_o, pid)
    engine_cats = tuple(sorted({f.category for f in verdict_o.conflicts}))

    fix = record.get("fix", {}) or {}
    mode = fix.get("mode", "none")
    if mode == "text":
        return (rq4.check_manual_fix(pair_dir, Path(exp_root) / pid),
                engine_cats, "")
    if mode == "structured":
        try:
            onprem_p, cloud_p, touched = apply_structured_edits(
                onprem_o, cloud_o, fix.get("edits", []))
        except EditError as exc:
            return None, engine_cats, f"structured edit not applicable: {exc}"
        patched = tuple(f"structured:{side}" for side in touched)
        return (rq4.judge_policies(pid, category, onprem_o, cloud_o,
                                   onprem_p, cloud_p, patched,
                                   verdict_o=verdict_o),
                engine_cats, "")
    # no fix submitted: judge the unchanged pair (honest unresolved)
    return (rq4.judge_policies(pid, category, onprem_o, cloud_o,
                               onprem_o, cloud_o, (),
                               verdict_o=verdict_o),
            engine_cats, "no fix was submitted")


def run_check(corpus_root, exp_root, results_dir,
              output_fn: OutputFn = print,
              seed: int = rq4.SAMPLE_SEED) -> dict:
    """Judge all recorded fixes (only once every sampled pair is complete),
    report resolved/category-match/time-versus-tool per pair, and write
    manual_times.csv so nothing is hand-transcribed."""
    sample = load_sample(corpus_root, seed)
    exp_root = Path(exp_root)
    results_dir = Path(results_dir)

    records: Dict[str, dict] = {}
    missing: List[str] = []
    for pair in sample:
        pid = lc.pair_id(pair)
        path = record_path(exp_root, pid)
        if path.exists():
            records[pid] = json.loads(path.read_text(encoding="utf-8"))
        else:
            missing.append(pid)
    if missing:
        output_fn(f"--check is only runnable once all {len(sample)} pairs "
                  f"are complete; still missing: {', '.join(missing)}")
        return {"complete": False, "missing": missing}

    tool_by_id = {r["pair_id"]: float(r["median_seconds"])
                  for r in rq4._load_tool_pair_rows(
                      results_dir / rq4.TOOL_TIMES_CSV)}

    rows: List[Dict[str, object]] = []
    manual_rows: List[Dict[str, object]] = []
    resolved_n = match_n = 0
    reductions: List[float] = []
    for pair in sample:
        pid = lc.pair_id(pair)
        record = records[pid]
        category = pid[:1].upper()
        if pid not in tool_by_id:
            raise ValueError(
                f"no tool timing row for {pid} in {rq4.TOOL_TIMES_CSV}; "
                f"re-run 'python scripts/evaluate_o4.py time'")
        check, engine_cats, note = _judge_record(pair, exp_root, record)

        claimed = str(record.get("category_claimed", "")).upper()
        category_match = (claimed in engine_cats if engine_cats
                          else claimed == "A")
        resolved = bool(check and check.resolved is True)
        if check and check.note:
            note = f"{note}; {check.note}" if note else check.note

        net_seconds = float(record.get("net_seconds", 0.0))
        manual_minutes = float(record.get("elapsed_minutes",
                                          net_seconds / 60.0))
        tool_seconds = tool_by_id[pid]
        reduction = ((net_seconds - tool_seconds) / net_seconds
                     if net_seconds > 0 else None)
        if reduction is not None:
            reductions.append(reduction)
        resolved_n += resolved
        match_n += category_match

        rows.append({
            "pair_id": pid, "category": category,
            "category_claimed": claimed,
            "engine_categories": ";".join(engine_cats),
            "category_match": category_match,
            "resolved": resolved,
            "fix_mode": (record.get("fix", {}) or {}).get("mode", "none"),
            "blind": bool(record.get("blind", True)),
            "manual_minutes": f"{manual_minutes:.3f}",
            "tool_seconds": f"{tool_seconds:.6f}",
            "time_reduction": ("" if reduction is None
                               else f"{reduction:.6f}"),
            "note": note})
        manual_rows.append({
            "pair_id": pid, "category": category,
            "manual_minutes": f"{manual_minutes:.3f}",
            "fix_matches_tool": "y" if (resolved and category_match)
            else "n"})

    check_csv = exp_root / CHECK_CSV
    rq4._write_csv(check_csv, CHECK_FIELDS, rows)
    manual_csv = results_dir / rq4.MANUAL_TIMES_CSV
    rq4._write_csv(manual_csv, rq4.MANUAL_TIMES_FIELDS, manual_rows)

    output_fn("=" * 64)
    output_fn("O4 manual baseline - recorded fixes judged by the engine")
    output_fn("-" * 64)
    for row in rows:
        verdict = "RESOLVED" if row["resolved"] else "UNRESOLVED"
        match = "match" if row["category_match"] else "MISMATCH"
        output_fn(f"  {row['pair_id']}: {verdict}; category "
                  f"{row['category_claimed']} vs engine "
                  f"{row['engine_categories'] or '(none)'} ({match}); "
                  f"manual {row['manual_minutes']} min vs tool "
                  f"{float(row['tool_seconds']):.3f} s")
        if row["note"]:
            output_fn(f"      note: {row['note']}")
    output_fn("-" * 64)
    output_fn(f"resolved            : {resolved_n}/{len(rows)}")
    output_fn(f"category matched    : {match_n}/{len(rows)}")
    non_blind = [r["pair_id"] for r in rows if not r["blind"]]
    if non_blind:
        output_fn(f"non-blind diagnoses : {', '.join(non_blind)} (seen "
                  f"unmasked beside their id; report separately)")
    if reductions:
        output_fn(f"median time reduction vs tool: {median(reductions):.1%} "
                  f"(the authoritative RQ4 report is "
                  f"'python scripts/evaluate_o4.py report')")
    output_fn(f"check report written to {check_csv}")
    output_fn(f"manual_times.csv written to {manual_csv} (derived from the "
              f"experiment records; fix_matches_tool = resolved AND "
              f"category matched)")
    output_fn("=" * 64)
    return {"complete": True, "rows": rows, "resolved": resolved_n,
            "category_matches": match_n,
            "manual_times_csv": str(manual_csv),
            "check_csv": str(check_csv)}


# ===========================================================================
# CLI
# ===========================================================================
def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="O4 manual-baseline experiment (RQ4 manual side; "
                    "development corpus only).")
    p.add_argument("--check", action="store_true",
                   help="judge the recorded fixes with the existing engine "
                        "(only once all pairs are complete) and write "
                        "manual_times.csv")
    p.add_argument("--corpus-root", type=Path, default=None,
                   help="corpus directory (default: <repo>/corpus)")
    p.add_argument("--exp-root", type=Path, default=None,
                   help="experiment records directory "
                        "(default: <repo>/manual_experiment)")
    p.add_argument("--results-dir", type=Path, default=None,
                   help="results directory holding the tool timings, used "
                        "by --check only (default: <repo>/results)")
    p.add_argument("--seed", type=int, default=rq4.SAMPLE_SEED,
                   help=f"sample seed; must match the timed sample "
                        f"(default {rq4.SAMPLE_SEED})")
    p.add_argument("--width", type=int, default=lc.DEFAULT_WIDTH,
                   help=f"display width (default {lc.DEFAULT_WIDTH})")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    repo = _HERE.parent
    corpus_root = args.corpus_root or (repo / "corpus")
    exp_root = args.exp_root or (repo / "manual_experiment")
    results_dir = args.results_dir or (repo / "results")
    try:
        if args.check:
            run_check(corpus_root, exp_root, results_dir, seed=args.seed)
        else:
            run_experiment(corpus_root, exp_root, seed=args.seed,
                           width=args.width)
    except KeyboardInterrupt:      # backstop if raised outside the loops
        print("\ninterrupted; progress saved, resume anytime.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
