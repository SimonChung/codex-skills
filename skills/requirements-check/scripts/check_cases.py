"""Exhaustively check each required case in a finite decision table. Python 3.10+."""
import argparse
from collections import Counter
from itertools import product
import json
from math import prod
from pathlib import Path
import sys


def unique_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key: {key!r}")
        obj[key] = value
    return obj


def label(value):
    return isinstance(value, str) and value and value == value.strip()


def mapping(value, context, *, allow_empty=False):
    if not isinstance(value, dict) or not (allow_empty or value) or not all(map(label, value)):
        raise ValueError(f"invalid or empty object: {context}")


def validate(model):
    mapping(model, "model")
    if set(model) != {"cases", "decisions", "forbid"}:
        raise ValueError("expected exactly cases, decisions, forbid")
    for name, obj in model.items():
        mapping(obj, name)
    cases, domains, rules = model["cases"], model["decisions"], model["forbid"]
    for name, values in domains.items():
        if (not isinstance(values, list) or not values or not all(map(label, values))
                or len(set(values)) != len(values)):
            raise ValueError(f"{name}: expected distinct nonempty string choices")
    fact_keys = None
    for case, facts in cases.items():
        mapping(facts, case, allow_empty=True)
        if fact_keys is None:
            fact_keys = set(facts)
        if set(facts) != fact_keys or fact_keys.intersection(domains) or not all(map(label, facts.values())):
            raise ValueError(f"{case}: inconsistent facts, non-string values or overlap with decisions")
    work = 0
    for rule, patterns in rules.items():
        if not isinstance(patterns, list) or not patterns:
            raise ValueError(f"{rule}: expected at least one forbidden combination")
        for pattern in patterns:
            mapping(pattern, rule)
            work += len(pattern)
            for key, value in pattern.items():
                if not label(value) or (key not in fact_keys and value not in domains.get(key, [])):
                    raise ValueError(f"{rule}: unknown field or invalid choice {key}={value!r}")
    size = prod(map(len, domains.values())) * len(cases)
    if size * (work + len(domains) + len(fact_keys)) > 5_000_000:
        raise ValueError("model too large for exhaustive checking; split independent cases or use a solver")


def conflict_core(blocked, counts):
    """Delete a rule only when every outcome it excludes is still excluded."""
    core = []
    remaining = counts.copy()
    for rule, indices in blocked.items():
        if all(remaining[i] > 1 for i in indices):
            remaining.subtract(indices)
        else:
            core.append(rule)
    return core


def check(model):
    validate(model)
    domains = model["decisions"]
    outcomes = [dict(zip(domains, row)) for row in product(*domains.values())]
    results = []
    not_exercised = {(rule, n) for rule, patterns in model["forbid"].items()
                     for n in range(1, len(patterns) + 1)}
    for case, facts in model["cases"].items():
        blocked = {}
        for rule, patterns in model["forbid"].items():
            indices = set()
            for n, pattern in enumerate(patterns, 1):
                if any(k in facts and facts[k] != v for k, v in pattern.items()):
                    continue
                not_exercised.discard((rule, n))
                choices = {k: v for k, v in pattern.items() if k in domains}
                indices.update(i for i, row in enumerate(outcomes) if choices.items() <= row.items())
            if indices:
                blocked[rule] = indices
        counts = Counter(i for indices in blocked.values() for i in indices)
        available = [row for i, row in enumerate(outcomes) if i not in counts]
        result = {"case": case, "facts": facts, "active_rules": list(blocked),
                  "feasible_count": len(available), "examples": available[:2]}
        if not available:
            result["conflict_core"] = conflict_core(blocked, counts)
        results.append(result)
    return {"result": "conflict" if any("conflict_core" in r for r in results) else "feasible",
            "outcomes_per_case": len(outcomes), "cases": results,
            "unexercised_patterns": [{"rule": rule, "position": n} for rule, n in sorted(not_exercised)]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model", type=Path, help="UTF-8 JSON model")
    args = parser.parse_args()
    try:
        data = json.loads(args.model.read_text(encoding="utf-8-sig"), object_pairs_hook=unique_keys)
        report = check(data)
    except (OSError, ValueError, RecursionError) as error:
        print(f"Cannot check model: {error}", file=sys.stderr)
        return 2
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return int(report["result"] == "conflict")


if __name__ == "__main__":
    sys.exit(main())
