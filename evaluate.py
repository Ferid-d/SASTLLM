#!/usr/bin/env python3
"""evaluate.py: compare sastllm findings against a hand-labeled answer key.

labels.json format: a list of objects, one per source file:
    [{"path": "some/file.php", "vulnerable": "yes"}, {"path": "other.php", "vulnerable": "no"}, ...]
("vulnerable" may also be true/false, or null/omitted for "not labeled yet").
Start from labels_template.json and fill in "yes" or "no" for each file.

findings.json format: the file sastllm.py writes into its output folder (--out,
default ./sastllm-out/findings.json). It has a top-level "findings" list; each
entry has "path" and "review": {"verdict": "REAL"/"FALSE_POSITIVE"/...}.

This check is file-level: a labeled-vulnerable file can have several findings
(some legitimately false positives, one real bug), so each file gets exactly
one outcome, not a per-finding count. Files with a null/missing label are
ignored everywhere in this evaluation.

Usage: python3 evaluate.py labels.json findings.json
"""
import json
import sys

FOUND_VERDICTS = {"REAL", "VULNERABLE"}  # VULNERABLE = LLM discovery finding
OUTCOME_ORDER = ["FOUND_REAL", "FOUND_UNCERTAIN", "ALL_DISMISSED", "NO_FINDINGS", "NOT_REVIEWED"]
OUTCOME_DESC = {
    "FOUND_REAL": "at least one finding on this file is REAL (or VULNERABLE from discovery)",
    "FOUND_UNCERTAIN": "no REAL finding, but at least one UNCERTAIN",
    "ALL_DISMISSED": "findings exist, every one is FALSE_POSITIVE (or NON_APPLICATION)",
    "NO_FINDINGS": "nothing was found on this file at all (a scanner/discovery miss)",
    "NOT_REVIEWED": "at least one finding was never reviewed (partial run)",
}


def load_labels(path):
    with open(path, encoding="utf-8") as f:
        rows = json.load(f)
    labels = {}
    for row in rows:
        value = row.get("vulnerable")
        if isinstance(value, str):
            value = value.strip().lower()
            if value in ("yes", "true", "y", "1"):
                value = True
            elif value in ("no", "false", "n", "0"):
                value = False
            else:
                value = None
        labels[row["path"]] = value
    return labels


def load_findings(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    return data.get("findings", [])


def _outcome_of(verdicts):
    """One outcome for a single file, from the verdicts of all its findings.
    Checked in this order: a real bug found beats everything else; uncertain
    beats dismissed; an unreviewed finding must be flagged before the file is
    called "all dismissed", since the run on it is incomplete.
    """
    if "REAL" in verdicts:
        return "FOUND_REAL"
    if "UNCERTAIN" in verdicts:
        return "FOUND_UNCERTAIN"
    if "NOT_REVIEWED" in verdicts:
        return "NOT_REVIEWED"
    if not verdicts:
        return "NO_FINDINGS"
    return "ALL_DISMISSED"


def compute(labels, findings):
    """File-level evaluation against `labels` (path -> True/False/None). Files
    with a null (or missing) label are ignored throughout. Returns a plain dict;
    see OUTCOME_ORDER/OUTCOME_DESC for what each outcome means.
    """
    by_path = {}
    for f in findings:
        verdict = f.get("review", {}).get("verdict", "")
        # A discovery finding (the LLM read the file and said "vulnerable", no
        # scanner involved) counts as REAL, so recall can be measured on discovery
        # results alone (sastllm.py --tools none).
        if verdict in FOUND_VERDICTS:
            verdict = "REAL"
        by_path.setdefault(f["path"], []).append(verdict)

    vulnerable_files = sorted(p for p, v in labels.items() if v is True)
    safe_files = sorted(p for p, v in labels.items() if v is False)
    labeled_files = vulnerable_files + safe_files

    outcomes = {k: [] for k in OUTCOME_ORDER}
    for p in vulnerable_files:
        outcomes[_outcome_of(by_path.get(p, []))].append(p)

    real_files_labeled = sorted(p for p in labeled_files if "REAL" in by_path.get(p, []))
    real_files_vulnerable = [p for p in real_files_labeled if p in set(vulnerable_files)]

    recall = len(outcomes["FOUND_REAL"]) / len(vulnerable_files) if vulnerable_files else None
    precision = (len(real_files_vulnerable) / len(real_files_labeled)) if real_files_labeled else None

    partial_run = any("NOT_REVIEWED" in by_path.get(p, []) for p in labeled_files)

    finding_paths = {f["path"] for f in findings}
    ignored_paths = sorted(p for p in finding_paths if labels.get(p) is None)

    return {
        "vulnerable_files_total": len(vulnerable_files),
        "safe_files_total": len(safe_files),
        "outcomes": outcomes,
        "outcome_counts": {k: len(v) for k, v in outcomes.items()},
        "recall": recall,
        "precision": precision,
        "real_files_vulnerable": real_files_vulnerable,
        "real_files_labeled": real_files_labeled,
        "partial_run": partial_run,
        "ignored_paths": ignored_paths,
    }


def print_result(result):
    print(f"Vulnerable files (labeled): {result['vulnerable_files_total']}")
    print(f"Safe files (labeled):       {result['safe_files_total']}")
    print()
    for k in OUTCOME_ORDER:
        files = result["outcomes"][k]
        print(f"{k} ({OUTCOME_DESC[k]}): {len(files)}")
        for p in files:
            print(f"  - {p}")
    print()

    r = result["recall"]
    print(f"Recall (FOUND_REAL / vulnerable files): {r:.2f}" if r is not None
          else "Recall: n/a (no labeled-vulnerable files)")
    uc = result["outcome_counts"]["FOUND_UNCERTAIN"]
    print(f"  (reported separately: {uc} vulnerable file(s) only reached UNCERTAIN, "
          "not counted as found)")

    p = result["precision"]
    print(f"Precision (labeled-vulnerable files with REAL / all labeled files with REAL): "
          f"{p:.2f}" if p is not None else "Precision: n/a (no labeled file has a REAL finding)")
    print()

    if result["partial_run"]:
        print("WARNING: partial run, numbers not final "
              "(at least one labeled file has a finding that was never reviewed).")
    if result["ignored_paths"]:
        print(f"Findings on {len(result['ignored_paths'])} file(s) with a null/missing label "
              "were ignored (fill these in labels.json to include them).")


def main():
    if len(sys.argv) != 3:
        print("Usage: python3 evaluate.py labels.json findings.json", file=sys.stderr)
        sys.exit(2)

    labels = load_labels(sys.argv[1])
    findings = load_findings(sys.argv[2])
    print_result(compute(labels, findings))


if __name__ == "__main__":
    main()
