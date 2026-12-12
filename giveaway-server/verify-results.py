"""Independently replay LS-GIVEAWAY-V2 from the published JSON files."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import re
from datetime import datetime


def canonical(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def tickets(digest, seed, domain):
    counter = 0
    while True:
        weight = yield
        ceiling = (1 << 256) - ((1 << 256) % weight)
        while True:
            data = ["LS-GIVEAWAY-V2", digest, seed, domain, counter]
            counter += 1
            sample = int.from_bytes(hashlib.sha256(canonical(data)).digest(), "big")
            if sample < ceiling:
                break
        yield sample % weight


def rank(rows, digest, seed):
    pool = [(row["id"], row["weight"]) for row in rows]
    ranked = []
    rng = tickets(digest, seed, "participants")
    total = sum(n for _, n in pool)
    while pool:
        next(rng)
        ticket = rng.send(total)
        for index, (number, n) in enumerate(pool):
            if ticket < n:
                ranked.append(number)
                pool.pop(index)
                total -= n
                break
            ticket -= n
    winners = ranked[:50]
    remaining = {"graphite": 25, "fitness": 25}
    groups = {category: {"winners": []} for category in remaining}
    rng = tickets(digest, seed, "prizes")
    for number in winners:
        next(rng)
        ticket = rng.send(sum(remaining.values()))
        category = "graphite" if ticket < remaining["graphite"] else "fitness"
        groups[category]["winners"].append(number)
        remaining[category] -= 1
    return {"winner_order": winners, **groups, "reserve": ranked[50:], "unallocated": remaining}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("report", type=Path)
    parser.add_argument("--drand-verifier", type=Path)
    parser.add_argument("--manifest", type=Path, help="policy.json acquired from the external policy witness")
    parser.add_argument("--witness-snapshot", type=Path, help="snapshot.json acquired from the external snapshot witness")
    args = parser.parse_args()
    snapshot = args.snapshot.read_bytes().strip()
    rows = json.loads(snapshot)
    report = json.loads(args.report.read_bytes())
    digest = hashlib.sha256(snapshot).hexdigest()
    if snapshot != canonical(rows) or report["algorithm"] != "LS-GIVEAWAY-V2" or digest != report["snapshot_sha256"]:
        raise SystemExit("Snapshot or algorithm does not match the report")
    if not isinstance(rows, list) or any(
        not isinstance(r, dict) or list(r) != ["id", "weight"] or not isinstance(r["id"], str) or
        not re.fullmatch(r"LS-\d{8,12}", r["id"]) or type(r["weight"]) is not int or not 1 <= r["weight"] <= 10
        for r in rows
    ) or len({r["id"] for r in rows}) != len(rows):
        raise SystemExit("Invalid rows in the snapshot")
    seed = report["seed"]
    if args.witness_snapshot and args.witness_snapshot.read_bytes() != snapshot:
        raise SystemExit("Snapshot differs from externally acquired witness")
    if args.manifest:
        manifest_bytes = args.manifest.read_bytes()
        manifest = json.loads(manifest_bytes)
        proof = json.loads(report["source_proof"])
        mhash = hashlib.sha256(canonical(manifest)).hexdigest()
        assert manifest["algorithm"] == report["algorithm"]
        assert manifest["rules_version"] == report["rules_version"]
        assert manifest["campaign_id"] == "LS-50-2026-27" and manifest["selection"] == "single_weighted_pool"
        assert manifest["prize_fund"] == {"graphite": 25, "fitness": 25} and manifest["max_weight"] == 10
        assert manifest["shortfall_policy"] == "award_one_per_eligible_up_to_50"
        assert manifest["chain"] == proof["chain"] and manifest["round"] == proof["round"]
        assert manifest["draw_at"] == 1595431050 + (manifest["round"] - 1) * 30
        assert proof["manifest_sha256"] == mhash
        assert proof["policy_publication"]["artifact_name"] == "giveaway-policy-LS-50-2026-27-" + mhash
        assert proof["publication"]["artifact_name"] == "giveaway-snapshot-LS-50-2026-27-" + mhash + "-" + digest
        assert datetime.fromisoformat(proof["policy_publication"]["published_at"]).timestamp() < manifest["registration_start"]
        assert datetime.fromisoformat(proof["publication"]["published_at"]).timestamp() < manifest["draw_at"]
        print("Manifest and witness references match; compare the actual external artifact timestamps independently.")
    if args.drand_verifier:
        proof = json.loads(report["source_proof"])
        beacon = {key: proof[key] for key in ("chain", "round", "randomness", "signature", "previous_signature")}
        if beacon["randomness"] != seed:
            raise SystemExit("Seed does not match the beacon")
        subprocess.run([args.drand_verifier.resolve()], input=canonical(beacon), check=True)
    replay = rank(rows, digest, seed)
    if replay != report["results"]:
        raise SystemExit("Winners or reserve order do not match the independent calculation")
    print("Winners and reserve match")
    if not args.drand_verifier:
        print("Arithmetic only: drand BLS signature and external publication have NOT been verified.")
    else:
        print("BLS signature verified; separately check the precommitted round and external witness timestamps.")


if __name__ == "__main__":
    main()
