"""Check the two fixed-program claim reductions against a checked WHIR trace."""
import argparse
import json
import subprocess
from pathlib import Path

from ..novel import MASK, mul as base_mul
from ..profile import opening_schedule
from ..round128 import project

DOMAIN = b"IMT/LeanVM/BabyBear/rbr128/fixed-bytecode/24/5/v1"
CAP = bytes.fromhex("80a921055a274483e5eaf5c33fdc7563ad415dc3a03399aee50b46c7bbab4843")


def keccak(data):
    result = subprocess.check_output(["cast", "keccak", "0x" + data.hex()], text=True)
    return bytes.fromhex(result.strip().removeprefix("0x"))


def mul(a, b):
    al, ah = a & MASK, a >> 64
    bl, bh = b & MASK, b >> 64
    high_product = base_mul(ah, bh)
    low = base_mul(al, bl) ^ high_product
    high = base_mul(al, bh) ^ base_mul(ah, bl) ^ base_mul(2, high_product)
    return low | (high << 64)


def equality(a, b):
    result = 1
    for x, y in zip(a, b, strict=True):
        result = mul(result, 1 ^ x ^ y)
    return result


def layout(trace, wire, claims):
    if len(claims) != 2 * 24 * 16 or wire[4:36] != CAP:
        raise ValueError("expected both 23-coordinate claims and the fixed program commitment")
    saved, steps, phases, samples = opening_schedule(trace, wire)
    padded = []
    for offset in (0, 24 * 16):
        data = claims[offset:offset + 24 * 16]
        # Native table order puts the extra zero in coordinate 23, before the value.
        padded.append(data[:-16] + bytes(16) + data[-16:])
    if saved["iv"] != keccak(DOMAIN).hex() or saved["public"] != keccak(b"".join(padded)).hex():
        raise ValueError("fixed opening trace belongs to a different verifier or claim pair")
    geometry = [(p["folds"], p["depth"], p["queries"]) for p in phases]
    if geometry != [(4,25,44), (4,22,37), (4,21,25), (4,20,19), (4,19,16)] or phases[0]["cap"] != 0:
        raise ValueError("unexpected strong fixed-opening geometry")
    coords = [[int.from_bytes(data[i:i+16], "little") for i in range(0, len(data), 16)] for data in padded]
    alpha = samples[40][2]  # 24 OOD coordinates and 16 empty ring-map samples precede batching.
    at = 4 + 16 * saved["ood_target"]
    ood_value = int.from_bytes(wire[at:at+16], "little")
    target = coords[0][-1] ^ mul(alpha, coords[1][-1] ^ mul(alpha, ood_value))
    if target != saved["target"]:
        raise ValueError("fixed opening target does not bind both point values and the OOD opening")
    by_step = {step: value for step, _, value in samples}
    x = [by_step[i] for p in phases for i in p["fold_samples"][::2]] + [s[2] for s in samples[-4:]]
    z = [s[2] for s in samples[:24]]
    if len(x) != 24 or z != saved["ood_point"]:
        raise ValueError("incorrect initial or terminal WHIR point")
    # The first fold operates on interleaved lanes. WHIR moves those four
    # challenges behind the other 20 before evaluating the original basis.
    x = x[4:] + x[:4]
    w0, w1 = (equality(row[:-1], x) for row in coords)
    basis = w0 ^ mul(alpha, w1 ^ mul(alpha, equality(z, x)))
    if basis != saved["basis"]:
        raise ValueError("fixed opening terminal weight does not bind both points")
    return {
        "hash_steps": steps.hex(), "scalars": int.from_bytes(wire[:4], "little"),
        "batch_challenge": samples[40][0], "ood_value": saved["ood_target"],
        "phases": [{k:p[k] for k in ("cap", "depth", "queries", "query_hash", "fold_samples", "after_folds")}
                   for p in phases],
    }


def terminal_claims(trace, bundle, projected):
    """Recover the carried and instruction-bus openings from the checked VM execution."""
    point_words = int.from_bytes(bundle[33:41], "little")
    if point_words != 23 or projected["table_heights"] != [17, 18, 16, 17, 15, 14]:
        raise ValueError("unexpected bytecode point or execution table geometry")
    point_end = 41 + 16 * point_words
    scalar_start = point_end + 4
    _, _, _, samples = opening_schedule(trace, bundle[point_end:])
    raw_challenges = {step: value.to_bytes(16, "little") for step, _, value in samples}
    # The last layer of the three checked grand products prepends its two
    # child selectors, then its 21 sumcheck coordinates. The bytecode bus
    # takes the low 19 coordinates and appends its four checked slot draws.
    bus_sources = [220, 221, *range(197, 214), *range(223, 227)]
    bus_point = b"".join(raw_challenges[projected["hashes"][i]] for i in bus_sources)
    # The bus share sumcheck ends at BUS_MEMORY + 13 in the algebra stream.
    start = scalar_start + 16 * projected["words"][650]
    carried = bundle[41:point_end] + bytes.fromhex(projected["raw"]["deferred"])
    return carried + bus_point + bundle[start:start + 16]


def shared_whir_window(terminal, fixed):
    """Check which offsets let both authenticated transcripts use one WHIR kernel."""
    main, aux = terminal["phases"], fixed["phases"]
    word_delta = main[0]["after_folds"] - aux[0]["after_folds"]
    step_delta = main[0]["fold_samples"][0] - aux[0]["fold_samples"][0]
    for i, (m, a) in enumerate(zip(main, aux, strict=True)):
        if (m["depth"], m["queries"]) != (a["depth"], a["queries"]):
            raise ValueError("different WHIR domains")
        if m["query_hash"] - a["query_hash"] != step_delta or any(
            x - y != step_delta for x, y in zip(m["fold_samples"], a["fold_samples"], strict=True)
        ):
            raise ValueError("different WHIR challenges")
        if m["after_folds"] - a["after_folds"] != word_delta or (i and m["cap"] - a["cap"] != word_delta):
            raise ValueError("different WHIR message layout")
    if main[0]["cap"] != 8 or aux[0]["cap"] != 0:
        raise ValueError("unexpected initial commitment offset")
    if len(terminal["hashes"]) != step_delta + len(bytes.fromhex(fixed["hash_steps"])):
        raise ValueError("different tail challenge layout")
    # Each of the four physical 128-bit-round tail messages has two
    # coefficients followed by its own checked one-bit grinding nonce.
    if len(terminal["words"]) != word_delta + fixed["scalars"] - 4:
        raise ValueError("different tail scalar layout")
    return {"word_delta": word_delta, "hash_delta": step_delta,
            "initial_caps": [main[0]["cap"], aux[0]["cap"]], "fixed_tail_stride": 3}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("trace", "proof", "claims"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--terminal", type=Path, nargs=2, metavar=("TRACE", "BUNDLE"))
    args = parser.parse_args()
    fixed = layout(args.trace.read_text(), args.proof.read_bytes(), args.claims.read_bytes())
    if args.terminal:
        trace, proof = args.terminal
        transcript, bundle = trace.read_text(), proof.read_bytes()
        projected = project(transcript, bundle)
        if terminal_claims(transcript, bundle, projected) != args.claims.read_bytes():
            raise ValueError("fixed openings do not match both checked execution claims")
        fixed["shared_whir_window"] = shared_whir_window(projected, fixed)
    print(json.dumps(fixed, indent=2))
