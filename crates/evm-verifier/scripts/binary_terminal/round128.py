"""Derive a verifier's algebra input layout from a checked strong-profile trace.

Every challenge in the projected layout comes from the full 128-bit-round
transcript. The projection only reindexes inputs for the existing arithmetic
checks. It cannot validate a transcript or reduce any grinding requirement.
"""
from bisect import bisect_left

from .profile import profile


PROGRAM = "5644f5b7e880f1a84f3c31ab4bee3c29261e1402421620714516deb545b5918c"
# These traced events name a scalar offset in the checked execution. All other
# events carry field elements, dimensions, Merkle positions, or byte arrays.
SCALAR_OFFSET = {
    "fingerprint": 0, "grand_start": 0, "grand_layer": 1, "grand_children": 0,
    "raw_target": 0, "cpu_xi": 0, "cpu_tables": 0, "public_target": 0,
    "output_target": 0, "slice_target": 0, "map_target": 0, "ood_target": 0,
    "grind": 0, "sample": 0,
}


def project(trace, bundle):
    raw, tape, raw_phases, header, count, point = profile(trace, bundle, include_execution=False)
    if raw["iv"] != PROGRAM or point != 23 or header[-1] != 5:
        raise ValueError("expected a compact 128-bit-round BabyBear terminal trace")
    events = [line.split(" ", 2)[1:] for line in trace.splitlines() if line.startswith("PROFILE ")]
    discarded = []
    for tag, body in events:
        if tag == "grind":
            offset, bits = map(int, body.split())
            if bits <= 3:
                discarded.append(offset)
    if not discarded or discarded != sorted(set(discarded)):
        raise ValueError("unexpected grinding schedule")
    projected = []
    for tag, body in events:
        if tag in SCALAR_OFFSET:
            fields = body.split(" ")
            index = SCALAR_OFFSET[tag]
            offset = int(fields[index])
            fields[index] = str(offset - bisect_left(discarded, offset))
            if tag == "grind":
                bits = int(fields[1]) - 3
                if bits <= 0:
                    continue
                fields[1] = str(bits)
            body = " ".join(fields)
        projected.append(f"PROFILE {tag} {body}")
    skip = set(discarded)
    words = [i for i in range(count) if i not in skip]
    field_offset = 41 + 16 * point
    start = field_offset + 4
    stream = b"".join(bundle[start + 16*i:start + 16*(i+1)] for i in words)
    encoded = bundle[:field_offset] + len(words).to_bytes(4, "little") + stream + bundle[start + 16*count:]
    algebra, virtual_tape, phases, virtual_header, _, _ = profile("\n".join(projected), encoded)
    if (header != virtual_header or raw["target"] != algebra["target"] or raw["basis"] != algebra["basis"]
            or [p["positions"] for p in raw_phases] != [p["positions"] for p in phases]):
        raise ValueError("projection changed a polynomial claim or sampled position")
    # Only steps that sampled a field element are used by an algebra check.
    # Unused virtual hash slots are deterministic zeroes. Selecting the
    # underlying full-strength challenge preserves its original value.
    hashes = [None] * len(virtual_tape)
    for virtual, actual in zip(algebra["sample_steps"], raw["sample_steps"], strict=True):
        hashes[virtual] = actual
    return {
        "raw": raw, "raw_steps": tape, "algebra": algebra, "phases": phases,
        "raw_words": count, "table_heights": [(n - 1).bit_length() for n in header[1:7]],
        "words": words, "hashes": hashes,
    }


def masks(view):
    """Encode both ordered subsequences as bitmaps, LSB-first in each byte."""
    def bitmap(indices, length):
        data = bytearray((length + 7) // 8)
        for i in indices:
            data[i // 8] |= 1 << (i % 8)
        return data.hex()

    source = [index for index in view["hashes"] if index is not None]
    if source != sorted(set(source)):
        raise ValueError("sample projection does not preserve challenge order")
    return {
        "program": PROGRAM,
        "table_heights": view["table_heights"],
        "raw_words": view["raw_words"],
        "algebra_words": len(view["words"]),
        "raw_hash_steps": len(view["raw_steps"]),
        "algebra_hash_steps": len(view["hashes"]),
        "keep_words": bitmap(view["words"], view["raw_words"]),
        "take_hashes": bitmap(source, len(view["raw_steps"])),
        "put_hashes": bitmap((i for i, src in enumerate(view["hashes"]) if src is not None), len(view["hashes"])),
    }


if __name__ == "__main__":
    import argparse
    import json
    from pathlib import Path

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trace", type=Path, help="trace of a successful native verify-terminal")
    parser.add_argument("bundle", type=Path)
    args = parser.parse_args()
    print(json.dumps(masks(project(args.trace.read_text(), args.bundle.read_bytes())), indent=2))
