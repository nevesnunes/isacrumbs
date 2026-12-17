#!/usr/bin/env python3

"""
Convert MAME SH-4 Tenet traces to Ghidra-compatible register names.
"""

import argparse
import re
import sys
from collections import Counter

REGISTERS = set()

REGISTERS.update(f"R{i}" for i in range(16))

REGISTERS.update(
    {
        "PC",
        "SR",
        "GBR",
        "VBR",
        "SSR",
        "SPC",
        "SGR",
        "DBR",
        "MACH",
        "MACL",
        "PR",
    }
)

REGISTERS.update(f"FR{i}" for i in range(16))
REGISTERS.update(f"XF{i}" for i in range(16))
REGISTERS.update(f"DR{i}" for i in range(0, 16, 2))
REGISTERS.update(f"XD{i}" for i in range(0, 16, 2))
REGISTERS.update(f"FV{i}" for i in (0, 4, 8, 12))
REGISTERS.update({"FPSCR", "FPUL"})

# Default register mappings
REGISTER_MAP = {name: name.lower() for name in REGISTERS}

# Explicit aliases: source -> Ghidra target
EXPLICIT_MAP = {
    "SP": "r15",
    "CURFLAGS": "sr",
}

REGISTER_MAP.update(EXPLICIT_MAP)

FIELD_RE = re.compile(r"([A-Za-z][A-Za-z0-9_]*)=([^,\s]*)")


def convert_line(line, stats, removed):
    fields = FIELD_RE.findall(line.strip())

    # Identify explicit source aliases present in this record.
    present = {name.upper() for name, _value in fields}

    alias_targets = {target for source, target in EXPLICIT_MAP.items() if source in present}

    output = []

    for name, value in fields:
        upper_name = name.upper()

        # Remove original target if its explicit source exists.
        if upper_name in alias_targets:
            removed[name] += 1
            continue

        if upper_name in REGISTER_MAP:
            target = REGISTER_MAP[upper_name]
            output.append(f"{target}={value}")
            stats[name] += 1
        elif name.isupper():
            # Remove unrecognized uppercase fields.
            removed[name] += 1
        else:
            # Preserve other metadata.
            output.append(f"{name}={value}")

    return ",".join(output) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Convert MAME SH-4 Tenet traces for Ghidra")

    parser.add_argument("input", help="Input MAME trace")
    parser.add_argument("output", help="Output Ghidra trace")
    parser.add_argument("--report", action="store_true")

    args = parser.parse_args()

    stats = Counter()
    removed = Counter()
    lines = 0

    with open(args.input, "r", encoding="utf-8", errors="replace", newline="") as src:
        with open(args.output, "w", encoding="utf-8", newline="") as dst:
            for line in src:
                dst.write(convert_line(line, stats, removed))
                lines += 1

    print(f"Processed {lines} lines")
    print(f"Output: {args.output}")

    if args.report:
        print("\nConverted fields:")
        for name, count in sorted(stats.items()):
            print(f"  {name:12s} -> {REGISTER_MAP[name.upper()]:8s} {count}")

        print("\nRemoved fields:")
        for name, count in sorted(removed.items()):
            print(f"  {name:12s} {count}")
