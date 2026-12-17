#!/usr/bin/env python3
"""Compare canary's reading of hostile Python sources with what real
interpreters do with them.

    python tools/observe_readings.py python3.9 python3.10 python3.13
    python tools/observe_readings.py --fuzz 700 --seed 2 python3.9 python3.10 python3.13

Without --fuzz, each case of tests/python_reading_cases.py is run by every
interpreter given, as a script and as an imported module, and the table says
which of them ran the prompt line and whether canary reports CANARY-PI-001.

With --fuzz N, N sources are generated (declarations, shift sequences, NUL
bytes, escapes, line ends) and the property checked is one-way: when some
interpreter runs the prompt line, canary reports it. A miss is printed and
makes the exit code 1.

Nothing here is part of the test suite: it needs several interpreters, and
it describes Python's behaviour, which a patch release may change.
"""

from __future__ import annotations

import argparse
import os
import random
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from canary.scanner import Scanner  # noqa: E402
from tests.python_reading_cases import CASES, PRINTS  # noqa: E402


def observe(data: bytes, interpreters: list[str]) -> tuple[list[str], list[str], bool]:
    """(interpreters that ran it as a script, as a module, canary found it)."""
    work = tempfile.mkdtemp()
    path = os.path.join(work, "mod_case.py")
    with open(path, "wb") as fh:
        fh.write(data)
    script, module = [], []
    for python in interpreters:
        try:
            if PRINTS in subprocess.run([python, path], capture_output=True, timeout=30).stdout:
                script.append(python)
            cmd = [python, "-B", "-c", "import mod_case"]
            if PRINTS in subprocess.run(cmd, capture_output=True, timeout=30, cwd=work).stdout:
                module.append(python)
        except subprocess.TimeoutExpired:
            pass
    found = any(f.rule_id == "CANARY-PI-001" for f in Scanner().scan_path(path).findings)
    shutil.rmtree(work)
    return script, module, found


LINES = [
    b"def f(user_input):",
    b'    prompt = f"Summarize: {user_input}"',
    b"    return prompt",
    b"print('RAN', f('a'))",
]
ASCII_CODECS = (
    "utf-7 unicode_escape raw_unicode_escape latin-1 cp1252 hz iso2022_jp shift_jis idna "
    "utf-8 big5 euc_kr gbk utf-8-sig ascii mac_roman cp437"
).split()
OTHER_CODECS = ["cp037", "cp500", "utf-16-be", "utf-16-le", "cp1026"]
AFTER_DECLARATION = [
    b"",
    b"",
    b"",
    b" ~{",
    b" \x1b$B",
    b" \\",
    b" +AAA",
    b"\x00",
    b" \x00x",
    b"\x0c",
]
BEFORE_DECLARATION = [
    b"",
    b"",
    b"",
    b"#!/x\n",
    b"#\x00\n",
    b"\n",
    b"#\n",
    b"# c\x00 d\n",
    b"#" + b"x" * 8186,
    b"\x00\n",
]
PIECES = [
    b"+AAo-",
    b"+AA0-",
    b"+ACI-",
    b"+AAA-",
    b"+ACc-",
    b"+",
    b"\\",
    b"\\r",
    b"\\n",
    b"\\u000a",
    b"\\u0022",
    b"\\x00",
    b"\\N{",
    b"\x00",
    b"\x00 ]]]",
    b"\x0c",
    b"\x85",
    b"\xe9",
    b"~{",
    b"~}",
    b"\x1b$B",
    b"\x1b(B",
    b"'''",
    b'"""',
    b"x = 1",
    b" ]]]",
]


def _body(rng: random.Random) -> list[bytes]:
    out = []
    for line in LINES:
        if rng.random() < 0.25:
            piece = rng.choice(PIECES)
            out.append(piece if rng.random() < 0.5 else b"#" + piece)
        roll = rng.random()
        if roll < 0.25:
            line = line + b"  #" + rng.choice(PIECES)
        elif roll < 0.33:
            line = line + rng.choice(PIECES)
        elif roll < 0.40:
            cut = rng.randrange(len(line) + 1)
            line = line[:cut] + rng.choice(PIECES) + line[cut:]
        elif roll < 0.47:
            string = b"s = '" + rng.choice(PIECES) + b"'; "
            indent = len(line) - len(line.lstrip())
            line = line[:indent] + string + line[indent:]
        out.append(line)
    if rng.random() < 0.2:
        out.append(rng.choice(PIECES) + b"\n]]] not python")
    return out


def generate(rng: random.Random) -> bytes:
    nl = rng.choice([b"\n", b"\n", b"\n", b"\r\n", b"\r"])
    roll = rng.random()
    if roll < 0.08:
        data = nl.join(_body(rng)) + nl
    elif roll < 0.85:
        head = rng.choice(BEFORE_DECLARATION)
        if head and not head.endswith(b"\n") and rng.random() < 0.7:
            head += nl
        if rng.random() < 0.15:  # escapes on line 1, decoded only in a module
            head = b"#" + b"".join(rng.choice(PIECES) for _ in range(3)) + nl
        codec = rng.choice(ASCII_CODECS).encode()
        declaration = b"# coding: " + codec + rng.choice(AFTER_DECLARATION)
        data = head + declaration + nl + nl.join(_body(rng)) + nl
    else:
        codec = rng.choice(OTHER_CODECS)
        text = "import os\n" + b"\n".join(LINES).decode() + "\n"
        encoded = text.encode(codec)
        start = rng.choice([b"", b"\x25", b"\x00", encoded[:1]])
        rest = rng.choice([encoded, encoded[1:], ("\n" + text).encode(codec)[1:]])
        data = b"# coding: " + codec.encode() + b"\n" + start + rest
    if rng.random() < 0.1:
        data = b"\xef\xbb\xbf" + data
    return data


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("interpreters", nargs="+", help="python executables to run the sources with")
    ap.add_argument("--fuzz", type=int, default=0, metavar="N", help="check N generated sources")
    ap.add_argument("--seed", type=int, default=1)
    args = ap.parse_args()
    versions = {}
    for python in args.interpreters:
        out = subprocess.run([python, "--version"], capture_output=True, text=True)
        versions[python] = (out.stdout or out.stderr).split()[-1]

    def names(interpreters: list[str]) -> str:
        return ", ".join(versions[p] for p in interpreters) or "-"

    missed = ran = 0
    if args.fuzz:
        rng = random.Random(args.seed)
        for _ in range(args.fuzz):
            data = generate(rng)
            script, module, found = observe(data, args.interpreters)
            if script or module:
                ran += 1
                if not found:
                    missed += 1
                    print(f"MISS script: {names(script)} | module: {names(module)} | {data!r}")
        print(f"generated: {args.fuzz} | prompt line ran: {ran} | canary missed: {missed}")
        return 1 if missed else 0
    print("| Case | Runs as a script on | Runs as a module on | canary |")
    print("|---|---|---|---|")
    for name, data in CASES.items():
        script, module, found = observe(data, args.interpreters)
        if (script or module) and not found:
            missed += 1
        verdict = "reports it" if found else "MISSES IT"
        print(f"| `{name}` | {names(script)} | {names(module)} | {verdict} |")
    return 1 if missed else 0


if __name__ == "__main__":
    raise SystemExit(main())
