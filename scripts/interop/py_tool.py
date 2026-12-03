#!/usr/bin/env python3
"""Interop helper: the pqbox Python bindings behind a small CLI that reads and writes raw
(serialized) files. Used by scripts/interop.sh. PQBOX_ALLOW_SUITES (comma-separated) lists the
suites accepted besides pqbox-max."""

import argparse
import os
import sys
from pathlib import Path

import pqbox


def main() -> int:
    parser = argparse.ArgumentParser(prog="py_tool")
    sub = parser.add_subparsers(dest="cmd", required=True)

    keygen = sub.add_parser("keygen")
    keygen.add_argument("kind", choices=["kem", "sign"])
    keygen.add_argument("suite")
    keygen.add_argument("prefix")

    for name, args in (
        ("seal", ("pub", "input", "output")),
        ("open", ("sec", "input", "output")),
        ("sign", ("sec", "input", "output")),
        ("verify", ("pub", "input", "sig")),
    ):
        p = sub.add_parser(name)
        for a in args:
            p.add_argument(a)

    derive = sub.add_parser("derive-key")
    derive.add_argument("password")
    derive.add_argument("salt_hex")
    for cost in ("m_cost", "t_cost", "p_cost", "length"):
        derive.add_argument(cost, type=int)

    a = parser.parse_args()
    read = lambda p: Path(p).read_bytes()  # noqa: E731
    allow = [s for s in os.environ.get("PQBOX_ALLOW_SUITES", "").split(",") if s]

    if a.cmd == "keygen":
        gen = pqbox.kem_keygen if a.kind == "kem" else pqbox.sign_keygen
        pk, sk = gen(a.suite)
        Path(a.prefix + ".pub").write_bytes(pk)
        Path(a.prefix + ".sec").write_bytes(sk)
    elif a.cmd == "seal":
        Path(a.output).write_bytes(pqbox.seal(read(a.pub), read(a.input), allow_suites=allow))
    elif a.cmd == "open":
        Path(a.output).write_bytes(pqbox.open(read(a.sec), read(a.input), allow_suites=allow))
    elif a.cmd == "sign":
        Path(a.output).write_bytes(pqbox.sign(read(a.sec), read(a.input), allow_suites=allow))
    elif a.cmd == "derive-key":
        key = pqbox.password_derive_key(
            a.password, bytes.fromhex(a.salt_hex), length=a.length, m_cost=a.m_cost, t_cost=a.t_cost, p_cost=a.p_cost
        )
        print(key.hex())
    elif a.cmd == "verify":
        try:
            ok = pqbox.verify(read(a.pub), read(a.input), read(a.sig), allow_suites=allow)
        except pqbox.PqboxError as e:
            print(e, file=sys.stderr)
            return 1
        if not ok:
            print("signature verification failed", file=sys.stderr)
        return 0 if ok else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
