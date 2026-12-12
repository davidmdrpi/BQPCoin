#!/usr/bin/env python3
"""Check that the installed rustc is the release series Cargo.toml declares.

Reads package.rust-version with tomllib (so comments and other tables can't
confuse it) and compares its major.minor with `rustc --version`'s: 1.93.1
is in the declared 1.93 series, while 1.92 or 1.94 fail, so the msrv job
can't silently drift to another compiler in either direction.
"""
import pathlib
import re
import subprocess
import sys
import tomllib

root = pathlib.Path(__file__).resolve().parent.parent
declared = tomllib.loads((root / 'Cargo.toml').read_text())['package']['rust-version']
out = subprocess.run(['rustc', '--version'], capture_output=True, text=True, check=True).stdout
m = re.match(r'rustc (\d+)\.(\d+)\.\d+', out)
if not m:
    sys.exit(f'cannot read the compiler version from {out.strip()!r}')
installed = f'{m.group(1)}.{m.group(2)}'
want = '.'.join(declared.split('.')[:2])
if installed != want:
    sys.exit(f'rust-version is {declared} but the installed compiler is {out.strip()}')
print(f'rust-version {declared} matches {out.strip()}')
