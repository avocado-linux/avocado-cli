#!/usr/bin/env bash
# Production line coverage for avocado-cli, gated against a committed floor.
#
#   scripts/coverage-production.sh [MODE] [OPTIONS]
#
# Coverage comes from a cargo llvm-cov lcov export. For every file under src/
# the lines inside test-only regions are dropped from both the covered count
# and the total, so inline test code cannot inflate the figure. A region is a
# `#[cfg(test)]`-style attribute (any cfg that needs `test`; `cfg(not(test))`
# stays production), its stacked attributes, and the item it gates: through
# the matching closing brace, or through the `;` of a braceless item (use,
# const, static, type, declaration). Brace counting skips comments, strings,
# raw strings and char literals; macro-generated braces are not modelled.
# The lcov carries no source text, so the split reads the file named by each
# SF: record.
#
# Exclusions: coverage-exclusions.txt holds `<path-glob> | <reason>` entries.
# A source file is excluded when it carries a `// coverage-excluded: <reason>`
# marker line in its production part and a glob of an entry matches its path.
# The check fails on a marker with no entry, on an entry with no marker, and
# when excluded lines exceed 3% of production lines.
#
# Output: "production coverage: X%" (gated) and "blended coverage: Y%" (the
# tool's headline over every line, test modules included; never gated).
#
# Modes (default: run cargo llvm-cov through scripts/test-sandbox.sh, then
# check the exclusions and compare with coverage-floor.txt):
#   --lcov FILE         use an existing lcov export instead of running cargo
#   --files GLOB[,GLOB] check only the matching files, each at --min PCT
#   --min PCT           per-file minimum for --files (default 85)
#   --check-exclusions  check the exclusions and cap, skip the floor
#   --write-floor       write coverage-floor.txt: production coverage less 0.1
#                       (margin for one-line run-to-run variation), rounded
#                       down to 0.1, never lower than the current floor
#   --self-test         run the built-in checks against tests/fixtures/coverage
# Test hooks: --root DIR (repository root), --exclusions FILE, --floor FILE.
#
# Exit status: 0 pass, 1 check failed, 2 could not run.
set -euo pipefail

SELF=$(readlink -f "${BASH_SOURCE[0]}")
ROOT=$(dirname "$(dirname "$SELF")")
LCOV=""
FILES=""
MIN=85
MODE=gate
EXCL=""
FLOOR=""

die() {
  echo "coverage: could not run ($1)" >&2
  exit 2
}

PY=$(
  cat <<'PYEOF'
import bisect
import fnmatch
import os
import re
import sys
from decimal import Decimal, ROUND_HALF_EVEN

mode, root, lcov, excl_path, floor_path, files_arg, min_arg = sys.argv[1:8]
MARKER = re.compile(r"^\s*//\s*coverage-excluded:(.*)$")
RAW_OPEN = re.compile(r'b?r(#*)"')
ATTR_OPEN = re.compile(r"#(!?)\[")
CFG_BODY = re.compile(r"\s*cfg\s*\((.*)\)\s*$", re.S)
ITEM_SEMI = re.compile(r"(pub(\([^)]*\))?\s+)?(use|const|static|type)\b")
ITEM_CONST_FN = re.compile(
    r"(pub(\([^)]*\))?\s+)?const\s+((unsafe|async|extern(\s*\"[^\"]*\")?)\s+)*fn\b")
# What starts an item that ends at its closing brace or its `;`. Anything else
# that carries a cfg attribute (a field, a variant, a match arm, a statement)
# ends at a `,` or `;` too.
ITEM_KW = re.compile(
    r"(pub(\([^)]*\))?\s+)?((unsafe|async|default|extern(\s*\"[^\"]*\")?)\s+)*"
    r"(fn|mod|impl|struct|enum|trait|union|use|const|static|type|macro_rules!|extern\s+crate)\b")
CAP = Decimal(3)


def fatal(msg):
    print("coverage: could not run (%s)" % msg, file=sys.stderr)
    sys.exit(2)


def rel_path(sf):
    prefix = root.rstrip("/") + "/"
    if sf.startswith(prefix):
        return sf[len(prefix):]
    if os.path.isabs(sf):
        i = sf.find("/src/")
        if i >= 0:
            return sf[i + 1:]
    return sf


def read_lines(rel):
    try:
        with open(os.path.join(root, rel), encoding="utf-8") as fh:
            return fh.read().splitlines()
    except OSError as exc:
        fatal("cannot read source %s: %s" % (rel, exc))


def sanitize(src):
    """Blank comments, string, raw string and char literals, keeping every
    newline and offset, so brace and attribute scans see code only. Limits:
    macro-generated braces and unusual lifetime/char lookalikes are not
    modelled; a `'` is a char literal when it closes within one char or
    after a backslash escape, otherwise a lifetime."""
    out = list(src)
    n = len(src)

    def blank(a, b):
        for k in range(a, min(b, n)):
            if out[k] != "\n":
                out[k] = " "

    i = 0
    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
        elif src.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if src.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif src.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            blank(i, j)
            i = j
        elif c in "br" and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")) \
                and RAW_OPEN.match(src, i):
            m = RAW_OPEN.match(src, i)
            close = '"' + m.group(1)
            j = src.find(close, m.end())
            j = n if j < 0 else j + len(close)
            blank(i, j)
            i = j
        elif c == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            blank(i, j + 1)
            i = j + 1
        elif c == "'":
            if i + 1 < n and src[i + 1] == "\\":
                j = src.find("'", i + 3)
                j = n - 1 if j < 0 else j
                blank(i, j + 1)
                i = j + 1
            elif i + 2 < n and src[i + 2] == "'" and src[i + 1] != "\n":
                blank(i, i + 3)
                i += 3
            else:
                i += 1
        else:
            i += 1
    return "".join(out)


def requires_test(expr):
    """True when a cfg expression holds only if `test` is set."""
    toks = re.findall(r"[A-Za-z_][A-Za-z0-9_]*|[(),=]", expr)
    pos = 0

    def parse():
        nonlocal pos
        if pos >= len(toks) or not re.match(r"[A-Za-z_]", toks[pos]):
            return False
        name = toks[pos]
        pos += 1
        if pos < len(toks) and toks[pos] == "=":
            pos += 1  # key = "value": the value was blanked
            return False
        if pos < len(toks) and toks[pos] == "(":
            pos += 1
            args = []
            while pos < len(toks) and toks[pos] != ")":
                if toks[pos] == ",":
                    pos += 1
                    continue
                args.append(parse())
            pos += 1
            if name == "all":
                return any(args)
            if name == "any":
                return bool(args) and all(args)
            return False  # not(...) and unknown predicates
        return name == "test"

    return parse()


def match_close(text, start, open_ch, close_ch):
    """Offset of the bracket closing the one at `start`, or len(text)-1."""
    depth = 0
    for k in range(start, len(text)):
        if text[k] == open_ch:
            depth += 1
        elif text[k] == close_ch:
            depth -= 1
            if depth == 0:
                return k
    return len(text) - 1


def item_end(text, pos):
    """Offset of the last character of the item starting at `pos`: the
    closing brace of a braced item, or the `;` of a braceless one. A gated
    struct field, enum variant or match arm is not an item: it ends at its
    `,` or `;`, or just before the bracket that closes its enclosing scope,
    so it never swallows the code that follows it."""
    head = text[pos:pos + 200]
    semi_only = ITEM_SEMI.match(head) and not ITEM_CONST_FN.match(head)
    is_item = bool(ITEM_KW.match(head))
    depth = 0
    for k in range(pos, len(text)):
        ch = text[k]
        if ch in "([":
            depth += 1
        elif ch in ")]":
            if depth == 0 and not is_item:
                return k - 1
            depth -= 1
        elif ch == "{":
            if semi_only:
                depth += 1
            elif depth == 0:
                return match_close(text, k, "{", "}")
        elif ch == "}":
            if semi_only:
                depth -= 1
            elif depth == 0 and not is_item:
                return k - 1
        elif ch == "," and depth == 0 and not is_item:
            return k
        elif ch == ";" and depth == 0:
            return k
    return len(text) - 1


def test_lines(src):
    """Set of 1-based line numbers inside test-only regions: each attribute
    whose cfg requires `test` (`cfg(test)`, `cfg(all(test, ..))`,
    `cfg(any(test, ..))` with every arm needing it; never `cfg(not(test))`),
    any attributes stacked after it, and the item they gate through its
    closing brace or its `;`. An inner `#![cfg(test)]` takes the whole file."""
    text = sanitize(src)
    starts = [0]
    for m in re.finditer("\n", text):
        starts.append(m.end())

    def line_of(off):
        return bisect.bisect_right(starts, off)

    region = set()
    cursor = 0
    for m in ATTR_OPEN.finditer(text):
        if m.start() < cursor:
            continue
        close = match_close(text, m.end() - 1, "[", "]")
        cfg = CFG_BODY.match(text[m.end():close])
        if not cfg or not requires_test(cfg.group(1)):
            continue
        if m.group(1):
            return set(range(1, len(starts) + 1))
        pos = close + 1
        while True:
            while pos < len(text) and text[pos].isspace():
                pos += 1
            nxt = ATTR_OPEN.match(text, pos)
            if not nxt or nxt.group(1):
                break
            pos = match_close(text, nxt.end() - 1, "[", "]") + 1
        end = item_end(text, pos) if pos < len(text) else len(text) - 1
        region.update(range(line_of(m.start()), line_of(end) + 1))
        cursor = end + 1
    return region


def parse_lcov(path):
    """rel path -> {line: executed}, merging repeated records."""
    data = {}
    cur = None
    try:
        fh = open(path, encoding="utf-8")
    except OSError as exc:
        fatal("cannot read lcov %s: %s" % (path, exc))
    with fh:
        for raw in fh:
            raw = raw.strip()
            if raw.startswith("SF:"):
                cur = data.setdefault(rel_path(raw[3:]), {})
            elif raw.startswith("DA:") and cur is not None:
                parts = raw[3:].split(",")
                n, hits = int(parts[0]), int(parts[1])
                cur[n] = cur.get(n, False) or hits > 0
    if not data:
        fatal("lcov %s holds no files" % path)
    return data


def pct(cov, tot):
    return (Decimal(cov) * 100 / Decimal(tot)).quantize(
        Decimal("0.01"), rounding=ROUND_HALF_EVEN)


def read_entries():
    entries = []
    if not os.path.exists(excl_path):
        return entries
    with open(excl_path, encoding="utf-8") as fh:
        for n, raw in enumerate(fh, 1):
            text = raw.strip()
            if not text or text.startswith("#"):
                continue
            glob, sep, reason = text.partition("|")
            if not sep or not glob.strip() or not reason.strip():
                fatal("%s:%d: entry must be `<path-glob> | <reason>`" % (excl_path, n))
            entries.append((glob.strip(), reason.strip(), n))
    return entries


def source_files():
    out = []
    base = os.path.join(root, "src")
    for dirpath, _dirs, names in os.walk(base):
        for name in names:
            if name.endswith(".rs"):
                out.append(os.path.relpath(os.path.join(dirpath, name), root))
    return sorted(out)


def find_markers():
    """rel path -> [(line, reason)] for markers in the production part."""
    found = {}
    for rel in source_files():
        lines = read_lines(rel)
        tests = test_lines("\n".join(lines))
        for n, text in enumerate(lines, 1):
            m = MARKER.match(text) if n not in tests else None
            if m:
                found.setdefault(rel, []).append((n, m.group(1).strip()))
    return found


data = parse_lcov(lcov)

# Production lines per file: src/ files only, test-only regions dropped.
prod = {}
for rel, lines in data.items():
    if not rel.startswith("src/"):
        continue
    tests = test_lines("\n".join(read_lines(rel)))
    prod[rel] = {n: c for n, c in lines.items() if n not in tests}

blended_tot = sum(len(v) for v in data.values())
blended_cov = sum(sum(1 for c in v.values() if c) for v in data.values())

if mode == "files":
    globs = [g for g in files_arg.split(",") if g]
    if not globs:
        fatal("--files needs at least one glob")
    minimum = Decimal(min_arg)
    markers = find_markers()
    entries = read_entries()
    failed = False
    for g in globs:
        hits = sorted(r for r in prod if fnmatch.fnmatchcase(r, g))
        if not hits:
            fatal("no covered file matches %s" % g)
        for rel in hits:
            excluded = rel in markers and any(
                fnmatch.fnmatchcase(rel, e[0]) for e in entries)
            lines = {} if excluded else prod[rel]
            if not lines:
                print("%s: no production lines to cover, ok" % rel)
                continue
            cov = sum(1 for c in lines.values() if c)
            value = pct(cov, len(lines))
            ok = Decimal(cov) * 100 >= minimum * len(lines)
            failed = failed or not ok
            print("%s: %s%% (%d/%d, min %s%%) %s" % (
                rel, value, cov, len(lines), minimum, "ok" if ok else "FAIL"))
    sys.exit(1 if failed else 0)

markers = find_markers()
entries = read_entries()
problems = []

for rel, found in sorted(markers.items()):
    for n, reason in found:
        if not reason:
            problems.append("%s:%d: coverage-excluded marker has no reason" % (rel, n))
    if not any(fnmatch.fnmatchcase(rel, e[0]) for e in entries):
        problems.append(
            "%s:%d: coverage-excluded marker has no entry in %s"
            % (rel, found[0][0], os.path.basename(excl_path)))

excluded_files = {}
for glob, reason, n in entries:
    matched = [r for r in source_files() if fnmatch.fnmatchcase(r, glob)]
    with_marker = [r for r in matched if r in markers]
    if not with_marker:
        problems.append(
            "%s:%d: entry `%s` has no coverage-excluded marker%s" % (
                os.path.basename(excl_path), n, glob,
                "" if matched else " (matches no source file)"))
    for r in with_marker:
        excluded_files.setdefault(r, glob)

total = sum(len(v) for v in prod.values())
if total == 0:
    fatal("no production lines found in %s" % lcov)
excl_lines = {r: len(prod.get(r, {})) for r in excluded_files}
excl_total = sum(excl_lines.values())
cov = sum(sum(1 for c in v.values() if c)
          for r, v in prod.items() if r not in excluded_files)
counted = total - excl_total
if Decimal(excl_total) * 100 > CAP * total:
    top = sorted(excl_lines.items(), key=lambda kv: -kv[1])[:5]
    problems.append(
        "excluded %d of %d production lines (%s%%), cap is %s%% = %d lines; largest: %s"
        % (excl_total, total, pct(excl_total, total), CAP,
           int(total * CAP / 100),
           ", ".join("%s (%d)" % kv for kv in top)))
if counted == 0:
    for p in problems:
        print("FAIL: " + p)
    if not problems:
        fatal("every production line is excluded")
    sys.exit(1)

value = pct(cov, counted)
print("production coverage: %s%%" % value)
print("blended coverage: %s%%" % pct(blended_cov, blended_tot))
print("production lines: %d, covered: %d, excluded: %d" % (counted, cov, excl_total))

for p in problems:
    print("FAIL: " + p)

status = 1 if problems else 0

if mode == "write-floor":
    # One tenth below the measurement: a rerun can differ by a line.
    new_tenths = max(0, (cov * 1000 - counted) // counted)
    old = None
    if os.path.exists(floor_path):
        for raw in open(floor_path, encoding="utf-8"):
            raw = raw.strip()
            if raw and not raw.startswith("#"):
                old = Decimal(raw)
                break
    if problems:
        print("floor not written: the exclusion checks failed")
    elif old is not None and Decimal(new_tenths) / 10 <= old:
        print("floor stays %s%%: measured %s%% less the 0.1 margin is not higher" % (
            old, value))
    else:
        with open(floor_path, "w", encoding="utf-8") as fh:
            fh.write("%d.%d\n" % (new_tenths // 10, new_tenths % 10))
        print("floor written: %d.%d%%" % (new_tenths // 10, new_tenths % 10))
elif mode == "gate":
    if not os.path.exists(floor_path):
        fatal("no floor file %s; run --write-floor" % floor_path)
    floor = None
    for raw in open(floor_path, encoding="utf-8"):
        raw = raw.strip()
        if raw and not raw.startswith("#"):
            floor = Decimal(raw)
            break
    if floor is None:
        fatal("floor file %s holds no number" % floor_path)
    if Decimal(cov) * 100 < floor * counted:
        exact = (Decimal(cov) * 100 / Decimal(counted)).quantize(
            Decimal("0.0001"), rounding=ROUND_HALF_EVEN)
        print("FAIL: production coverage %s%% is below the floor %s%%" % (exact, floor))
        status = 1
    else:
        print("floor: %s%%, ok" % floor)

sys.exit(status)
PYEOF
)

analyze() { # analyze MODE ROOT LCOV EXCL FLOOR
  python3 -I -c "$PY" "$1" "$2" "$3" "$4" "$5" "$FILES" "$MIN"
}

self_test() {
  local fx="$ROOT/tests/fixtures/coverage" rc out
  [[ -f $fx/sample.lcov && -f $fx/sample.rs ]] || die "fixtures missing in $fx"
  # Globals on purpose: the EXIT trap runs after this function returns.
  T=$(mktemp -d "${TMPDIR:-/tmp}/coverage-selftest.XXXXXX")
  t=$T
  RAN_TESTS=0
  trap 'rm -rf "$T"; echo "self-test: $RAN_TESTS/14 run"' EXIT
  mkdir -p "$t/src"
  cp "$fx/sample.rs" "$t/src/sample.rs"
  : >"$t/excl.txt"
  printf '60.0\n' >"$t/floor.txt"

  # expect NAME WANT_RC GREP_PATTERN -- args...
  expect() {
    local name=$1 want=$2 pat=$3
    shift 4
    rc=0
    out=$("$SELF" --root "$t" --exclusions "$t/excl.txt" --floor "$t/floor.txt" "$@" 2>&1) || rc=$?
    RAN_TESTS=$((RAN_TESTS + 1))
    if [[ $rc != "$want" ]]; then
      echo "FAIL $name: exit $rc, want $want" >&2
      echo "$out" >&2
      exit 1
    fi
    if ! grep -qF -- "$pat" <<<"$out"; then
      echo "FAIL $name: output lacks '$pat'" >&2
      echo "$out" >&2
      exit 1
    fi
    echo "ok $name"
  }

  # 3 of 7 production lines run; the test module (4 lines, all run) is dropped.
  expect production-excludes-test-module 1 "production coverage: 42.86%" -- --lcov "$fx/sample.lcov"
  expect blended-reported-not-gated 1 "blended coverage: 63.64%" -- --lcov "$fx/sample.lcov"
  expect below-floor-fails 1 "production coverage 42.8571% is below the floor 60.0%" -- --lcov "$fx/sample.lcov"
  printf '42.8\n' >"$t/floor.txt"
  expect at-floor-passes 0 "floor: 42.8%, ok" -- --lcov "$fx/sample.lcov"
  printf '10.0\n' >"$t/floor.txt"
  expect write-floor-leaves-margin 0 "floor written: 42.7%" -- --lcov "$fx/sample.lcov" --write-floor
  printf '70.0\n' >"$t/floor.txt"
  expect write-floor-never-lowers 0 "floor stays 70.0%" -- --lcov "$fx/sample.lcov" --write-floor
  if [[ $(cat "$t/floor.txt") != 70.0 ]]; then
    echo "FAIL write-floor lowered the floor" >&2
    exit 1
  fi
  expect files-min-fails 1 "FAIL" -- --lcov "$fx/sample.lcov" --files 'src/sample.rs' --min 50
  expect files-min-passes 0 "src/sample.rs: 42.86%" -- --lcov "$fx/sample.lcov" --files 'src/sample.rs' --min 40

  # Marker without an entry, then an entry without a marker.
  cp "$fx/sample.rs" "$t/src/sample.rs"
  sed -i '1i // coverage-excluded: needs a real daemon' "$t/src/sample.rs"
  expect marker-without-entry 1 "src/sample.rs:1: coverage-excluded marker has no entry" -- --lcov "$fx/sample.lcov" --check-exclusions
  cp "$fx/sample.rs" "$t/src/sample.rs"
  printf 'src/sample.rs | needs a real daemon\n' >"$t/excl.txt"
  expect entry-without-marker 1 "entry \`src/sample.rs\` has no coverage-excluded marker" -- --lcov "$fx/sample.lcov" --check-exclusions

  # Excluding the whole sample file is far over the 3% cap.
  {
    echo '// coverage-excluded: needs a real daemon'
    cat "$fx/sample.rs"
  } >"$t/src/sample.rs"
  expect cap-exceeded 1 "cap is 3%" -- --lcov "$fx/sample.lcov" --check-exclusions

  # 3 excluded lines next to 300 covered ones stay under the cap and leave the figure.
  {
    echo '// coverage-excluded: needs a real daemon'
    echo 'fn x() {}'
    echo 'fn y() {}'
  } >"$t/src/small.rs"
  rm -f "$t/src/sample.rs"
  seq 1 300 | sed 's/.*/\/\/ filler/' >"$t/src/big.rs"
  printf 'src/small.rs | needs a real daemon\n' >"$t/excl.txt"
  {
    echo SF:src/big.rs
    seq 1 300 | sed 's/.*/DA:&,1/'
    echo end_of_record
    echo SF:src/small.rs
    printf 'DA:1,0\nDA:2,0\nDA:3,0\n'
    echo end_of_record
  } >"$t/cov2.lcov"
  expect exclusion-leaves-figure 0 "production coverage: 100.00%" -- --lcov "$t/cov2.lcov" --check-exclusions

  # Test-only regions: an early cfg(test) use and fn, a cfg(test) fn inside an
  # impl, braceless items, and cfg(not(test)) stay exact. The first marker is
  # on line 2, so the old first-marker rule saw no production lines at all.
  t=$T/regions
  mkdir -p "$t/src"
  cp "$fx/regions.rs" "$t/src/regions.rs"
  : >"$t/excl.txt"
  printf '10.0\n' >"$t/floor.txt"
  expect test-regions-exact 0 "production lines: 26, covered: 0, excluded: 0" -- --lcov "$fx/regions.lcov" --check-exclusions
  expect test-regions-files 1 "src/regions.rs: 0.00% (0/26, min 85%) FAIL" -- --lcov "$fx/regions.lcov" --files 'src/regions.rs'
}

while [[ $# -gt 0 ]]; do
  case $1 in
    --lcov)
      LCOV=${2:?--lcov needs a file}
      shift 2
      ;;
    --files)
      FILES=${2:?--files needs a glob}
      MODE=files
      shift 2
      ;;
    --min)
      MIN=${2:?--min needs a number}
      shift 2
      ;;
    --check-exclusions)
      MODE=check
      shift
      ;;
    --write-floor)
      MODE=write-floor
      shift
      ;;
    --self-test)
      MODE=self-test
      shift
      ;;
    --root)
      ROOT=${2:?--root needs a directory}
      shift 2
      ;;
    --exclusions)
      EXCL=${2:?--exclusions needs a file}
      shift 2
      ;;
    --floor)
      FLOOR=${2:?--floor needs a file}
      shift 2
      ;;
    -h | --help)
      sed -n '2,36p' "$SELF" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *) die "unknown argument $1" ;;
  esac
done

[[ $MIN =~ ^[0-9]+(\.[0-9]+)?$ ]] || die "--min must be a number"
command -v python3 >/dev/null 2>&1 || die "python3 is needed"
EXCL=${EXCL:-$ROOT/coverage-exclusions.txt}
FLOOR=${FLOOR:-$ROOT/coverage-floor.txt}

if [[ $MODE == self-test ]]; then
  self_test
  exit 0
fi

if [[ -z $LCOV ]]; then
  TMP=$(mktemp -d "${TMPDIR:-/tmp}/coverage-production.XXXXXX")
  trap 'rm -rf "$TMP"' EXIT
  LCOV=$TMP/cov.lcov
  [[ -z ${LLVM_COV:-} && -x /usr/bin/llvm-cov ]] && export LLVM_COV=/usr/bin/llvm-cov
  [[ -z ${LLVM_PROFDATA:-} && -x /usr/bin/llvm-profdata ]] && export LLVM_PROFDATA=/usr/bin/llvm-profdata
  rc=0
  (cd "$ROOT" && scripts/test-sandbox.sh cargo llvm-cov --locked --no-fail-fast \
    --lcov --output-path "$LCOV") >&2 || rc=$?
  [[ $rc == 0 ]] || die "cargo llvm-cov through the sandbox exited $rc"
fi
[[ -f $LCOV ]] || die "no lcov file at $LCOV"

rc=0
analyze "$MODE" "$ROOT" "$LCOV" "$EXCL" "$FLOOR" || rc=$?
exit "$rc"
