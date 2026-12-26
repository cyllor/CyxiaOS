"""Read complete, named libtest and verbose unittest output. No shell is involved."""
from collections import Counter
import re

if __package__:
    from .r712_catalog import require
else:
    from r712_catalog import require


HEADER = re.compile(r"^\s*Running (unittests src/lib\.rs|tests/[\w-]+\.rs) "
                    r"\((?:.*/)?([\w-]+)-[a-f\d]{16}(?:\.exe)?\)$")
SUMMARY = re.compile(r"test result: ok\. (\d+) passed; 0 failed; (\d+) ignored; "
                     r"0 measured; \d+ filtered out; finished in [\d.]+s")


def check_cargo(text, expected):
    """Require complete suites. Unrelated ignored exporters cannot satisfy a test."""
    require(expected and len(re.findall(r"^\s*Finished `test` profile ", text, re.M)) == 1,
            "missing or repeated Cargo test build")
    targets = {target for target, _ in expected}
    passed = Counter()
    suite = count = None
    for line in text.splitlines():
        if not line.strip():
            continue
        require(not re.match(r"\s*(?:error(?:\[\w+\])?:|FAILED\b|failures:)", line),
                f"Cargo reported an error: {line[:150]}")
        if line.lstrip().startswith(("Running ", "Doc-tests ")):
            require(suite is None, f"unfinished Cargo suite: {suite}")
            if line.lstrip().startswith("Doc-tests "):
                suite = "doctest"
            else:
                header = HEADER.fullmatch(line)
                require(header, f"unrecognized test executable: {line}")
                source, suite = header.groups()
                require((source.startswith("unittests") and suite.startswith("cyxia_"))
                        or source == f"tests/{suite}.rs", f"wrong test executable: {line}")
            rows = {}
        elif line.startswith("running "):
            start = re.fullmatch(r"running (\d+) tests?", line)
            require(suite and start and count is None, f"unexpected test count: {line}")
            count = int(start[1])
        elif line.startswith("test result:"):
            end = SUMMARY.fullmatch(line)
            require(suite and end and count == len(rows) == int(end[1]) + int(end[2])
                    and sum(rows.values()) == int(end[1]), f"incomplete or failed suite {suite}: {line}")
            if suite in targets:
                passed.update((suite, name) for name, ok in rows.items() if ok)
            suite = count = None
        elif line.startswith("test "):
            row = re.fullmatch(r"test (.+) \.\.\. (ok|ignored(?:, .*)?)", line)
            require(count is not None and row and row[1] not in rows, f"invalid libtest row: {line[:150]}")
            rows[row[1]] = row[2] == "ok"
    require(suite is None, f"unfinished suite {suite}")
    unmatched = sorted(pair for pair in expected if passed[pair] != 1)
    require(not unmatched, f"missing, ignored or repeated Cargo tests: {unmatched}")


def check_python(text, expected):
    """Python 3.10 identifies the class. Later versions also include the method."""
    require(not re.search(r"^\s*(?:error(?:\[\w+\])?:|test result: FAILED|Traceback \()", text, re.M),
            "compilation or test failure in Python log")
    found = Counter()
    for name, identity, result in re.findall(r"^(test_\w+) \(([\w.]+)\) \.\.\. (.*)$", text, re.M):
        require(result == "ok", f"unavailable or failed Python test: {identity}")
        if not identity.endswith("." + name):
            identity += "." + name
        found[identity] += 1
    summaries = re.findall(r"^Ran (\d+) tests? in [\d.]+s$", text, re.M)
    require(expected and summaries == [str(sum(found.values()))]
            and re.findall(r"^(?:OK|FAILED).*?$", text, re.M) == ["OK"],
            "incomplete or failed verbose unittest run")
    unmatched = sorted(name for name in expected if found[name] != 1)
    require(not unmatched, f"missing or repeated Python tests: {unmatched}")
