import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run(*requests):
    stdin = "".join(json.dumps(r) + "\n" for r in requests)
    proc = subprocess.run(
        [sys.executable, "-B", "-m", "blacktoad_analysis"],
        input=stdin.encode("utf-8"), capture_output=True, cwd=ROOT, timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    return [json.loads(line) for line in proc.stdout.decode("ascii").splitlines()]


def test_hello_reports_protocol_and_python_version():
    [r] = run({"v": 1, "cmd": "hello"})
    assert r["ok"] and r["hello"] == "blacktoad_analysis" and r["protocol"] == 1


def test_analyze_returns_sites_and_echoes_id():
    [r] = run({"v": 1, "cmd": "analyze", "id": 7, "path": "a.py",
               "source": "def f(c, n):\n    c.execute(f\"SELECT * FROM t WHERE a = '{n}'\")\n"})
    assert r["ok"] and r["id"] == 7 and len(r["sites"]) == 1


def test_syntax_error_is_a_structured_response_and_server_keeps_going():
    bad, good = run(
        {"v": 1, "cmd": "analyze", "id": 1, "path": "a.py", "source": "def f(:\n"},
        {"v": 1, "cmd": "analyze", "id": 2, "path": "b.py", "source": "x = 1\n"},
    )
    assert not bad["ok"] and bad["error"]["kind"] == "syntax_error" and bad["error"]["line"] == 1
    assert good["ok"] and good["sites"] == []


def test_malformed_and_unknown_requests_do_not_kill_the_server():
    proc = subprocess.run(
        [sys.executable, "-B", "-m", "blacktoad_analysis"],
        input=b'not json\n{"cmd":"nope"}\n{"cmd":"hello"}\n', capture_output=True, cwd=ROOT, timeout=60,
    )
    out = [json.loads(l) for l in proc.stdout.decode().splitlines()]
    assert [o["ok"] for o in out] == [False, False, True]


def test_non_ascii_source_round_trips():
    [r] = run({"v": 1, "cmd": "analyze", "id": 1, "path": "a.py",
               "source": "def f(c, n):\n    c.execute(f\"SELECT '\u00e9\u4e2d' || {n}\")\n"})
    assert r["ok"]


def test_shutdown_stops_cleanly():
    out = run({"v": 1, "cmd": "hello"}, {"v": 1, "cmd": "shutdown"}, {"v": 1, "cmd": "hello"})
    assert len(out) == 1
