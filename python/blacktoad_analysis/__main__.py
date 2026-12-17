"""JSON Lines server: one request per line on stdin, one response per line on stdout.

Requests:
  {"v":1,"cmd":"hello"}
  {"v":1,"cmd":"analyze","id":7,"path":"app.py","source":"..."}
  {"v":1,"cmd":"shutdown"}

Responses always carry ``"v":1`` and ``"ok"``. Output is pure ASCII JSON so
console encodings cannot corrupt it. The helper only parses source text.
"""

import json
import sys

from . import PROTOCOL_VERSION, __version__
from .analyzer import analyze_source


def _error(kind, message, **extra):
    err = {"kind": kind, "message": message}
    err.update(extra)
    return err


def handle(request):
    cmd = request.get("cmd")
    if cmd == "hello":
        return {
            "v": PROTOCOL_VERSION, "ok": True, "hello": "blacktoad_analysis",
            "protocol": PROTOCOL_VERSION, "version": __version__,
            "python": "%d.%d.%d" % sys.version_info[:3],
        }
    if cmd == "analyze":
        base = {"v": PROTOCOL_VERSION, "id": request.get("id")}
        path, source = request.get("path", "<unknown>"), request.get("source")
        if not isinstance(source, str):
            return dict(base, ok=False, error=_error("bad_request", "source must be a string"))
        safe = request.get("safe_functions") or []
        if not isinstance(safe, list) or not all(isinstance(x, str) for x in safe):
            return dict(base, ok=False, error=_error("bad_request", "safe_functions must be a list of strings"))
        try:
            result = analyze_source(path, source, safe)
        except SyntaxError as e:
            return dict(base, ok=False, error=_error(
                "syntax_error", e.msg or "invalid syntax", line=e.lineno or 1, column=e.offset or 1))
        except (RecursionError, MemoryError):
            return dict(base, ok=False, error=_error("too_complex", "source is too deeply nested to analyse"))
        except ValueError as e:
            return dict(base, ok=False, error=_error("invalid_source", str(e)))
        return dict(base, ok=True, **result)
    return {"v": PROTOCOL_VERSION, "ok": False, "error": _error("bad_request", "unknown command")}


def main():
    out = sys.stdout
    for raw in sys.stdin.buffer:
        raw = raw.strip()
        if not raw:
            continue
        try:
            request = json.loads(raw.decode("utf-8"))
            if not isinstance(request, dict):
                raise ValueError("request must be a JSON object")
        except Exception as e:  # malformed input must not kill the server
            response = {"v": PROTOCOL_VERSION, "ok": False, "error": _error("bad_request", str(e))}
        else:
            if request.get("cmd") == "shutdown":
                break
            response = handle(request)
        out.write(json.dumps(response, separators=(",", ":")) + "\n")
        out.flush()


if __name__ == "__main__":
    main()
