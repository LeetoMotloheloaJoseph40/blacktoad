import textwrap

from blacktoad_analysis.analyzer import analyze_source


def sites(code):
    return analyze_source("t.py", textwrap.dedent(code))["sites"]


def one(code):
    found = sites(code)
    assert len(found) == 1, found
    return found[0]


def exprs(site):
    return [p for p in site["query"]["parts"] if p["kind"] == "expr"]
