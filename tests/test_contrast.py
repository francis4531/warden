"""Every text colour in both themes passes WCAG AA (4.5:1) on every surface colour."""
import re, pathlib

BASE = (pathlib.Path(__file__).resolve().parent.parent / "templates" / "base.html").read_text()


def _vars(block):
    return dict(re.findall(r"--([a-z0-9-]+):(#[0-9a-fA-F]{6})", block))


def _lum(h):
    c = [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    c = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]


def _ratio(a, b):
    hi, lo = sorted([_lum(a), _lum(b)], reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def test_text_colours_pass_aa_in_both_themes():
    light = _vars(re.search(r":root\{(.*?)\}", BASE, re.S).group(1))
    dark = {**light, **_vars(re.search(r':root\[data-theme="dark"\]\{(.*?)\}', BASE, re.S).group(1))}
    for name, t in (("light", light), ("dark", dark)):
        for fg in ("txt", "mut", "dim", "brass", "low", "med", "high"):
            for bg in ("ink", "ink2", "ink3"):
                r = _ratio(t[fg], t[bg])
                assert r >= 4.5, "%s theme: --%s on --%s is %.2f:1" % (name, fg, bg, r)


def test_no_text_smaller_than_11px():
    for f in (pathlib.Path(__file__).resolve().parent.parent / "templates").glob("*.html"):
        small = re.findall(r"font-size:(\d+(?:\.\d+)?)px", f.read_text())
        assert all(float(x) >= 11 for x in small), f.name


def test_visit_beacon_sends_only_masked_paths():
    """The visit beacon lives in one partial and sends the path only: no ?query, no full
    URL, and any segment with an id or email masked."""
    tdir = pathlib.Path(__file__).resolve().parent.parent / "templates"
    for f in tdir.glob("*.html"):
        if f.name != "_beacon.html":
            assert "completionloop" not in f.read_text(), f.name
    b = (tdir / "_beacon.html").read_text()
    js = b.split("#}", 1)[1]
    assert "location.href" not in js and "location.search" not in js and "location.hash" not in js
    assert "location.pathname" in js and "/[0-9@]/" in js and "':id'" in js
    for fn in ("base.html", "landing.html"):
        assert "{% include '_beacon.html' %}" in (tdir / fn).read_text()
