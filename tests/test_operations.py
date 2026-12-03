import datetime as dt
import importlib.util
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("access_review", ROOT / "operations/access-review/access_review.py")
ar = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ar)


def test_single_owner_and_missing_2fa_are_flagged():
    data = {"owners": ["justin"], "members": ["justin", "ana"], "no_2fa": ["ana"], "outside": []}
    problems = ar.evaluate(data)
    assert len(problems) == 2
    text = ar.render("sibo", data, problems, dt.date(2026, 12, 3))
    assert "Solo 1 propietario" in text and "ana" in text


def test_compliant_org():
    data = {"owners": ["justin", "socio"], "members": ["justin", "socio"], "no_2fa": [], "outside": []}
    assert ar.evaluate(data) == []
