"""Тесты правил Sigma.

1. Валидность и обязательные поля (через pySigma и проверки репозитория).
2. Для каждого правила есть синтетический файл событий с позитивами и негативами.
3. Правила на этих событиях срабатывают/не срабатывают как ожидается.
4. Самопроверка вычислителя (tests/sigma_eval.py).
5. Конверсии в conversions/splunk актуальны (совпадают с тем, что генерирует sigma-cli).
"""
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from sigma.collection import SigmaCollection
from sigma.rule import SigmaLevel

sys.path.insert(0, str(Path(__file__).parent))
from sigma_eval import matches  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
RULES = sorted((ROOT / "rules").glob("*.yml"))
EVENTS = ROOT / "tests" / "events"
RULE_IDS = [p.stem for p in RULES]
ATTACK_TAG = re.compile(r"^attack\.(t\d{4}(\.\d{3})?|[a-z\-]+)$")


def load_rule(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def load_events(stem: str) -> dict:
    return json.loads((EVENTS / f"{stem}.json").read_text(encoding="utf-8"))


def test_rules_present():
    assert len(RULES) >= 7


@pytest.mark.parametrize("path", RULES, ids=RULE_IDS)
def test_rule_valid_and_complete(path):
    # pySigma должен разобрать правило (в т.ч. условие) без ошибок
    collection = SigmaCollection.from_yaml(path.read_text(encoding="utf-8"))
    assert len(collection.rules) == 1
    rule = collection.rules[0]
    for e in collection.errors:
        pytest.fail(str(e))
    assert rule.id is not None
    assert rule.level in set(SigmaLevel)
    assert rule.falsepositives, "falsepositives обязателен"
    assert rule.description and len(rule.description) > 40
    assert rule.author and rule.date
    tags = [str(t) for t in rule.tags]
    assert any(re.match(r"attack\.t\d{4}", t) for t in tags), "нужен тег техники ATT&CK"
    assert any(t in {"attack.credential-access", "attack.persistence",
                     "attack.privilege-escalation", "attack.lateral-movement"} for t in tags), \
        "нужен тег тактики ATT&CK"
    # условие парсится
    for cond in rule.detection.parsed_condition:
        cond.parsed  # noqa: B018


def test_rule_ids_unique():
    ids = [load_rule(p)["id"] for p in RULES]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize("stem", RULE_IDS)
def test_events_file_is_labeled_synthetic(stem):
    data = load_events(stem)
    assert data["synthetic"] is True
    assert "СИНТЕТИЧЕСК" in data["note"]
    assert data["rule"] == f"rules/{stem}.yml"
    assert len(data["positive"]) >= 1, "нужен хотя бы один позитивный пример"
    assert len(data["negative"]) >= 1, "нужен хотя бы один негативный пример"


def _cases():
    for p in RULES:
        data = load_events(p.stem)
        for kind, expected in (("positive", True), ("negative", False)):
            for case in data[kind]:
                yield pytest.param(p, case["event"], expected,
                                   id=f"{p.stem}:{kind}:{case['name'][:50]}")


@pytest.mark.parametrize("path,event,expected", list(_cases()))
def test_rule_against_synthetic_event(path, event, expected):
    assert matches(load_rule(path), event) is expected


# --- самопроверка вычислителя -------------------------------------------------

def _rule(detection):
    return {"detection": detection}


def test_eval_modifiers_and_conditions():
    r = _rule({
        "a": {"X|endswith": "$"},
        "b": {"Y|contains": ["foo", "bar"]},
        "c": {"Z": 5},
        "condition": "(a or b) and not c",
    })
    assert matches(r, {"X": "WS01$", "Z": 4})
    assert matches(r, {"Y": "xxBARxx", "Z": 4})
    assert not matches(r, {"X": "WS01$", "Z": "5"})
    assert not matches(r, {"X": "alice", "Y": "baz"})


def test_eval_one_of_pattern_and_missing_field():
    r = _rule({
        "sel": {"E": 1},
        "filter_a": {"A": "x"},
        "filter_b": {"B": "y"},
        "condition": "sel and not 1 of filter_*",
    })
    assert matches(r, {"E": 1})
    assert not matches(r, {"E": 1, "B": "Y"})


def test_eval_unsupported_modifier_fails_loudly():
    with pytest.raises(NotImplementedError):
        matches(_rule({"a": {"X|base64": "q"}, "condition": "a"}), {"X": "q"})


# --- конверсии -----------------------------------------------------------------

def test_conversions_up_to_date(tmp_path):
    if shutil.which("sigma") is None:
        bindir = Path(sys.executable).parent
        env_path = f"{bindir}{os.pathsep}{os.environ['PATH']}"
    else:
        env_path = os.environ["PATH"]
    out = tmp_path / "splunk"
    subprocess.run(["bash", str(ROOT / "scripts" / "convert.sh"), str(out)],
                   check=True, cwd=ROOT, env={**os.environ, "PATH": env_path},
                   capture_output=True)
    generated = {p.name: p.read_text() for p in out.glob("*.spl")}
    committed = {p.name: p.read_text() for p in (ROOT / "conversions" / "splunk").glob("*.spl")}
    assert generated == committed, "conversions/splunk устарели: запустите scripts/convert.sh"
    assert len(generated) == len(RULES)
