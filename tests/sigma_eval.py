"""Минимальный вычислитель Sigma-правил для тестов (подмножество спецификации).

Поддерживается ровно то, что используют правила этого репозитория:
- модификаторы значений: contains, startswith, endswith, all, re;
- списки значений (OR внутри поля), несколько полей в селекторе (AND);
- условия: and / or / not, скобки, `1 of X*`, `all of X*`, `1 of them`, `all of them`.
Сравнение строк регистронезависимое (как в Sigma по умолчанию), числа сравниваются как строки.
Всё остальное вызывает NotImplementedError, чтобы тесты не проходили «молча».
"""
import re
from typing import Any

SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith", "all", "re"}


def _match_value(event_val: Any, pattern: Any, mods: set) -> bool:
    if event_val is None:
        return pattern is None
    if pattern is None:
        return False
    ev, pt = str(event_val), str(pattern)
    if "re" in mods:
        return re.search(pt, ev, re.IGNORECASE) is not None
    ev, pt = ev.lower(), pt.lower()
    if "contains" in mods:
        return pt in ev
    if "startswith" in mods:
        return ev.startswith(pt)
    if "endswith" in mods:
        return ev.endswith(pt)
    return ev == pt


def _match_field(event: dict, key: str, expected: Any) -> bool:
    field, *mods = key.split("|")
    unknown = set(mods) - SUPPORTED_MODIFIERS
    if unknown:
        raise NotImplementedError(f"модификатор не поддержан: {unknown}")
    mods = set(mods)
    values = expected if isinstance(expected, list) else [expected]
    results = [_match_value(event.get(field), v, mods) for v in values]
    return all(results) if "all" in mods else any(results)


def _match_selection(event: dict, sel: Any) -> bool:
    if isinstance(sel, dict):
        return all(_match_field(event, k, v) for k, v in sel.items())
    if isinstance(sel, list) and all(isinstance(i, dict) for i in sel):
        return any(_match_selection(event, i) for i in sel)
    raise NotImplementedError("keyword-селекторы не поддержаны")


_TOKEN = re.compile(r"\s*(\(|\)|[^\s()]+)")


def _tokenize(cond: str) -> list:
    return _TOKEN.findall(cond)


class _Parser:
    def __init__(self, tokens, names, results):
        self.t, self.i, self.names, self.res = tokens, 0, names, results

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else None

    def next(self):
        tok = self.peek()
        self.i += 1
        return tok

    def parse(self):
        v = self.or_()
        if self.peek() is not None:
            raise ValueError(f"лишние токены в условии: {self.t[self.i:]}")
        return v

    def or_(self):
        v = self.and_()
        while (self.peek() or "").lower() == "or":
            self.next()
            r = self.and_()
            v = v or r
        return v

    def and_(self):
        v = self.not_()
        while (self.peek() or "").lower() == "and":
            self.next()
            r = self.not_()
            v = v and r
        return v

    def not_(self):
        if (self.peek() or "").lower() == "not":
            self.next()
            return not self.not_()
        return self.atom()

    def atom(self):
        tok = self.next()
        if tok is None:
            raise ValueError("неожиданный конец условия")
        if tok == "(":
            v = self.or_()
            if self.next() != ")":
                raise ValueError("нет закрывающей скобки")
            return v
        if tok.lower() in ("1", "all") and (self.peek() or "").lower() == "of":
            self.next()
            target = self.next()
            if target == "them":
                keys = list(self.names)
            else:
                rx = re.compile("^" + re.escape(target).replace(r"\*", ".*") + "$")
                keys = [n for n in self.names if rx.match(n)]
            if not keys:
                raise ValueError(f"нет селекторов для '{target}'")
            vals = [self.res[k] for k in keys]
            return any(vals) if tok == "1" else all(vals)
        if tok not in self.res:
            raise ValueError(f"неизвестный селектор в условии: {tok}")
        return self.res[tok]


def matches(rule: dict, event: dict) -> bool:
    """True, если событие удовлетворяет detection-блоку правила."""
    det = rule["detection"]
    names = [k for k in det if k not in ("condition", "timeframe")]
    results = {n: _match_selection(event, det[n]) for n in names}
    condition = det["condition"]
    if isinstance(condition, list):
        return any(_Parser(_tokenize(c), names, results).parse() for c in condition)
    return _Parser(_tokenize(condition), names, results).parse()
