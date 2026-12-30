"""In-memory stand-in for an azure-cosmos ContainerProxy (tests and offline dry runs only).

It implements the subset of the SDK the package uses, with Cosmos semantics where they matter:
- query_items: a real (small) parser for the NoSQL SQL subset our templates use
  (SELECT [TOP n] / VALUE / projections with AS, WHERE with AND / OR / NOT / parentheses,
  = != <> < <= > >=, IN (...), ARRAY_CONTAINS, IS_DEFINED, IS_NULL, STARTSWITH; @parameters;
  undefined-propagation: a comparison against a missing property is undefined, so it filters
  the row out, like Cosmos);
- partition scoping (partition_key=...) and enable_cross_partition_query;
- point reads, read_items, create / upsert / replace (with etag + match_condition) and patch
  (with filter_predicate);
- execute_item_batch: all-or-nothing within one logical partition, raising
  CosmosBatchOperationError with error_index on the first failing operation;
- a simple change feed (latest-version mode: one entry per item, newest wins, no deletes);
- a request-charge header so RU budgets can be exercised (charges are made up, not Cosmos's).

It is NOT a Cosmos emulator: it does not check index policies, RU costs, query plans, or SQL
features outside the subset. Those are verified against the emulator / a test account (RUNBOOK).
"""
from __future__ import annotations

import copy
import itertools
import re
import uuid
from typing import Any, Callable, Iterable

from azure.core import MatchConditions
from azure.cosmos.exceptions import (CosmosAccessConditionFailedError, CosmosBatchOperationError,
                                     CosmosHttpResponseError, CosmosResourceExistsError,
                                     CosmosResourceNotFoundError)

UNDEF = object()


class ChargedList(list):
    def __init__(self, items, charge: float):
        super().__init__(items)
        self._h = {"x-ms-request-charge": str(charge)}

    def get_response_headers(self):
        return self._h


# ------------------------------------------------------------------ SQL subset
_TOK = re.compile(r"""\s*(?:
    (?P<num>-?\d+(?:\.\d+)?)|
    (?P<str>'(?:[^'\\]|\\.)*')|
    (?P<param>@[A-Za-z_][A-Za-z0-9_]*)|
    (?P<op><=|>=|!=|<>|=|<|>|\(|\)|,|\[|\]|\.|\*)|
    (?P<name>[A-Za-z_][A-Za-z0-9_]*)|
    (?P<dq>"(?:[^"\\]|\\.)*")
)""", re.X)
_KEYWORDS = {"SELECT", "TOP", "VALUE", "FROM", "WHERE", "AND", "OR", "NOT", "IN", "AS", "TRUE", "FALSE",
             "NULL", "ORDER", "BY"}


def _tokenize(sql: str) -> list[tuple[str, str]]:
    pos, out = 0, []
    sql = sql.strip()
    while pos < len(sql):
        m = _TOK.match(sql, pos)
        if not m or m.end() == pos:
            raise CosmosHttpResponseError(status_code=400, message=f"memstore: cannot parse at {sql[pos:pos+30]!r}")
        pos = m.end()
        kind = m.lastgroup
        val = m.group(kind)
        if kind == "name" and val.upper() in _KEYWORDS:
            kind, val = "kw", val.upper()
        out.append((kind, val))
    return out


class _Parser:
    def __init__(self, toks, params):
        self.t, self.i, self.p = toks, 0, params

    def peek(self, k=0):
        return self.t[self.i + k] if self.i + k < len(self.t) else (None, None)

    def eat(self, kind=None, val=None):
        tk = self.peek()
        if (kind and tk[0] != kind) or (val and tk[1] != val):
            raise CosmosHttpResponseError(status_code=400, message=f"memstore: expected {val or kind}, got {tk}")
        self.i += 1
        return tk

    def accept(self, kind, val=None):
        tk = self.peek()
        if tk[0] == kind and (val is None or tk[1] == val):
            self.i += 1
            return tk
        return None

    # SELECT ...
    def query(self):
        self.eat("kw", "SELECT")
        top = None
        if self.accept("kw", "TOP"):
            top = int(self.eat("num")[1]) if self.peek()[0] == "num" else self._param_value(self.eat("param")[1])
        value_mode = bool(self.accept("kw", "VALUE"))
        projs = []
        if self.accept("op", "*") or (self.peek()[0] == "op" and self.peek()[1] == "*"):
            projs = None
        else:
            while True:
                expr = self.value()
                alias = None
                if self.accept("kw", "AS"):
                    alias = self.eat("name")[1]
                projs.append((expr, alias))
                if not self.accept("op", ","):
                    break
        self.eat("kw", "FROM")
        self.eat("name")
        where = None
        if self.accept("kw", "WHERE"):
            where = self.cond()
        if self.peek()[0] is not None:
            raise CosmosHttpResponseError(status_code=400, message=f"memstore: unsupported trailing SQL {self.t[self.i:]}")
        return top, value_mode, projs, where

    def filter_only(self):
        self.eat("kw", "FROM")
        self.eat("name")
        self.eat("kw", "WHERE")
        c = self.cond()
        return c

    def cond(self):
        left = self.and_()
        while self.accept("kw", "OR"):
            r = self.and_()
            left = ("or", left, r)
        return left

    def and_(self):
        left = self.not_()
        while self.accept("kw", "AND"):
            r = self.not_()
            left = ("and", left, r)
        return left

    def not_(self):
        if self.accept("kw", "NOT"):
            return ("not", self.not_())
        return self.comparison()

    def comparison(self):
        if self.peek() == ("op", "(") :
            # parenthesised condition
            save = self.i
            self.eat("op", "(")
            c = self.cond()
            self.eat("op", ")")
            if self.peek()[0] == "op" and self.peek()[1] in ("=", "!=", "<>", "<", "<=", ">", ">="):
                self.i = save
            else:
                return c
        left = self.value()
        tk = self.peek()
        if tk[0] == "op" and tk[1] in ("=", "!=", "<>", "<", "<=", ">", ">="):
            self.i += 1
            return ("cmp", tk[1], left, self.value())
        if tk == ("kw", "IN"):
            self.i += 1
            self.eat("op", "(")
            items = [self.value()]
            while self.accept("op", ","):
                items.append(self.value())
            self.eat("op", ")")
            return ("in", left, items)
        if tk == ("kw", "NOT") and self.peek(1) == ("kw", "IN"):
            self.i += 2
            self.eat("op", "(")
            items = [self.value()]
            while self.accept("op", ","):
                items.append(self.value())
            self.eat("op", ")")
            return ("not", ("in", left, items))
        return ("truthy", left)

    def _param_value(self, name):
        if name not in self.p:
            raise CosmosHttpResponseError(status_code=400, message=f"memstore: missing parameter {name}")
        return self.p[name]

    def value(self):
        kind, val = self.peek()
        if kind == "num":
            self.i += 1
            return ("lit", float(val) if "." in val else int(val))
        if kind == "str":
            self.i += 1
            return ("lit", bytes(val[1:-1], "utf-8").decode("unicode_escape"))
        if kind == "param":
            self.i += 1
            return ("lit", self._param_value(val))
        if kind == "kw" and val in ("TRUE", "FALSE", "NULL"):
            self.i += 1
            return ("lit", {"TRUE": True, "FALSE": False, "NULL": None}[val])
        if kind == "op" and val == "(":
            self.i += 1
            v = self.cond()
            self.eat("op", ")")
            return v
        if kind == "name":
            self.i += 1
            if self.peek() == ("op", "("):  # function
                self.i += 1
                args = []
                if not self.accept("op", ")"):
                    args.append(self.cond())
                    while self.accept("op", ","):
                        args.append(self.cond())
                    self.eat("op", ")")
                return ("fn", val.upper(), args)
            path = []
            while True:
                if self.accept("op", "."):
                    path.append(self.eat("name")[1])
                elif self.accept("op", "["):
                    k = self.peek()
                    self.i += 1
                    self.eat("op", "]")
                    path.append(k[1][1:-1] if k[0] in ("str", "dq") else int(k[1]))
                else:
                    break
            return ("path", path)
        raise CosmosHttpResponseError(status_code=400, message=f"memstore: unexpected token {kind} {val}")


def _get(doc, path):
    cur = doc
    for p in path:
        if isinstance(cur, dict) and p in cur:
            cur = cur[p]
        elif isinstance(cur, list) and isinstance(p, int) and p < len(cur):
            cur = cur[p]
        else:
            return UNDEF
    return cur


def _same_type(a, b):
    num = (int, float)
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool)
    if isinstance(a, num) and isinstance(b, num):
        return True
    return type(a) is type(b)


def _eval(node, doc):
    k = node[0]
    if k == "lit":
        return node[1]
    if k == "path":
        return _get(doc, node[1])
    if k == "and":
        a, b = _eval(node[1], doc), _eval(node[2], doc)
        if a is False or b is False:
            return False
        if a is True and b is True:
            return True
        return UNDEF
    if k == "or":
        a, b = _eval(node[1], doc), _eval(node[2], doc)
        if a is True or b is True:
            return True
        if a is False and b is False:
            return False
        return UNDEF
    if k == "not":
        a = _eval(node[1], doc)
        return (not a) if isinstance(a, bool) else UNDEF
    if k == "truthy":
        return _eval(node[1], doc)
    if k == "cmp":
        op, a, b = node[1], _eval(node[2], doc), _eval(node[3], doc)
        if a is UNDEF or b is UNDEF:
            return UNDEF
        if op in ("=", "!=", "<>"):
            if a is None or b is None or isinstance(a, (list, dict)) or isinstance(b, (list, dict)):
                eq = a == b
            elif not _same_type(a, b):
                return UNDEF if op != "=" else False
            else:
                eq = a == b
            return eq if op == "=" else (not eq)
        if not _same_type(a, b) or a is None or isinstance(a, (list, dict)):
            return UNDEF
        return {"<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b}[op]
    if k == "in":
        a = _eval(node[1], doc)
        if a is UNDEF:
            return UNDEF
        return any(_same_type(a, v) and a == v for v in (_eval(x, doc) for x in node[2]))
    if k == "fn":
        name, args = node[1], [_eval(x, doc) for x in node[2]]
        if name == "ARRAY_CONTAINS":
            arr, val = args[0], args[1]
            partial = len(args) > 2 and args[2] is True
            if not isinstance(arr, list) or val is UNDEF:
                return UNDEF
            if partial and isinstance(val, dict):
                return any(isinstance(x, dict) and all(x.get(kk) == vv for kk, vv in val.items()) for x in arr)
            return any(_same_type(x, val) and x == val for x in arr)
        if name == "IS_DEFINED":
            return args[0] is not UNDEF
        if name == "IS_NULL":
            return args[0] is None
        if name == "STARTSWITH":
            return args[0].startswith(args[1]) if isinstance(args[0], str) and isinstance(args[1], str) else UNDEF
        if name == "LOWER":
            return args[0].lower() if isinstance(args[0], str) else UNDEF
        raise CosmosHttpResponseError(status_code=400, message=f"memstore: function {name} not supported")
    raise AssertionError(node)


def compile_query(sql: str, parameters: Iterable[dict] | None):
    params = {p["name"]: p["value"] for p in (parameters or [])}
    return _Parser(_tokenize(sql), params).query()


def compile_filter(predicate: str):
    return _Parser(_tokenize(predicate), {}).filter_only()


def _project(doc, value_mode, projs):
    if projs is None:
        return copy.deepcopy(doc)
    if value_mode:
        v = _eval(projs[0][0], doc)
        return None if v is UNDEF else copy.deepcopy(v)
    out = {}
    for expr, alias in projs:
        v = _eval(expr, doc)
        if v is UNDEF:
            continue
        name = alias or (expr[1][-1] if expr[0] == "path" and expr[1] else "$1")
        out[name] = copy.deepcopy(v)
    return out


# ------------------------------------------------------------------ container
class MemContainer:
    """Minimal ContainerProxy stand-in. Items keyed by (pk, id)."""

    _lsn = itertools.count(1)

    def __init__(self, name: str, partition_key_path: str = "/pk"):
        self.id = name
        self.pk_path = partition_key_path.strip("/")
        self.items: dict[tuple[str, str], dict] = {}
        self.calls = 0
        self.write_charge = 7.0

    # -- helpers
    def _pk_of(self, body):
        return body.get(self.pk_path)

    def _stamp(self, body):
        body["_etag"] = f'"{uuid.uuid4()}"'
        body["_ts"] = next(self._lsn)
        body["_lsn"] = body["_ts"]
        return body

    def all_docs(self):
        return [copy.deepcopy(d) for d in self.items.values()]

    # -- reads
    def read_item(self, item, partition_key, **kw):
        self.calls += 1
        iid = item["id"] if isinstance(item, dict) else item
        d = self.items.get((partition_key, iid))
        if d is None:
            raise CosmosResourceNotFoundError(status_code=404, message=f"{iid} not found in {partition_key}")
        hook = kw.get("response_hook")
        if hook:
            hook({"x-ms-request-charge": "1.0"}, d)
        return copy.deepcopy(d)

    def read_items(self, items, **kw):
        self.calls += 1
        out = [copy.deepcopy(self.items[(pk, i)]) for i, pk in items if (pk, i) in self.items]
        return ChargedList(out, float(len(items)))

    def query_items(self, query, parameters=None, partition_key=None, enable_cross_partition_query=None,
                    response_hook: Callable | None = None, max_item_count=None, **kw):
        self.calls += 1
        if isinstance(query, dict):
            parameters = query.get("parameters")
            query = query["query"]
        top, value_mode, projs, where = compile_query(query, parameters)
        if partition_key is None and not enable_cross_partition_query:
            # Python SDK 4.x allows cross-partition by default; keep parity but count it
            pass
        out = []
        for (pk, _), d in self.items.items():
            if partition_key is not None and pk != partition_key:
                continue
            if where is not None and _eval(where, d) is not True:
                continue
            out.append(_project(d, value_mode, projs))
            if top is not None and len(out) >= top:
                break
        if response_hook:
            response_hook({"x-ms-request-charge": str(2.8 + 0.5 * len(out))}, out)
        return out

    # -- writes
    def create_item(self, body, **kw):
        self.calls += 1
        b = copy.deepcopy(body)
        key = (self._pk_of(b), b["id"])
        if key in self.items:
            raise CosmosResourceExistsError(status_code=409, message=f"{b['id']} exists")
        self.items[key] = self._stamp(b)
        return copy.deepcopy(self.items[key])

    def upsert_item(self, body, etag=None, match_condition=None, **kw):
        self.calls += 1
        b = copy.deepcopy(body)
        key = (self._pk_of(b), b["id"])
        self._check_etag(key, etag, match_condition, must_exist=False)
        self.items[key] = self._stamp(b)
        return copy.deepcopy(self.items[key])

    def replace_item(self, item, body, etag=None, match_condition=None, **kw):
        self.calls += 1
        iid = item["id"] if isinstance(item, dict) else item
        b = copy.deepcopy(body)
        key = (self._pk_of(b), iid)
        if key not in self.items:
            raise CosmosResourceNotFoundError(status_code=404, message=f"{iid} not found")
        self._check_etag(key, etag, match_condition)
        self.items[key] = self._stamp(b)
        return copy.deepcopy(self.items[key])

    def patch_item(self, item, partition_key, patch_operations, filter_predicate=None, **kw):
        self.calls += 1
        iid = item["id"] if isinstance(item, dict) else item
        key = (partition_key, iid)
        if key not in self.items:
            raise CosmosResourceNotFoundError(status_code=404, message=f"{iid} not found")
        d = copy.deepcopy(self.items[key])
        if filter_predicate and _eval(compile_filter(filter_predicate), d) is not True:
            raise CosmosAccessConditionFailedError(status_code=412, message=f"filter predicate failed on {iid}")
        for op in patch_operations:
            self._apply_patch(d, op)
        self.items[key] = self._stamp(d)
        return copy.deepcopy(d)

    def delete_item(self, item, partition_key, **kw):
        self.calls += 1
        iid = item["id"] if isinstance(item, dict) else item
        if (partition_key, iid) not in self.items:
            raise CosmosResourceNotFoundError(status_code=404, message=f"{iid} not found")
        del self.items[(partition_key, iid)]

    def _check_etag(self, key, etag, match_condition, must_exist=True):
        if etag is None or match_condition is None:
            return
        cur = self.items.get(key)
        if match_condition == MatchConditions.IfNotModified:
            if cur is None or cur.get("_etag") != etag:
                raise CosmosAccessConditionFailedError(status_code=412, message="etag mismatch")

    @staticmethod
    def _apply_patch(d, op):
        kind, path = op["op"], [p for p in op["path"].split("/") if p]
        tgt = d
        for p in path[:-1]:
            tgt = tgt.setdefault(p, {})
        last = path[-1]
        if kind in ("set", "add", "replace"):
            if kind == "replace" and last not in tgt:
                raise CosmosHttpResponseError(status_code=400, message=f"replace on missing {op['path']}")
            tgt[last] = copy.deepcopy(op["value"])
        elif kind == "remove":
            tgt.pop(last, None)
        elif kind == "incr":
            tgt[last] = tgt.get(last, 0) + op["value"]
        else:
            raise CosmosHttpResponseError(status_code=400, message=f"unsupported patch op {kind}")

    # -- transactional batch
    def execute_item_batch(self, batch_operations, partition_key, **kw):
        self.calls += 1
        if len(batch_operations) > 100:
            raise CosmosHttpResponseError(status_code=400, message="batch exceeds 100 operations")
        snapshot = copy.deepcopy(self.items)
        results = []
        for idx, op in enumerate(batch_operations):
            kind, args = op[0], op[1]
            opts = op[2] if len(op) > 2 else {}
            try:
                if kind in ("create", "upsert", "replace"):
                    body = args[-1]
                    if self._pk_of(body) != partition_key:
                        raise CosmosHttpResponseError(status_code=400, message="item outside batch partition")
                if kind == "create":
                    r = self.create_item(args[0])
                elif kind == "upsert":
                    r = self.upsert_item(args[0], etag=opts.get("if_match_etag"),
                                         match_condition=MatchConditions.IfNotModified if opts.get("if_match_etag") else None)
                elif kind == "replace":
                    r = self.replace_item(args[0], args[1], etag=opts.get("if_match_etag"),
                                          match_condition=MatchConditions.IfNotModified if opts.get("if_match_etag") else None)
                elif kind == "patch":
                    r = self.patch_item(args[0], partition_key, args[1], filter_predicate=opts.get("filter_predicate"))
                elif kind == "read":
                    r = self.read_item(args[0], partition_key)
                elif kind == "delete":
                    r = self.delete_item(args[0], partition_key)
                else:
                    raise CosmosHttpResponseError(status_code=400, message=f"unknown batch op {kind}")
                results.append({"statusCode": 200, "resourceBody": r})
            except CosmosHttpResponseError as e:
                self.items = snapshot
                raise CosmosBatchOperationError(error_index=idx, headers={}, status_code=e.status_code,
                                                message=f"batch op {idx} ({kind}) failed: {e.message}",
                                                operation_responses=results + [{"statusCode": e.status_code}])
        return results

    # -- change feed (latest-version mode)
    def changes_since(self, lsn: int = 0) -> tuple[list[dict], int]:
        docs = sorted((d for d in self.items.values() if d["_lsn"] > lsn), key=lambda d: d["_lsn"])
        return [copy.deepcopy(d) for d in docs], (docs[-1]["_lsn"] if docs else lsn)


class MemDatabase:
    """frameworks / tools / estate in memory."""

    def __init__(self):
        self.frameworks = MemContainer("frameworks")
        self.tools = MemContainer("tools")
        self.estate = MemContainer("estate")

    def get_container_client(self, name):
        return getattr(self, name)
