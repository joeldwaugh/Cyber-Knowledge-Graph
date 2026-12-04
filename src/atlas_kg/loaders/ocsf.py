"""OCSF 1.9.0 from the official schema server (schema.ocsf.io): compiled export (no profiles
applied) plus the categories and profiles APIs.

Vertices: OcsfCategory (category:<name>), OcsfClass (class:<uid>, base_event = class:0),
OcsfObject (object:<name>), OcsfAttribute (attr:<owner>.<name>, owner = class uid, object name
profile name, or "dictionary" for the shared attribute dictionary), OcsfEnumValue (enum:<owner>.<attr>.<value>), OcsfProfile (profile:<name>).
Edges: in_category, extends, has_attribute (props.requirement), attribute_object, has_enum_value.
"""
from __future__ import annotations

from collections import Counter

from .base import Builder, LoadResult, result_for, source


def build(src) -> tuple[list[dict], dict]:
    s = src.json("schema")
    cats = src.json("categories")["attributes"]
    profiles = src.json("profiles")
    b = Builder.for_shelf(src, "schema")
    stats = Counter()
    cat_ids = {}
    for name, c in cats.items():
        cat_ids[name] = b.v("OcsfCategory", f"category:{name}", name=c.get("caption"), summary=c.get("description"),
                            uid=int(c["uid"]))
    obj_ids = {name: b.v("OcsfObject", f"object:{name}", name=o.get("caption"), summary=o.get("description"))
               for name, o in s["objects"].items()}
    classes = dict(s["classes"])
    classes.setdefault("base_event", {**s["base_event"], "uid": s["base_event"].get("uid", 0)})
    cls_ids = {}
    for name, c in classes.items():
        cls_ids[name] = b.v("OcsfClass", f"class:{int(c['uid'])}", name=c.get("caption"), summary=c.get("description"),
                            uid=int(c["uid"]), category_uid=int(c["category_uid"]) if c.get("category_uid") else None)

    def attrs(owner_key: str, owner_id: str, attributes: dict):
        for an, a in (attributes or {}).items():
            aid = b.v("OcsfAttribute", f"attr:{owner_key}.{an}", name=a.get("caption") or an,
                      summary=a.get("description"), ocsf_type=a.get("type"), requirement=a.get("requirement"))
            b.e("has_attribute", owner_id, aid, "OcsfAttribute", requirement=a.get("requirement"))
            stats["attributes"] += 1
            ot = a.get("object_type")
            if ot and ot in obj_ids:
                b.e("attribute_object", aid, obj_ids[ot], "OcsfObject")
            for val, ev in (a.get("enum") or {}).items():
                eid = b.v("OcsfEnumValue", f"enum:{owner_key}.{an}.{val}", name=ev.get("caption"),
                          summary=ev.get("description"), uid=int(val) if str(val).lstrip("-").isdigit() else None)
                b.e("has_enum_value", aid, eid, "OcsfEnumValue")
                stats["enum_values"] += 1

    for name, c in classes.items():
        cid = cls_ids[name]
        cat = c.get("category")
        if cat in cat_ids:
            b.e("in_category", cid, cat_ids[cat], "OcsfCategory")
        parent = c.get("extends")
        if parent in cls_ids and parent != name:
            b.e("extends", cid, cls_ids[parent], "OcsfClass")
        attrs(f"class.{int(c['uid'])}", cid, c.get("attributes"))
    for name, o in s["objects"].items():
        parent = o.get("extends")
        if parent in obj_ids and parent != name:
            b.e("extends", obj_ids[name], obj_ids[parent], "OcsfObject")
        attrs(f"object.{name}", obj_ids[name], o.get("attributes"))
    dict_owner = b.v("OcsfObject", "object:_dictionary", name="OCSF attribute dictionary",
                     summary="Pseudo-object that owns the dictionary attributes (attr:dictionary.<name>).")
    attrs("dictionary", dict_owner, s.get("dictionary_attributes"))
    for name, p in profiles.items():
        pid = b.v("OcsfProfile", f"profile:{name}", name=p.get("caption") or name, summary=p.get("description"))
        attrs(f"profile.{name}", pid, p.get("attributes"))
    return b.docs(), {"version": s.get("version"), **stats}


def load(shelf: str = "ocsf@1.9.0") -> LoadResult:
    src = source(shelf)
    docs, info = build(src)
    if info.get("version") != shelf.split("@")[1]:
        raise ValueError(f"OCSF export says version {info.get('version')}, shelf is {shelf}")
    return result_for(src, docs, info, "schema")
