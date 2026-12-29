#!/usr/bin/env python3
"""
Build lib/resources/scm/scm-ui-config-schema.json.gz from the configuration schema the pages of Strata Cloud Manager load.

The web UI of Strata Cloud Manager loads its complete configuration schema as one static, public file (no login, no
cookie; "cache-control: public"):

  https://mfe.cdn.apps.paloaltonetworks.com/mfe/management-app-site3/<build>/static/js/predefined.<hash>.chunk.js

<build> and <hash> change with every release of Strata Cloud Manager: open the configuration pages with the developer
tools of the browser (Network, filter "predefined") to see the current address, download the file, then:

  python3 build-scm-ui-schema.py predefined.<hash>.chunk.js <SCM release, e.g. 2026.R4.3> \\
      /path/to/pan-os-php/lib/resources/scm/scm-ui-config-schema.json.gz [source URL]

The file is JavaScript: "<wrapper>t.schema={config:{...}}<wrapper>". Its object literal is READ (a small parser for
object / array / string / number / true / false / null / !0 / !1 / void 0) - the file is never executed.

The schema is a tree in the form of the PAN-OS configuration schema: per node "@attr" (node-type, type, optional,
default, enum, help-string, prune-on, ...) and its children. It says what this release of Strata Cloud Manager can
configure - the public configuration API (lib/resources/scm/scm-ngfw-config-schema.json) knows less. The result:

  {"source": {"url", "scm_release", "sha256", "bytes", "built"}, "nodes": <count>, "schema": {"config": {...}},
   "nodes_next": <count>, "schema_next": {"config": {...}}}

The file holds two schemas: the one the pages use ("schema") and the next one ("schema_next"), which the pages use
when their switch "isNextSchemaEnabled" is on.

It holds no data of a tenant.

What differs between two schemas - the paths only one has, and the paths whose attributes ( enum values, defaults,
... ) differ:

  python3 build-scm-ui-schema.py diff <scm-ui-config-schema.json.gz>              the schema in use / the next one
  python3 build-scm-ui-schema.py diff <old .json.gz> <new .json.gz>               the schemas in use of two releases

The same node exists once per scope ( container, snippet, device/cloud, device/on-prem, managed-devices ): the list
folds them ( "<scope>/...   x5" ) and names only the topmost path of a part that is new or gone.
"""
import gzip
import hashlib
import json
import sys
import time


class Reader:
    def __init__(self, text, pos):
        self.t = text
        self.i = pos
        self.nodes = 0

    def fail(self, what):
        raise SystemExit("not understood at offset %d (%s): %r" % (self.i, what, self.t[self.i:self.i + 60]))

    def ws(self):
        t = self.t
        while self.i < len(t) and t[self.i] in " \t\r\n":
            self.i += 1

    def string(self):
        t = self.t
        q = t[self.i]
        self.i += 1
        out = []
        while True:
            j = self.i
            while t[j] != q and t[j] != "\\":
                j += 1
            out.append(t[self.i:j])
            if t[j] == q:
                self.i = j + 1
                return "".join(out)
            c = t[j + 1]
            self.i = j + 2
            if c == "n":
                out.append("\n")
            elif c == "t":
                out.append("\t")
            elif c == "r":
                out.append("\r")
            elif c == "b":
                out.append("\b")
            elif c == "f":
                out.append("\f")
            elif c == "v":
                out.append("\v")
            elif c == "0" and not t[j + 2].isdigit():
                out.append("\0")
            elif c == "x":
                out.append(chr(int(t[self.i:self.i + 2], 16)))
                self.i += 2
            elif c == "u":
                if t[self.i] == "{":
                    k = t.index("}", self.i)
                    out.append(chr(int(t[self.i + 1:k], 16)))
                    self.i = k + 1
                else:
                    out.append(chr(int(t[self.i:self.i + 4], 16)))
                    self.i += 4
            elif c == "\n":
                pass
            else:
                out.append(c)

    def word(self):
        t = self.t
        j = self.i
        while j < len(t) and (t[j].isalnum() or t[j] in "_$"):
            j += 1
        if j == self.i:
            self.fail("name")
        w = t[self.i:j]
        self.i = j
        return w

    def value(self):
        self.ws()
        t = self.t
        c = t[self.i]
        if c == "{":
            self.i += 1
            self.nodes += 1
            out = {}
            while True:
                self.ws()
                if t[self.i] == "}":
                    self.i += 1
                    return out
                if t[self.i] in "\"'":
                    key = self.string()
                else:
                    key = self.word()
                self.ws()
                if t[self.i] != ":":
                    self.fail("':' after the key " + key)
                self.i += 1
                out[key] = self.value()
                self.ws()
                if t[self.i] == ",":
                    self.i += 1
                elif t[self.i] != "}":
                    self.fail("',' or '}'")
        if c == "[":
            self.i += 1
            out = []
            while True:
                self.ws()
                if t[self.i] == "]":
                    self.i += 1
                    return out
                out.append(self.value())
                self.ws()
                if t[self.i] == ",":
                    self.i += 1
                elif t[self.i] != "]":
                    self.fail("',' or ']'")
        if c in "\"'":
            return self.string()
        if c == "!" and t[self.i + 1] in "01":
            self.i += 2
            return t[self.i - 1] == "0"
        if c == "-" or c.isdigit() or (c == "." and t[self.i + 1].isdigit()):
            j = self.i + 1
            while t[j].isdigit() or t[j] in ".eE+-xabcdefABCDEF":
                j += 1
            raw = t[self.i:j]
            self.i = j
            try:
                return int(raw, 0) if raw.lstrip("-").lower().startswith("0x") else (int(raw) if raw.lstrip("-").isdigit() else float(raw))
            except ValueError:
                self.i -= len(raw)
                self.fail("number")
        w = self.word()
        if w == "true":
            return True
        if w == "false":
            return False
        if w == "null":
            return None
        if w == "void":
            self.ws()
            self.word()
            return None
        self.i -= len(w)
        self.fail("a value that is not data (code?)")


SCOPES = ("container/entry", "snippet/entry", "managed-devices/entry", "device/cloud/entry", "device/on-prem/entry")


def paths_of(node, prefix="", out=None):
    """path => "@attr" of every node of a schema tree"""
    if out is None:
        out = {}
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "@attr":
                continue
            out[prefix + "/" + k] = v.get("@attr", {}) if isinstance(v, dict) else {}
            paths_of(v, prefix + "/" + k, out)
    return out


def fold(path):
    for sc in SCOPES:
        head = "/devices/entry/" + sc
        if path == head or path.startswith(head + "/"):
            return "<scope>" + path[len(head):]
    return path


def diff_lines(a, b, name_a, name_b):
    """the lines of the difference of two schema trees ( {"config": ...} )"""
    pa, pb = paths_of(a["config"]), paths_of(b["config"])
    out = []
    for title, only, src in (("ONLY IN " + name_b, set(pb) - set(pa), pb), ("ONLY IN " + name_a, set(pa) - set(pb), pa)):
        top = sorted(p for p in only if p.rsplit("/", 1)[0] not in only)
        groups = {}
        for p in top:
            groups.setdefault(fold(p), []).append(p)
        out.append("## %s: %d paths, %d topmost, %d distinct (scope folded)" % (title, len(only), len(top), len(groups)))
        for n in sorted(groups):
            hint = src[groups[n][0]].get("help-string", "")
            out.append(n + ("   x%d" % len(groups[n]) if len(groups[n]) > 1 else "") + ("   # " + str(hint) if hint else ""))
        out.append("")
    changed = {}
    for p in set(pa) & set(pb):
        if pa[p] != pb[p]:
            key = (fold(p), ", ".join(sorted(k for k in set(pa[p]) | set(pb[p]) if pa[p].get(k) != pb[p].get(k))))
            changed[key] = changed.get(key, 0) + 1
    out.append("## SAME PATH, OTHER ATTRIBUTES: %d paths, %d distinct" % (sum(changed.values()), len(changed)))
    for (n, attrs) in sorted(changed):
        out.append("%s   [%s]%s" % (n, attrs, "   x%d" % changed[(n, attrs)] if changed[(n, attrs)] > 1 else ""))
    return out


def diff_main(args):
    if len(args) not in (1, 2):
        raise SystemExit("diff <scm-ui-config-schema.json.gz> [<newer scm-ui-config-schema.json.gz>]")
    docs = [json.loads(gzip.open(f, "rb").read().decode("utf-8")) for f in args]
    rel = [str(d.get("source", {}).get("scm_release")) for d in docs]
    if len(docs) == 1:
        if "schema_next" not in docs[0]:
            raise SystemExit("the file holds one schema only (no schema_next) - give a second file")
        a, b, na, nb = docs[0]["schema"], docs[0]["schema_next"], "THE SCHEMA IN USE (" + rel[0] + ")", "THE NEXT SCHEMA (" + rel[0] + ")"
    else:
        a, b, na, nb = docs[0]["schema"], docs[1]["schema"], "THE SCHEMA OF " + rel[0], "THE SCHEMA OF " + rel[1]
    print("\n".join(diff_lines(a, b, na, nb)))


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "diff":
        return diff_main(sys.argv[2:])
    if len(sys.argv) < 4:
        raise SystemExit(__doc__)
    src, release, dst = sys.argv[1], sys.argv[2], sys.argv[3]
    url = sys.argv[4] if len(sys.argv) > 4 else None
    raw = open(src, "rb").read()
    text = raw.decode("utf-8")
    # two modules hold a schema: the one in use and the next one ( the page picks by a switch, "isNextSchemaEnabled" ) -
    # in the order of the file
    import re
    hits = [m for m in re.finditer(r"\b[A-Za-z_$][\w$]*\.schema=\{config:", text)]
    if len(hits) < 1 or len(hits) > 2:
        raise SystemExit("expected one or two '<x>.schema={config:' in the file, found %d" % len(hits))
    schemas = []
    nodes = []
    for h in hits:
        r = Reader(text, text.index("=", h.start()) + 1)
        schema = r.value()
        if not isinstance(schema, dict) or "config" not in schema:
            raise SystemExit("the schema has no 'config'")
        schemas.append(schema)
        nodes.append(r.nodes)
    schema = schemas[0]
    out = {
        "source": {"url": url, "scm_release": release, "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw),
                   "built": time.strftime("%Y-%m-%d", time.gmtime())},
        "nodes": nodes[0],
        "schema": schema,
    }
    if len(schemas) > 1:
        out["nodes_next"] = nodes[1]
        out["schema_next"] = schemas[1]
    data = json.dumps(out, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    # mtime 0: the same input gives the same file
    with open(dst, "wb") as f:
        with gzip.GzipFile(filename="", mode="wb", fileobj=f, mtime=0, compresslevel=9) as g:
            g.write(data)
    print("%s: SCM %s, %s nodes, %d bytes of JSON" % (dst, release, " + ".join(str(n) for n in nodes) + (" (next)" if len(nodes) > 1 else ""), len(data)))
    print("top level of config: " + ", ".join(sorted(k for k in schema["config"] if k != "@attr")))


if __name__ == "__main__":
    main()
