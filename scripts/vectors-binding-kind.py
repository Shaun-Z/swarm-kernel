"""Brings vector files to the 0.4 shapes of bindings and kinds (SPEC 15.4, 15.8): `pool` and
`binding_kind` in member.spawn, in proposals and in generated members of a fixture, bindings
{kind, handle}, `binding_kinds` in driver.attach, and the kind of the new session in plan entries.
Vectors whose expected answer changes, or that test a missing kind, are in BY_HAND and are left.
usage: scripts/vectors-binding-kind.py <file or dir>...   Prints one line per changed file."""
import json, os, sys

KIND = "paseo"  # what these inputs meant while no kind was named
BY_HAND = {
    "authority/attach-generations.json",  # the attach with another mode revision
    "authority/attach-shapes-exclusive.json",  # the attach with a mode revision alone
    "policy/v04-pool-allowlist-omitted.json",  # spawns without a pool, refused for that
    "swarm/create-plan-kind-required.json",  # plan entries without a kind
}


def rename(o, a, b):
    """`a` becomes `b` in its place."""
    if a in o:
        items = [(b if k == a else k, v) for k, v in o.items()]
        o.clear()
        o.update(items)


def after(o, k, new, value):
    items = []
    for key, v in o.items():
        items.append((key, v))
        if key == k:
            items.append((new, value))
    o.clear()
    o.update(items)


def spawn(o):
    rename(o, "provider", "pool")
    if "member_id" in o and "binding_kind" not in o:
        after(o, "member_id", "binding_kind", KIND)


def attach(o):
    """The mode revision, which named no kind, becomes the kinds it stood for."""
    if "expected_mode_revision" in o and "binding_kinds" not in o:
        rename(o, "expected_mode_revision", "binding_kinds")
        o["binding_kinds"] = [KIND]


def walk(o):
    if isinstance(o, list):
        for v in o:
            walk(v)
    if not isinstance(o, dict):
        return
    if o.get("method") == "member.spawn" and isinstance(o.get("params"), dict):
        spawn(o["params"])
    if o.get("method") == "driver.attach" and isinstance(o.get("params"), dict):
        attach(o["params"])
    if o.get("action") in ("create", "reset") and "replay_key" in o and "binding_kind" not in o:
        after(o, "member_id", "binding_kind", KIND)
    if o.get("kind") == KIND:
        rename(o, "agent_id", "handle")
    for key in ("lineage", "proposals"):
        for m in o.get(key) or [] if isinstance(o.get(key), list) else []:
            if isinstance(m, dict) and "parent_member_id" in m:
                spawn(m) if key == "proposals" else rename(m, "provider", "pool")
    if isinstance(o.get("reasons"), list):
        o["reasons"] = ["pool" if r == "provider" else r for r in o["reasons"]]
    for v in o.values():
        walk(v)


def styles():
    for indent in (1, 2, 4, None):
        for ascii_ in (True, False):
            for end in ("\n", ""):
                yield lambda o, a=indent, b=ascii_, c=end: json.dumps(o, indent=a, ensure_ascii=b) + c


def one(path):
    if "/".join(os.path.abspath(path).split(os.sep)[-2:]) in BY_HAND:
        return
    text = open(path, encoding="utf-8").read()
    data = json.loads(text)
    walk(data)
    if json.dumps(data) == json.dumps(json.loads(text)):
        return
    for style in styles():
        if style(json.loads(text)) == text:
            with open(path, "w", encoding="utf-8") as f:
                f.write(style(data))
            print(path)
            return
    print("STYLE", path)


for arg in sys.argv[1:]:
    if os.path.isdir(arg):
        for root, _, names in sorted(os.walk(arg)):
            for n in sorted(names):
                if n.endswith(".json"):
                    one(os.path.join(root, n))
    else:
        one(arg)
