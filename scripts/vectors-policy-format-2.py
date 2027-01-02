"""Writes the format 1 policies of vector files in format 2 (SPEC 15.6), with the grants that
format 1 implied. usage: scripts/vectors-policy-format-2.py <file or dir>...   Prints one line per changed file."""
import json,glob,hashlib,sys,os,copy,re
IMPLIED=["team.message","shell","web.search","web.fetch","files.read","files.write"]
NAMES={"paseo.read":"paseo:read","swarm.propose":"paseo:swarm.propose"}
# Only what one of these words names can use a power of the Orchestrator.
POWERS=re.compile(r'member\.(terminate|spawn|approve|reset)|parent_member_id|"lineage|capability\.check|model_guide|parentless|"import"')
def isp(o): return isinstance(o,dict) and o.get("format")==1 and any(k in o for k in("roles","members","orchestrator_member_id","concurrency"))
def grant(g):
    if isinstance(g,dict) and g.get("capability") in NAMES: g["capability"]=NAMES[g["capability"]]
def ren(o,a,b):
    if isinstance(o,dict) and a in o:
        items=[(b if k==a else k,v) for k,v in o.items()]; o.clear(); o.update(items)
def convert(p,powers):
    p["format"]=2
    for r in p.get("roles") or []:
        if isinstance(r,dict):
            for g in r.get("grants") or []: grant(g)
    for m in p.get("members") or []: ren(m,"provider","pool")
    ren(p.get("concurrency"),"per_provider","pools"); ren(p.get("spawn_policy"),"allowed_providers","allowed_pools")
    o=p.get("orchestrator_member_id"); ms=[m for m in p.get("members") or [] if isinstance(m,dict)]
    me=[m for m in ms if m.get("member_id")==o and "parent_member_id" not in m]
    if not powers or not me: return
    roles=[r for r in p["roles"] if isinstance(r,dict)]; own=[r for r in roles if r.get("role_id")==me[0].get("role_id")]
    if not own: return
    r=own[0]
    if sum(m.get("role_id")==r["role_id"] for m in ms)>1:
        r=copy.deepcopy(r); r["role_id"]+="-lead"; p["roles"].append(r); me[0]["role_id"]=r["role_id"]
    if "grants" in r: r["grants"].append({"capability":"swarm.terminate"})
    else: r["grants"]=[{"capability":c} for c in IMPLIED+["swarm.terminate","paseo:read","paseo:swarm.propose"]]
    items=[]
    for k,v in p.items():
        items.append((k,v))
        if k=="orchestrator_member_id": items.append(("contact_members",[o]))
    p.clear(); p.update(items)
def dig(o): return hashlib.sha256(json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()).hexdigest()
def policies(o):
    if isp(o): yield o
    for v in (o.values() if isinstance(o,dict) else o if isinstance(o,list) else ()): yield from policies(v)
def pairs(a,b):
    if isinstance(a,dict) and isinstance(b,dict):
        yield a,b
        for k in a:
            if k in b: yield from pairs(a[k],b[k])
    elif isinstance(a,list) and isinstance(b,list):
        yield a,b
        for x,y in zip(a,b): yield from pairs(x,y)
# The one vector whose policy has to stay format 1: the kernel refuses it.
KEEP="create-format-1-refused.json"
def without_generated(o):
    """The policy that a switch to the kernel leaves (SPEC 14.9): resulting_policy_digest."""
    if isinstance(o,dict) and "roles" in o and any("parent_member_id" in m for m in o.get("members") or [] if isinstance(m,dict)):
        return {**o,"members":[m for m in o["members"] if "parent_member_id" not in m]}
def one(f):
    if f.endswith(KEEP): return
    t=open(f).read(); v=json.loads(t); old=json.loads(t); ps=list(policies(v))
    if not ps: return
    powers=bool(POWERS.search(t))
    for p in ps: convert(p,powers)
    n=0
    for _ in range(6):   # digests of what holds a digest
        m={}
        for a,b in pairs(old,v):
            x,y=dig(a),dig(b)
            if x!=y: m[x]=y
            a,b=without_generated(a),without_generated(b)
            if a and b and dig(a)!=dig(b): m[dig(a)]=dig(b)
        s=json.dumps(v); m={x:y for x,y in m.items() if x in s}
        if not m: break
        for x,y in m.items(): n+=s.count(x); s=s.replace(x,y)
        v=json.loads(s)
    for i in (1,2,4,None):
        for e in (True,False):
            for nl in ("\n",""):
                if json.dumps(old,indent=i,ensure_ascii=e)+nl==t:
                    open(f,"w").write(json.dumps(v,indent=i,ensure_ascii=e)+nl); print(f"{f} policies {len(ps)} powers {int(powers)} digests {n}"); return
    print("STYLE",f)
if __name__=="__main__":
    for a in sys.argv[1:]:
        for f in sorted(glob.glob(a+"/**/*.json",recursive=True)) if os.path.isdir(a) else [a]: one(f)
