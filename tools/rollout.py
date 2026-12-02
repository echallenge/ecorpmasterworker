#!/usr/bin/env python3
"""
Roll Engine B v4 out to the 9 live shards, smallest first. Token is asked once (hidden), never saved.
Per shard:
  1. refuse if the shard changed since the 2026-12-01 snapshot (someone else deployed)
  2. back up live settings, PUT v4 with keep_bindings (bindings + secrets untouched), assert binding count unchanged
  3. verify 3 real domains on that shard: home x-version 4.0.0, 6 pages 200 with the brand in the h1,
     branded 404, no eShares, no stock photos, MediaBot hero is an image
  4. on any failure: restore shards/<name>/worker.js (the snapshot) and STOP
Run:  python3 ~/universal-default/engine-b-v4/tools/rollout.py            (all shards)
      python3 ~/universal-default/engine-b-v4/tools/rollout.py amber-lander-v2   (one shard)
"""
import getpass, json, os, re, sys, time, urllib.request, urllib.error, uuid

ACCT = "04366e6a18a185bcae6be03a3bd99aca"
API = "https://api.cloudflare.com/client/v4"
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
NEW = os.path.join(ROOT, "src", "worker.js")
SNAP = os.path.join(ROOT, "shards")
PREV = os.path.join(ROOT, "src", "worker.prev.js")  # rollback target: the build currently live (falls back to the shard snapshot)
TARGET = re.search(r'var VERSION = "([^"]+)"', open(NEW, encoding="utf-8").read()).group(1)
DOMAINS = os.path.expanduser("~/fleet-repair/engineb_domains.json")
ORDER = ["amber-lander-v2", "identity-lander", "identity-lander-v2", "universal-overflow-3", "amber-lander-canary",
         "amber-lander-v3", "universal-overflow-2", "universal-default", "universal-overflow-1"]
SNAPSHOT_AT = "2026-12-02T00:13:00"  # UTC; our own 19:11-19:12 ET uploads/rollback are before this  # live code was snapshotted after this shard state; newer modified_on = someone else deployed
KEEP = ["d1", "kv_namespace", "r2_bucket", "service", "plain_text", "secret_text", "json", "analytics_engine",
        "send_email", "queue", "durable_object_namespace", "mtls_certificate", "hyperdrive", "vectorize", "ai",
        "browser", "version_metadata", "secrets_store_secret", "dispatch_namespace", "workflow", "assets"]
PAGES = ["about", "join", "build", "invest", "contact", "sponsor"]


def log(m):
    print(time.strftime("[%H:%M:%S] ") + m, flush=True)


def call(tok, method, path, body=None, ctype="application/json"):
    data = body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode()
    req = urllib.request.Request(API + path, data=data, method=method,
                                 headers={"Authorization": "Bearer " + tok, "Content-Type": ctype})
    try:
        with urllib.request.urlopen(req, timeout=180) as r:
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return json.loads(e.read())
        except Exception:
            return {"success": False, "errors": [str(e)]}


def upload(tok, name, code, compat, flags):
    meta = {"main_module": "worker.js", "keep_bindings": KEEP, "compatibility_date": compat, "compatibility_flags": flags}
    bnd = "----engineb" + uuid.uuid4().hex
    body = b"".join([
        f'--{bnd}\r\nContent-Disposition: form-data; name="metadata"\r\nContent-Type: application/json\r\n\r\n'.encode() + json.dumps(meta).encode() + b"\r\n",
        f'--{bnd}\r\nContent-Disposition: form-data; name="worker.js"; filename="worker.js"\r\nContent-Type: application/javascript+module\r\n\r\n'.encode() + code + b"\r\n",
        f"--{bnd}--\r\n".encode()])
    return call(tok, "PUT", f"/accounts/{ACCT}/workers/scripts/{name}", body, ctype=f"multipart/form-data; boundary={bnd}")


def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (TestAgent rollout check)", "Cache-Control": "no-cache"})
    try:
        with urllib.request.urlopen(req, timeout=40) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()
    except Exception as e:
        return 0, {}, str(e).encode()


STATE = os.path.join(ROOT, "rollout-state.json")


def rollback_code(name):
    # shards already serving engine-b-v4 roll back to the previous v4 build; others to their pre-v4 snapshot
    st_live = state_live.get(name)
    if st_live and os.path.exists(PREV):
        return open(PREV, "rb").read()
    return open(os.path.join(SNAP, name, "worker.js"), "rb").read()


state_live = {}


def is_v4(domain):
    st, h, _ = get(f"https://{domain}/?v4probe={time.time()}")
    return st == 200 and any(k.lower() == "x-version" and v == TARGET for k, v in h.items())


def verify(domain):
    fails = []
    root = domain.split(".")[0].lower()
    st, h, b = get(f"https://{domain}/?v4check={int(time.time())}")
    body = b.decode("utf-8", "replace")
    if st != 200: fails.append(f"home {st}")
    if not any(k.lower() == "x-version" and v == TARGET for k, v in h.items()): fails.append(f"home not {TARGET} (x-version)")
    if re.search(r"eshares", body, re.I): fails.append("home eShares")
    if re.search(r"unsplash|pexels", body, re.I): fails.append("home stock photo")
    for p in PAGES:
        st, h, b = get(f"https://{domain}/{p}")
        t = b.decode("utf-8", "replace")
        h1 = (re.search(r"<h1[^>]*>([^<]*)", t) or [None, ""])[1]
        if st != 200: fails.append(f"/{p} {st}")
        elif root not in h1.lower().replace(" ", ""): fails.append(f"/{p} h1 '{h1}'")
        if re.search(r"eshares|unsplash|pexels", t, re.I): fails.append(f"/{p} eShares/stock")
    st, _, _ = get(f"https://{domain}/v4-no-such-page")
    if st != 404: fails.append(f"404 page gave {st}")
    st, h, b = get(f"https://{domain}/media/hero.jpg")
    ct = h.get("Content-Type") or h.get("content-type") or ""
    if st != 200 or not ct.startswith("image/"): fails.append(f"hero {st} {ct}")
    return fails


def main():
    only = sys.argv[1:]
    shards = [s for s in ORDER if not only or s in only]
    doms = json.load(open(DOMAINS))
    by = {}
    for d, w in doms.items():
        by.setdefault(w, []).append(d)
    code = open(NEW, "rb").read()
    print(f"START engine-b {TARGET} rollout: {', '.join(shards)}")
    tok = getpass.getpass("Paste Cloudflare token (hidden, not saved): ").strip()
    lst = call(tok, "GET", f"/accounts/{ACCT}/workers/scripts")
    if not lst.get("success"):
        sys.exit(f"Cannot list scripts: {lst.get('errors')}")
    mod = {s["id"]: s.get("modified_on", "") for s in lst["result"]}
    bk = os.path.join(ROOT, "rollout-backups", time.strftime("%Y%m%d-%H%M%S"))
    os.makedirs(bk, exist_ok=True)
    done = []
    for name in shards:
        log(f"== {name} ({len(by.get(name, []))} domains)")
        # pick 3 sample domains that this shard is really serving right now (200 + an x-template header)
        sample = []
        for d in sorted(by.get(name, []))[:: max(1, len(by.get(name, [])) // 25)]:
            st, h, _ = get(f"https://{d}/")
            if st == 200 and any(k.lower() == "x-template" for k in h):
                sample.append(d)
            if len(sample) == 3:
                break
        _h = get(f"https://{sample[0]}/")[1] if sample else {}
        state_live[name] = any(k.lower() == "x-template" and v == "engine-b-v4" for k, v in _h.items())
        if sample and all(is_v4(d) for d in sample):
            log(f"{name} is already on {TARGET}; skipping"); done.append(name); continue
        if len(sample) < 3:
            log(f"STOP: could not find 3 live sample domains on {name} (found {sample})"); break
        log(f"samples: {', '.join(sample)}")
        state = json.load(open(STATE)) if os.path.exists(STATE) else {}
        if mod.get(name, "") > max(SNAPSHOT_AT, state.get(name, "")):
            log(f"STOP: {name} was modified at {mod[name]}, after the snapshot. Not touching it.")
            break
        s = call(tok, "GET", f"/accounts/{ACCT}/workers/scripts/{name}/settings")
        if not s.get("success"):
            log(f"STOP: cannot read settings: {s.get('errors')}"); break
        before = s["result"].get("bindings", [])
        json.dump(s["result"], open(os.path.join(bk, name + ".settings.json"), "w"), indent=1)
        compat = s["result"].get("compatibility_date") or "2024-09-23"
        flags = s["result"].get("compatibility_flags") or []
        r = upload(tok, name, code, compat, flags)
        if not r.get("success"):
            log(f"STOP: upload refused: {r.get('errors')}"); break
        after = call(tok, "GET", f"/accounts/{ACCT}/workers/scripts/{name}/settings")["result"].get("bindings", [])
        if sorted(b.get("name", "") for b in before) != sorted(b.get("name", "") for b in after):
            log(f"BINDINGS CHANGED {len(before)} -> {len(after)}: rolling back")
            upload(tok, name, rollback_code(name), compat, flags)
            break
        state[name] = (r.get("result") or {}).get("modified_on", "") or time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
        json.dump(state, open(STATE, "w"))
        log(f"uploaded {TARGET}, bindings unchanged ({len(after)}: {', '.join(b['name'] for b in after)})")
        # wait for the edge: every sample must answer v4 five times in a row (max ~3 min)
        streak, t0 = 0, time.time()
        while streak < 5 * len(sample) and time.time() - t0 < 180:
            streak = streak + 1 if all(is_v4(d) for d in sample) else 0
            time.sleep(2)
        log(f"edge serving {TARGET} after {int(time.time() - t0)}s" if streak >= 5 * len(sample) else "edge still mixed after 180s; verifying anyway")
        bad = {}
        for d in sample:
            f = verify(d)
            if f:
                log(f"  {d}: retrying in 30s ({'; '.join(f)[:120]})"); time.sleep(30); f = verify(d)
            log(f"  {d}: {'OK' if not f else 'FAIL ' + '; '.join(f)}")
            if f: bad[d] = f
        if bad:
            log(f"ROLLING BACK {name} to its 2026-12-01 snapshot and stopping.")
            rb = upload(tok, name, rollback_code(name), compat, flags)
            state[name] = (rb.get("result") or {}).get("modified_on", "") or time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
            json.dump(state, open(STATE, "w"))
            log("rollback " + ("ok" if rb.get("success") else f"FAILED {rb.get('errors')}"))
            break
        done.append(name)
    print()
    print(f"END engine-b {TARGET} rollout: live on {len(done)}/{len(shards)} shards: {', '.join(done) or 'none'}. Settings backups in {bk}")


if __name__ == "__main__":
    main()
