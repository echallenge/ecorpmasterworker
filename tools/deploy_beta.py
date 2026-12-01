#!/usr/bin/env python3
"""
Deploy Engine B v4 to a BETA worker (engine-b-beta) on the Admin account.
- Asks for the Cloudflare token each run (hidden input). Nothing is written to disk.
- Copies universal-default's non-secret bindings (same D1/KV), so beta renders real registry data.
- Touches NO routes, NO custom domains, NO production worker.
Run:  python3 ~/universal-default/engine-b-v4/tools/deploy_beta.py
"""
import getpass, json, os, sys, time, urllib.request, urllib.error, uuid

ACCT = "04366e6a18a185bcae6be03a3bd99aca"
SOURCE = "universal-default"
BETA = "engine-b-beta"
API = "https://api.cloudflare.com/client/v4"
HERE = os.path.dirname(os.path.abspath(__file__))
WORKER = os.path.join(HERE, "..", "src", "worker.js")
SAMPLES = ["miamiroofer.com", "02380.com", "domainseek.com"]
KEEP_TYPES = {"d1", "kv_namespace", "r2_bucket", "service", "plain_text", "json", "analytics_engine", "send_email", "queue"}


def log(m):
    print(time.strftime("[%H:%M:%S] ") + m, flush=True)


def call(tok, method, path, body=None, ctype="application/json", raw=False):
    data = body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode()
    req = urllib.request.Request(API + path, data=data, method=method,
                                 headers={"Authorization": "Bearer " + tok, "Content-Type": ctype})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            b = r.read()
            return b if raw else json.loads(b or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return json.loads(e.read())
        except Exception:
            return {"success": False, "errors": [str(e)]}


def probe(url, cookie=None):
    req = urllib.request.Request(url, headers={"User-Agent": "TestAgent-beta-check", **({"Cookie": cookie} if cookie else {})})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except Exception as e:
        return 0, str(e)


def main():
    print("START engine-b beta deploy")
    tok = getpass.getpass("Paste Cloudflare token (hidden, not saved): ").strip()
    if not tok:
        sys.exit("No token entered.")
    code = open(WORKER, "rb").read()
    log(f"worker.js {len(code):,} bytes")

    s = call(tok, "GET", f"/accounts/{ACCT}/workers/scripts/{SOURCE}/settings")
    if not s.get("success"):
        sys.exit(f"Could not read {SOURCE} settings: {s.get('errors')}  (token needs Workers Scripts:Edit on Admin)")
    res = s["result"]
    binds = [b for b in res.get("bindings", []) if b.get("type") in KEEP_TYPES]
    skipped = [f"{b.get('name')}({b.get('type')})" for b in res.get("bindings", []) if b.get("type") not in KEEP_TYPES]
    log(f"copying {len(binds)} bindings from {SOURCE}: {', '.join(b['name'] for b in binds)}")
    if skipped:
        log(f"not copied (secrets etc.): {', '.join(skipped)}")

    meta = {"main_module": "worker.js", "bindings": binds,
            "compatibility_date": res.get("compatibility_date") or "2024-09-23",
            "compatibility_flags": res.get("compatibility_flags") or []}
    bnd = "----engineb" + uuid.uuid4().hex
    parts = [
        f'--{bnd}\r\nContent-Disposition: form-data; name="metadata"\r\nContent-Type: application/json\r\n\r\n'.encode() + json.dumps(meta).encode() + b"\r\n",
        f'--{bnd}\r\nContent-Disposition: form-data; name="worker.js"; filename="worker.js"\r\nContent-Type: application/javascript+module\r\n\r\n'.encode() + code + b"\r\n",
        f"--{bnd}--\r\n".encode(),
    ]
    r = call(tok, "PUT", f"/accounts/{ACCT}/workers/scripts/{BETA}", b"".join(parts), ctype=f"multipart/form-data; boundary={bnd}")
    if not r.get("success"):
        sys.exit(f"Upload failed: {r.get('errors')}")
    log(f"uploaded {BETA}")
    call(tok, "POST", f"/accounts/{ACCT}/workers/scripts/{BETA}/subdomain", {"enabled": True, "previews_enabled": False})
    sub = (call(tok, "GET", f"/accounts/{ACCT}/workers/subdomain").get("result") or {}).get("subdomain")
    if not sub:
        sys.exit("Uploaded, but could not read the workers.dev subdomain.")
    base = f"https://{BETA}.{sub}.workers.dev"
    log("waiting 15s for the edge to pick it up")
    time.sleep(15)

    fails = 0
    for d in SAMPLES:
        ck = "__host=" + d
        line = []
        for p in ["/", "/about", "/join", "/build", "/invest", "/contact", "/sponsor", "/no-such-page", "/api/status", "/.well-known/agent.json"]:
            st, body = probe(base + p, ck)
            want = 404 if p == "/no-such-page" else 200
            good = st == want and "eshares" not in body.lower() and (p.startswith("/api") or p.startswith("/.well") or d.split(".")[0] in body.lower()) and "workers.dev</h1>" not in body.lower()
            fails += 0 if good else 1
            line.append(f"{p}:{st}{'' if good else '!'}")
        log(f"{d}: " + "  ".join(line))
    print()
    print("Open these in your browser to review (each sets the preview domain, then click around):")
    for d in SAMPLES:
        print(f"  {base}/?__host={d}")
    print()
    print(f"END engine-b beta deploy: {'all checks passed' if not fails else str(fails) + ' check(s) failed'}. No production worker or route was touched.")


if __name__ == "__main__":
    main()
