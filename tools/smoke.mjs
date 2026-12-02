// Offline smoke test: renders every page for sample hosts with no bindings (fail-open path)
// and asserts the v8 every-page standard + the keep-list of v3 components.
import worker from "../src/worker.js";
globalThis.caches = { default: { match: async () => null, put: async () => {} } };
const realFetch = globalThis.fetch;
globalThis.fetch = async (u) => new Response("{}", { status: 404 }); // no network in tests
const hosts = process.argv.slice(2).length ? process.argv.slice(2) : ["miamiroofer.com", "02380.com", "domainseek.com"];
const ctx = { waitUntil() {} };
const env = {};
const strip = (h) => h.replace(/<script[\s\S]*?<\/script>/g, " ").replace(/<style[\s\S]*?<\/style>/g, " ").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
let fails = 0;
const ok = (c, m) => { if (!c) { fails++; console.log("  FAIL", m); } };
for (const host of hosts) {
  console.log("==", host);
  const get = async (p, m = "GET") => worker.fetch(new Request(`https://${host}${p}`, { method: m }), env, ctx);
  const home = await get("/");
  const hh = await home.text();
  ok(home.status === 200, "home 200");
  for (const [k, re] of Object.entries({ ticker: /class="ticker"/, hero: /media\/hero\.jpg|hero-media/, subtitle: /An eCorp Venture/, impact: /SavingTheWorld\.org/, badge: /data-vos=badge/, vnocPremium: /vnoc-premium/, tracker: /analytics\.vnoc\.com\/tracker\.js/, network: /managed by its CoCEO agent, on the AgentDAO network/, footerNl: /v4-nl/, investNav: /href="\/invest"/ }))
    ok(re.test(hh), "home keeps/has " + k);
  ok(!/eshares/i.test(hh), "home: no eShares");
  const h1s = new Set();
  const texts = {};
  for (const p of ["about", "join", "build", "invest", "contact", "sponsor", "refer", "terms", "privacy"]) {
    const r = await get("/" + p); const h = await r.text(); const txt = strip((h.split("<main")[1] || "").split("</main>")[0].replace(/<form[\s\S]*?<\/form>/g, " "));
    const h1 = (h.match(/<h1>([^<]+)<\/h1>/) || [])[1];
    ok(r.status === 200, `${p} 200`);
    ok(!/eshares/i.test(h), `${p}: no eShares`);
    ok(/<header>/.test(h) && /data-vos=badge/.test(h), `${p}: same shell (header+footer)`);
    ok(txt.length >= 1200, `${p}: ${txt.length} chars (no forms) >= 1200`);
    ok(!/^(About|Join|Build with|Invest in|Contact|Sponsor|Terms|Privacy) \S+\.\w+$/.test(h1 || ""), `${p}: specific h1 (${h1})`);
    if (!["refer", "terms", "privacy"].includes(p)) {
      ok((h.match(/<section>/g) || []).length >= 2, `${p}: 2+ sections`);
      ok(/class="v4-form"/.test(h), `${p}: has form`);
      ok(h1 && !h1s.has(h1), `${p}: unique h1 (${h1})`);
      h1s.add(h1); texts[p] = txt;
    }
  }
  // sentence overlap between inner pages (<30%)
  const sents = (s) => new Set(s.split(/(?<=[.!?])\s+/).filter((x) => x.length > 40));
  const ps = Object.keys(texts);
  for (let i = 0; i < ps.length; i++) for (let j = i + 1; j < ps.length; j++) {
    const a = sents(texts[ps[i]]), b = sents(texts[ps[j]]); const shared = [...a].filter((x) => b.has(x)).length;
    ok(shared / Math.max(1, Math.min(a.size, b.size)) < 0.3, `overlap ${ps[i]}/${ps[j]} ${shared}`);
  }
  const nf = await get("/no-such-page"); ok(nf.status === 404, "unknown path 404"); ok(/This page is not here/.test(await nf.text()), "branded 404");
  const sm = await (await get("/sitemap.xml")).text(); ok(/\/sponsor<\/loc>/.test(sm) && !/#how/.test(sm), "sitemap has real pages");
  const card = await get("/.well-known/agent.json"); ok(card.status === 200, "agent.json 200");
  const ld = (hh.match(/"@type":"Organization","name":"([^"]+)"/g) || []).filter((x) => !/eCorp"/.test(x));
  ok(ld.every((x) => /\.[a-z]{2,}"$/.test(x)), "JSON-LD uses the full brand name " + ld.join(","));
  const st = await get("/api/status"); ok(st.status === 200, "/api/status 200");
  const sk = await get("/skill.md"); ok(sk.status === 200, "/skill.md 200");
  console.log("  brand:", (hh.match(/<title>([^<]+)/) || [])[1]);
}
console.log(fails ? `\n${fails} FAILURES` : "\nALL CHECKS PASS");
process.exit(fails ? 1 : 0);
