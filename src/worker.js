// __VOS_TRUTH_LAYER_V1__ — Build 1 Part A: bot/human tagging (tag, don't drop)
function classifyTraffic(request, hostname) {
  const ua = request.headers.get('user-agent') || '';
  const cf = request.cf || {};
  const bm = cf.botManagement || {};
  const out = { is_bot: 0, bot_reason: null, verified_bot: bm.verifiedBot ? 1 : 0, bot_score: (typeof bm.score === 'number') ? bm.score : null, asn: cf.asn || null, country: cf.country || null };
  const h = (hostname || '').toLowerCase();
  if (h.startsWith('heartbeat.') || h.includes('.workers.dev')) { out.is_bot = 1; out.bot_reason = 'internal'; return out; }
  if (!ua) { out.is_bot = 1; out.bot_reason = 'no_ua'; return out; }
  if (out.verified_bot) { out.is_bot = 1; out.bot_reason = 'verified_bot'; return out; }
  if (/bot|crawl|spider|slurp|curl|wget|python|httpx|aiohttp|axios|node-fetch|go-http|java\/|libwww|scrapy|headless|phantom|selenium|puppeteer|playwright|monitor|pingdom|uptime|statuscake|newrelic|dataprovider|censys|shodan|zgrab|masscan|nmap|ahrefs|semrush|mj12|dotbot|petalbot|bytespider|gptbot|claudebot|perplexity|ccbot|amazonbot|facebookexternalhit|preview/i.test(ua)) { out.is_bot = 1; out.bot_reason = 'ua_pattern'; return out; }
  if (out.bot_score !== null && out.bot_score < 30) { out.is_bot = 1; out.bot_reason = 'low_bot_score'; return out; }
  return out;
}

// __VOS_SPAM_GUARD_V1__
/**
 * VentureOS Shared Spam Guard  v1.0  (2026-08-04)
 * SecurityAgent.com enforcement layer for lander form endpoints.
 *
 * WHY THIS EXISTS
 * secagent-db has recorded blocked_actors + 17 shield_rules since 2026-04-12.
 * Every rule shows hit_count = 0 because NO WORKER HAS EVER READ THEM.
 * Detection existed. Enforcement did not. This file is the enforcement point.
 *
 * DESIGN RULES
 *  1. Zero added latency on the happy path — blocklist is an inline constant.
 *     No D1 read before the decision. (D1 is used only for async counters.)
 *  2. TARPIT, don't reject. A blocked submitter gets HTTP 200 {success:true}.
 *     If we return 403 the operator notices within hours and rotates the
 *     sending domain — exactly what happened when hm@ was blocked and they
 *     came back as hannah.melotto@. Silent acceptance keeps them burning
 *     their own compute against a black hole while our data stays clean.
 *     This is the `block_silent` action their own schema already anticipated.
 *  3. Fail OPEN. Any exception inside the guard must let the request through.
 *     A broken guard must never cost us a real lead.
 *
 * USAGE  (in each lander worker, inside the API router)
 *     import { spamGuard, tarpit } from "./spam-guard.js";
 *     ...
 *     if (method === "POST" && path.startsWith("/api/")) {
 *       const verdict = spamGuard(request, body, host);
 *       if (verdict.blocked) {
 *         ctx.waitUntil(logBlock(env, verdict, host));
 *         return tarpit(path);
 *       }
 *     }
 */

// ---------------------------------------------------------------------------
// 1. ACTOR BLOCKLIST  — mirrors secagent-db.blocked_actors (status='active')
// ---------------------------------------------------------------------------

/** Whole email domains. Blocks every local-part, present and future.
 *  Blocking a single address is what let hm@ -> hannah.melotto@ through. */
const BLOCKED_EMAIL_DOMAINS = new Set([
  "melottogroup.com",
  "sendproud.com",
  "turbojot.com",
  "digieexperts.com",     // nora@ + lucy@ — same multi-domain pattern
  "marketingfoxs.com",    // info@ — 45 hits / 43 domains
  "wikithinkers.org",
]);

/** Exact addresses that don't justify burning a whole domain. */
const BLOCKED_EMAILS = new Set([
  "briannawebsolution@gmail.com",
  "dianacruz.mkt@gmail.com",
]);

/** IP prefixes. String-prefix match — cheap and allocation-free.
 *  Datacenter ranges only. Never add a consumer ISP prefix here. */
const BLOCKED_IP_PREFIXES = [
  "2001:bc8:",   // OVH SAS IPv6 — Melotto Group's entire fleet
  "2a01:4f8:",   // Hetzner dedicated (legacy)
  "2a01:4f9:",   // Hetzner dedicated
  "2a01:4ff:",   // Hetzner Cloud
  "5.78.",       // Hetzner IPv4
  "5.161.",      // Hetzner IPv4
  "45.130.166.",
  "103.252.119.",
  "114.29.236.",
  "114.29.237.",
  "114.29.238.",
  "15.135.68.",
];

/** Verbatim content fingerprints from the campaign body text. */
const BLOCKED_CONTENT = [
  "melotto group",
  "we help businesses redesign their websites",
  "improve their content so they look more polished",
  "i took a quick look at your site",
];

// ---------------------------------------------------------------------------
// 2. GUARD
// ---------------------------------------------------------------------------

/**
 * @returns {{blocked: boolean, reason?: string, rule?: string}}
 */
// ---- eCorp Form Protection Standard v1.4 (auto-patched) ------------------
// v1.2 adds two layers on top of v1.1:
//   6. Email deliverability filter — the sender's domain must actually receive mail
//      (MX, or A as fallback) via DNS-over-HTTPS to 1.1.1.1, cached in D1.
//      "If it comes back no good, they can't engage."
//   v1.4 adds:
//  10. Capture ledger. Every submission that PASSES the guard is also written to
//      fg_captures on whichever database the worker has bound. A form that returns
//      'thanks' and stores nothing is worse than no form -- the visitor believes they
//      were heard and the business believes it has a funnel. This is the safety net:
//      even if the worker's own INSERT is broken or absent, the lead still exists.
//   v1.3 adds:
//   8. blocked_actors enforcement — emails/domains/IPs/identities curated in D1 are
//      refused at the door, and the protected-identity list is loaded from D1 so a new
//      team member can be shielded without redeploying 120 workers.
//   7. Identity guard — submissions using a protected person's name from an outside
//      address are impersonation, not leads.
var FG_EMAIL_RE = /^[^\s@"'<>()\[\]\\,;:]{1,64}@[^\s@"'<>()\[\]\\,;:]{1,255}\.[a-z]{2,24}$/i;
var FG_ATTACK_RE = new RegExp([
  "\\bunion\\b[\\s\\S]*\\bselect\\b","\\bselect\\b[\\s\\S]*\\bfrom\\b",
  "sleep\\s*\\(","pg_sleep","waitfor\\s+delay","dbms_pipe","benchmark\\s*\\(",
  "\\.\\./","\\.\\.\\\\","/etc/passwd","/etc/shells","win\\.ini","web\\.xml","%00","file://",
  "nslookup","\\bcurl\\b","\\bwget\\b","\\$\\{","\\$\\(","bxss\\.",
  "<script","onerror\\s*=","javascript:",
].join("|"), "i");
var FG_JUNK_VALUES = new Set(["e","test","sample@email.tst","79997891","xxx","asdf"]);
var FG_JUNK_FIELDS = ["name","email","phone","description","message","zip","subject"];
var FG_RL_IP_MAX = 15, FG_RL_DOMAIN_MAX = 120;

// Disposable / throwaway providers — these deliver, but nobody is reachable behind them.
var FG_DISPOSABLE = new Set(["mailinator.com","guerrillamail.com","10minutemail.com","tempmail.com",
  "yopmail.com","trashmail.com","sharklasers.com","getnada.com","temp-mail.org","dispostable.com",
  "maildrop.cc","fakeinbox.com","throwawaymail.com","mailnesia.com","spamgourmet.com","mvrht.net",
  "moakt.com","emailondeck.com","tempr.email","mohmal.com"]);

// Our own domains — a protected name is only legitimate from one of these.
var FG_OUR_DOMAINS = new Set(["ecorp.com","vnoc.com","globalventures.com","realtychain.com",
  "ventureos.com","agentdao.com","coceo.com","contrib.com","venturebuilder.com","paydirect.com"]);

// Protected identities. Extended at runtime from blocked_actors(kind='identity').
var FG_PROTECTED_NAMES = ["chad folkening", "folkening"];

function fgNorm(s) { return String(s == null ? "" : s).toLowerCase().replace(/[^a-z ]/g, " ").replace(/\s+/g, " ").trim(); }
function fgDomainOf(email) { var e = String(email || "").toLowerCase().trim(); var i = e.lastIndexOf("@"); return i > -1 ? e.slice(i + 1) : ""; }

// Layer 7 — impersonation of a protected identity from an outside address.
function fgIdentitySpoof(body, extraNames) {
  var n = fgNorm(body && body.name);
  if (!n) return false;
  var dom = fgDomainOf(body && body.email);
  var names = FG_PROTECTED_NAMES.concat(extraNames || []);
  for (var i = 0; i < names.length; i++) {
    var p = names[i];
    if (p && n.indexOf(p) > -1 && !FG_OUR_DOMAINS.has(dom)) return "identity_spoof";
  }
  return false;
}

// Layer 6 — can this address actually receive mail? DoH against Cloudflare's resolver,
// answer cached in D1 so it costs one lookup per domain per month, not per submission.
async function fgEmailDeliverable(env, email) {
  var dom = fgDomainOf(email);
  if (!dom) return "bad_email";
  if (FG_DISPOSABLE.has(dom)) return "disposable_email";
  var db = env && (env.LEADS || env.LEADS_DB || env.DB);
  try {
    if (db) {
      var c = await db.prepare(
        "SELECT verdict FROM email_domain_rep WHERE domain = ? AND checked_at > datetime('now','-30 days')"
      ).bind(dom).first();
      if (c && c.verdict) return c.verdict === "ok" ? false : c.verdict;
    }
  } catch (e) { /* cache miss or table absent — fall through to a live lookup */ }

  var verdict = "ok";
  try {
    var mx = await fetch("https://cloudflare-dns.com/dns-query?name=" + encodeURIComponent(dom) + "&type=MX",
      { headers: { accept: "application/dns-json" }, cf: { cacheTtl: 3600 } });
    var mj = await mx.json();
    var hasMX = mj && Array.isArray(mj.Answer) && mj.Answer.some(function (a) { return a.type === 15; });
    if (!hasMX) {
      var a = await fetch("https://cloudflare-dns.com/dns-query?name=" + encodeURIComponent(dom) + "&type=A",
        { headers: { accept: "application/dns-json" }, cf: { cacheTtl: 3600 } });
      var aj = await a.json();
      var hasA = aj && Array.isArray(aj.Answer) && aj.Answer.some(function (x) { return x.type === 1; });
      // NXDOMAIN (status 3) or no records at all => nothing can receive mail here
      if (!hasA) verdict = (mj && mj.Status === 3) ? "nonexistent_domain" : "undeliverable_email";
    }
  } catch (e) {
    return false;   // fail OPEN — a resolver hiccup must never block a real lead
  }
  try {
    if (db) {
      await db.prepare(
        "INSERT INTO email_domain_rep (domain, verdict, checked_at) VALUES (?,?,datetime('now')) " +
        "ON CONFLICT(domain) DO UPDATE SET verdict=excluded.verdict, checked_at=excluded.checked_at"
      ).bind(dom, verdict).run();
    }
  } catch (e) {}
  return verdict === "ok" ? false : verdict;
}


// Parse a submission body regardless of encoding. A guard that only understands JSON is
// bypassed by simply posting the same payload as form-urlencoded or multipart — verified
// live on 2026-09-08, both stored SQLi through a "protected" worker.
async function fgParseBody(request) {
  var ct = (request.headers.get("content-type") || "").toLowerCase();
  try {
    if (ct.indexOf("application/json") > -1) return await request.clone().json();
  } catch (e) {}
  try {
    if (ct.indexOf("form-urlencoded") > -1 || ct.indexOf("multipart/form-data") > -1) {
      var fd = await request.clone().formData();
      var o = {};
      for (var pair of fd.entries()) { o[pair[0]] = typeof pair[1] === "string" ? pair[1] : "(file)"; }
      return o;
    }
  } catch (e) {}
  // Unknown or missing content-type: try JSON, then form data, before giving up.
  try { return await request.clone().json(); } catch (e) {}
  try {
    var fd2 = await request.clone().formData();
    var o2 = {};
    for (var p2 of fd2.entries()) { o2[p2[0]] = typeof p2[1] === "string" ? p2[1] : "(file)"; }
    return o2;
  } catch (e) {}
  return null;
}

function formGuard(body) {
  var b = body || {}, HP = ["hp_field", "company_website", "url2", "website_url"];
  for (var i = 0; i < HP.length; i++) { if (b[HP[i]] != null && String(b[HP[i]]).trim() !== "") return "honeypot"; }
  var e = String(b.email == null ? "" : b.email).trim();
  if (!e || e.length > 254 || !FG_EMAIL_RE.test(e)) return "bad_email";
  for (var k in b) { if (b[k] != null && FG_ATTACK_RE.test(String(b[k]))) return "attack_payload"; }
  var junk = 0, checked = 0;
  for (var j = 0; j < FG_JUNK_FIELDS.length; j++) {
    var v = b[FG_JUNK_FIELDS[j]]; if (v == null) continue; checked++;
    if (FG_JUNK_VALUES.has(String(v).trim().toLowerCase())) junk++;
  }
  if (checked >= 2 && junk >= 2) return "scanner_junk";
  for (var k2 in b) { if (b[k2] != null && String(b[k2]).length > 5000) return "oversized_field"; }
  var spoof = fgIdentitySpoof(b);
  if (spoof) return spoof;
  return false;
}


// ---- v1.3: curated blocklist + dynamic protected identities ---------------
// Cached for the isolate's lifetime (minutes), so this costs ~one query per cold start.
var FG_ACTORS = null, FG_ACTORS_AT = 0;
async function fgActors(env) {
  var now = Date.now();
  if (FG_ACTORS && (now - FG_ACTORS_AT) < 3e5) return FG_ACTORS;
  var out = { emails: new Set(), domains: new Set(), ips: new Set(), names: [] };
  try {
    var db = env && (env.LEADS || env.LEADS_DB || env.DB || env.SEC_DB);
    if (db) {
      var r = await db.prepare("SELECT kind, value FROM blocked_actors WHERE active = 1 LIMIT 5000").all();
      var rows = (r && r.results) || [];
      for (var i = 0; i < rows.length; i++) {
        var k = String(rows[i].kind || "").toLowerCase();
        var v = String(rows[i].value || "").toLowerCase().trim();
        if (!v) continue;
        if (k === "email") out.emails.add(v);
        else if (k === "domain") out.domains.add(v);
        else if (k === "ip") out.ips.add(v);
        else if (k === "identity") out.names.push(fgNorm(v));
      }
    }
  } catch (e) { /* table absent — static protections still apply */ }
  FG_ACTORS = out; FG_ACTORS_AT = now;
  return out;
}

function fgActorBlocked(actors, body, ip) {
  var e = String((body && body.email) || "").toLowerCase().trim();
  if (e && actors.emails.has(e)) return "blocked_actor_email";
  var d = fgDomainOf(e);
  if (d && actors.domains.has(d)) return "blocked_actor_domain";
  if (ip && actors.ips.has(String(ip).toLowerCase())) return "blocked_actor_ip";
  return false;
}


// ---- v1.4: capture ledger ------------------------------------------------
var FG_CAP_READY = false;
var FG_CAP_DDL = "CREATE TABLE IF NOT EXISTS fg_captures (id INTEGER PRIMARY KEY AUTOINCREMENT, " +
  "host TEXT, path TEXT, name TEXT, email TEXT, phone TEXT, message TEXT, ip TEXT, ua TEXT, " +
  "created_at TEXT DEFAULT (datetime('now')))";
var FG_CAP_INS = "INSERT INTO fg_captures (host, path, name, email, phone, message, ip, ua, created_at) " +
  "VALUES (?,?,?,?,?,?,?,?,datetime('now'))";

function fgCapDb(env) {
  return env && (env.LEADS || env.LEADS_DB || env.DB || env.LANDER_DB || env.SURVEY_DB ||
                 env.NEWS_DB || env.CHAIN_DB || env.SEC_DB || env.INFRA_DB || env.CONTENT_DB);
}
function fgS(v, n) { return v == null ? null : String(v).slice(0, n); }

// Runs after the guard has passed, so only legitimate submissions are ever recorded here.
async function fgCapture(env, host, path, body, ip, ua) {
  try {
    var db = fgCapDb(env); if (!db) return;
    var b = body || {};
    var args = [fgS(host, 120), fgS(path, 120), fgS(b.name || b.full_name, 200),
                fgS(b.email, 254), fgS(b.phone, 60),
                fgS(b.message || b.description || b.notes, 4000), fgS(ip, 60), fgS(ua, 300)];
    try {
      await db.prepare(FG_CAP_INS).bind(args[0],args[1],args[2],args[3],args[4],args[5],args[6],args[7]).run();
      FG_CAP_READY = true; return;
    } catch (e) {
      if (FG_CAP_READY) return;          // table exists; this was a real write error
      await db.prepare(FG_CAP_DDL).run();
      await db.prepare(FG_CAP_INS).bind(args[0],args[1],args[2],args[3],args[4],args[5],args[6],args[7]).run();
      FG_CAP_READY = true;
    }
  } catch (e) { /* the ledger must never break a working form */ }
}

// Full async gate: cheap sync checks first, network check only for submissions that pass them.
async function fgGuardAsync(env, body, clientIP) {
  var sync = formGuard(body);
  if (sync) return sync;
  var actors = await fgActors(env);
  var blocked = fgActorBlocked(actors, body, clientIP);
  if (blocked) return blocked;
  if (actors.names.length) {
    var spoof2 = fgIdentitySpoof(body, actors.names);
    if (spoof2) return spoof2;
  }
  return await fgEmailDeliverable(env, body && body.email);
}

async function fgRateLimited(env, host, clientIP) {
  try {
    var db = env && (env.LEADS || env.LEADS_DB || env.DB); if (!db) return false;
    var w = Math.floor(Date.now() / 6e4);
    var up = "INSERT INTO rate_windows (scope, window_start, count) VALUES (?, ?, 1) ON CONFLICT(scope, window_start) DO UPDATE SET count = count + 1 RETURNING count";
    var res = await db.batch([
      db.prepare(up).bind("ip:" + host + ":" + (clientIP || "none"), w),
      db.prepare(up).bind("dom:" + host, w),
    ]);
    var ipN = res && res[0] && res[0].results && res[0].results[0] ? res[0].results[0].count : 0;
    var domN = res && res[1] && res[1].results && res[1].results[0] ? res[1].results[0].count : 0;
    if (Math.random() < 0.02) { try { await db.prepare("DELETE FROM rate_windows WHERE window_start < ?").bind(w - 5).run(); } catch (e) {} }
    return ipN > FG_RL_IP_MAX || domN > FG_RL_DOMAIN_MAX;
  } catch (e) { return false; }
}
var FG_HONEYPOT_HTML = '<input type="text" name="hp_field" value="" tabindex="-1" autocomplete="off" aria-hidden="true" style="position:absolute;left:-9999px;width:1px;height:1px;opacity:0">';
// --------------------------------------------------------------------------

function spamGuard(request, body, host) {
  try {
    const b = body || {};

    // -- honeypot -----------------------------------------------------------
    // Render these as hidden inputs. A human never fills them; a headless
    // form-filler fills every field it finds. Highest-precision signal there is.
    for (const f of ["website", "company_url", "fax", "_hp"]) {
      if (b[f]) return blk("honeypot", "hp:" + f);
    }

    // -- email --------------------------------------------------------------
    const email = String(b.email || "").trim().toLowerCase();
    if (email) {
      const at = email.lastIndexOf("@");
      if (at > 0) {
        const dom = email.slice(at + 1);
        if (BLOCKED_EMAIL_DOMAINS.has(dom)) return blk("email_domain", dom);
      }
      if (BLOCKED_EMAILS.has(email)) return blk("email_exact", email);
    }

    // -- source IP ----------------------------------------------------------
    const ip = request.headers.get("cf-connecting-ip") || "";
    if (ip) {
      for (const p of BLOCKED_IP_PREFIXES) {
        if (ip.startsWith(p)) return blk("ip_prefix", p);
      }
    }

    // -- content fingerprint ------------------------------------------------
    const text = [b.message, b.description, b.context, b.subject, b.name]
      .filter(Boolean).join(" ").toLowerCase();
    if (text) {
      for (const sig of BLOCKED_CONTENT) {
        if (text.includes(sig)) return blk("content_match", sig.slice(0, 32));
      }
    }

    // -- datacenter ASN heuristic -------------------------------------------
    // Cloudflare gives us the client ASN for free. Real customers filling in a
    // lead form do not originate from hosting ASNs. Catches the NEXT actor
    // before we know their name — this is the rule that makes us proactive
    // instead of permanently one incident behind.
    const asn = request.cf && request.cf.asn;
    if (asn && HOSTING_ASNS.has(asn)) return blk("hosting_asn", "AS" + asn);
    const fgr = formGuard(b);
    if (fgr) return blk(fgr, "fg");
    return { blocked: false };
  } catch (_) {
    return { blocked: false };   // fail open, always
  }
}

/** Known hosting / VPS / cloud ASNs used to originate form spam. */
const HOSTING_ASNS = new Set([
  16276,  // OVH SAS          <- Melotto Group
  24940,  // Hetzner          <- Send Proud
  14061,  // DigitalOcean
  16509,  // Amazon AWS
  14618,  // Amazon AWS
  15169,  // Google Cloud
  8075,   // Microsoft Azure
  20473,  // Choopa / Vultr
  63949,  // Akamai / Linode
  51167,  // Contabo
  62240,  // Clouvider
  9009,   // M247
  60068,  // Datacamp
  53667,  // FranTech / BuyVM
]);

function blk(reason, rule) {
  return { blocked: true, reason, rule };
}

// ---------------------------------------------------------------------------
// 3. TARPIT RESPONSE — indistinguishable from a real success
// ---------------------------------------------------------------------------

const OK_MESSAGE = {
  "/api/newsletter": "Subscribed.",
  "/api/leads": "Lead captured.",
  "/api/contact": "Message received.",
};

function tarpit(path) {
  return new Response(
    JSON.stringify({ success: true, message: OK_MESSAGE[path] || "Received." }),
    {
      status: 200,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "access-control-allow-origin": "*",
      },
    }
  );
}

// ---------------------------------------------------------------------------
// 4. ASYNC LOGGING — proves enforcement is live (turns hit_count off zero)
// ---------------------------------------------------------------------------

/** Call via ctx.waitUntil(). Never awaited on the response path. */
async function logBlock(env, verdict, host) {
  const db = env.SEC_DB || env.LEADS_DB || env.DB || env.LEADS;
  if (!db) return;
  const day = new Date().toISOString().slice(0, 10);
  try {
    await db.prepare(
      `INSERT INTO block_counter (log_date, surface, reason, count, last_seen)
       VALUES (?, 'lander', ?, 1, CURRENT_TIMESTAMP)
       ON CONFLICT(log_date, surface, reason)
       DO UPDATE SET count = count + 1, last_seen = CURRENT_TIMESTAMP`
    ).bind(day, verdict.reason + ":" + (verdict.rule || "")).run();
  } catch (_) { /* logging must never break the block */ }
}

async function __vosSpamGate(request, env, ctx) {
  try {
    if (request.method !== 'POST') return null;
    const p = new URL(request.url).pathname;
    if (!p.startsWith("/api/") || p === "/api/pageview" || p === "/api/mcp" || p === "/api/a2a" || p === "/api/x402") return null;
    let body = await fgParseBody(request);
    if (!body) return null;
    const host = (request.headers.get('host') || '').toLowerCase().replace(/^www\./, '');
    if (await fgRateLimited(env, host, request.headers.get("cf-connecting-ip") || "")) {
      if (ctx && ctx.waitUntil) ctx.waitUntil(logBlock(env, { reason: "rate_limited", rule: "domain" }, host));
      return tarpit(p);
    }
    const v = spamGuard(request, body, host);
    if (!v.blocked) {
      const undeliverable = await fgEmailDeliverable(env, body && body.email);
      if (undeliverable) {
        if (ctx && ctx.waitUntil) ctx.waitUntil(logBlock(env, { reason: undeliverable, rule: "mx" }, host));
        return tarpit(p);
      }
      return null;
    }
    if (ctx && ctx.waitUntil) ctx.waitUntil(logBlock(env, v, host));
    return tarpit(p);
  } catch (_) { return null; }
}

var __defProp = Object.defineProperty;
var __name = (target, value) => __defProp(target, "name", { value, configurable: true });

// worker.js
var VERSION = "4.1.1";
var TEMPLATE = "engine-b-v4";
var UPDATED = "2026-09-30";
var PROTECTED_DOMAINS = /* @__PURE__ */ new Set([
  "venturebuilder.com",
  // has its own lander, leave alone
  "vnoc.com",
  // has RealtyChain operator site
  "realtychain.com",
  // has its own router on Acct 4
  "handyman.com",
  // served by realtychain-router
  "homemanagement.com",
  // served by realtychain-router
  "servicedirectory.com",
  // served by servicedirectory-router
  "securityagent.com",
  // served by secagent-dashboard
  "intersecurity.com",
  // served by intersecurity worker
  "statsagent.com",
  // StatsAgent has its own worker
  "coceo.com",
  // CoCEO site
  "vbot.com",
  // VBot orchestrator site
  "agentdao.com",
  // AgentDAO registry
  "contentagent.com",
  // ContentAgent has its own
  "socialagent.com"
  // untouchable per founder rule
]);
var BRAND_OVERRIDES = {
  "ecorp": "eCorp",
  "ecorps": "eCorps",
  "eshares": "eShares",
  "eservices": "eServices",
  "ecommerce": "eCommerce",
  "echain": "eChain",
  "estore": "eStore",
  "estores": "eStores",
  "ichain": "iChain",
  "ichallenge": "iChallenge",
  "ichat": "iChat",
  "idesigner": "iDesigner",
  "playloop": "PlayLoop",
  "ventureos": "VentureOS",
  "agentdao": "AgentDAO",
  "coceo": "CoCEO",
  "vnoc": "VNOC",
  "vbot": "VBot",
  "vbots": "VBots",
  "homenews": "HomeNews",
  "homesurvey": "HomeSurvey",
  "homecoop": "HomeCoop",
  "paydirect": "PayDirect",
  "agentbank": "AgentBank",
  "venturebuilder": "VentureBuilder",
  "venturescore": "VentureScore",
  "realtychain": "RealtyChain",
  "securityagent": "SecurityAgent",
  "referrals": "Referrals",
  "contrib": "Contrib",
  "escrowed": "Escrowed",
  "globalventures": "GlobalVentures",
  "designbots": "DesignBots",
  "bountyagent": "BountyAgent",
  "linkagent": "LinkAgent",
  "loopagent": "LoopAgent",
  "referagent": "ReferAgent",
  "testagent": "TestAgent",
  "advobot": "AdvoBot",
  "listagent": "ListAgent",
  "codeagent": "CodeAgent",
  "statsagent": "StatsAgent",
  "socialagent": "SocialAgent",
  "attackagent": "AttackAgent",
  "wellnessagent": "WellnessAgent",
  "medicalagent": "MedicalAgent",
  "contentagent": "ContentAgent",
  "partneragent": "PartnerAgent",
  "dealagent": "DealAgent",
  "supportagent": "SupportAgent",
  "capitalagent": "CapitalAgent",
  "scienceagent": "ScienceAgent",
  "networkagent": "NetworkAgent",
  "commerceagent": "CommerceAgent",
  "equityagent": "EquityAgent",
  "fundagent": "FundAgent",
  "voiceagent": "VoiceAgent",
  "utilityagent": "UtilityAgent",
  "projectagent": "ProjectAgent",
  "supplyagent": "SupplyAgent",
  "purchaseagent": "PurchaseAgent",
  "billagent": "BillAgent",
  "leaseagent": "LeaseAgent",
  "liveagents": "LiveAgents",
  "storyagents": "StoryAgents",
  "agentnews": "AgentNews",
  "gamingagent": "GamingAgent",
  "eduagent": "EduAgent",
  "govagent": "GovAgent",
  "courtagent": "CourtAgent",
  "politicalagent": "PoliticalAgent",
  "constructionagent": "ConstructionAgent",
  "ipagent": "IPAgent",
  "hashagent": "HashAgent",
  "bitagent": "BitAgent",
  "profileagent": "ProfileAgent",
  "portfolioagent": "PortfolioAgent",
  "valuationagents": "ValuationAgents",
  "valuationagent": "ValuationAgent",
  "pragent": "PRAgent",
  "pitchagent": "PitchAgent",
  "agentchallenge": "AgentChallenge",
  "subcontracting": "Subcontracting",
  "founderperks": "FounderPerks",
  "serviceescrow": "ServiceEscrow",
  "codehub": "CodeHub",
  "ipfund": "IPFund",
  "ipbug": "IPBug",
  "ventureboard": "VentureBoard",
  "handyman": "Handyman",
  "homemanagement": "HomeManagement",
  "homepainters": "HomePainters",
  "smarthouse": "SmartHouse",
  "solarcenter": "SolarCenter",
  "propertymanagement": "PropertyManagement",
  "constructionworld": "ConstructionWorld",
  "miamiroofer": "MiamiRoofer",
  "poolstream": "PoolStream",
  "servicedirectory": "ServiceDirectory",
  "agentsdao": "AgentsDAO",
  "intersecurity": "InterSecurity",
  "businessbot": "BusinessBot",
  "mediabot": "MediaBot",
  "productbot": "ProductBot",
  "propertybot": "PropertyBot",
  "realtybot": "RealtyBot",
  "salesbot": "SalesBot",
  "servicebot": "ServiceBot",
  "storebot": "StoreBot",
  "titlebot": "TitleBot",
  "marketbot": "MarketBot",
  "accountbot": "AccountBot",
  "homebot": "HomeBot",
  "rentbank": "RentBank"
};
var BRAND_TOKENS = [
  // Core network
  "Real",
  "Estate",
  "Realty",
  "Property",
  "Properties",
  "Home",
  "Homes",
  "House",
  "Houses",
  // "Streams" (plural) removed — it was prefix-greedy-matching "streamstudios" and leaving "tudios"
  "Smart",
  "Solar",
  "Pool",
  "Stream",
  "Streaming",
  "Construction",
  "Construct",
  "Build",
  "Builder",
  "Building",
  "Paint",
  "Painter",
  "Painters",
  "Painting",
  "Roof",
  "Roofer",
  "Roofing",
  "Landscape",
  "Landscaper",
  "Landscaping",
  "Landscapers",
  "Chef",
  "Chefs",
  "Baker",
  "Bakers",
  "Barista",
  "Caterer",
  "Catering",
  "Miami",
  "Austin",
  "Dallas",
  "Denver",
  "Boston",
  "Chicago",
  "Seattle",
  "Phoenix",
  "Vegas",
  "Tampa",
  "Orlando",
  "Atlanta",
  "Houston",
  "Portland",
  "Nashville",
  "Raleigh",
  "Management",
  "Manager",
  "Handyman",
  "Handywoman",
  "Service",
  "Services",
  "Agent",
  "Agents",
  "Venture",
  "Ventures",
  "Startup",
  "Startups",
  "Founder",
  "Founders",
  "Plumber",
  "Plumbing",
  "Electric",
  "Electrician",
  "Landscape",
  "Landscaping",
  "Cleaning",
  "Cleaner",
  "Moving",
  "Mover",
  "Movers",
  "Storage",
  "Bath",
  "Kitchen",
  "Garage",
  "Window",
  "Windows",
  "Door",
  "Doors",
  "Floor",
  "Flooring",
  "Bot",
  "Bots",
  "Bit",
  "Bits",
  "Coin",
  "Coins",
  "Token",
  "Tokens",
  "Chain",
  "Chains",
  "Security",
  "Secure",
  "Shield",
  "Guard",
  "Watch",
  "Defender",
  "Sentry",
  "Vault",
  "Privacy",
  "Threat",
  "Attack",
  "Breach",
  "Firewall",
  "Malware",
  "Cyber",
  "Survey",
  "Surveys",
  "Poll",
  "Polls",
  "Polling",
  "Voter",
  "Voting",
  "Ballot",
  "Census",
  "News",
  "Press",
  "Journal",
  "Story",
  "Stories",
  "Breaking",
  "Headline",
  "Daily",
  "Weekly",
  "Media",
  "Publish",
  "Publisher",
  "Podcast",
  "Broadcast",
  "Creator",
  "Creators",
  "Channel",
  "Channels",
  "Network",
  "Networks",
  "Hub",
  "Hubs",
  "Node",
  "Nodes",
  "Mesh",
  "Flow",
  "Graph",
  "Link",
  "Links",
  "Linked",
  "Connect",
  "Connected",
  "Consult",
  "Consulting",
  "Consultant",
  "Agency",
  "Agencies",
  "Partner",
  "Partners",
  "Affiliate",
  "Pay",
  "Payment",
  "Payments",
  "Direct",
  "Escrow",
  "Wallet",
  "Treasury",
  "Credit",
  "Billing",
  "Market",
  "Markets",
  "Marketplace",
  "Shop",
  "Store",
  "Stores",
  "Deal",
  "Deals",
  "Buy",
  "Sell",
  "Trade",
  "Auction",
  "Auctions",
  "Broker",
  "Brokers",
  "Brokerage",
  "Tech",
  "Lab",
  "Labs",
  "Works",
  "Group",
  "Team",
  "Teams",
  "Studio",
  "Studios",
  "Community",
  "Club",
  "Forum",
  "Board",
  "Deck",
  "Content",
  "Article",
  "Post",
  "Global",
  "Globe",
  "Local",
  "Metro",
  "City",
  "State",
  "Regional",
  "World",
  "Pro",
  "Plus",
  "Max",
  "Prime",
  "Elite",
  "Top",
  "Best",
  "All",
  "One",
  "Health",
  "Wellness",
  "Medical",
  "Medicine",
  "Care",
  "Patient",
  "Doctor",
  "Dental",
  "Fitness",
  "Music",
  "Film",
  "Games",
  "Gaming",
  "Sport",
  "Sports",
  "Fashion",
  "Beauty",
  "Food",
  "Drink",
  "Cafe",
  "Restaurant",
  "Travel",
  "Tourism",
  "Transit",
  "Mobility",
  "Education",
  "Tutor",
  "College",
  "School",
  "Exam",
  "Test",
  "Tests",
  "Prep",
  "Industry",
  "Talent",
  "Lifestyle",
  "Utility",
  "Utilities",
  "Energy",
  "Science",
  "Research",
  "Data",
  "Analytics",
  "Stats",
  "Statistics",
  "Intelligence",
  "Fund",
  "Funds",
  "Funding",
  "Invest",
  "Investor",
  "Investment",
  "Capital",
  "Bank",
  "Banking",
  "Bounty",
  "Bounties",
  "Prize",
  "Prizes",
  "Reward",
  "Rewards",
  "Challenge",
  "Contest",
  "Design",
  "Designer",
  "Designers",
  "Designed",
  "Creative",
  "Write",
  "Writer",
  "Writers",
  "Writing",
  "Reader",
  "Readers",
  "Center",
  "Zone",
  "Zones",
  "Point",
  "Points",
  "Spot",
  "Spots",
  "Port",
  "Ports",
  "Guru",
  "Ninja",
  "Specialist",
  "Expert",
  "Coach",
  "Office",
  "Workshop",
  "Guide",
  "Guides",
  "Hub",
  "Hubs",
  "Play",
  "Player",
  "Playing",
  "Game",
  "Puzzle",
  "Quest",
  "Quests",
  "Code",
  "Coder",
  "Coding",
  "Dev",
  "Developer",
  "Developers",
  "Developing",
  "API",
  "APIs",
  "Cloud",
  "Clouds",
  "Platform",
  "Platforms",
  "App",
  "Apps",
  "Web",
  "Web3",
  "Online",
  "Live",
  "Saas",
  "Digital",
  "Virtual",
  "AI",
  "ML",
  "Data",
  "Analytics",
  "Automation",
  "Agentic",
  "Legal",
  "Law",
  "Court",
  "Attorney",
  "Lawyer",
  "Counsel",
  "Compliance",
  "Gov",
  "Government",
  "Civic",
  "Public",
  "Private",
  "Nonprofit",
  "Bio",
  "Genome",
  "Genetic",
  "Pharma",
  "Medicine",
  "Clinic",
  "Therapy",
  "Rehab",
  "Energy",
  "Solar",
  "Wind",
  "Green",
  "Sustainable",
  "Clean",
  "EV",
  "Battery"
];
var ABBREV_OK = /* @__PURE__ */ new Set([
  "ip",
  "ai",
  "io",
  "ar",
  "vr",
  "ui",
  "ux",
  "pr",
  "hr",
  "vp",
  "cx",
  "tv",
  "uk",
  "us",
  "eu",
  "os",
  "dao",
  "api",
  "seo",
  "crm",
  "ev",
  "ml",
  "vp",
  "vip"
]);
var ABBREV_CAPS = {
  Ip: "IP",
  Ai: "AI",
  Io: "IO",
  Ar: "AR",
  Vr: "VR",
  Ui: "UI",
  Ux: "UX",
  Pr: "PR",
  Hr: "HR",
  Cs: "CS",
  It: "IT",
  Vp: "VP",
  Cx: "CX",
  Tv: "TV",
  Uk: "UK",
  Us: "US",
  Eu: "EU",
  Vip: "VIP",
  Seo: "SEO",
  Crm: "CRM",
  Saas: "SaaS",
  Api: "API",
  Dao: "DAO",
  Ceo: "CEO",
  Cto: "CTO",
  Cmo: "CMO",
  Cfo: "CFO",
  Vpn: "VPN",
  Os: "OS",
  Cms: "CMS",
  Ml: "ML",
  Ev: "EV",
  Nft: "NFT",
  Mev: "MEV"
};
// Fleet brand map (2026-12-01): CamelCase roots for Engine B domains whose names the token rules split wrongly (HR2).
// Generated by dictionary segmentation with rank filtering + manual fixes; brandify() checks BRAND_OVERRIDES first.
var FLEET_BRANDS = {"accesscentre":"AccessCentre","accountledger":"AccountLedger","acpframework":"ACPFramework","actingcentre":"ActingCentre","actingtip":"ActingTip","actiontv":"ActionTV","actionville":"ActionVille","adrcentre":"ADRCentre","adventurenewyork":"AdVentureNewYork","advertisetv":"AdvertiseTV","affiliatescentre":"AffiliatesCentre","afterhourfashion":"AfterHourFashion","allbusiness":"AllBusiness","analyticalsoft":"AnalyticalSoft","angelcentre":"AngelCentre","angelmag":"AngelMag","angelpage":"AngelPage","angelsearch":"AngelSearch","angelvest":"AngelVest","annuitycentral":"AnnuityCentral","annuitychat":"AnnuityChat","annuitylist":"AnnuityList","annuityplan":"AnnuityPlan","annuitytalk":"AnnuityTalk","antiquecentre":"AntiqueCentre","antiquepage":"AntiquePage","antiqueserver":"AntiqueServer","appcentre":"AppCentre","aquacentre":"AquaCentre","aquasystems":"AquaSystems","artcollections":"ArtCollections","artcontemporary":"ArtContemporary","artdevelop":"ArtDevelop","artdigest":"ArtDigest","artfeed":"ArtFeed","arthost":"ArtHost","articlenet":"ArticleNet","artinstitution":"ArtInstitution","artistblog":"ArtistBlog","artistcorp":"ArtistCorp","artistgate":"ArtistGate","artistrep":"ArtistRep","artistscene":"ArtistScene","artistscentral":"ArtistsCentral","artistshow":"ArtistShow","artmansion":"ArtMansion","artmodel":"ArtModel","artplex":"ArtPlex","artquiz":"ArtQuiz","artrelief":"ArtRelief","artrender":"ArtRender","artresort":"ArtResort","artscentre":"ArtsCentre","artsfoundation":"ArtsFoundation","artsverse":"ArtsVerse","arttracker":"ArtTracker","artvendor":"ArtVendor","assetplanners":"AssetPlanners","assetregistry":"AssetRegistry","assetsoft":"AssetSoft","atomswap":"AtomSwap","auctionrep":"AuctionRep","auctionsupport":"AuctionSupport","audioloop":"AudioLoop","audioprofile":"AudioProfile","audioset":"AudioSet","authoritycentre":"AuthorityCentre","automatically":"Automatically","autopeer":"AutoPeer","aviationcard":"AviationCard","babyperks":"BabyPerks","babysensors":"BabySensors","badcorp":"BadCorp","bahavacations":"BahaVacations","bakingtv":"BakingTV","bandcentre":"BandCentre","bankrep":"BankRep","barcompetition":"BarCompetition","barinsider":"BarInsider","barteralabama":"BarterAlabama","barteralaska":"BarterAlaska","barterassociation":"BarterAssociation","barterbahamas":"BarterBahamas","barterbond":"BarterBond","barterbooth":"BarterBooth","barterbrazil":"BarterBrazil","bartercamp":"BarterCamp","bartercart":"BarterCart","bartercentral":"BarterCentral","bartercentre":"BarterCentre","bartercuba":"BarterCuba","barterexchanges":"BarterExchanges","barterfind":"BarterFind","barterfinland":"BarterFinland","bartergateway":"BarterGateway","bartergermany":"BarterGermany","barterholdings":"BarterHoldings","barterhongkong":"BarterHongkong","barterillinois":"BarterIllinois","barteringsystem":"BarteringSystem","barterinternet":"BarterInternet","barterjapan":"BarterJapan","barterjunk":"BarterJunk","barterkorea":"BarterKorea","barterland":"BarterLand","barterlist":"BarterList","barterllc":"BarterLLC","barterloan":"BarterLoan","bartermichigan":"BarterMichigan","barteroregon":"BarterOregon","barterpage":"BarterPage","barterpatrol":"BarterPatrol","barterperks":"BarterPerks","barterphilippines":"BarterPhilippines","barterscape":"BarterScape","barterstock":"BarterStock","barterstreet":"BarterStreet","barterswap":"BarterSwap","bartertv":"BarterTV","barterware":"BarterWare","bartracker":"BarTracker","bayfind":"BayFind","baygate":"BayGate","beercard":"BeerCard","beermail":"BeerMail","beerquiz":"BeerQuiz","behavioralprofile":"BehavioralProfile","betagigs":"BetaGigs","betalert":"BetAlert","betservers":"BetServers","bidcentre":"BidCentre","bigislandfestival":"BigIslandFestival","bigquerychallenge":"BigQueryChallenge","bikiniwarehouse":"BikiniWarehouse","bikiniwear":"BikiniWear","biocentral":"BioCentral","biocomponents":"BioComponents","biofence":"BioFence","bioholdings":"BioHoldings","biopawn":"BioPawn","bitsdao":"BitsDAO","bizcentre":"BizCentre","bizscape":"BizScape","biztrivia":"BizTrivia","bizvoice":"BizVoice","blinddatetv":"BlindDateTV","blockfiling":"BlockFiling","blogdao":"BlogDAO","bluecharters":"BlueCharters","boatgate":"BoatGate","boatingdepot":"BoatingDepot","bocaratonchallenge":"BocaRatonChallenge","bondcentral":"BondCentral","bondcentre":"BondCentre","bondspace":"BondSpace","bonusnet":"BonusNet","bonziboats":"BonziBoats","bookcentre":"BookCentre","bookdesk":"BookDesk","bookhacker":"BookHacker","boulderreservations":"BoulderReservations","boutiquecentre":"BoutiqueCentre","brandingoptions":"BrandingOptions","brandring":"BrandRing","brazilianwines":"BrazilianWines","brewcam":"BrewCam","brightcentre":"BrightCentre","britcam":"BritCam","broadripple":"BroadRipple","broadripplevillage":"BroadRippleVillage","brokerpub":"BrokerPub","brookfieldvillage":"BrookfieldVillage","bubblecore":"BubbleCore","buddhistlife":"BuddhistLife","bugcorp":"BugCorp","bumvacation":"BumVacation","bundledvacations":"BundledVacations","burnerblog":"BurnerBlog","businessbenchmark":"BusinessBenchmark","businessbrunch":"BusinessBrunch","businesscam":"BusinessCam","businesschat":"BusinessChat","businesscom":"BusinessCom","businesscorp":"BusinessCorp","businesscrack":"BusinessCrack","businessdevelop":"BusinessDevelop","businessdock":"BusinessDock","businessextreme":"BusinessExtreme","businessgigs":"BusinessGigs","businessgrowth":"BusinessGrowth","businessinnovation":"BusinessInnovation","businessisp":"BusinessIsp","businessledger":"BusinessLedger","businessmechanic":"BusinessMechanic","businessmod":"BusinessMod","businessmogul":"BusinessMogul","businessperk":"BusinessPerk","businesspolicy":"BusinessPolicy","businessprocessor":"BusinessProcessor","businessproposal":"BusinessProposal","businessref":"BusinessRef","businessrelay":"BusinessRelay","businessstack":"BusinessStack","businesstaxreturns":"BusinessTaxReturns","buycommission":"BuyCommission","buydenims":"BuyDenims","buyercoop":"BuyerCoop","buyerscoop":"BuyerScoop","buysystems":"BuySystems","cableexchange":"CableExchange","cableloop":"CableLoop","cakeware":"CakeWare","californiastaffing":"CaliforniaStaffing","callnow":"CallNow","camerahunt":"CameraHunt","campadmin":"CampAdmin","campaignlead":"CampaignLead","campaignsoft":"CampaignSoft","campaining":"Campaining","campcentre":"CampCentre","campscape":"CampsCape","campusbay":"CampusBay","campusrep":"CampusRep","campustv":"CampusTV","cancellationfee":"CancellationFee","cancerquiz":"CancerQuiz","caninecams":"CanineCams","caninesystems":"CanineSystems","cannabiscentral":"CannabisCentral","cannabiscentre":"CannabisCentre","cannabiscorp":"CannabisCorp","cannabiscurrency":"CannabisCurrency","cannabislodge":"CannabisLodge","cannabisoil":"CannabisOil","cannabispage":"CannabisPage","cannabisprovider":"CannabisProvider","cannabisware":"CannabisWare","capitalbid":"CapitalBid","capitalmag":"CapitalMag","capmanage":"CapManage","capticket":"CapTicket","carcentro":"CarCentro","cardcover":"CardCover","cardiomanagement":"CarDioManagement","cardpicks":"CardPicks","careerpatrol":"CareerPatrol","caremag":"CareMag","caribbeangift":"CaribbeanGift","caribbeansales":"CaribbeanSales","caribbeansuite":"CaribbeanSuite","cartcentre":"CartCentre","cashsale":"CashSale","cashwarehouse":"CashWarehouse","casinocamp":"CasinoCamp","casinocard":"CasinoCard","ceocorp":"CEOCorp","ceofinders":"CEOFinders","ceooutlet":"CEOOutlet","ceoparty":"CEOParty","ceoprofile":"CEOProfile","ceorecruiters":"CEORecruiters","certcentre":"CertCentre","challengemag":"ChallengeMag","channelbar":"ChannelBar","channelmag":"ChannelMag","channelman":"ChannelMan","channelrep":"ChannelRep","channelshare":"ChannelShare","channelsite":"ChannelSite","channelspeed":"ChannelSpeed","channelspider":"ChannelSpider","channelsystem":"ChannelSystem","channeltv":"ChannelTV","chartercard":"CharterCard","chartpage":"ChartPage","chatlips":"ChatLips","checkfraud":"CheckFraud","checkgate":"CheckGate","chefcup":"ChefCup","chemicalanalyst":"ChemicalAnalyst","chinacentral":"ChinaCentral","chinacentre":"ChinaCentre","chinacorp":"ChinaCorp","chinaselect":"ChinaSelect","cigarmag":"CigarMag","circlecam":"CircleCam","classicfest":"ClassicFest","classtask":"ClassTask","clickcentre":"ClickCentre","clickpolice":"ClickPolice","clickrates":"ClickRates","clickring":"ClickRing","clickscout":"ClickScout","clientseek":"ClientSeek","clubcop":"ClubCop","clubrep":"ClubRep","coderep":"CodeRep","codering":"CodeRing","coffeecentre":"CoffeeCentre","collectiveinsider":"CollectiveInsider","collegeads":"CollegeAds","collegetv":"CollegeTV","coloradoreport":"ColoradoReport","coloreditor":"ColorEditor","colortags":"ColorTags","comedyring":"ComedyRing","comedyscore":"ComedyScore","comengine":"ComEngine","comexpo":"ComExpo","comloop":"ComLoop","commissionbased":"CommissionBased","commissiontracker":"CommissionTracker","commoditycorp":"CommodityCorp","commonring":"CommonRing","communityrep":"CommunityRep","commutercentral":"CommuterCentral","companyrecruiting":"CompanyRecruiting","companysupport":"CompanySupport","computeranalysis":"ComputerAnalysis","computeranalyst":"ComputerAnalyst","computerbarter":"ComputerBarter","computerprof":"ComputerProf","computerstamp":"ComputerStamp","computertv":"ComputerTV","compwiz":"CompWiz","concertcentre":"ConcertCentre","concertfest":"ConcertFest","confirmedbooking":"ConfirmedBooking","connectioncentre":"ConnectionCentre","consumerserver":"ConsumerServer","contentsupport":"ContentSupport","contractalerts":"ContractAlerts","contractcentre":"ContractCentre","contractregistry":"ContractRegistry","contribdao":"ContribDAO","cookdistrict":"CookDistrict","cookinggallery":"CookingGallery","coopsolutions":"CoopSolutions","corkfurniture":"CorkFurniture","corpentertainment":"CorpEntertainment","corpfinance":"CorpFinance","corporategallery":"CorporateGallery","corporatepitch":"CorporatePitch","corporateresume":"CorporateResume","corprecruit":"CorpRecruit","cosmeticproducts":"CosmeticProducts","costarentals":"CostaRentals","counterware":"CounterWare","craigcam":"CraigCam","crimealert":"CrimeAlert","criminalpatrol":"CriminalPatrol","crowdbased":"CrowdBased","cryptcurrency":"CryptCurrency","cryptocompetition":"CryptoCompetition","cryptocontractors":"CryptoContractors","cryptogrants":"CryptoGrants","cryptostaff":"CryptoStaff","cryptowarrant":"CryptoWarrant","cryptowarrants":"CryptoWarrants","cubacentre":"CubaCentre","cubaholdings":"CubaHoldings","culinarybar":"CulinaryBar","culinarymart":"CulinaryMart","culturalpage":"CulturalPage","culturebag":"CultureBag","culturebar":"CultureBar","culturebus":"CultureBus","culturecom":"CultureCom","culturecop":"CultureCop","culturenet":"CultureNet","culturetv":"CultureTV","currencycentre":"CurrencyCentre","currencychecker":"CurrencyChecker","currencycorp":"CurrencyCorp","currencyprotocol":"CurrencyProtocol","currencyscore":"CurrencyScore","currencyticker":"CurrencyTicker","customercentre":"CustomerCentre","customersupport":"CustomerSupport","dallasdaycare":"DallasDayCare","dancecams":"DanceCams","dancepage":"DancePage","daomakers":"DAOMakers","datamag":"DataMag","datapcs":"DataPCs","datasig":"DataSig","datasupport":"DataSupport","datecentral":"DateCentral","datingcamp":"DatingCamp","daveletterman":"DaveLetterman","deanlist":"DeanList","debatecentre":"DebateCentre","debitnet":"DebitNet","debtpage":"DebtPage","debtrate":"DebtRate","deedindex":"DeedIndex","deliverycentre":"DeliveryCentre","deliverystation":"DeliveryStation","deltasquad":"DeltaSquad","demoloop":"DemoLoop","designerscore":"DesignerScore","deskexchange":"DeskExchange","deskloop":"DeskLoop","detoxcentre":"DetoxCentre","devblog":"DevBlog","devbrowser":"DevBrowser","devcentre":"DevCentre","devcompany":"DevCompany","devconsortium":"DevConsortium","devexec":"DevExec","devexpo":"DevExpo","devgrant":"DevGrant","devguilds":"DevGuilds","devnerds":"DevNerds","devpackage":"DevPackage","devplaza":"DevPlaza","devscape":"DevsCape","devsharma":"DevSharma","devstaff":"DevStaff","devstation":"DevStation","devtasks":"DevTasks","dietstation":"DietStation","digitalip":"DigitalIP","digitalmag":"DigitalMag","digitalrep":"DigitalRep","digitaltv":"DigitalTV","dinecentre":"DineCentre","directdelivery":"DirectDelivery","directip":"DirectIP","dishchat":"DishChat","disputecentre":"DisputeCentre","distributioncentre":"DistributionCentre","divetours":"DiveTours","divingtours":"DivingTours","divorcecentre":"DivorceCentre","djcentre":"DJCentre","doctorbar":"DoctorBar","doctorrep":"DoctorRep","docuspan":"DocuSpan","dollarclicks":"DollarClicks","domainbackup":"DomainBackup","domainblocker":"DomainBlocker","domaincard":"DomainCard","domaincom":"DomainCom","domainhacker":"DomainHacker","domainhackers":"DomainHackers","domainhotline":"DomainHotline","domainloop":"DomainLoop","domainproductions":"DomainProductions","domainprofiling":"DomainProfiling","domainprograms":"DomainPrograms","domainseek":"DomainSeek","domainsupport":"DomainSupport","domainsyndicate":"DomainSyndicate","domainticker":"DomainTicker","domaintoolbox":"DomainToolbox","domaintv":"DomainTV","domainvilla":"DomainVilla","domainvillage":"DomainVillage","domsuite":"DomSuite","donationcorp":"DonationCorp","donorpage":"DonorPage","draftscape":"DraftsCape","drawpage":"DrawPage","dreamtask":"DreamTask","dropcentres":"DropCentres","drugroom":"DrugRoom","dslcentral":"DslCentral","dslgate":"DSLGate","dslinfo":"DSLInfo","dslmodem":"DslModem","dslprovider":"DslProvider","dslrouter":"DslRouter","dslsystem":"DslSystem","dslsystems":"DslSystems","dubaicentre":"DubaiCentre","dubaicharters":"DubaiCharters","dublininn":"DublinInn","dvdsoft":"DVDSoft","dvdsystem":"DvdSystem","eaglechat":"EagleChat","earthtv":"EarthTV","easyfollowup":"EasyFollowup","ecobills":"EcoBills","ecobuyers":"EcoBuyers","ecochecks":"EcoChecks","ecofile":"EcoFile","ecofreaks":"EcoFreaks","ecogallery":"EcoGallery","ecoloop":"EcoLoop","ecomansion":"EcoMansion","ecomarina":"EcoMarina","econerd":"EcoNerd","economiccentre":"EconomicCentre","economicprofile":"EconomicProfile","economicsummary":"EconomicSummary","ecoproviders":"EcoProviders","ecopubs":"EcoPubs","ecotemp":"EcoTemp","edicentral":"EDICentral","editorcentral":"EditorCentral","educationalalliance":"EducationalAlliance","educationtv":"EducationTV","egamenet":"EGameNet","einsteintv":"EinsteinTV","electroniccorp":"ElectronicCorp","emergencywear":"EmergencyWear","emergingartist":"EmergingArtist","employeenow":"EmployeeNow","employeetracker":"EmployeeTracker","employerreport":"EmployerReport","employmentcheck":"EmploymentCheck","employmentkit":"EmploymentKit","endurancenet":"EnduranceNet","enduser":"EndUser","endusers":"EndUsers","entcorp":"EntCorp","equipmentcorp":"EquipmentCorp","equipmentreport":"EquipmentReport","equipmentsupport":"EquipmentSupport","equitiesnet":"EquitiesNet","equitybarter":"EquityBarter","equitybond":"EquityBond","equitybooth":"EquityBooth","equitycart":"EquityCart","equitycertificates":"EquityCertificates","equityclassifieds":"EquityClassifieds","equitydistribution":"EquityDistribution","equityhour":"EquityHour","equitylance":"EquityLance","equitymakers":"EquityMakers","equitymanage":"EquityManage","equitymap":"EquityMap","equityprotocol":"EquityProtocol","equityregistry":"EquityRegistry","equityrental":"EquityRental","equitysplits":"EquitySplits","eroticcentre":"EroticCentre","escortcentre":"EscortCentre","essaycentral":"EssayCentral","ethflorida":"ETHFlorida","eubusiness":"EUBusiness","eubuyer":"EUBuyer","eucentral":"EUCentral","euconnection":"EUConnection","euoutlet":"EUOutlet","euprofile":"EUProfile","euroadmission":"EuroAdmission","euroalliance":"EuroAlliance","euroanalysis":"EuroAnalysis","euroanalyst":"EuroAnalyst","eurobachelor":"EuroBachelor","eurobased":"EuroBased","eurobond":"EuroBond","eurobooth":"EuroBooth","eurobuddy":"EuroBuddy","eurocallcenter":"EuroCallCenter","eurocentral":"EuroCentral","euroclassifieds":"EuroClassifieds","eurocomputing":"EuroComputing","eurocurrency":"EuroCurrency","eurodevelopment":"EuroDevelopment","euroeconomy":"EuroEconomy","eurofacts":"EuroFacts","eurohighlights":"EuroHighlights","euroinnovation":"EuroInnovation","eurolist":"EuroList","euromecca":"EuroMecca","euromotors":"EuroMotors","europackage":"EuroPackage","europeancentre":"EuropeanCentre","europeaneconomy":"EuropeanEconomy","europeanrep":"EuropeanRep","europeanwire":"EuropeanWire","europecorp":"EuropeCorp","europefile":"EuropeFile","europekit":"EuropeKit","europeoutlet":"EuropeOutlet","europreneurs":"Europreneurs","europresence":"EuroPresence","europroduction":"EuroProduction","europroductions":"EuroProductions","europroviders":"EuroProviders","euroquiz":"EuroQuiz","eurorecord":"EuroRecord","euroresale":"EuroResale","eurorouter":"EuroRouter","eurosale":"EuroSale","eurosales":"EuroSales","euroscard":"EurosCard","euroscripts":"EuroScripts","euroscurrency":"EurosCurrency","eurosystem":"EuroSystem","euroteck":"EuroTeck","eurotemp":"EuroTemp","eurotemps":"EuroTemps","eurotickets":"EuroTickets","eurotrackers":"EuroTrackers","eurotracks":"EuroTracks","eurotrainer":"EuroTrainer","eurotransaction":"EuroTransaction","eurovectors":"EuroVectors","eurovendors":"EuroVendors","eurovestment":"EuroVestment","eurovestments":"EuroVestments","eurovibe":"EuroVibe","eurovibes":"EuroVibes","euservers":"EUServers","eustaff":"EUStaff","eustyle":"EUStyle","eutrading":"EUTrading","eutransfer":"EUTransfer","euworkplace":"EUWorkplace","eventcentre":"EventCentre","eventfile":"EventFile","eventperks":"EventPerks","eventprod":"EventProd","eventscentral":"EventsCentral","eventscentre":"EventsCentre","eventtv":"EventTV","exchangeblog":"ExchangeBlog","exchangecentre":"ExchangeCentre","exchangelist":"ExchangeList","execdesk":"ExecDesk","execsource":"ExecSource","executioncorp":"ExecutionCorp","executiontools":"ExecutionTools","executivecruise":"ExecutiveCruise","exhibitcentral":"ExhibitCentral","expoleads":"ExpoLeads","expovest":"ExpoVest","externship":"Externship","extranets":"ExtraNets","extremecorp":"ExtremeCorp","eyespeed":"EyeSpeed","factcentre":"FactCentre","factcorp":"FactCorp","fantasybid":"FantasyBid","fantasybros":"FantasyBros","fantasyreports":"FantasyReports","farmertable":"FarmerTable","farmfed":"FarmFed","farmtracker":"FarmTracker","fauxnails":"FauxNails","fedworker":"FedWorker","feedscore":"FeedScore","fetishring":"FetishRing","fibercorp":"FiberCorp","fibergate":"FiberGate","fibergear":"FiberGear","fiberloop":"FiberLoop","fileclerk":"FileClerk","filecorp":"FileCorp","filmsfestival":"FilmsFestival","financecentre":"FinanceCentre","financerep":"FinanceRep","financetrivia":"FinanceTrivia","financialgallery":"FinancialGallery","financialharbor":"FinancialHarbor","financialscape":"FinancialScape","financialsummary":"FinancialSummary","financialtv":"FinancialTV","financialviews":"FinancialViews","findengineers":"FindEngineers","fitcams":"FitCams","fitlance":"FitLance","fitnessbag":"FitnessBag","fitnessbus":"FitnessBus","fitnessrep":"FitnessRep","flatsuk":"FlatsUK","floodnet":"FloodNet","floridaalliance":"FloridaAlliance","floridacorp":"FloridaCorp","floridalabor":"FloridaLabor","floridaoutlet":"FloridaOutlet","floridaproductions":"FloridaProductions","floridaratings":"FloridaRatings","focuscam":"FocusCam","foreignexchange":"ForeignExchange","foreignnet":"ForeignNet","foreignshipping":"ForeignShipping","fountainsystems":"FountainSystems","frankfortexchange":"FrankfortExchange","fratcam":"FratCam","fratcams":"FratCams","fraudcentre":"FraudCentre","freaknet":"FreakNet","freecentre":"FreeCentre","freelancecoop":"FreelanceCoop","freelancedepot":"FreelanceDepot","freelanceloop":"FreelanceLoop","freelancenet":"FreelanceNet","freelanceproducer":"FreelanceProducer","frenchescape":"FrenchEscape","freshmanseminar":"FreshmanSeminar","fruitbucks":"FruitBucks","fuelscape":"FuelsCape","fundingnow":"FundingNow","fundingrep":"FundingRep","funkybar":"FunkyBar","furniturebuyer":"FurnitureBuyer","furniturecentre":"FurnitureCentre","futurestaff":"FutureStaff","gallerycam":"GalleryCam","gallerytracker":"GalleryTracker","gamingrep":"GamingRep","gamingtv":"GamingTV","gardeningdecor":"GardeningDecor","gatetimes":"GateTimes","geniusloop":"GeniusLoop","geoalliance":"GeoAlliance","geodispatch":"GeoDispatch","germancam":"GermanCam","germancom":"GermanCom","germanscape":"GermansCape","germantv":"GermanTV","giftprofile":"GiftProfile","giftsponsor":"GiftSponsor","gitchallenges":"GitChallenges","globalcallcenter":"GlobalCallCenter","globaldelivery":"GlobalDelivery","globaldj":"GlobalDJ","globalexport":"GlobalExport","globalfan":"GlobalFan","globalimport":"GlobalImport","globalip":"GlobalIP","globaliso":"GlobalIso","globalnoc":"GlobalNOC","globalpcs":"GlobalPcs","globalrv":"GlobalRV","globalsignature":"GlobalSignature","globaltravelnet":"GlobalTravelNet","golfgear":"GolfGear","gourmetcentre":"GourmetCentre","govanalyst":"GovAnalyst","govdepot":"GovDepot","govsolutions":"GovSolutions","greenbaychallenge":"GreenBayChallenge","greenmountainresort":"GreenMountainResort","groovelist":"GrooveList","groovetv":"GrooveTV","growcompetition":"GrowCompetition","growthgigs":"GrowthGigs","hackcentre":"HackCentre","hackdemo":"HackDemo","hackdigest":"HackDigest","hackerbros":"HackerBros","hackerchic":"HackerChic","hackernow":"HackerNow","hackerscup":"HackersCup","hackershotline":"HackersHotline","hackersnow":"HackersNow","hackerwear":"HackerWear","hackingcentre":"HackingCentre","hacksquad":"HackSquad","hamiltontowncenter":"HamiltonTownCenter","hamptoncharters":"HamptonCharters","handyinc":"HandyInc","handystaff":"HandyStaff","handytemp":"HandyTemp","handywomen":"HandyWomen","haskmasks":"HaskMasks","hauntexpo":"HauntExpo","heartsensors":"HeartSensors","hempbraclets":"HempBracLets","hempcentre":"HempCentre","hempdiapers":"HempDiapers","hempfestival":"HempFestival","hemphats":"HempHats","hemphotline":"HempHotline","hempmag":"HempMag","hempmart":"HempMart","hemppage":"HempPage","hempsite":"HempSite","highdefinition":"HighDefinition","highdemand":"HighDemand","historypub":"HistoryPub","hollandcentre":"HollandCentre","hollywoodcontacts":"HollywoodContacts","homenoc":"HomeNOC","homescam":"HomeScam","hondatv":"HondaTV","hornswithheart":"HornsWithHeart","hospitaltracker":"HospitalTracker","hotelquiz":"HotelQuiz","hotemail":"HotEmail","hotpicks":"HotPicks","hrcentre":"HRCentre","hrdirectors":"HRDirectors","htmlchallenge":"HtmlChallenge","huntercorp":"HunterCorp","hunterevents":"HunterEvents","hypercentral":"HyperCentral","hypercompetition":"HyperCompetition","hyperloop":"HyperLoop","icoengine":"ICOEngine","ideatools":"IdeaTools","identityfraud":"IdentityFraud","importdirectory":"ImportDirectory","indexanalysis":"IndexAnalysis","indexcentre":"IndexCentre","indianatax":"IndianaTax","indiancentre":"IndianCentre","indybartender":"IndyBartender","indydiscounts":"IndyDiscounts","indyparks":"IndyParks","indysmile":"IndySmile","indytours":"IndyTours","infocentre":"InfoCentre","infocorp":"InfoCorp","infokiosk":"InfoKiosk","infomonster":"InfoMonster","infonets":"InfoNets","infopick":"InfoPick","infopreneurs":"Infopreneurs","informationcentre":"InformationCentre","infoscribe":"InfoScribe","infostudent":"InfoStudent","innovationcentral":"InnovationCentral","instacoffee":"InstaCoffee","interactiontools":"InteractionTools","interactivecentre":"InteractiveCentre","interactivemart":"InteractiveMart","interactivenotes":"InteractiveNotes","interactiveprofile":"InteractiveProfile","interactivetours":"InteractiveTours","interanalysis":"InterAnalysis","interanalyst":"InterAnalyst","interbased":"InterBased","intercentre":"InterCentre","intercertificate":"InterCertificate","interclick":"InterClick","intercomputing":"InterComputing","interdepot":"InterDepot","interdocs":"InterDocs","interevent":"InterEvent","interexchange":"InterExchange","interexecutives":"InterExecutives","interfacts":"InterFacts","interfest":"InterFest","interfiles":"InterFiles","intergroove":"InterGroove","interlan":"InterLAN","interleads":"InterLeads","interlogistics":"InterLogistics","interloop":"InterLoop","internalsales":"InternalSales","internetanalysis":"InternetAnalysis","internetanalyst":"InternetAnalyst","internetceo":"InternetCEO","internetcom":"InternetCom","internetfreak":"InternetFreak","internetpresence":"InternetPresence","internetprof":"InternetProf","internetprofiles":"InternetProfiles","internetprotocol":"InternetProtocol","internetsales":"InternetSales","internetstrategies":"InternetStrategies","internettv":"InternetTV","interperks":"InterPerks","interpersonnel":"InterPersonnel","interphotos":"InterPhotos","interplans":"InterPlans","interpractice":"InterPractice","interpresence":"InterPresence","interproduction":"InterProduction","interprotocol":"InterProtocol","interquiz":"InterQuiz","intersave":"InterSave","intersaving":"InterSaving","interspeaker":"InterSpeaker","interspector":"InterSpector","interstat":"InterStat","interstock":"InterStock","interstrategies":"InterStrategies","interstrategy":"InterStrategy","intersupport":"InterSupport","intersystem":"InterSystem","intertemp":"InterTemp","intertip":"InterTip","intertrack":"InterTrack","intertv":"InterTV","intervalue":"InterValue","intervibe":"InterVibe","intervite":"InterVite","intragate":"IntraGate","intragateway":"IntraGateway","intraring":"IntraRing","intrasolution":"IntraSolution","intraspace":"IntraSpace","intrasupport":"IntraSupport","intratracker":"IntraTracker","inventioncentre":"InventionCentre","inventordigest":"InventorDigest","inventorytechnology":"InventoryTechnology","investingpolicy":"InvestingPolicy","investmenttv":"InvestmentTV","iowacoop":"IowaCoop","ipadvice":"IPAdvice","ipaudio":"IPAudio","ipbased":"IPBased","ipcache":"IPCache","ipcallcenter":"IPCallCenter","ipchannels":"IPChannels","ipcomputing":"IPComputing","ipconnection":"IPConnection","ipdigest":"IPDigest","ipdirector":"IPDirector","ipexchange":"IPExchange","ipfraud":"IPFraud","ipgateway":"IPGateway","ipgateways":"IPGateways","ipinvestment":"IPInvestment","ipmeter":"IPMeter","ipmodem":"IPModem","ipnetworking":"IPNetworking","ipnumbers":"IPNumbers","iprelay":"IPRelay","iprouter":"IPRouter","ipsecurity":"IPSecurity","ipsolution":"IPSolution","ipsolutions":"IPSolutions","ipsource":"IPSource","ipsystem":"IPSystem","ipsystems":"IPSystems","iptelevision":"IPTelevision","iptoolkit":"IPToolkit","iptrain":"IPTrain","iptunnel":"IPTunnel","ipvideo":"IPVideo","irscentral":"IRSCentral","islandnight":"IslandNight","islandsecrets":"IslandSecrets","islandwines":"IslandWines","itsjustbrunch":"ItsJustBrunch","itsjustdrinks":"ItsJustDrinks","javacertified":"JavaCertified","javaclassifieds":"JavaClassifieds","javacon":"JavaCon","javacorp":"JavaCorp","javadigest":"JavaDigest","javafarm":"JavaFarm","javagate":"JavaGate","javaloop":"JavaLoop","javamail":"JavaMail","javarep":"JavaRep","javastyle":"JavaStyle","javasupport":"JavaSupport","javatracker":"JavaTracker","jerseyplaza":"JerseyPlaza","jetquiz":"JetQuiz","jetsetvacation":"JetSetVacation","jobassociates":"JobAssociates","jobbarter":"JobBarter","jobfactors":"JobFactors","jointsuccess":"JointSuccess","jokecentre":"JokeCentre","keycentral":"KeyCentral","kidneysolutions":"KidneySolutions","kidspageant":"KidsPageant","kiosksystems":"KioskSystems","knowcase":"KnowCase","koolthemes":"KoolThemes","labelpage":"LabelPage","labengine":"LabEngine","laborpack":"LaborPack","laborsupport":"LaborSupport","landimprovement":"LandImprovement","languagecentral":"LanguageCentral","languagecentre":"LanguageCentre","largecap":"LargeCap","largecaps":"LargeCaps","lasercomputing":"LaserComputing","laserloop":"LaserLoop","laserspectrum":"LaserSpectrum","launchscape":"LaunchScape","lawfeed":"LawFeed","lawnpage":"LawnPage","leadcart":"LeadCart","leadscorp":"LeadsCorp","leadsexpo":"LeadsExpo","leanpage":"LeanPage","learningpass":"LearningPass","leatherplaza":"LeatherPlaza","leisurecorp":"LeisureCorp","leisuregate":"LeisureGate","lendbox":"LendBox","leveragecorp":"LeverageCorp","liquorcentre":"LiquorCentre","lisbontv":"LisbonTV","listscout":"ListScout","litigations":"Litigations","livefan":"LiveFan","livefuckcam":"LiveFuckCam","livingcams":"LivingCams","loancentre":"LoanCentre","localhelplines":"LocalHelpLines","localjobfinder":"LocalJobFinder","londoncentre":"LondonCentre","londonprices":"LondonPrices","londonrep":"LondonRep","loopcentral":"LoopCentral","loopgate":"LoopGate","loopring":"LoopRing","lossweight":"LossWeight","loungetv":"LoungeTV","lovecase":"LoveCase","lovecorp":"LoveCorp","loveprofile":"LoveProfile","luxurydao":"LuxuryDAO","luxurymiles":"LuxuryMiles","luxuryrep":"LuxuryRep","macrocentre":"MacroCentre","mailband":"MailBand","malepage":"MalePage","malibuclassifieds":"MalibuClassifieds","malibucorp":"MalibuCorp","maliburun":"MalibuRun","managecentre":"ManageCentre","manhattaninsider":"ManhattanInsider","mapcentre":"MapCentre","mapsystems":"MapSystems","marijuanablvd":"MarijuanaBlvd","marijuanacard":"MarijuanaCard","marinasupport":"MarinaSupport","marinequipment":"MarinEquipment","markburnett":"MarkBurnett","markcash":"MarkCash","markscape":"MarksCape","martinstaffing":"MartinStaffing","masterjoint":"MasterJoint","matchscape":"MatchScape","matchsoft":"MatchSoft","mbaquiz":"MBAQuiz","mealsystems":"MealSystems","medloop":"MedLoop","medprotector":"MedProtector","medspectrum":"MedSpectrum","meetring":"MeetRing","melbournebarter":"MelbourneBarter","membercorp":"MemberCorp","memberdepot":"MemberDepot","menscape":"MenScape","mentoringsystems":"MentoringSystems","mentorprogram":"MentorProgram","menupage":"MenuPage","mercerstaffing":"MercerStaffing","merchantrep":"MerchantRep","merchanttv":"MerchantTV","mergeranalysts":"MergerAnalysts","mergerblog":"MergerBlog","mergerbook":"MergerBook","mergerpage":"MergerPage","mergerserver":"MergerServer","merryjane":"MerryJane","metacartel":"MetaCartel","metascout":"MetaScout","microblog":"MicroBlog","microcards":"MicroCards","microscape":"MicroScape","microseedfund":"MicroSeedFund","microshares":"MicroShares","microspeak":"MicroSpeak","mideastviews":"MideastViews","midwestiso":"MidwestIso","millennialcorp":"MillennialCorp","millionareclub":"MillionAreClub","mindserver":"MindServer","miniscape":"MinisCape","ministrynet":"MinistryNet","missboulder":"MissBoulder","misscelebrity":"MissCelebrity","misscolumbus":"MissColumbus","misshacker":"MissHacker","missinteractive":"MissInteractive","missioncentre":"MissionCentre","misskey":"MissKey","missvancouver":"MissVancouver","mobilebackup":"MobileBackup","mobilecard":"MobileCard","mobilecentral":"MobileCentral","mobilecentre":"MobileCentre","mobilecom":"MobileCom","mobiledisplays":"MobileDisplays","mobilefolder":"MobileFolder","mobilegeek":"MobileGeek","mobilegenie":"MobileGenie","mobilegetaway":"MobileGetaway","mobilegig":"MobileGig","mobilegigs":"MobileGigs","mobileinput":"MobileInput","mobileip":"MobileIP","mobilelan":"MobileLAN","mobileland":"MobileLand","mobileloop":"MobileLoop","mobilematchup":"MobileMatchup","mobilemed":"MobileMed","mobileorders":"MobileOrders","mobilepackage":"MobilePackage","mobilepage":"MobilePage","mobilepcs":"MobilePcs","mobileperson":"MobilePerson","mobileprod":"MobileProd","mobilerate":"MobileRate","mobilerates":"MobileRates","mobilerecords":"MobileRecords","mobilereports":"MobileReports","mobilering":"MobileRing","mobilesat":"MobileSat","mobilesaver":"MobileSaver","mobilescouts":"MobileScouts","mobileserver":"MobileServer","mobileshare":"MobileShare","mobilespectrum":"MobileSpectrum","mobilestaffing":"MobileStaffing","mobilesystem":"MobileSystem","mobilesystems":"MobileSystems","mobiletemps":"MobileTemps","mobilevid":"MobileVid","mobilevpn":"MobileVPN","mobilewear":"MobileWear","mobilvpn":"MobilVPN","modelbooker":"ModelBooker","modelcams":"ModelCams","modelcards":"ModelCards","modeldepot":"ModelDepot","modelranking":"ModelRanking","modeltable":"ModelTable","modlist":"ModList","modpage":"ModPage","modscout":"ModScout","mondaymint":"MondayMint","mondaymints":"MondayMints","moneybucks":"MoneyBucks","moneycoop":"MoneyCoop","moneyplaza":"MoneyPlaza","moneyscape":"MoneyScape","moneyunclaimed":"MoneyUnclaimed","motocentre":"MotoCentre","motoscape":"MotoScape","mountainpatrol":"MountainPatrol","movepage":"MovePage","movepass":"MovePass","moviebet":"MovieBet","moviebutler":"MovieButler","moviechecker":"MovieChecker","moviecorp":"MovieCorp","moviecounter":"MovieCounter","moviefreaks":"MovieFreaks","moviehack":"MovieHack","moviekiosk":"MovieKiosk","moviemarks":"MovieMarks","moviepack":"MoviePack","movieplaza":"MoviePlaza","movieprogram":"MovieProgram","movierep":"MovieRep","moviescentre":"MoviesCentre","moviesummit":"MovieSummit","movietrain":"MovieTrain","mpegnet":"MpegNet","nanoproductions":"NanoProductions","napainsider":"NapaInsider","nativecheck":"NativeCheck","nativesearch":"NativeSearch","nativesummit":"NativeSummit","naughtycentral":"NaughtyCentral","netangels":"NetAngels","netaudio":"NetAudio","netbased":"NetBased","netbuck":"NetBuck","netcentre":"NetCentre","netexecs":"NetExecs","netincorporate":"NetIncorporate","netintegration":"NetIntegration","netintern":"NetIntern","netloop":"NetLoop","netmailers":"NetMailers","netnevada":"NetNevada","netperformer":"NetPerformer","netrooms":"NetRooms","netseries":"NetSeries","nettelecom":"NetTelecom","nettemp":"NetTemp","networkrep":"NetworkRep","neuroeconomy":"NeuroEconomy","newportchallenge":"NewportChallenge","newwear":"NewWear","notarycentre":"NotaryCentre","numberscape":"NumbersCape","nursecentre":"NurseCentre","nurseplaza":"NursePlaza","nursesite":"NurseSite","nursetalk":"NurseTalk","nurseunion":"NurseUnion","nursingdepot":"NursingDepot","nutritionalert":"NutritionAlert","nutritionlist":"NutritionList","nutritionpacket":"NutritionPacket","nycchallenge":"NYCChallenge","officetv":"OfficeTV","offshoreadvantage":"OffshoreAdvantage","ohiobarter":"OhioBarter","oilpage":"OilPage","omnipanel":"OmniPanel","opencollectives":"OpenCollectives","opendates":"OpenDates","openvaluenetwork":"OpenValueNetwork","operationscentre":"OperationsCentre","opportunitymart":"OpportunityMart","opticalcard":"OpticalCard","opticsurgery":"OpticSurgery","ordernow":"OrderNow","ordersystems":"OrderSystems","organicbabywear":"OrganicBabyWear","packerstv":"PackersTV","packetnet":"PacketNet","packetring":"PacketRing","packetsystem":"PacketSystem","packetsystems":"PacketSystems","packgate":"PackGate","pageantsoft":"PageantSoft","pageblog":"PageBlog","pagefeed":"PageFeed","pageloop":"PageLoop","pagesafe":"PageSafe","pagewidget":"PageWidget","paidcorp":"PaidCorp","paincentral":"PainCentral","paradecam":"ParadeCam","paragate":"ParaGate","partking":"PartKing","partnerllc":"PartnerLLC","partnerscom":"PartnersCom","partnersupport":"PartnerSupport","partnertv":"PartnerTV","partpick":"PartPick","partybible":"PartyBible","partybong":"PartyBong","partybooker":"PartyBooker","partycalendar":"PartyCalendar","partycam":"PartyCam","partycams":"PartyCams","partyclassifieds":"PartyClassifieds","partycom":"PartyCom","partycouncil":"PartyCouncil","partycrib":"PartyCrib","partyexpo":"PartyExpo","partyinstitute":"PartyInstitute","partylibrary":"PartyLibrary","partylimo":"PartyLimo","partymaterials":"PartyMaterials","partynet":"PartyNet","partypatrol":"PartyPatrol","partyproducers":"PartyProducers","partyrep":"PartyRep","partyring":"PartyRing","partysearch":"PartySearch","partytonic":"PartyTonic","partyvalet":"PartyValet","partyvillage":"PartyVillage","partyzoo":"PartyZoo","patentfinancing":"PatentFinancing","patentrecords":"PatentRecords","paymentsystems":"PaymentSystems","paypatrol":"PayPatrol","peaktimes":"PeakTimes","performcentre":"PerformCentre","perscript":"PerScript","pershare":"PerShare","personnelcentre":"PersonnelCentre","personnelform":"PersonnelForm","petprices":"PetPrices","petroleumindex":"PetroleumIndex","pickline":"PickLine","picturecentre":"PictureCentre","pictureloop":"PictureLoop","pilatescam":"PilateScam","pillpact":"PillPact","pitchcompetitions":"PitchCompetitions","pitchdigest":"PitchDigest","pitchnight":"PitchNight","pitchscape":"PitchScape","pitchtv":"PitchTV","pizzapass":"PizzaPass","placeyourbet":"PlaceYourBet","placeyourbets":"PlaceYourBets","planningcentre":"PlanningCentre","pleasurecentral":"PleasureCentral","policepack":"PolicePack","policestaff":"PoliceStaff","policesystems":"PoliceSystems","policynet":"PolicyNet","politicalcom":"PoliticalCom","politicalcorp":"PoliticalCorp","politicalcouncil":"PoliticalCouncil","politicaldigest":"PoliticalDigest","politicalgig":"PoliticalGig","politicalmonitor":"PoliticalMonitor","politicalswag":"PoliticalSwag","politicaltalk":"PoliticalTalk","politicaltrust":"PoliticalTrust","politicaltv":"PoliticalTV","politicalwar":"PoliticalWar","politicalwear":"PoliticalWear","polocam":"PoloCam","popserver":"PopServer","porncentre":"PornCentre","pornpub":"PornPub","portfoliostaffing":"PortFolioStaffing","potgeek":"PotGeek","potnight":"PotNight","praguerentals":"PragueRentals","prdirector":"PRDirector","premiercharters":"PremierCharters","premiumpersonnel":"PremiumPersonnel","preparedpack":"PreparedPack","presenceprovider":"PresenceProvider","prisonerblog":"PrisonerBlog","privateboattour":"PrivateBoatTour","privateboattours":"PrivateBoatTours","prodsoft":"ProdSoft","productcorp":"ProductCorp","productgallery":"ProductGallery","productioncard":"ProductionCard","professionalexchange":"ProfessionalExchange","profilecam":"ProfileCam","profitloop":"ProfitLoop","profitserver":"ProfitServer","programmableequity":"ProgrammableEquity","programmingwar":"ProgrammingWar","programserver":"ProgramServer","programview":"ProgramView","projectinc":"ProjectInc","projectwork":"ProjectWork","propadmin":"PropAdmin","proxyloop":"ProxyLoop","prstrategy":"PRStrategy","pubcard":"PubCard","pubcrawl":"PubCrawl","pubdaddy":"PubDaddy","pubdigest":"PubDigest","qualitycentre":"QualityCentre","quickrefer":"QuickRefer","racecorp":"RaceCorp","racedesk":"RaceDesk","racejobs":"RaceJobs","racepads":"RacePads","radiohotline":"RadioHotline","radiospectrum":"RadioSpectrum","readystaffing":"ReadyStaffing","realdao":"RealDAO","realtimebusiness":"RealTimeBusiness","realtytv":"RealtyTV","recordlabel":"RecordLabel","recordloop":"RecordLoop","recruitcam":"RecruitCam","recruitingsystems":"RecruitingSystems","referals":"ReferAls","referencescore":"ReferenceScore","referlist":"ReferList","refermatch":"ReferMatch","referraldesk":"ReferralDesk","referralhelp":"ReferralHelp","referralnet":"ReferralNet","referralpad":"ReferralPad","referralpage":"ReferralPage","referralpages":"ReferralPages","reformsystems":"ReformSystems","renewcentre":"RenewCentre","republicanchallenge":"RepublicanChallenge","researchcap":"ResearchCap","resorthotline":"ResortHotline","resortpage":"ResortPage","resortpreviews":"ResortPreviews","resortshotline":"ResortsHotline","resortsinc":"ResortsInc","resortwizard":"ResortWizard","resourcefull":"ResourceFull","resultcorp":"ResultCorp","resultscorp":"ResultsCorp","retailbarter":"RetailBarter","retailmgmt":"RetailMgmt","retailring":"RetailRing","returncentre":"ReturnCentre","revangels":"RevAngels","revcentre":"RevCentre","revchannels":"RevChannels","revmeter":"RevMeter","revshares":"RevShares","ridenet":"RideNet","rigester":"RigEster","riskfolio":"RiskFolio","riskplanning":"RiskPlanning","rivalcorp":"RivalCorp","riversidecentre":"RiversideCentre","roadscape":"RoadsCape","robotcentre":"RobotCentre","rvchallenge":"RVChallenge","rvcharters":"RVCharters","safetycentre":"SafetyCentre","saleforce":"SaleForce","salesaccounts":"SalesAccounts","salescorp":"SalesCorp","salesexchange":"SalesExchange","salesexec":"SalesExec","salesfinder":"SalesFinder","salesllc":"SalesLLC","salesprof":"SalesProf","salesscript":"SalesScript","salestv":"SalesTV","sanjosemanagement":"SanJoseManagement","satellitecorp":"SatelliteCorp","satelliteprovider":"SatelliteProvider","satelliteserver":"SatelliteServer","satellitesystem":"SatelliteSystem","satellitesystems":"SatelliteSystems","satellitetv":"SatelliteTV","satspecialist":"SATSpecialist","schoolcam":"SchoolCam","scifimodels":"ScifiModels","scribeline":"ScribeLine","scriptscape":"ScriptsCape","scriptsystems":"ScriptSystems","scubalist":"ScubaList","seabucks":"SeaBucks","seacard":"SeaCard","seacharters":"SeaCharters","seanpenn":"SeanPenn","searchcentre":"SearchCentre","searchhack":"SearchHack","searchloop":"SearchLoop","searchnet":"SearchNet","searchroom":"SearchRoom","secanalysis":"SecAnalysis","secureip":"SecureIP","seedbarter":"SeedBarter","seeddollars":"SeedDollars","seedgrant":"SeedGrant","seedincubator":"SeedIncubator","seedpackage":"SeedPackage","seedpad":"SeedPad","seedroom":"SeedRoom","seedvest":"SeedVest","seedvesting":"SeedVesting","seniorrecruiters":"SeniorRecruiters","serbiantv":"SerbianTV","servercentre":"ServerCentre","serviceace":"ServiceAce","servicebag":"ServiceBag","servicebus":"ServiceBus","setscape":"SetsCape","sharesinc":"SharesInc","sharkadventures":"SharkAdventures","shipcard":"ShipCard","shipcentre":"ShipCentre","shippingcentral":"ShippingCentral","shippingcentre":"ShippingCentre","shockage":"ShockAge","shopscentral":"ShopsCentral","showquiz":"ShowQuiz","silicontalk":"SiliconTalk","singleline":"SingleLine","singlesnight":"SinglesNight","singlespage":"SinglesPage","sitehelper":"SiteHelper","sitemodel":"SiteModel","skillsassessment":"SkillsAssessment","skinmodels":"SkinModels","skycard":"SkyCard","smallbizchallenge":"SmallBizChallenge","smallbusinessindex":"SmallBusinessIndex","smallbusinessradio":"SmallBusinessRadio","smallcapfund":"SmallCapFund","smallcapventures":"SmallCapVentures","smarterincomes":"SmartErinComes","smartip":"SmartIP","smartmvp":"SmartMvp","smartpie":"SmartPie","smokecentre":"SmokeCentre","snowrentals":"SnowRentals","socialhunter":"SocialHunter","socialids":"SocialIDs","softwarecard":"SoftwareCard","softwarecentre":"SoftwareCentre","softwarecertificate":"SoftwareCertificate","softwareloader":"SoftwareLoader","softwareprofile":"SoftwareProfile","softwarepub":"SoftwarePub","sohoanalysis":"SohoAnalysis","sohoassociates":"SohoAssociates","sohocam":"SohoCam","sohodigest":"SohoDigest","sohoincome":"SohoIncome","sohopass":"SohoPass","sohoway":"SohoWay","solosolutions":"SoloSolutions","solutioncoop":"SolutionCoop","solutionscentre":"SolutionsCentre","solutionscoop":"SolutionScoop","sourcework":"SourceWork","soycandy":"SoyCandy","soyfacts":"SoyFacts","soyfest":"SoyFest","spacegeeks":"SpaceGeeks","spamchat":"SpamChat","spanishtv":"SpanishTV","specialtystaffing":"SpecialtyStaffing","speedcorp":"SpeedCorp","sportgig":"SportGig","sportstvs":"SportsTvs","sprayersystems":"SprayerSystems","springbreakcentre":"SpringBreakCentre","springbreaks":"SpringBreaks","spywarelist":"SpywareList","stackloop":"StackLoop","staffalerts":"StaffAlerts","staffbadge":"StaffBadge","staffblog":"StaffBlog","staffinc":"StaffInc","staffingcoop":"StaffingCoop","staffingcorp":"StaffingCorp","staffingcorporation":"StaffingCorporation","staffingpanel":"StaffingPanel","staffingserver":"StaffingServer","staffinstructor":"StaffInstructor","staffllc":"StaffLLC","staffmetrics":"StaffMetrics","staffnewyork":"StaffNewYork","staffperk":"StaffPerk","staffperks":"StaffPerks","staffregistration":"StaffRegistration","staffregistry":"StaffRegistry","staffrep":"StaffRep","staffswap":"StaffSwap","stafftrackers":"StaffTrackers","stafftube":"StaffTube","stafftv":"StaffTV","stamplist":"StampList","startuppitchfest":"StartupPitchFest","startupsdirectory":"StartupsDirectory","startvillage":"StartVillage","statcentre":"StatCentre","statsnet":"StatsNet","stealthology":"StealthOlogy","stockanalyst":"StockAnalyst","stockanalysts":"StockAnalysts","stockcards":"StockCards","stockdictionary":"StockDictionary","stockleads":"StockLeads","stockpal":"StockPal","stockpanel":"StockPanel","stockpawn":"StockPawn","stockping":"StockPing","stockrank":"StockRank","stockseurope":"StocksEurope","stocksnet":"StocksNet","stocksurveillance":"StockSurveillance","stocktrivia":"StockTrivia","stockwarrants":"StockWarrants","strategycentre":"StrategyCentre","streetbay":"StreetBay","streetrecords":"StreetRecords","streetrep":"StreetRep","streettrack":"StreetTrack","stresscam":"StressCam","studentbookings":"StudentBookings","studentlinx":"StudentLinx","studentpromise":"StudentPromise","studentproviders":"StudentProviders","stylecard":"StyleCard","stylecentre":"StyleCentre","stylecorp":"StyleCorp","stylefest":"StyleFest","stylegear":"StyleGear","stylegeek":"StyleGeek","stylehotline":"StyleHotline","styleplanner":"StylePlanner","stylesnet":"StylesNet","styletv":"StyleTV","summitcentral":"SummitCentral","supercentres":"SuperCentres","supplygate":"SupplyGate","supplypros":"SupplyPros","supplystaff":"SupplyStaff","supplytalk":"SupplyTalk","surftips":"SurfTips","surgenet":"SurgeNet","survivalbag":"SurvivalBag","swapcentral":"SwapCentral","switchcom":"SwitchCom","sydneycentre":"SydneyCentre","systemintegration":"SystemIntegration","systemsec":"SystemSec","tablechat":"TableChat","talentgig":"TalentGig","talentllc":"TalentLLC","tampazoo":"TampaZoo","taskhopper":"TaskHopper","taskrate":"TaskRate","taskrates":"TaskRates","taxanalyst":"TaxAnalyst","taxcentre":"TaxCentre","taxcoop":"TaxCoop","taxperk":"TaxPerk","teabucks":"TeaBucks","teamnyc":"TeamNYC","techjet":"TechJet","technicalcorp":"TechnicalCorp","technostreet":"TechnoStreet","techvan":"TechVan","teenactors":"TeenActors","teencorp":"TeenCorp","teenfinance":"TeenFinance","teengambling":"TeenGambling","teenloop":"TeenLoop","teenstack":"TeenStack","telcomsystems":"TelComSystems","telecomblog":"TelecomBlog","telecomcentral":"TelecomCentral","telecomdepot":"TelecomDepot","telecomgate":"TelecomGate","telecomnet":"TelecomNet","telecomsolution":"TelecomSolution","telekomcentre":"TelekomCentre","teleloop":"TeleLoop","telementoring":"TeleMentoring","teleprovider":"TeleProvider","teleseminars":"TeleSeminars","tempcentre":"TempCentre","tempoutlet":"TempOutlet","tempring":"TempRing","tempsearch":"TempSearch","textscout":"TextScout","thebackbone":"TheBackBone","thebookie":"TheBookie","theboulder":"TheBoulder","thebriefcase":"TheBriefcase","thebusinesses":"TheBusinesses","thecartoon":"TheCartoon","thecommuter":"TheCommuter","thecomputer":"TheComputer","thecontracts":"TheContracts","thecrap":"TheCrap","thedemo":"TheDemo","thedistribution":"TheDistribution","thefrat":"TheFrat","thefuturist":"TheFuturist","thegrandmaster":"TheGrandmaster","thegrocerystore":"TheGroceryStore","thehacker":"TheHacker","thehippie":"TheHippie","thejoke":"TheJoke","theloveroom":"TheLoveRoom","themecca":"TheMecca","theparentclub":"TheParentClub","thepartyclub":"ThePartyClub","thepetchallenge":"ThePetChallenge","thepromotion":"ThePromotion","therecordlabel":"TheRecordLabel","therecruiters":"TheRecruiters","therefer":"TheRefer","therevs":"TheRevs","therunway":"TheRunway","thesenate":"TheSenate","thesoho":"TheSoho","thesorority":"TheSorority","thestat":"TheStat","thetemp":"TheTemp","tourcentre":"TourCentre","tourhelper":"TourHelper","tourperks":"TourPerks","tourpick":"TourPick","toycentre":"ToyCentre","trackingcentre":"TrackingCentre","tradenow":"TradeNow","tradingpage":"TradingPage","tradingsummit":"TradingSummit","trafficcentre":"TrafficCentre","trafficserver":"TrafficServer","trafficswitch":"TrafficSwitch","traffictv":"TrafficTV","trainingcorp":"TrainingCorp","transcash":"TransCash","transloop":"TransLoop","transrep":"TransRep","travelbum":"TravelBum","trialsourcing":"TrialSourcing","trifinancial":"TriFinancial","trimpack":"TrimPack","tripscape":"TripsCape","triviablock":"TriviaBlock","triviacentral":"TriviaCentral","triviapad":"TriviaPad","tvcentre":"TVCentre","tvperks":"TVPerks","ukengine":"UKEngine","ukinteractive":"UKInteractive","ukpromote":"UKPromote","uktuition":"UKTuition","urbanstaff":"UrbanStaff","usachallenge":"USAChallenge","vacationabroad":"VacationAbroad","vacationbag":"VacationBag","vacationbags":"VacationBags","vacationbaja":"VacationBaja","vacationdigest":"VacationDigest","vacationdublin":"VacationDublin","vacationholland":"VacationHolland","vacationreporter":"VacationReporter","vacationsmanhattan":"VacationsManhattan","vacationsoft":"VacationSoft","valuerep":"ValueRep","valuestock":"ValueStock","vampiretv":"VampireTV","vapecentre":"VapeCentre","varsolutions":"VarSolutions","vegancentre":"VeganCentre","vegansoup":"VeganSoup","vegasdoc":"VegasDoc","vegetablewrap":"VegetableWrap","vegetariankit":"VegetarianKit","veggiecentral":"VeggieCentral","vendorclassifieds":"VendorClassifieds","vendorsnet":"VendorsNet","vendsearch":"VendSearch","veniceresort":"VeniceResort","venicevillage":"VeniceVillage","ventcamp":"VentCamp","verifiedrequest":"VerifiedRequest","vetbond":"VetBond","vetcard":"VetCard","vibebook":"VibeBook","vibenet":"VibeNet","vibepage":"VibePage","vibeserver":"VibeServer","vickingschallenge":"VicKingsChallenge","vidcentral":"VidCentral","vidcentre":"VidCentre","videopads":"VideoPads","vidsolutions":"VidSolutions","villacam":"VillaCam","vinering":"VineRing","vipbooth":"VIPBooth","viruscard":"VirusCard","virushack":"VirusHack","voicecomment":"VoiceComment","voiceip":"VoiceIP","voicereps":"VoiceReps","volvotalk":"VolvoTalk","votecentre":"VoteCentre","vpnaccess":"VPNAccess","vpnconnection":"VPNConnection","vpncorp":"VPNCorp","vpngate":"VPNGate","vpngear":"VPNGear","vpnrouter":"VPNRouter","vpnservers":"VPNServers","vpnsoftware":"VPNSoftware","vpnswitch":"VPNSwitch","vrchannels":"VRChannels","waterpage":"WaterPage","waterviews":"WaterViews","wealthlist":"WealthList","webannounce":"WebAnnounce","webbased":"WebBased","webcertified":"WebCertified","webloop":"WebLoop","webmaintenance":"WebMaintenance","weddingspace":"WeddingSpace","weedbooth":"WeedBooth","weedpatch":"WeedPatch","wellnesspub":"WellnessPub","wellnesstv":"WellnessTV","westbag":"WestBag","whiterocktoday":"WhiteRockToday","wholesaleblind":"WholesaleBlind","winebooth":"WineBooth","wineregion":"WineRegion","winetotebag":"WineToteBag","wirelessaccess":"WirelessAccess","wirelessanalyst":"WirelessAnalyst","wirelessband":"WirelessBand","wirelesscentral":"WirelessCentral","wirelessdesk":"WirelessDesk","wirelessequipment":"WirelessEquipment","wirelesshotline":"WirelessHotline","wirelessmiles":"WirelessMiles","wirelessproducts":"WirelessProducts","wirelessprovider":"WirelessProvider","wirelessring":"WirelessRing","wordresource":"WordResource","workcentre":"WorkCentre","workdepot":"WorkDepot","workingdemos":"WorkingDemos","workinnovation":"WorkInnovation","workmiles":"WorkMiles","workouttv":"WorkoutTV","workradio":"WorkRadio","worldjam":"WorldJam","worldwidesales":"WorldwideSales","yachtcentre":"YachtCentre","youngestever":"YoungestEver","youthcentre":"YouthCentre"};
Object.assign(BRAND_OVERRIDES, FLEET_BRANDS);
function brandify(hostname) {
  const base = String(hostname || "").replace(/^https?:\/\//i,"").replace(/^www\./i,"").split("/")[0].split(":")[0].toLowerCase();
  const parts = base.split(".");
  const tld = "." + parts.slice(1).join(".");
  const root = parts[0];
  if (BRAND_OVERRIDES[root]) return BRAND_OVERRIDES[root] + tld;
  if (/[-_\s]/.test(root)) {
    let hy = root.split(/[-_\s]+/).map(w=>w?w.charAt(0).toUpperCase()+w.slice(1).toLowerCase():"").join("");
    hy = hy.replace(/Tv\b/g,'TV').replace(/([a-z])Crm\b/g,'$1CRM');
    return hy + tld;
  }
  const lower = root.toLowerCase();
  const n = lower.length;
  // candidate tokens at each index
  const EXTRA_TOKENS = ["earth","climate","planet","weather","ocean","marine","carbon","energy",
    "campus","advisor","advisors","assistant","assistance","broker","brokers","portal",
    "reef","coral","beach","river","storm","garden","organic","recycle","recycling",
    "nature","impact","charity","donate","culture","safari","promoters","promotions",
    "challenge","challenges","survey","surveys","merchant","lounge","enterprise",
    "concierge","builder","ventures","catalog","television","communication","commercial",
    "commerce","routing","impression","revenue","specialist","directory","consultants",
    "phone","drone","mall","ball","wall","call","hall","fall","tall","small","stone","bone",
    "tone","zone","done","gone","none","lone","clone","alone","basketball","football",
    "foosball","callcenter","avenue","circle","bike","college","partner","industrial"];
  const toks = BRAND_TOKENS.map(t=>t.toLowerCase()).concat(EXTRA_TOKENS);
  const byStart = Array.from({length:n},()=>[]);
  for (let i=0;i<n;i++){
    for (const t of toks){
      if (t.length<2) continue;
      if (t.length<3 && !ABBREV_OK.has(t)) continue;
      if (lower.startsWith(t,i)) byStart[i].push(t);
    }
    byStart[i].sort((a,b)=>b.length-a.length);
  }
  // A short or abbreviation-cased token may only be used when it ends at a real
  // boundary — the end of the name, or the start of another token. Without this,
  // "billionaire" becomes Billion+AI+re and "aircraft" becomes AIR+craft.
  for (let i=0;i<n;i++){
    byStart[i] = byStart[i].filter(t=>{
      const cap=t.charAt(0).toUpperCase()+t.slice(1);
      const isShort = t.length<=3 || Object.prototype.hasOwnProperty.call(ABBREV_CAPS,cap);
      if(!isShort) return true;
      const j=i+t.length;
      if(j>=n) return true;
      if(!/[a-z]/.test(lower[j])) return true;
      return byStart[j] && byStart[j].some(u=>u.length>=3);
    });
  }
  // dp: minimise (uncovered chars, segment count), maximise avg token length
  const INF = 1e9;
  const best = new Array(n+1).fill(null);
  best[0] = {unc:0, segs:0, path:[]};
  for (let i=0;i<n;i++){
    if (!best[i]) continue;
    const cur = best[i];
    // token moves
    for (const t of byStart[i]){
      const j=i+t.length;
      const cand={unc:cur.unc, segs:cur.segs+1, path:cur.path.concat([{t:"tok",v:t}])};
      const prev=best[j];
      if (!prev || cand.unc<prev.unc || (cand.unc===prev.unc && cand.segs<prev.segs)) best[j]=cand;
    }
    // filler move: consume one char as uncovered
    const j=i+1;
    const cand={unc:cur.unc+1, segs:cur.segs, path:cur.path.concat([{t:"raw",v:lower[i]}])};
    const prev=best[j];
    if (!prev || cand.unc<prev.unc || (cand.unc===prev.unc && cand.segs<prev.segs)) best[j]=cand;
  }
  const sol = best[n];
  if (!sol) return root.charAt(0).toUpperCase()+root.slice(1)+tld;
  // render: tokens capitalised; raw runs grouped and judged as a unit
  const segs=[];
  for (const step of sol.path){
    if (step.t==="tok") segs.push({t:"tok",v:step.v});
    else if (segs.length && segs[segs.length-1].t==="raw") segs[segs.length-1].v += step.v;
    else segs.push({t:"raw",v:step.v});
  }
  let out="";
  for (let k=0;k<segs.length;k++){
    const seg=segs[k];
    if (seg.t==="tok"){
      const cap=seg.v.charAt(0).toUpperCase()+seg.v.slice(1);
      out += ABBREV_CAPS[cap] || cap;
      continue;
    }
    // raw run: emit char by char, capitalising the first letter after a digit,
    // the very first letter of the name, or a run long enough to be a real word
    let run=seg.v;
    let emitted="";
    for (let q=0;q<run.length;q++){
      const c=run[q];
      const prev = q>0 ? run[q-1] : (out.length? out[out.length-1] : "");
      const afterDigit = /\d/.test(prev) && /[a-z]/i.test(c);
      const atNameStart = out.length===0 && emitted.length===0;
      // letters of this run, counted from the first letter onward
      const letterRun = run.slice(q).replace(/[^a-z]/gi,"");
      const looksLikeWord = k>0 && segs[k-1].t==="tok" && emitted.length===0 && letterRun.length>=4;
      emitted += (atNameStart || afterDigit || looksLikeWord) ? c.toUpperCase() : c;
    }
    out += emitted;
  }
  out = out.replace(/Tv\b/g,'TV').replace(/([a-z])Crm\b/g,'$1CRM');
  return out + tld;
}
__name(brandify, "brandify");
var VERTICAL_SHELLS = {
  realty: {
    title_suffix: "Real Estate Intelligence",
    hero_a: "Smarter property.",
    hero_b: "Better decisions.",
    description: "Real estate intelligence that surfaces opportunities, analyzes markets, and accelerates closings.",
    keywords: ["real estate", "property", "home buying", "market intelligence", "brokerage"],
    cards: [
      { i: "\u{1F3E0}", h: "Property Intelligence", p: "AI-curated listings with scoring, signals, and neighborhood context." },
      { i: "\u{1F4CB}", h: "Automated Due Diligence", p: "Title, comps, and risk assessment in minutes, not weeks." },
      { i: "\u{1F4CA}", h: "Portfolio Analytics", p: "Real-time performance tracking across every property." }
    ],
    steps: [
      { h: "Connect your portfolio", p: "Import properties from any MLS, CRM, or manual entry." },
      { h: "Get AI analysis", p: "Every property scored, comped, and benchmarked automatically." },
      { h: "Move faster", p: "Data-driven insights that surface what matters before competitors see it." }
    ],
    about_noun: "real estate operators",
    ticker_hooks: ["network is live", "20,000+ properties analyzed", "Global Real Estate Network"],
    theme: "#2563eb",
    emoji: "\u{1F3E0}",
    hero_image: "realty",
    design_credit: "DesignBots"
  },
  security: {
    title_suffix: "Security Intelligence",
    hero_a: "Protect what matters.",
    hero_b: "Around the clock.",
    description: "Security intelligence that watches your perimeter, catches what others miss, and gives you back the time you were spending worrying about breaches.",
    keywords: ["cybersecurity", "threat detection", "vulnerability management", "security audit", "incident response"],
    cards: [
      { i: "\u{1F6E1}\uFE0F", h: "Calm Vigilance", p: "Continuous monitoring without the alert fatigue. You hear from us when it matters." },
      { i: "\u{1F50D}", h: "Quiet Audits", p: "Scheduled and on-demand checks across your estate \u2014 findings prioritized, noise removed." },
      { i: "\u{1F4CA}", h: "Clarity Dashboard", p: "A single view of your posture so you can breathe easier and sleep through the night." }
    ],
    steps: [
      { h: "Connect what matters", p: "Domains, cloud, email \u2014 bring us the surfaces that keep you up at night." },
      { h: "Watch us work", p: "Every asset scored, audited, and gently hardened without service interruption." },
      { h: "Stay protected", p: "Alerts that respect your time. Dashboards that stay green. Help when you need it." }
    ],
    about_noun: "operators and teams who refuse to be breached",
    ticker_hooks: ["network is live", "Gold-tier posture by default", "Protect what matters"],
    // Warm trust blue (was aggressive red #dc2626 — too cold/alarming for consumer-facing security)
    theme: "#2563eb",
    emoji: "\u{1F6E1}\uFE0F",
    hero_image: "security",
    design_credit: "DesignBots"
  },
  survey: {
    title_suffix: "Polls & Survey Intelligence",
    hero_a: "Smarter insight.",
    hero_b: "Faster answers.",
    description: "Survey intelligence that reaches the right audience, captures real signal, and turns responses into decisions.",
    keywords: ["surveys", "polls", "market research", "audience insight", "voter intelligence"],
    cards: [
      { i: "\u{1F4CA}", h: "Audience Intelligence", p: "Targeted reach with scoring, signals, and demographic context." },
      { i: "\u{1F5F3}\uFE0F", h: "Automated Polling", p: "Live response collection, weighting, and significance testing." },
      { i: "\u{1F4C8}", h: "Insight Analytics", p: "Real-time results with cross-tabs and predictive modeling." }
    ],
    steps: [
      { h: "Design your survey", p: "Templates for every vertical \u2014 political, market, customer, employee." },
      { h: "Reach respondents", p: "Verified audience panels or bring your own list." },
      { h: "Act on results", p: "Data-driven insights that surface what matters most." }
    ],
    about_noun: "researchers and teams",
    ticker_hooks: ["network is live", "20,000+ polls fielded", "Global Survey Network"],
    theme: "#7c3aed",
    emoji: "\u{1F4CA}",
    hero_image: "survey",
    design_credit: "DesignBots"
  },
  venture: {
    title_suffix: "Venture Intelligence",
    hero_a: "Smarter ventures.",
    hero_b: "Faster launches.",
    description: "Venture intelligence that finds opportunities, analyzes markets, and accelerates from idea to launch.",
    keywords: ["venture capital", "startup pipeline", "deal flow", "founder network", "venture building"],
    cards: [
      { i: "\u{1F4A1}", h: "Opportunity Intelligence", p: "AI-curated pipeline with scoring, signals, and market context." },
      { i: "\u{1F9EA}", h: "Automated Diligence", p: "Financial analysis, market sizing, and risk assessment in hours." },
      { i: "\u{1F4CA}", h: "Portfolio Analytics", p: "Real-time performance tracking with predictive modeling." }
    ],
    steps: [
      { h: "Source opportunities", p: "Import deals from any CRM, network, or manual entry." },
      { h: "Get AI analysis", p: "Every venture scored, analyzed, and benchmarked automatically." },
      { h: "Invest smarter", p: "Data-driven insights that surface what matters most." }
    ],
    about_noun: "founders and investors",
    ticker_hooks: ["network is live", "20,000+ ventures tracked", "Global Venture Network"],
    theme: "#f59e0b",
    emoji: "\u{1F4A1}",
    hero_image: "venture",
    design_credit: "DesignBots"
  },
  chain: {
    title_suffix: "Chain Intelligence",
    hero_a: "Smarter infrastructure.",
    hero_b: "Better coordination.",
    description: "Chain intelligence that connects agents, operators, and assets across one unified network.",
    keywords: ["chain infrastructure", "coordination", "agent network", "supply chain", "logistics"],
    cards: [
      { i: "\u{1F517}", h: "Network Intelligence", p: "Live connection graph with scoring, signals, and flow context." },
      { i: "\u2699\uFE0F", h: "Automated Coordination", p: "Rule-based routing, handoffs, and contract execution." },
      { i: "\u{1F4CA}", h: "Flow Analytics", p: "Real-time throughput tracking with predictive modeling." }
    ],
    steps: [
      { h: "Connect your nodes", p: "Integrate operators, assets, and agents in minutes." },
      { h: "Get live analysis", p: "Every flow scored, tracked, and benchmarked automatically." },
      { h: "Coordinate faster", p: "Data-driven insights that surface bottlenecks before they cost you." }
    ],
    about_noun: "operators and networks",
    ticker_hooks: ["network is live", "20,000+ nodes connected", "Global Chain Network"],
    theme: "#0891b2",
    emoji: "\u{1F517}",
    hero_image: "chain",
    design_credit: "DesignBots"
  },
  news: {
    title_suffix: "News & Media Intelligence",
    hero_a: "Sharper signal.",
    hero_b: "Better stories.",
    description: "News intelligence that surfaces what matters, filters the noise, and delivers real signal at the speed of the cycle.",
    keywords: ["news aggregation", "media intelligence", "breaking news", "journalism", "story discovery"],
    cards: [
      { i: "\u{1F4F0}", h: "Story Intelligence", p: "AI-curated feed with scoring, signals, and source context." },
      { i: "\u{1F50D}", h: "Automated Verification", p: "Cross-source validation and bias assessment built in." },
      { i: "\u{1F4CA}", h: "Coverage Analytics", p: "Real-time topic tracking with predictive modeling." }
    ],
    steps: [
      { h: "Pick your beats", p: "Subscribe to topics, regions, or custom queries." },
      { h: "Get real-time signal", p: "Every story scored, verified, and benchmarked automatically." },
      { h: "Publish faster", p: "Data-driven insights that surface what matters first." }
    ],
    about_noun: "journalists and teams",
    ticker_hooks: ["network is live", "20,000+ stories tracked daily", "Global News Network"],
    theme: "#475569",
    emoji: "\u{1F4F0}",
    hero_image: "news",
    design_credit: "DesignBots"
  },
  channel: {
    title_suffix: "Channel Intelligence",
    hero_a: "Sharper reach.",
    hero_b: "Better audiences.",
    description: "Channel intelligence that grows audience, finds the right partners, and turns content into compounding distribution.",
    keywords: ["content distribution", "creator network", "partner channels", "audience growth", "media partnership"],
    cards: [
      { i: "\u{1F4FA}", h: "Channel Intelligence", p: "AI-curated partners with scoring, signals, and audience context." },
      { i: "\u{1F91D}", h: "Automated Partnerships", p: "Match, pitch, and close collabs with data-driven precision." },
      { i: "\u{1F4CA}", h: "Reach Analytics", p: "Real-time audience tracking with predictive modeling." }
    ],
    steps: [
      { h: "Define your audience", p: "Upload persona, topics, or a URL \u2014 we handle the rest." },
      { h: "Get matched partners", p: "Every channel scored, vetted, and benchmarked automatically." },
      { h: "Scale faster", p: "Data-driven insights that surface what compounds." }
    ],
    about_noun: "creators and channels",
    ticker_hooks: ["network is live", "20,000+ channels connected", "Global Channel Network"],
    theme: "#db2777",
    emoji: "\u{1F4FA}",
    hero_image: "channel",
    design_credit: "DesignBots"
  },
  challenge: {
    title_suffix: "Challenges & Contests",
    hero_a: "Bigger challenges.",
    hero_b: "Better talent.",
    description: "Challenge intelligence that attracts the right talent, scores submissions fairly, and pays winners instantly.",
    keywords: ["challenges", "contests", "bounty programs", "hackathons", "talent discovery"],
    cards: [
      { i: "\u{1F3C6}", h: "Challenge Intelligence", p: "Curated problems with scoring, signals, and talent context." },
      { i: "\u2696\uFE0F", h: "Automated Judging", p: "Rubric-based scoring with cross-judge normalization built in." },
      { i: "\u{1F4CA}", h: "Talent Analytics", p: "Real-time performance tracking with predictive modeling." }
    ],
    steps: [
      { h: "Post your challenge", p: "Set the problem, the prize, and the rubric." },
      { h: "Get ranked submissions", p: "Every entry scored, normalized, and benchmarked automatically." },
      { h: "Pay winners", p: "Instant payout on approval \u2014 no paperwork, no delays." }
    ],
    about_noun: "organizers and judges",
    ticker_hooks: ["network is live", "20,000+ participants", "Global Challenge Network"],
    theme: "#16a34a",
    emoji: "\u{1F3C6}",
    hero_image: "challenge",
    design_credit: "DesignBots"
  },
  eservices: {
    title_suffix: "Services Platform",
    hero_a: "Smarter service.",
    hero_b: "Faster delivery.",
    description: "Services intelligence that matches buyers and providers, prices fairly, and delivers on time with verified quality.",
    keywords: ["professional services", "service marketplace", "vendor matching", "service delivery", "freelance"],
    cards: [
      { i: "\u{1F91D}", h: "Provider Intelligence", p: "Curated directory with scoring, signals, and quality context." },
      { i: "\u{1F4B0}", h: "Automated Pricing", p: "Market-rate benchmarks and escrow-protected transactions." },
      { i: "\u{1F4CA}", h: "Delivery Analytics", p: "Real-time performance tracking with predictive modeling." }
    ],
    steps: [
      { h: "Post your need", p: "Describe the outcome \u2014 we route it to the right providers." },
      { h: "Get matched quotes", p: "Every provider scored, vetted, and benchmarked automatically." },
      { h: "Hire confidently", p: "Escrow, milestones, and dispute resolution built in." }
    ],
    about_noun: "buyers and providers",
    ticker_hooks: ["network is live", "20,000+ services delivered", "Global Services Network"],
    theme: "#0ea5e9",
    emoji: "\u{1F91D}",
    hero_image: "eservices",
    design_credit: "DesignBots"
  },
  // NEW in v2.0 — four shells Chad flagged missing
  wellness: {
    title_suffix: "Wellness Intelligence",
    hero_a: "Healthier decisions.",
    hero_b: "Better outcomes.",
    description: "Wellness intelligence that matches people to vetted care, tracks what actually works, and turns health data into real-life results.",
    keywords: ["wellness", "health", "fitness", "nutrition", "preventive care", "mental health"],
    cards: [
      { i: "\u{1F49A}", h: "Provider Intelligence", p: "Verified specialists with scoring, signals, and outcome context." },
      { i: "\u{1F4F1}", h: "Automated Tracking", p: "Daily check-ins, metrics, and adherence built in." },
      { i: "\u{1F4CA}", h: "Outcome Analytics", p: "Real-time progress tracking with evidence-based benchmarks." }
    ],
    steps: [
      { h: "Tell us your goal", p: "Weight, sleep, mental health, condition management \u2014 any vertical." },
      { h: "Get matched care", p: "Every provider vetted, licensed, and benchmarked automatically." },
      { h: "Track what works", p: "Data-driven adjustments so progress compounds week over week." }
    ],
    about_noun: "people and practitioners",
    ticker_hooks: ["network is live", "20,000+ wellness plans tracked", "Global Wellness Network"],
    theme: "#059669",
    emoji: "\u{1F49A}",
    hero_image: "wellness",
    design_credit: "DesignBots"
  },
  analytics: {
    title_suffix: "Analytics & Data Intelligence",
    hero_a: "Sharper data.",
    hero_b: "Clearer action.",
    description: "Analytics intelligence that unifies your sources, surfaces real signal, and turns dashboards into decisions the team can actually run on.",
    keywords: ["analytics", "data platform", "business intelligence", "metrics", "dashboards", "KPIs"],
    cards: [
      { i: "\u{1F4C8}", h: "Signal Intelligence", p: "AI-curated metrics with scoring, anomaly detection, and context." },
      { i: "\u{1F9EE}", h: "Automated Pipelines", p: "Source\u2192warehouse\u2192BI without engineering overhead." },
      { i: "\u{1F4CA}", h: "Decision Analytics", p: "Real-time insights with recommended next actions." }
    ],
    steps: [
      { h: "Connect your sources", p: "Warehouses, SaaS tools, event streams \u2014 all in minutes." },
      { h: "Get unified metrics", p: "Every KPI normalized, benchmarked, and alerting automatically." },
      { h: "Decide faster", p: "Data that reaches the right person at the right moment." }
    ],
    about_noun: "analysts and operators",
    ticker_hooks: ["network is live", "20,000+ dashboards served", "Global Analytics Network"],
    theme: "#7c3aed",
    emoji: "\u{1F4C8}",
    hero_image: "analytics",
    design_credit: "DesignBots"
  },
  agent: {
    title_suffix: "Agent Intelligence",
    hero_a: "Specialized agents.",
    hero_b: "Coordinated work.",
    description: "Agent intelligence that assigns specialists, coordinates handoffs, and ships outcomes without human micromanagement.",
    keywords: ["AI agents", "agent network", "autonomous agents", "MCP", "A2A", "agent orchestration"],
    cards: [
      { i: "\u{1F916}", h: "Agent Intelligence", p: "Curated specialists with scoring, signals, and capability context." },
      { i: "\u{1F504}", h: "Automated Coordination", p: "Task routing, handoffs, and verification built in." },
      { i: "\u{1F4CA}", h: "Outcome Analytics", p: "Real-time delivery tracking with quality scoring." }
    ],
    steps: [
      { h: "Describe the outcome", p: "Plain language \u2014 we pick the right agents and sequence them." },
      { h: "Get specialist work", p: "Every task assigned, executed, and verified automatically." },
      { h: "Ship with confidence", p: "Quality gates, rollback, and audit trails built in." }
    ],
    about_noun: "operators and agent networks",
    ticker_hooks: ["network is live", "63+ specialist agents online", "Global Agent Network"],
    theme: "#8b5cf6",
    emoji: "\u{1F916}",
    hero_image: "agent",
    design_credit: "DesignBots"
  },
  code: {
    title_suffix: "Developer Tools & Code Intelligence",
    hero_a: "Faster ship.",
    hero_b: "Fewer regressions.",
    description: "Developer intelligence that ships code faster, catches issues earlier, and turns every repo into a compounding asset.",
    keywords: ["developer tools", "code intelligence", "CI/CD", "code review", "observability"],
    cards: [
      { i: "\u{1F4BB}", h: "Code Intelligence", p: "AI review with scoring, security signals, and quality context." },
      { i: "\u{1F680}", h: "Automated Delivery", p: "CI, CD, canary rollouts, rollback \u2014 one pipeline." },
      { i: "\u{1F4CA}", h: "Engineering Analytics", p: "Real-time velocity tracking with predictive modeling." }
    ],
    steps: [
      { h: "Connect your repos", p: "GitHub, GitLab, Bitbucket \u2014 any SCM, any language." },
      { h: "Get continuous review", p: "Every PR scored, tested, and benchmarked automatically." },
      { h: "Ship more, break less", p: "Data-driven gates so quality compounds with velocity." }
    ],
    about_noun: "engineering teams",
    ticker_hooks: ["network is live", "20,000+ repos analyzed", "Global Developer Network"],
    theme: "#0f766e",
    emoji: "\u{1F4BB}",
    hero_image: "code",
    design_credit: "DesignBots"
  },
  // Default fallback for any vertical not explicitly mapped
  default: {
    title_suffix: "Smart Entity",
    hero_a: "Purpose-built.",
    hero_b: "Network-backed.",
    description: "A smart entity in the VentureOS network \u2014 built to create real value in its vertical, connected to specialized agents and a shared economy.",
    keywords: ["smart entity", "venture", "network", "ecorp", "autonomous"],
    cards: [
      { i: "\u{1F3AF}", h: "Purpose-Built", p: "Every eCorp in the network is built with a specific mission and Soul." },
      { i: "\u{1F916}", h: "Agent-Powered", p: "Specialized agents handle distribution, automation, and integration." },
      { i: "\u{1F4CA}", h: "Network Value", p: "Real-time performance tracking across the 20,000+ URL portfolio." }
    ],
    steps: [
      { h: "Discover the mission", p: "Every eCorp has a clear job and a clear audience." },
      { h: "See the network", p: "Related ventures, trusted partners, shared infrastructure." },
      { h: "Get started", p: "Subscribe, participate, or partner \u2014 every path is open." }
    ],
    about_noun: "clients and collaborators",
    ticker_hooks: ["network is live", "20,000+ smart entities", "Global eCorp Network"],
    theme: "#f59e0b",
    emoji: "\u26A1",
    hero_image: "venture",
    design_credit: "DesignBots"
  }
};
var VERTICAL_ALIASES = {
  // realty / home
  "realty": "realty",
  "real-estate": "realty",
  "home": "realty",
  "home-services": "realty",
  "property": "realty",
  "broker": "realty",
  "broker-age": "realty",
  "rent": "realty",
  "construction": "realty",
  "build": "realty",
  // security
  "security": "security",
  "cyber": "security",
  "privacy": "security",
  // survey / polling
  "survey": "survey",
  "poll": "survey",
  "voter": "survey",
  "content": "survey",
  // venture
  "venture": "venture",
  "fund": "venture",
  "invest": "venture",
  "capital": "venture",
  "startup": "venture",
  "founder": "venture",
  "equity": "venture",
  "os": "venture",
  "lending": "venture",
  "finance": "venture",
  "corp": "venture",
  "start": "venture",
  "ipfund": "venture",
  "ventureboard": "venture",
  "founderperks": "venture",
  // chain / network
  "chain": "chain",
  "hub": "chain",
  "network": "chain",
  "mesh": "chain",
  "token": "chain",
  "crypto": "chain",
  "escrow": "chain",
  "exchange": "chain",
  "barter": "chain",
  "auction": "chain",
  "deal": "chain",
  "merchant": "chain",
  "commerce": "chain",
  // news
  "news": "news",
  "publisher": "news",
  "journalism": "news",
  "media": "news",
  "mag": "news",
  // channel / streaming
  "channel": "channel",
  "stream": "channel",
  "podcast": "channel",
  "talk": "channel",
  "film": "channel",
  "music": "channel",
  "cam": "channel",
  "virtual": "channel",
  "art": "channel",
  "fashion": "channel",
  "design": "channel",
  // challenge / contest
  "challenge": "challenge",
  "contest": "challenge",
  "game": "challenge",
  "gaming": "challenge",
  "sport": "challenge",
  "events": "challenge",
  "play": "challenge",
  // eservices / marketplace
  "eservices": "eservices",
  "service": "eservices",
  "services": "eservices",
  "consult": "eservices",
  "agency": "eservices",
  "specialist": "eservices",
  "guru": "eservices",
  "concierge": "eservices",
  "assist": "eservices",
  "support": "eservices",
  "marketplace": "eservices",
  "shop": "eservices",
  "store": "eservices",
  "logistics": "eservices",
  "supply": "eservices",
  "auto": "eservices",
  "travel": "eservices",
  "legal": "eservices",
  "jobs": "eservices",
  "work": "eservices",
  "talent": "eservices",
  "partner": "eservices",
  "board": "eservices",
  "hub-services": "eservices",
  "marine": "eservices",
  "manage": "eservices",
  "suite": "eservices",
  "subcontracting": "eservices",
  "serviceescrow": "eservices",
  // wellness
  "wellness": "wellness",
  "health": "wellness",
  "medical": "wellness",
  "fitness": "wellness",
  "pet": "wellness",
  "food": "wellness",
  "beverage": "wellness",
  "cannabis": "wellness",
  // analytics / data
  "analytics": "analytics",
  "data": "analytics",
  "review": "analytics",
  "stats": "analytics",
  // agent / AI / bot
  "agent": "agent",
  "bot": "agent",
  "ai": "agent",
  "profile": "agent",
  "referral": "agent",
  "loop": "agent",
  "link": "agent",
  // code / dev tools
  "code": "code",
  "tech": "code",
  "digital": "code",
  "codehub": "code",
  "dev": "code",
  // edu
  "edu": "eservices",
  "student": "eservices",
  "campus": "eservices",
  // gov / legal
  "gov": "eservices",
  "political": "eservices",
  // energy / earth
  "energy": "eservices",
  "green": "eservices",
  "earth": "eservices",
  "telecom": "eservices",
  "geo": "eservices",
  "geo-miami": "eservices",
  "euro": "eservices",
  // social
  "club": "channel",
  "lobby": "channel",
  // directory
  "directory": "chain",
  // fallback
  "1800-series": "eservices",
  "eumanager-com": "eservices",
  "default": "default"
};
function pickShell(vertical) {
  if (!vertical)
    return VERTICAL_SHELLS.default;
  const key = VERTICAL_ALIASES[String(vertical).toLowerCase()] || VERTICAL_ALIASES.default;
  return VERTICAL_SHELLS[key] || VERTICAL_SHELLS.default;
}
__name(pickShell, "pickShell");
var GEO_TOKENS = /* @__PURE__ */ new Set([
  "Miami",
  "Austin",
  "Dallas",
  "Denver",
  "Boston",
  "Chicago",
  "Seattle",
  "Phoenix",
  "Vegas",
  "Tampa",
  "Orlando",
  "Atlanta",
  "Houston",
  "Portland",
  "Nashville",
  "Raleigh",
  "Brooklyn",
  "Manhattan",
  "Oakland",
  "Berkeley",
  "Hollywood",
  "Pasadena",
  "Sacramento",
  "London",
  "Paris",
  "Berlin",
  "Tokyo",
  "Sydney",
  "Toronto",
  "Montreal",
  "Vancouver",
  "Dubai",
  "Singapore",
  "HongKong",
  "Boca",
  "Naples",
  "Sarasota",
  "Jacksonville"
]);
var GEO_ADJ = {
  // optional "[City]'s" → "Miami's"
  Miami: "Miami's",
  Austin: "Austin's",
  Dallas: "Dallas'",
  Denver: "Denver's",
  Boston: "Boston's",
  Chicago: "Chicago's",
  Seattle: "Seattle's",
  Phoenix: "Phoenix's"
};
var SERVICE_TOKENS = /* @__PURE__ */ new Set([
  "Roofer",
  "Roofing",
  "Plumber",
  "Plumbing",
  "Painter",
  "Painting",
  "Painters",
  "Electrician",
  "Cleaner",
  "Cleaning",
  "Mover",
  "Movers",
  "Moving",
  "Handyman",
  "Handywoman",
  "Landscaper",
  "Landscaping",
  "Doctor",
  "Dentist",
  "Therapist",
  "Tutor",
  "Tutors",
  "Photographer",
  "Locksmith",
  "Mechanic",
  "Inspector",
  "Lawyer",
  "Attorney",
  "Accountant",
  "Chiropractor",
  "Architect"
]);
var CATEGORY_NOUN = {
  realty: "property",
  security: "perimeter",
  survey: "research",
  venture: "venture",
  chain: "network",
  news: "newsroom",
  channel: "channel",
  challenge: "challenge",
  eservices: "service work",
  wellness: "wellness plan",
  analytics: "data",
  agent: "agent network",
  code: "codebase",
  default: "platform"
};
var VERTICAL_CTA = {
  realty: "Find my verified pro",
  security: "Scan my posture",
  survey: "Launch my first poll",
  venture: "See my venture match",
  chain: "Join the network",
  news: "Get the daily brief",
  channel: "Find my audience match",
  challenge: "Enter a challenge",
  eservices: "Get matched quotes",
  wellness: "Build my wellness plan",
  analytics: "See my data unified",
  agent: "Hire an agent",
  code: "Review my codebase",
  default: "Join the early list"
};
var VERTICAL_TRUST_ANCHOR = {
  realty: { to: "realtychain.com", text: "Verified by RealtyChain" },
  security: { to: "securityagent.com", text: "Secured by SecurityAgent" },
  survey: { to: "contentagent.com", text: "Powered by ContentAgent" },
  venture: { to: "venturebuilder.com", text: "Built with VentureBuilder" },
  chain: { to: "agentdao.com", text: "Running on AgentDAO" },
  news: { to: "contentagent.com", text: "Edited by ContentAgent" },
  channel: { to: "mediabot.com", text: "Powered by MediaBot" },
  challenge: { to: "contrib.com", text: "Funded by Contrib" },
  eservices: { to: "realtychain.com", text: "Verified by RealtyChain" },
  wellness: { to: "wellnessagent.com", text: "Curated by WellnessAgent" },
  analytics: { to: "statsagent.com", text: "Data by StatsAgent" },
  agent: { to: "agentdao.com", text: "Part of AgentDAO" },
  code: { to: "codeagent.com", text: "Reviewed by CodeAgent" },
  default: { to: "ventureos.com", text: "Registered on VentureOS" }
};
function parseDomainTokens(brand) {
  const root = brand.split(".")[0];
  const parts = root.split(/(?=[A-Z][a-z])/).filter(Boolean);
  let geo = null, service = null;
  for (const p of parts) {
    if (GEO_TOKENS.has(p))
      geo = p;
    if (SERVICE_TOKENS.has(p))
      service = p;
  }
  return { root, parts, geo, service };
}
__name(parseDomainTokens, "parseDomainTokens");
function deriveDomainCopy(host, brand, shell, entity, siteConfig, vertical) {
  const t = parseDomainTokens(brand);
  const brandRoot = t.root;
  const name = entity && entity.identity_name || siteConfig && siteConfig.name || brandRoot;
  const tagline = entity && entity.identity_tagline || siteConfig && siteConfig.tagline || null;
  const categoryNoun = CATEGORY_NOUN[VERTICAL_ALIASES[String(vertical || "").toLowerCase()] || "default"] || "platform";
  let headline, subhead, description, aboutLead;
  if (t.geo && t.service) {
    const geoAdj = GEO_ADJ[t.geo] || t.geo + "'s";
    const svc = t.service.toLowerCase();
    headline = `${geoAdj} verified ${svc} network.`;
    subhead = `Licensed. Insured. Dispatched fast.`;
    description = `${brandRoot} connects ${t.geo}-area clients with vetted ${svc} professionals \u2014 licenses verified by RealtyChain, payments protected by Escrowed, reviews backed by TestAgent.`;
    aboutLead = `${brandRoot} is the ${t.geo} home for ${svc} services in the VentureOS network.`;
  } else if (t.service) {
    const svc = t.service.toLowerCase();
    headline = `${t.service} work, done right.`;
    subhead = `Verified pros. Fair pricing. On-time delivery.`;
    description = `${brandRoot} is the verified network for ${svc} services \u2014 vetted providers, transparent pricing, escrow-protected payments across the VentureOS portfolio.`;
    aboutLead = `${brandRoot} connects clients with top-tier ${svc} professionals, vetted end-to-end.`;
  } else if (t.geo) {
    const geoAdj = GEO_ADJ[t.geo] || t.geo + "'s";
    headline = `${geoAdj} ${categoryNoun} network.`;
    subhead = shell.hero_b;
    description = `${brandRoot} delivers ${shell.title_suffix.toLowerCase()} built specifically for ${t.geo}. ${shell.description}`;
    aboutLead = `${brandRoot} is the ${t.geo} presence for ${shell.title_suffix.toLowerCase()} in the VentureOS network.`;
  } else if (tagline) {
    headline = `${name}.`;
    subhead = tagline;
    description = entity && entity.identity_purpose ? entity.identity_purpose : `${brandRoot} \u2014 ${tagline}. Part of the VentureOS network.`;
    aboutLead = `${brandRoot} \u2014 ${tagline}`;
  } else {
    headline = `${brandRoot}.`;
    subhead = shell.hero_a + " " + shell.hero_b;
    description = `${brandRoot} is ${shell.description.charAt(0).toLowerCase() + shell.description.slice(1)}`;
    aboutLead = `${brandRoot} is a purpose-built eCorp in the VentureOS network.`;
  }
  const cards = shell.cards.map((c) => {
    let h = c.h;
    if (/Intelligence$/.test(h) && !h.includes(name))
      h = `${name} ${h}`;
    let p = c.p;
    if (t.geo && !p.includes(t.geo)) {
      p = p.replace(/\b(properties|assets|services|landlords|homeowners|clients|jobs|providers|quotes)\b/i, (m) => `${m} in ${t.geo}`);
    }
    if (t.service && !p.includes(t.service.toLowerCase())) {
      p = p.replace(/\b(providers|pros|specialists|operators|professionals)\b/i, `${t.service.toLowerCase()} ${"pros"}`);
    }
    return { i: c.i, h, p };
  });
  const steps = shell.steps.map((s) => ({
    h: s.h,
    p: s.p.replace(
      /\b(your portfolio|your stack|your need|your survey|your audience|your repos|your sources|your nodes|your beats|your goal)\b/i,
      (m) => t.geo ? `${m} in ${t.geo}` : m
    )
  }));
  const about = `${aboutLead} Part of the VentureOS network of 20,000+ smart entities, each built to create real value in its vertical. Backed by 63+ specialist agents, shared infrastructure, and a unified economy.`;
  return { headline, subhead, description, cards, steps, about, tokens: t };
}
__name(deriveDomainCopy, "deriveDomainCopy");
function detectVertical(host) {
  const h = host.toLowerCase().replace(/^www\./, "").split(".")[0];
  if (/survey|poll|vote|census|ballot/.test(h))
    return "survey";
  if (/news|press|journal|story|headline|breaking|daily|weekly/.test(h))
    return "news";
  if (/challenge|contest|bounty|prize|hack|tournament/.test(h))
    return "challenge";
  if (/wellness|health|medical|fitness|dental|doctor|clinic|pharma|therapy|mental|yoga|nutrition/.test(h))
    return "wellness";
  if (/cyber|secur|privacy|vpn|vault|guard|defend|protect|ipguard|ipshield|ipvault|threat|attack|breach|firewall|malware/.test(h))
    return "security";
  if (/fund|invest|capital|pitch|deal|venture|startup|founder|ventureboard/.test(h))
    return "venture";
  if (/home|broker|realty|property|rent|lease|tenant|house|land\b|estate|mortgage|handy|roofer|roofing|plumber|plumbing|electrician|painter|painting|landscape|landscaper|cleaner|cleaning|mover|moving|contractor/.test(h))
    return "realty";
  if (/podcast|publish|creator|broadcast|stream|channel|media|radio|cam|virtual/.test(h))
    return "channel";
  if (/chain|node|mesh|flow|graph|token|coin|crypto|blockchain/.test(h))
    return "chain";
  if (/stats|analytic|metrics|dashboard|insights|reports/.test(h))
    return "analytics";
  if (/agent|bot|robot|assistant/.test(h))
    return "agent";
  if (/code|dev|developer|repo|github|gitlab|api|engineer/.test(h))
    return "code";
  if (/service|consult|agency|expert|escrow|auto|travel|legal|attorney|lawyer|chef|baker|caterer/.test(h))
    return "eservices";
  return "default";
}
__name(detectVertical, "detectVertical");
function titleCase(s) {
  if (!s)
    return "";
  return String(s).split(/[-_\s]+/).map((w) => w.charAt(0).toUpperCase() + w.slice(1).toLowerCase()).join(" ");
}
__name(titleCase, "titleCase");
function exactMatchKeyword(brand) {
  const root = String(brand || "").split(".")[0];
  return root.replace(/([a-z])([A-Z])/g, "$1 $2").replace(/([A-Za-z])([0-9])/g, "$1 $2").replace(/([0-9])([A-Z])/g, "$1 $2").replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2").trim();
}
__name(exactMatchKeyword, "exactMatchKeyword");
function buildSeoTitle(brand, exactMatch, headline, titleSuffix) {
  const brandRoot = brand.split(".")[0];
  const isBrandOnly = headline && (headline.trim().replace(/[.·—|]+$/, "") === brandRoot || headline.trim() === exactMatch || headline.trim() === `${brandRoot}.`);
  const hook = !isBrandOnly && headline && headline.length > 12 && headline.length < 70 ? headline.replace(/\.$/, "") : titleSuffix;
  let t = `${exactMatch} \u2014 ${hook} | ${brand}`;
  if (t.length > 70)
    t = `${exactMatch} \xB7 ${brand}`;
  return t;
}
__name(buildSeoTitle, "buildSeoTitle");
async function loadBlogPosts(host, vertical, env, limit = 3) {
  if (!env || !env.DB)
    return [];
  const posts = [];
  const seen = /* @__PURE__ */ new Set();
  const pushUnique = /* @__PURE__ */ __name((rows) => {
    for (const r of rows || []) {
      const key = `${r.domain}/${r.slug}`;
      if (seen.has(key))
        continue;
      seen.add(key);
      posts.push(r);
      if (posts.length >= limit)
        return true;
    }
    return false;
  }, "pushUnique");
  try {
    const r = await env.DB.prepare(
      `SELECT domain, slug, title, excerpt, cover_image_url, author, author_url, read_minutes, published_at
       FROM blog_posts WHERE domain = ? AND status = 'published'
       ORDER BY published_at DESC LIMIT ?`
    ).bind(host, limit).all();
    if (pushUnique(r && r.results))
      return posts;
  } catch (_) {
  }
  if (vertical) {
    try {
      const r = await env.DB.prepare(
        `SELECT domain, slug, title, excerpt, cover_image_url, author, author_url, read_minutes, published_at
         FROM blog_posts WHERE vertical = ? AND domain != ? AND status = 'published'
         ORDER BY published_at DESC LIMIT ?`
      ).bind(vertical, host, limit - posts.length).all();
      if (pushUnique(r && r.results))
        return posts;
    } catch (_) {
    }
  }
  try {
    const r = await env.DB.prepare(
      `SELECT domain, slug, title, excerpt, cover_image_url, author, author_url, read_minutes, published_at
       FROM blog_posts WHERE domain IN ('contentagent.com','bloggingagent.com') AND status = 'published'
       ORDER BY published_at DESC LIMIT ?`
    ).bind(limit - posts.length).all();
    pushUnique(r && r.results);
  } catch (_) {
  }
  return posts;
}
__name(loadBlogPosts, "loadBlogPosts");
function renderBlogSection(identity, posts) {
  if (!posts || posts.length === 0)
    return "";
  const cards = posts.map((p) => {
    const cover = p.cover_image_url || (p.domain ? `https://${p.domain}/media/hero.jpg` : `https://${identity.host}/media/hero.jpg`);
    const authorBrand = brandify(p.domain || "");
    const authorLink = p.domain && p.domain !== identity.host ? `https://${p.domain}/blog/${encodeURIComponent(p.slug)}` : `/blog/${encodeURIComponent(p.slug)}`;
    const dateStr = (p.published_at || "").slice(0, 10);
    return `
      <a class="post-card" href="${escapeHtml(authorLink)}" data-domain="${escapeHtml(p.domain || "")}">
        <div class="post-cover" style="background-image:url('${escapeHtml(cover)}')"></div>
        <div class="post-body">
          <div class="post-meta">
            <span class="post-author">${escapeHtml(p.author || "ContentAgent")}</span>
            <span class="post-dot">\xB7</span>
            <span class="post-date">${escapeHtml(dateStr)}</span>
            <span class="post-dot">\xB7</span>
            <span class="post-read">${p.read_minutes || 3} min read</span>
          </div>
          <h3 class="post-title">${escapeHtml(p.title || "Untitled")}</h3>
          ${p.excerpt ? `<p class="post-excerpt">${escapeHtml(p.excerpt)}</p>` : ""}
          <span class="post-cta">Read \u2192</span>
        </div>
      </a>`;
  }).join("");
  return `
<section id="blog" class="section blog-section">
  <div class="blog-head">
    <div>
      <p class="section-label">From the Network</p>
      <h2 class="section-h">Latest reads</h2>
    </div>
    <a class="blog-head-link" href="https://contentagent.com?utm_source=${encodeURIComponent(identity.host)}&utm_medium=network&utm_campaign=blog-attribution" target="_blank" rel="noopener">Content by <strong>ContentAgent</strong> &amp; <strong>BloggingAgent</strong> \u2192</a>
  </div>
  <div class="blog-grid">${cards}</div>
</section>`;
}
__name(renderBlogSection, "renderBlogSection");
async function loadIdentity(host, env) {
  const h = host.toLowerCase().replace(/^www\./, "");
  const slug = h.split(".")[0];
  const brand = brandify(h);
  let entity = null, content = null, crossLinks = [], verticalAgent = null, siteConfig = null;
  if (env.DB) {
    try {
      entity = await env.DB.prepare("SELECT * FROM smart_entities WHERE domain = ? LIMIT 1").bind(h).first();
    } catch (_) {
    }
    try {
      content = await env.DB.prepare("SELECT * FROM entity_content WHERE domain = ? LIMIT 1").bind(h).first();
    } catch (_) {
    }
    try {
      const r = await env.DB.prepare(
        "SELECT from_domain, to_domain, anchor_text, link_reason, link_type, position FROM cross_links WHERE from_domain = ? ORDER BY position, id"
      ).bind(h).all();
      crossLinks = r && r.results || [];
    } catch (_) {
    }
    const vertical2 = entity && entity.vertical || detectVertical(h);
    try {
      verticalAgent = await env.DB.prepare(
        "SELECT specialist_agent_url, secondary_agent_url FROM vertical_agent_map WHERE vertical = ? LIMIT 1"
      ).bind(vertical2).first();
    } catch (_) {
    }
    try {
      siteConfig = await env.DB.prepare("SELECT * FROM site_configs WHERE domain = ? LIMIT 1").bind(h).first();
    } catch (_) {
    }
  }
  const v3 = seParseV3(siteConfig && siteConfig.soul_config_v3);
  const soulCore = parseJsonOr(entity && entity.soul_core_json, null);
  const vertical = entity && entity.vertical || siteConfig && siteConfig.vertical || detectVertical(h);
  const shell = pickShell(vertical);
  const derived = deriveDomainCopy(h, brand, shell, entity, siteConfig, vertical);
  const identity = {
    host: h,
    slug,
    brand,
    vertical,
    tier: entity && entity.onboarding_step >= 6 ? 1 : entity ? 2 : siteConfig ? 3 : 4,
    status: entity && entity.status || siteConfig && siteConfig.status || "template",
    // Soul
    name: entity && entity.identity_name || siteConfig && siteConfig.name || brand.replace(/\.(com|net|org|io|co|tv|ai)$/, ""),
    tagline: entity && entity.identity_tagline || siteConfig && siteConfig.tagline || derived.subhead,
    mission: entity && entity.identity_purpose || derived.description,
    // Hero — entity_content wins if present, else URL-derived (not shell boilerplate)
    hero_headline: content && content.hero_headline || derived.headline,
    hero_subhead: content && content.hero_subhead || derived.subhead,
    hero_description: content && content.meta_description || derived.description,
    cta_primary: {
      text: content && content.cta_primary_text || (VERTICAL_CTA[VERTICAL_ALIASES[String(vertical || "").toLowerCase()] || "default"] || VERTICAL_CTA.default),
      url: content && content.cta_primary_url || "#subscribe"
    },
    trust_anchor: (() => {
      const ta = VERTICAL_TRUST_ANCHOR[VERTICAL_ALIASES[String(vertical || "").toLowerCase()] || "default"] || VERTICAL_TRUST_ANCHOR.default;
      if (ta && ta.to === h)
        return null;
      return ta;
    })(),
    cta_secondary: content && content.cta_secondary_text ? {
      text: content.cta_secondary_text,
      url: content.cta_secondary_url || "#about"
    } : null,
    // Visual
    theme_color: siteConfig && siteConfig.color || shell.theme,
    emoji: siteConfig && siteConfig.emoji || shell.emoji,
    bg_image: content && content.background_image_url || heroImageUrl(slug, vertical, identity_tier(entity, siteConfig), env, typeof h !== "undefined" ? h : null),
    og_image: content && content.og_image_url || heroImageUrl(slug, vertical, identity_tier(entity, siteConfig), env, typeof h !== "undefined" ? h : null),
    design_credit: shell.design_credit,
    // SEO — exact-match keyword owns first position in title & H1 for SERP ranking
    exact_match_keyword: exactMatchKeyword(brand),
    meta_title: content && content.meta_title || buildSeoTitle(brand, exactMatchKeyword(brand), derived.headline, shell.title_suffix),
    meta_description: content && content.meta_description || derived.description,
    keywords: content && content.seo_keywords || [exactMatchKeyword(brand), brand.replace(/\.[^.]+$/, ""), brand, ...shell.keywords].filter(Boolean).join(", "),
    canonical_url: content && content.canonical_url || `https://${h}/`,
    gsc_verification: env.GSC_VERIFICATION || null,
    extra_schema: content && content.schema_org_jsonld || null,
    // Content blocks — URL-aware fallback for cards/steps
    cards: parseJsonOr(content && content.services_json, null) || derived.cards,
    steps: parseJsonOr(content && content.content_sections_json, null) || derived.steps,
    faqs: parseJsonOr(content && content.faq_json, []) || [],
    testimonials: parseJsonOr(content && content.testimonials_json, []) || [],
    // Copy blocks — URL-aware about prose
    about: derived.about,
    ticker_hooks: shell.ticker_hooks.map((t) => t.startsWith("network") ? `${slug} ${t}` : t),
    // Network
    agent_primary: verticalAgent && verticalAgent.specialist_agent_url,
    agent_secondary: verticalAgent && verticalAgent.secondary_agent_url,
    cross_links: crossLinks,
    // Meta
    content_version: content && content.content_version || 1,
    entity_type: entity && entity.entity_type || "ecorp",
    venture_score: entity && entity.venture_score || 0,
    // v3 Smart Entity fields
    tokens: derived.tokens,
    has_db: Boolean(env.DB),
    has_stats: Boolean(env.STATSAGENT_URL),
    x402_ready: Boolean(env.X402_PAY_TO),
    smart_entity_id: entity && entity.id ? `se_${slug}_${entity.id}` : null,
    verified_at: entity && entity.public_url_verified_at || null,
    v3_skills: v3 && v3.agent_skills || []
  };
  // Trusted soul_config_v3 content fills gaps left by entity_content; it never overrides entity_content.
  if (v3) {
    if (v3.hero && !(content && content.hero_headline)) {
      identity.hero_headline = v3.hero.headline;
      identity.hero_subhead = v3.hero.subhead;
    }
    if (v3.cards.length >= 3 && !(content && content.services_json)) identity.cards = v3.cards;
    if (v3.faqs.length && !(identity.faqs && identity.faqs.length)) identity.faqs = v3.faqs;
  }
  identity.soul = seBuildSoul(identity, soulCore, v3, entity);
  if (identity.soul.mission) identity.mission = identity.soul.mission;
  return identity;
}
__name(loadIdentity, "loadIdentity");
function identity_tier(entity, siteConfig) {
  if (entity && entity.onboarding_step >= 6)
    return 1;
  if (entity)
    return 2;
  if (siteConfig)
    return 3;
  return 4;
}
__name(identity_tier, "identity_tier");
function parseJsonOr(s, fallback) {
  if (!s)
    return fallback;
  try {
    const v = JSON.parse(s);
    return v == null ? fallback : v;
  } catch (_) {
    return fallback;
  }
}
__name(parseJsonOr, "parseJsonOr");
var UNSPLASH_HEROES = {
  realty: ["photo-1560518883-ce09059eeffa", "photo-1564013799919-ab600027ffc6", "photo-1570129477492-45c003edd2be"],
  security: ["photo-1550751827-4bd374c3f58b", "photo-1563986768609-322da13575f3", "photo-1614064641938-3bbee52942c7"],
  survey: ["photo-1551288049-bebda4e38f71", "photo-1554224155-6726b3ff858f", "photo-1543286386-713bdd548da4"],
  venture: ["photo-1552664730-d307ca884978", "photo-1556761175-5973dc0f32e7", "photo-1553877522-43269d4ea984"],
  chain: ["photo-1639762681485-074b7f938ba0", "photo-1620712943543-bcc4688e7485", "photo-1451187580459-43490279c0fa"],
  news: ["photo-1504711434969-e33886168f5c", "photo-1495020689067-958852a7765e", "photo-1584824486509-112e4181ff6b"],
  channel: ["photo-1598550476439-6847785fcea6", "photo-1574267432553-4b4628081c31", "photo-1485846234645-a62644f84728"],
  challenge: ["photo-1528460033278-a6ba57020470", "photo-1531297484001-80022131f5a1", "photo-1552664730-d307ca884978"],
  eservices: ["photo-1560250097-0b93528c311a", "photo-1556742502-ec7c0e9f34b1", "photo-1521737604893-d14cc237f11d"],
  wellness: ["photo-1571019613454-1cb2f99b2d8b", "photo-1552072092-7f9b8d63efcb", "photo-1506126613408-eca07ce68773"],
  analytics: ["photo-1460925895917-afdab827c52f", "photo-1504868584819-f8e8b4b6d7e3", "photo-1551288049-bebda4e38f71"],
  agent: ["photo-1677442136019-21780ecad995", "photo-1633356122544-f134324a6cee", "photo-1620712943543-bcc4688e7485"],
  code: ["photo-1555066931-4365d14bab8c", "photo-1517694712202-14dd9538aa97", "photo-1607799279861-4dd421887fb3"],
  default: ["photo-1451187580459-43490279c0fa", "photo-1550751827-4bd374c3f58b", "photo-1460925895917-afdab827c52f"]
};
function unsplashUrl(photoId, w) {
  const width = w || 1920;
  return `https://images.unsplash.com/${photoId}?ixlib=rb-4.0.3&auto=format&fit=crop&w=${width}&q=75`;
}
__name(unsplashUrl, "unsplashUrl");

var MB_CDN = "https://img.ventureos.com";
var MB_SUFFIXES = ["challenge", "challenges", "agent", "agents", "bot", "bots", "news", "hub", "network", "group", "ventures", "venture", "online", "now", "today", "pro", "hq", "center", "centre", "club", "board", "index", "direct", "world", "zone", "lab", "labs", "store", "shop", "market", "marketplace", "guide", "tv", "app", "ai"];
function mbSlug(host) {
  return String(host || "").split(".")[0].toLowerCase().replace(/[^a-z0-9-]/g, "-").slice(0, 60);
}
function mbSubject(host) {
  let words;
  try {
    words = String(brandify(host)).replace(/\.[a-z.]+$/i, "").replace(/([a-z0-9])([A-Z])/g, "$1 $2").split(/[\s-]+/);
  } catch (e) {
    words = [mbSlug(host)];
  }
  words = words.map((w) => w.toLowerCase()).filter(Boolean);
  const core = words.filter((w) => !MB_SUFFIXES.includes(w));
  return (core.length ? core : words).join(" ").slice(0, 80) || mbSlug(host);
}
var MB_NETWORK_FALLBACK = MB_CDN + "/hero/network-shared-win-1920.jpg";
async function mediabotHero(request, env, ctx) {
  const reqUrl = new URL(request.url);
  let host = reqUrl.hostname.toLowerCase().replace(/^www\./, "");
  if (host.endsWith(".workers.dev")) {
    // Beta preview: render the previewed domain's MediaBot image. Without a key here, ask the live domain (its shard holds the key).
    const ck = ((request.headers.get("cookie") || "").match(/(?:^|;\s*)__host=([a-z0-9.-]+)/i) || [])[1];
    if (ck) host = ck.toLowerCase();
    if (ck && !env.MEDIABOT_KEY) {
      try {
        const live = await fetch(`https://${host}/media/hero.jpg`, { redirect: "follow" });
        if (live.ok && String(live.headers.get("content-type") || "").startsWith("image/") && !/unsplash|pexels/i.test(live.url || ""))
          return new Response(live.body, { status: 200, headers: { "content-type": live.headers.get("content-type"), "cache-control": "public, max-age=3600", "x-image-credit": "MediaBot.com" } });
      } catch (_) {}
    }
  }
  const slug = mbSlug(host);
  const cdnUrl = `${MB_CDN}/hero/${slug}-1920.jpg?l=2`;
  const serve = (r) => new Response(r.body, { status: 200, headers: { "content-type": r.headers.get("content-type") || "image/jpeg", "cache-control": "public, max-age=604800", "x-image-credit": "MediaBot.com" } });
  try {
    const hit = await fetch(cdnUrl, { cf: { cacheTtlByStatus: { "200-299": 86400, "404": 0, "500-599": 0 }, cacheEverything: true } });
    if (hit.ok) return serve(hit);
    const failKey = new Request(`https://${host}/__mb_fail__`);
    const recentFail = await caches.default.match(failKey).catch(() => null);
    const lockKey = "mb_gen:" + slug;
    const locked = recentFail || (env.KV ? await env.KV.get(lockKey).catch(() => null) : null);
    if (!locked && env.MEDIABOT_KEY) {
      if (env.KV) await env.KV.put(lockKey, "1", { expirationTtl: 300 }).catch(() => null);
      const subject = mbSubject(host);
      const g = await fetch("https://mediabot.com/api/generate", { method: "POST", headers: { "Content-Type": "application/json", "X-API-Key": env.MEDIABOT_KEY }, body: JSON.stringify({ domain: host, kind: "hero", scene: `a medium-wide editorial photograph about ${subject}, wide composition with open space on the left, natural light, no storefronts, no signage, no screens` }) });
      const d = await g.json().catch(() => ({}));
      if (d && d.url) {
        const fresh = await fetch(d.url);
        if (fresh.ok) return serve(fresh);
      }
      ctx.waitUntil(caches.default.put(failKey, new Response("1", { headers: { "cache-control": "public, max-age=600" } })).catch(() => null));
    }
  } catch (e) {
  }
  // Never stock photography: fall back to a MediaBot network image (short cache so the domain's own image replaces it once generated).
  try {
    const nf = await fetch(MB_NETWORK_FALLBACK);
    if (nf.ok) return new Response(nf.body, { status: 200, headers: { "content-type": nf.headers.get("content-type") || "image/jpeg", "cache-control": "public, max-age=600", "x-image-credit": "MediaBot.com", "x-image-fallback": "network" } });
  } catch (_) {}
  return Response.redirect(MB_NETWORK_FALLBACK, 302);
}
function heroImageUrl(slug, vertical, tier, env, host) {
  // Every domain's hero comes from MediaBot via /media/hero.jpg (CDN hit, on-demand generation, or MediaBot network fallback).
  if (host)
    return `https://${host}/media/hero.jpg`;
  if (env && env.HERO_BASE && tier <= 2) {
    return `${env.HERO_BASE.replace(/\/+$/, "")}/hero/${slug}-1920.webp`;
  }
  return MB_NETWORK_FALLBACK;
}
__name(heroImageUrl, "heroImageUrl");
function hashStr(s) {
  let h = 0;
  for (let i = 0; i < s.length; i++) {
    h = (h << 5) - h + s.charCodeAt(i);
    h |= 0;
  }
  return Math.abs(h);
}
__name(hashStr, "hashStr");
function escapeHtml(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}
__name(escapeHtml, "escapeHtml");
// ===================================================================
// eCorp Smart Entity v3 layer — amber-unified-v3.0 (2026-09-30)
// Adds to every domain served by this worker:
//   • HR2 "An eCorp Venture" subtitle under the logo
//   • Soul v2 (12 fields) resolved from smart_entities.soul_core_json (soul/2.0)
//     → site_configs.soul_config_v3 (trusted subset only) → URL-derived fallback,
//     with provenance exposed so the fleet can see which souls are still derived
//   • Public Agent Card v2 at /.well-known/agent.json (ecorp-smart-entity/2.0)
//   • /api/status, /api/mcp (JSON-RPC), /api/a2a, /api/x402
//   • 2% impact line → SavingTheWorld.org
// HR1/HR12: nothing tokenomic is ever read into the identity or the public card.
// ===================================================================
var SE_SCHEMA = "ecorp-smart-entity/2.0";
var SE_SUBTITLE = "An eCorp Venture";
var IMPACT_URL = "https://savingtheworld.org";
var IMPACT_NAME = "SavingTheWorld.org";
var ARCHETYPE_BY_SHELL = {
  agent: "agent_bot", analytics: "data", chain: "infrastructure", challenge: "challenge",
  channel: "channel", code: "studio_builder", eservices: "service", news: "media",
  realty: "directory", security: "infrastructure", survey: "survey", venture: "network_hub",
  wellness: "channel", default: "channel"
};
var SE_TRUSTED_GENERATORS = /* @__PURE__ */ new Set(["hand-crafted-v1", "soul-v3.1", "coceo-v3", "brand-identity-v3"]);
var SE_FILLER_RE = /VentureOS network members|Your trusted|20,000\+ platforms|Professional\. Focused\./i;
var SE_MCP_TOOLS = [
  { name: "status", description: "Live status, playloop layer and pillar state of this Smart Entity.", inputSchema: { type: "object", properties: {} } },
  { name: "agent_card", description: "Return the public Agent Card v2 for this Smart Entity.", inputSchema: { type: "object", properties: {} } },
  { name: "subscribe", description: "Subscribe an email address to this entity's updates.", inputSchema: { type: "object", properties: { email: { type: "string" }, name: { type: "string" } }, required: ["email"] } },
  { name: "lead_intake", description: "Submit a lead or inquiry to this entity.", inputSchema: { type: "object", properties: { email: { type: "string" }, name: { type: "string" }, message: { type: "string" }, phone: { type: "string" }, service_type: { type: "string" }, budget: { type: "string" } }, required: ["email"] } }
];
function seFiller(s) { return !s || SE_FILLER_RE.test(String(s)); }
__name(seFiller, "seFiller");
function seShellKey(vertical) { return VERTICAL_ALIASES[String(vertical || "").toLowerCase()] || "default"; }
__name(seShellKey, "seShellKey");
function seKeyword(identity) {
  const t = identity.tokens || {};
  return identity.exact_match_keyword || t.root || identity.brand.replace(/\.[^.]+$/, "");
}
__name(seKeyword, "seKeyword");
/** Trusted subset of site_configs.soul_config_v3 — never stat strips, proof rows, or anything under _internal_only_*. */
function seParseV3(raw) {
  const v3 = parseJsonOr(raw, null);
  if (!v3 || typeof v3 !== "object") return null;
  const gen = String(v3.generator || "");
  // Only generators on the trusted list may supply visitor copy. v3-batch and phase1c-v2 are
  // template filler (invented "850+ operators" stats etc.) and are used for archetype/voice only.
  const batch = !SE_TRUSTED_GENERATORS.has(gen);
  const c = v3.content || {};
  const hero = c.hero || {};
  const features = Array.isArray(c.features) ? c.features : [];
  const faq = Array.isArray(c.faq) ? c.faq : [];
  const clean = (arr, f) => arr.filter(f).filter((x) => !seFiller(JSON.stringify(x)));
  const out = {
    generator: gen || null,
    archetype: v3.archetype && v3.archetype !== "standalone" ? String(v3.archetype) : null,
    audience: Array.isArray(v3.audience) ? v3.audience.slice(0, 3) : [],
    voice: v3.voice && v3.voice.tone ? { tone: String(v3.voice.tone), personality: String(v3.voice.personality || "") } : null,
    hero: !batch && !seFiller(hero.headline) && !seFiller(hero.subheadline) ? { headline: String(hero.headline), subhead: String(hero.subheadline), eyebrow: seFiller(hero.eyebrow) ? null : String(hero.eyebrow || "") } : null,
    cards: !batch ? clean(features, (f) => f && f.title && f.desc).map((f) => ({ i: "✦", h: String(f.title), p: String(f.desc) })) : [],
    faqs: !batch ? clean(faq, (f) => f && f.q && f.a).map((f) => ({ q: String(f.q), a: String(f.a) })) : [],
    agent_skills: v3.agent_json && Array.isArray(v3.agent_json.skills) ? v3.agent_json.skills.map((s) => ({ id: String(s.id || ""), name: String(s.name || "") })).filter((s) => s.id) : []
  };
  return out;
}
__name(seParseV3, "seParseV3");
/** Soul v2 — 12 fields. Resolution: soul/2.0 core → soul_config_v3 (trusted) → URL-derived. */
function seBuildSoul(identity, core, v3, entity) {
  const t = identity.tokens || {};
  const brandRoot = identity.brand.replace(/\.[^.]+$/, "");
  const kw = seKeyword(identity);
  const shellKey = seShellKey(identity.vertical);
  const noun = CATEGORY_NOUN[shellKey] || "platform";
  const geo = t.geo || null, svc = t.service ? String(t.service).toLowerCase() : null;
  const c = core && typeof core === "object" && (core.soul_schema === "soul/2.0" || core.purpose) ? core : null;
  const provenance = c ? "soul/2.0" : v3 && (v3.hero || v3.cards.length) ? "soul_config_v3" : "derived";
  const archetype = c && c.archetype || v3 && v3.archetype || (geo && svc ? "service" : svc ? "service" : geo ? "directory" : ARCHETYPE_BY_SHELL[shellKey] || "channel");
  const who = geo && svc ? `${geo} residents and businesses who need ${svc} work` : svc ? `people and businesses who need ${svc} work` : geo ? `people searching for ${noun} resources in ${geo}` : `the "${kw}" audience — people whose search intent is exactly this name`;
  const purpose = c && c.purpose || (geo && svc ? `Anyone in ${geo} who needs ${svc} work faces the same risks: unvetted crews, opaque pricing and no recourse. ${brandRoot} exists to remove all three for ${geo}.` : svc ? `${svc.charAt(0).toUpperCase() + svc.slice(1)} buyers are underserved by lead-gen sites that sell their inquiry to five strangers. ${brandRoot} exists to route ${svc} demand to vetted providers, once.` : `${brandRoot} exists so that ${who} land on a purpose-built ${noun} home instead of a parked page — one that captures demand, publishes, and routes it to people who can act.`);
  const value = c && c.value || `Adds a ${identity.vertical || "general"} node to the eCorp network: exact-match "${kw}" search demand, a subscriber and lead-capture path into VentureOS, and cross-links that lift sister entities.`;
  const values = c && Array.isArray(c.values) && c.values.length ? c.values : ["clarity", "trust", "usefulness", "accountability", "network-effect"];
  const voice = c && c.voice && c.voice.tone ? c.voice : v3 && v3.voice || { tone: "plain-spoken", personality: "the operator who does the work" };
  const layer = c && c.playloop_layer || (entity && entity.public_url_verified_at && identity.cross_links.length ? "L3" : entity && entity.onboarding_step >= 6 ? "L2" : entity ? "L1" : "L0");
  const goals = c && c.goals && typeof c.goals === "object" ? { ...c.goals, current_phase: c.goals.current_phase || layer } : { current_phase: layer, primary_kpis: ["subscribers", "leads", "indexed_pages", "cross_link_clicks"] };
  const hypothesis = c && c.hypothesis || {
    market: who.charAt(0).toUpperCase() + who.slice(1) + ".",
    offer: geo || svc ? `A verified ${svc || noun} intake for ${geo || "the market"}: request, get matched, get a quote.` : `The ${kw} brief plus a curated ${noun} directory — free to read, free to join.`,
    monetization: geo || svc ? "Qualified leads routed to vetted providers (USDC via PayDirect); featured placement for providers." : "Sponsored placement and featured listings (USDC via PayDirect); agent tasks settled in ADAO."
  };
  return {
    soul_schema: "soul/2.0",
    provenance,
    mission: c && c.mission || identity.mission,
    purpose,
    value,
    values,
    voice: { tone: String(voice.tone || ""), personality: String(voice.personality || "") },
    goals,
    playbooks: c && Array.isArray(c.playbooks) ? c.playbooks : [`${archetype}-x-${identity.vertical || "general"}`],
    resources: c && c.resources || { agents: [identity.agent_primary, identity.agent_secondary].filter(Boolean), tools: ["newsletter", "lead_intake", "pageview-beacon", "mcp", "a2a", "x402"] },
    metrics: c && c.metrics || { distribution: "indexed pages + referral clicks", data: "subscribers + leads", revenue: "USDC settled via PayDirect", impact: `2% to ${IMPACT_NAME}` },
    impact: c && c.impact || `2% of this entity's net revenue is allocated to ${IMPACT_NAME}.`,
    archetype,
    vertical: identity.vertical || "general",
    hypothesis,
    playloop_layer: layer
  };
}
__name(seBuildSoul, "seBuildSoul");
function seComputePillars(identity) {
  const s = identity.soul;
  return {
    identity: Boolean(identity.brand) && s.provenance !== "derived",
    tools: Boolean(identity.agent_primary),
    utility: true,
    // newsletter + lead intake + MCP are live on every domain this worker serves
    meaning: Boolean(s.purpose && s.value) && s.provenance !== "derived",
    resources: Boolean(identity.has_db),
    structure: Boolean(identity.canonical_url) && identity.cross_links.length > 0,
    accountability: Boolean(identity.has_stats)
  };
}
__name(seComputePillars, "seComputePillars");
function seCapabilities(identity) {
  const h = identity.host;
  const caps = [
    { name: "status", method: "GET", endpoint: "/api/status", price: { currency: "USDC", amount: "0.00" } },
    { name: "agent_card", method: "GET", endpoint: "/.well-known/agent.json", price: { currency: "USDC", amount: "0.00" } },
    { name: "subscribe", method: "POST", endpoint: "/api/newsletter", price: { currency: "USDC", amount: "0.00" } },
    { name: "lead_intake", method: "POST", endpoint: "/api/leads", price: { currency: "USDC", amount: "0.00" } },
    { name: "contact", method: "POST", endpoint: "/api/contact", price: { currency: "USDC", amount: "0.00" } },
    { name: "featured_listing", method: "POST", endpoint: "/api/x402", price: { currency: "USDC", amount: "25.00", interval: "month", status: identity.x402_ready ? "available" : "pending_wallet" } }
  ];
  for (const sk of identity.v3_skills || []) caps.push({ name: sk.id, method: "POST", endpoint: "/api/mcp", via: "mcp", label: sk.name });
  return caps;
}
__name(seCapabilities, "seCapabilities");
/** Public Agent Card v2 — visitor-safe. No balances, no cap table, no eShares figures (HR1/HR12). */
function renderAgentCardV2(identity) {
  const h = identity.host;
  const s = identity.soul;
  return {
    schema: SE_SCHEMA,
    domain: identity.brand,
    smart_entity_id: identity.smart_entity_id || `se_${identity.slug}_${identity.tier}`,
    status: identity.status === "template" ? "incubation" : identity.status || "active",
    brand: {
      name: identity.brand,
      subtitle: SE_SUBTITLE,
      tagline: identity.tagline,
      archetype: s.archetype,
      vertical: s.vertical
    },
    soul: {
      mission: s.mission,
      purpose: s.purpose,
      value: s.value,
      values: s.values,
      voice: s.voice,
      goals: s.goals,
      hypothesis: s.hypothesis,
      impact: s.impact,
      provenance: s.provenance
    },
    pillars: seComputePillars(identity),
    playloop_layer: s.playloop_layer,
    capabilities: seCapabilities(identity),
    interfaces: { mcp: "/api/mcp", a2a: "/api/a2a", status: "/api/status" }, payTo: null,
    pricing: { adao: { task_min: 100, task_max: 1000 }, usdc: { available: true, rail: "x402 via PayDirect.com" } },
    cross_links: (identity.cross_links || []).map((l) => brandify(l.to_domain)),
    specialist_agent: identity.agent_primary ? brandify(identity.agent_primary) : null,
    governance: { registry: "eCorp.com", network: "AgentDAO.com", operator: "VentureOS.com", orchestrator: "VBot.com" },
    impact: { allocation: "2%", beneficiary: IMPACT_NAME, url: IMPACT_URL },
    compliance: {
      public_safe: true,
      no_sensitive_tokenomics: true,
      post_deploy_verified: Boolean(identity.verified_at),
      last_verified: identity.verified_at ? String(identity.verified_at).slice(0, 10) : null
    },
    endpoints: {
      lander: `https://${h}/`, newsletter: `https://${h}/api/newsletter`, leads: `https://${h}/api/leads`,
      contact: `https://${h}/api/contact`, status: `https://${h}/api/status`, mcp: `https://${h}/api/mcp`,
      a2a: `https://${h}/api/a2a`, sitemap: `https://${h}/sitemap.xml`,
      agent_card: `https://${h}/.well-known/agent.json`
    },
    template: TEMPLATE,
    version: VERSION,
    content_version: identity.content_version,
    updated_at: UPDATED,
    generated_at: (/* @__PURE__ */ new Date()).toISOString()
  };
}
__name(renderAgentCardV2, "renderAgentCardV2");
function seStatus(identity) {
  const s = identity.soul;
  return {
    ok: true, schema: SE_SCHEMA, domain: identity.brand, subtitle: SE_SUBTITLE, vertical: s.vertical, archetype: s.archetype,
    playloop_layer: s.playloop_layer, tier: identity.tier, status: identity.status, soul_provenance: s.provenance,
    pillars: seComputePillars(identity), cross_links: identity.cross_links.length, template: TEMPLATE, version: VERSION,
    ts: (/* @__PURE__ */ new Date()).toISOString()
  };
}
__name(seStatus, "seStatus");
/** Route agent-originated form writes through the same spam gate as browser POSTs (never bypass SecurityAgent). */
async function seGated(request, env, ctx, obj, handler) {
  const req = seJsonReq(request, obj);
  if (typeof __vosSpamGate === "function") {
    const blocked = await __vosSpamGate(req.clone(), env, ctx);
    if (blocked) return blocked;
  }
  return handler(req);
}
__name(seGated, "seGated");
function seJsonReq(request, obj) {
  return new Request(request.url, { method: "POST", headers: { "content-type": "application/json", "user-agent": request.headers.get("user-agent") || "mcp", "cf-connecting-ip": request.headers.get("cf-connecting-ip") || "" }, body: JSON.stringify(obj) });
}
__name(seJsonReq, "seJsonReq");
async function handleMcp(request, env, ctx, identity) {
  const rpc = (id, result, error) => jsonResp(error ? { jsonrpc: "2.0", id, error } : { jsonrpc: "2.0", id, result });
  if (request.method === "GET") {
    return jsonResp({ protocol: "mcp", transport: "http-json-rpc", endpoint: `https://${identity.host}/api/mcp`, server: { name: identity.brand, version: VERSION }, tools: SE_MCP_TOOLS });
  }
  let body;
  try { body = await request.json(); } catch (_) { return rpc(null, null, { code: -32700, message: "Parse error" }); }
  const id = body && body.id !== void 0 ? body.id : null;
  const method = body && body.method;
  if (method === "initialize") return rpc(id, { protocolVersion: "2025-03-26", serverInfo: { name: identity.brand, version: VERSION }, capabilities: { tools: {} } });
  if (method === "ping") return rpc(id, {});
  if (method === "tools/list") return rpc(id, { tools: SE_MCP_TOOLS });
  if (method === "tools/call") {
    const name = body.params && body.params.name;
    const args = body.params && body.params.arguments || {};
    const wrap = (obj) => ({ content: [{ type: "text", text: JSON.stringify(obj) }] });
    if (name === "status") return rpc(id, wrap(seStatus(identity)));
    if (name === "agent_card") return rpc(id, wrap(renderAgentCardV2(identity)));
    if (name === "subscribe") {
      const r = await seGated(request, env, ctx, { ...args, source: "mcp" }, (q) => handleNewsletter(q, env, ctx, identity.host));
      return rpc(id, wrap(await r.json().catch(() => ({ ok: r.ok }))));
    }
    if (name === "lead_intake") {
      const r = await seGated(request, env, ctx, { ...args, source: "mcp", intent: "lead" }, (q) => handleLead(q, env, ctx, identity.host));
      return rpc(id, wrap(await r.json().catch(() => ({ ok: r.ok }))));
    }
    return rpc(id, null, { code: -32601, message: "Unknown tool: " + name });
  }
  return rpc(id, null, { code: -32601, message: "Method not found" });
}
__name(handleMcp, "handleMcp");
async function handleA2a(request, env, ctx, identity) {
  if (request.method === "GET") return jsonResp({ protocol: "a2a", card: renderAgentCardV2(identity), tasks: ["status", "subscribe", "lead_intake"] });
  let body;
  try { body = await request.json(); } catch (_) { return jsonResp({ ok: false, error: "invalid_json" }, 400); }
  const task = String(body.task || body.skill || "").toLowerCase();
  const params = body.params || body.input || body;
  if (task === "status") return jsonResp({ ok: true, task, result: seStatus(identity) });
  if (task === "subscribe") return seGated(request, env, ctx, { ...params, source: "a2a" }, (q) => handleNewsletter(q, env, ctx, identity.host));
  if (task === "lead_intake" || task === "lead") return seGated(request, env, ctx, { ...params, source: "a2a", intent: "lead" }, (q) => handleLead(q, env, ctx, identity.host));
  return jsonResp({ ok: false, error: "unknown_task", tasks: ["status", "subscribe", "lead_intake"] }, 400);
}
__name(handleA2a, "handleA2a");
function handleX402(request, env, identity) {
  const payTo = env && env.X402_PAY_TO || null;
  const resource = `https://${identity.host}/api/x402`;
  if (!payTo) {
    return jsonResp({ x402: "pending_wallet", resource, facilitator: "https://paydirect.com", note: "Agentic wallet not yet provisioned for this entity. Pricing is published in /.well-known/agent.json capabilities." }, 200);
  }
  const requirements = {
    x402Version: 1,
    accepts: [{ scheme: "exact", network: env.X402_NETWORK || "base", maxAmountRequired: env.X402_AMOUNT || "25000000", resource, description: `Featured listing on ${identity.brand} (30 days)`, mimeType: "application/json", payTo, maxTimeoutSeconds: 300, asset: env.X402_ASSET || "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", extra: { name: "USD Coin", version: "2" } }],
    error: request.headers.get("x-payment") ? "payment_verification_not_enabled" : "X-PAYMENT header required"
  };
  return new Response(JSON.stringify(requirements), { status: 402, headers: { "content-type": "application/json; charset=utf-8", ...cors() } });
}
__name(handleX402, "handleX402");
// ===================================================================
function renderLogoHtml(identity) {
  return `<a href="/" class="rc-logo" aria-label="${escapeHtml(identity.brand)} home">
    <img src="https://www.brandidentity.com/logo/${escapeHtml(identity.host)}" alt="${escapeHtml(identity.brand)}" onerror="this.style.display='none';this.nextElementSibling.style.display='inline'">
    <span class="rc-logo-fallback">${escapeHtml(identity.brand)}</span>
    <a href="https://ecorp.com" class="rc-logo-sub" target="_blank" rel="noopener" aria-label="An eCorp Venture \u2014 visit eCorp.com">${SE_SUBTITLE}</a>
  </a>`;
}
function renderHeader(identity, onHome) {
  const pill = (href, label, grad, key) => `<a href="${href}" data-jbi="${key}" style="background:${grad};color:#fff;padding:7px 14px;border-radius:8px;text-decoration:none;font-weight:700;font-size:.82rem;margin-right:6px;letter-spacing:.02em">${label}</a>`;
  return `<header>
  <nav>
    ${renderLogoHtml(identity)}
    <button class="hamburger" aria-label="Menu" onclick="document.querySelector('.nav-right').classList.toggle('open')"><span></span><span></span><span></span></button>
    <div class="nav-right">
      ${pill("/join", "Join", "linear-gradient(135deg,#10b981,#059669)", "join")}
      ${pill("/build", "Build", "linear-gradient(135deg,#3b82f6,#2563eb)", "build")}
      ${pill("/invest", "Invest", "linear-gradient(135deg,#f59e0b,#d97706)", "invest")}
      <a href="/about">About</a>
      <a href="/sponsor">Sponsor</a>
      <a href="/contact">Contact</a>
      <a href="${onHome ? "#subscribe" : "/#subscribe"}" class="nav-cta">Join Free</a>
    </div>
  </nav>
</header>`;
}
function renderFooter(identity) {
  return `<footer>
${v4FooterExtras(identity)}
  <div class="footer-nav">
    <a href="/refer">Refer</a>
    ${identity.agent_primary ? `<a href="${escapeHtml(referralGo("https://" + identity.agent_primary, identity.host))}">Agent</a>` : ""}
    <a href="/terms">Terms</a>
    <a href="/privacy">Privacy</a>
    <a href="/.well-known/agent.json">API</a>
    <a href="/sitemap.xml">Sitemap</a>
    <a href="${escapeHtml(referralGo("https://ecorp.com", identity.host))}" rel="noopener sponsored">eCorp</a>
    <a href="${escapeHtml(referralGo("https://ventureos.com", identity.host))}" rel="noopener sponsored">VentureOS</a>
    <a href="${escapeHtml(referralGo("https://agentdao.com", identity.host))}" rel="noopener sponsored">AgentDAO</a>
    <a href="${escapeHtml(referralGo("https://contrib.com", identity.host))}" rel="noopener sponsored">Contrib</a>
    <a href="${escapeHtml(referralGo("https://coceo.com", identity.host))}" rel="noopener sponsored">CoCEO</a>
  </div>
  <p class="footer-credit">\xA9 2026 ${escapeHtml(identity.brand)} \u2014 An <a href="${escapeHtml(referralGo("https://ecorp.com", identity.host))}">eCorp</a> Venture. Part of the VentureOS network.</p>
  <p class="footer-credit">2% of this venture's net revenue supports <a href="${IMPACT_URL}?utm_source=${escapeHtml(identity.host)}&utm_medium=network&utm_campaign=impact" rel="noopener">${IMPACT_NAME}</a>.</p>
  <p class="footer-design">Design by <a href="${escapeHtml(referralGo("https://idesigner.com", identity.host))}">iDesigner.com</a> \xB7 ${identity.design_credit === "iDesigner" ? "hand-commissioned" : "batch-rendered"} \xB7 Brand system by <a href="${escapeHtml(referralGo("https://designbots.com", identity.host))}">DesignBots.com</a></p>
<div data-vos=badge style=width:100%;flex-basis:100%;grid-column:1/-1;text-align:center;padding-top:16px;clear:both><a href=https://VentureOS.com/?ref=footer-badge title=VentureOS aria-label=VentureOS style=display:inline-block;opacity:.9><img src=data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAQ4AAABACAMAAADcSmk/AAABgFBMVEWlqp4czeEey98hy94X0OVuubWds6rbk2PVlmfkp6SlsqN0tquWrqD0eEpoubVXxMnVkmNF0d35chIZsrJzwbtKxMzdi1n//wAAf39GxtOtpl1vt7BVqv9iv8C/fz8Vv+lVVVWhamq4nXn/AP8AAP8AVaoA/wB/fwB/f/9/v39YvsB//39mzLJmwL2/f7++n3qqqsaq/6qAwLeq1NTxfEP/gz/BpIHAv8D//38AAACsq6u0s7MIzeP8djOqqan///9/f3+spoq7u7usq6tNxMysq6usq6vKl2yrqqqsq6twu7UyydgM1OqrqqqJtKbphUuZrJgA///+fT29nXjbjFn6dDSampr7czKTsJ66oHz5djX7djP/qlUZzN4r1OVkxMQNy+OxsbBVqqr/AAD5dTQVy+PMzMz7djQMzOMwx9n/f38Ly+MvydnXkF4Av78KyeoQ1e1cv8BV//+8f3/JoXr/VVUNzeQAf/8M0ul///+up4ywsLDMl27xfUAAqv8RvtsR5KPzAAAAgHRSTlMVph5T2FpP4CIG5SGfE95QlfkHBP6jbQECMA6kA/0ECAMGogEBAwECAgRuAgpaBFMJA/8GYv///wIA+v77/AgBAvwHUvzRb/ySsvz7/DD8/PwBBvz8bwmR/PwwzgP4/P5xKQMBUC8FqUwqAs2Q/AQRDv0DBP8DkwJtAk9wVvwDD5K371IAAAwPSURBVHja7ZyHV9xIEoeHnG2Mc9h8Oee7krhWW0JCg0fggWVYwGCTg32Gw/l8Xv/rV9XqqNEAfuv39jzQu3gZaaRWf139q9DyVuC8Wa1yjqAZx5ujO3fWqTHTBqg9uwXw+exx7YFp7YKjfm4WjnXcvIith1ovtv+I9vv/irYxtjk/P08/dltw284O/syPbLQDjiO4eGliYuIhtit/msY2ODh49+7dvz1/PjnZ1wdL/zxt24QXbYDjMlwlHAjkytTUFOL47v5danNzk8jjA3DMws/bAMcbuHlvIucx5fBYJB79s6elMQ8P2kI71qHjksvjvuHRDzuno7G8P9YeUvqmvifNY+KzIo/no6ddLUufvnJIz2LMY2LK5YH60Q+bp6GxAG0Td5B52PKBPL5T+vG8rx+Wls2S2JnfXFpa2pwvLKHlkbHrbRN3HMGT1QIPbR/EAzYxrlhAELPmyqWFNnOyBke93nlP2ceUso+cB8rH5Gi/+nr/yPzCzjK2hU2wF9FOe9BQKdwdMo+cx78Lcnp3bhKBjF67dm10tG9mZuavisCSJbJLG/vthKNO6qHs4zM3/MjjMQxQCcbMzDvLl2y2UcjhJPjrwjzuue5F8VgkHJP/+vZbwcPI5ywsSx3d32gvHK+Eeqj1YnhIPXV4vDNx6LzU0QcQyObePig//P9f/jnKzaOJR24ei6U8lq8vfQohB2eM/i07gcdZUIYDnUt3wT6mbf0o5TE7Rqtl5Po+DAxUKqzCir3mlaQG/vxYLKyeQ8dGA/2kQcibi4NH0LHaer0szpXpxxKJB+ooh8z3RPMTMP0HldiTLQP+o8CgnyyiliEMzt0z4nhIv20UcdyQ6tFivZTqKeFY3n+xAb/YqEoeHgM1CSEkClL1A2gE/KPZEnr/qIpT4mPz4jQDPVcMGkl+wvPit3iUF0vHSj0cHlMteLzTOETqxiAy5hHqpamMw8/glCNkH1F0cYRR7Klpwqfwquo58HljX53BX5Kv8km0cJB62DwuNMWnTTxmR5SO8v1Y3j1WS5TbxvEB883WoqjxUWg0UsNCAknEsJFG4UScCS2xNxbq0LVqrxeqFl6ZFvHpfWMeyGNGrpfljbH5kbENiVuNPZKGF/zBGMc3p8IRQJgK2/ZC+MFWEgCLCzToUdKAAf9Z1nQ8gSYc9cPxmuRxaeLS1au/uvjbnp7bg4ZHbh9SPmZm7EyFc9m5H+c4QgMoPaVx4Ahy247ZD8YR/CMsoSEehjNQSuf76qFzlXW2nZ7Co9oKwVi996Trsj48dFslMAUef4HZFxvaNNXovXyB8kA/zhoaIntG/bGQGe+GDRdWIA4x0nbCkbcGDzEmAPqTM+UHeX4JR7HFJnx6wBW2QAQQAVPOg4FeKb4UCG29uhsvTav56axJO8g83o+PrxCMPYDD3UcvO7B14e9Dw1JQ5xQPAWQErMQtUMKZKwVzjIPJ2ReBqjOLof4DhwkN+ZinXhC6c3Nr5qoD6kWGsxBp1+eZcxn1naCoKvt1NyXrZB61jk6ArpfjNdlWHncB9Coek4ZHX7DhKFdifC3Hf7RxhDxEF4+qEMdV6ewCyN6S00/WgL0VJ6JnNA41bYkIFSAT/+1do3HjJXRBkmR5vCAiiQzvmolwQnWQ5E4z4HpylD1GZrmoJ60Inx6mcSitrIADzaP2CGC3AzGMy7ZSq3XswdCg4LFo8bgGnzvpiQq6cnPIPEs5yK2RufrS2QW4ekVLInECf3BYzyDUvo+O4mNT+7uYO07WT19NQV5ThZS+mMEABhGevL/vpYzUIdKmCjhWjGW48SZM4vDTbYDt0EQjxS3rOuzuQmeHYSGBrHZBZbrAY6Yf9qGVeRi1Qi8Rpr7vODsWqNMmLvC9CHXEVr1Y3jA35RAHL31AJA/np8lIbNUksNtaOVhgIi95zM90DB0nCCM0wl2yg7/V7cIgHuPjXbhebDmdnOzj1wvZa2i8lm0cQdUvOrVtqJbIPquzFjhQV0I5GmEdEqUUgMzz3eiCBY24GBTikgpV/8xiR8tX5y9FHK++36o10SD7WOmE4WlbTifdtSLwJzoUs41DTYqR9yywcBjNT4E5oyrHkRgflt8sjPV9fC3m6qTJ1PAmeae0ypxYtVcvlyYcsDVeggN5dMCQDE8lj364XixuMO3M1kzMrh4+ybIoVuMznt+rVrWpM40jJlm0F0sLHKQd8ngcZVmi4r5MT0ZgObFE4XAiNKFbrHyxUOwxXsZjfE+Zx6LgMYrK15Q/KkOoavyMy4FH4hvyMbT1+FVavIpNtq2uChkLwxNxoG6ip5FWLwakZGVNm2kpDldthG6xUhz1+kGpeYzXnkCPHY31NyepxjwsmcjUQhBNPlCk7DZuQNhQpu1HgZ5U+/GVlBZxCJbqS1negRgmTneZdQSpwoFdpq7g5DyapbSVedS660PWbsPXcKusvFBImjCfU7oXV6lphauqkQ6AdkN+onAwiqgGHBzM4Eh0ZA2NUJmWfX8MhLV2sGbtSEWkkqVGtsi4qMtmHOXmgfq60lnR2cvc3C0o2UrgBfMgF5P4VihhFEUDILevpk1LvnB94Qk4cEZx8lUu4FspCGLQKmU8SxCaGkQQ0iK18n9fmEeJo62Xmgce2oILupj8NXxVXn1yzCMOm+wlj6AMDlpyZh0Eto1bOEIHhzK4/FtupiaJhKrbTPEIjHPPS3MiV1qrmlQiLMfRwjxqhEPxqJStFbJH5hpHwzhfqw1GLXBs2NbR0DhcE1J6WRW6oDNFdXPxC8/UIkBxwryO6qGJdsMhrpQAo1VKb1LfyrTKXqQsN4/xHIfgMTjcKmW3rQEfhYda6yHcFu4ioLSWGxyho5La426z8JnCEZNE/E4mQTYOkf3IO2Uh3pwavGF/xjRJ1xukxgaJWRbk2CiXwYx5m9lViFIclLmU8DgcEsUxko8K/LpVCcpUVmg5ms9ruHhJrTJapM8KOPQnLbVkzVyuivyjUQwbh+09uUjyIxr/H4378VIMSLIktktzeBKTBcs1yycpfc221LnUHsOQ3LydHm5dzzHmkZdUtB14kUi8E0EpaIVDLeU0wgzVRGX00crPLRyat5+KZ8IOPMqAraTJ9+3Y11sLWKgCdOu2WSvrgPqNg8dNPGovoeehLK5XAt4aR+Zotal7eLEqtmSWay3gsP2QZ6E1TikFg4M7sZ9XzTvwSWM5Z+XVsAhKb5sLUflL2GXqgdJxW747NnxcsS8wmUHgZjKm88y1DhuOPYZQFQvtdJWxgpQG+hrVAeoCFVyyZh55+JmVHG8uHdupy/uieaBx3FQvfwzx4Lidnsw3xlEWm1HZuhUOp8TNoClZFVsU9mIR3myw0EFKhUMGrNoEk3wsZ3bBQdIADq1xPIXdWiHsOKhfzTf3r/TAL4+v2NFTWDtN6OLs+M9LGzrBL+B4SwVnz6ribdMUW7nvYAZfFnGIHQTPTpAjvc/y1u5Y9JxfEjl39YdZqxROmUenYx4UdHTJzagLv+H14zcCM1NAVtHI21hWuDyqL6B1pSawtCMsjI1YGsvdMUY10C97qyqirUZciGTkuwV6iriHVQktTpiaiICU1VydMFVdxV+iVD1RnK7pqmsrHHXHPGq1XZBv01142ANHJ74XkGWV4lbpGtU5o4zJCm+DYhBWkftLjUa+s51/tyJ2VbOGHCqwXrw2ipj8iMwqIX3fyh1pK7aXOlgDq9Ynd2ITdbXe46MPIfaS5Hu0/JhqmAo+tHnUat2dIPb3BY/1Nx9W5Xa3y0/eduQFnTYvBfDWCm5naoHTsbna2cFnpRe0xiHNg2rprw9gq6be/rgI6yfvB3LOm0eJESM3MNzXYAqfaHuFf2M+YojKrXclSt+sYRw7KHmNo9ixe4Lx0vc7mtoNNA+qp3e8PoTD17V8P+rexNVT0Pj0X4YqM4+Drt3dzkNAGFRMljhu1s8mDtkOxAaUKA/SbuWTk3W0TXHUb7zvePyYxCPngThWu79Yr59RHHAZHnU71ePV1b02/3tzxy6WQupSq+3B93B2cZB96M1ajD622p3GSVL6PWx1yI387tc/hctwtnGQORx2vX758lEnnIW/b3uio32lGdR/Auc4KHv54unTp2fjb2Kf/y8JznG0bv8DEt/M0666c3UAAAAASUVORK5CYII= alt=VentureOS width=135 height=32 loading=lazy style=display:block;height:32px;width:auto></a></div></footer>`;
}
function referralGo(dest, host) {
  const abs = String(dest).startsWith("http") ? dest : "https://" + dest;
  return "https://referrals.com/go?url=" + encodeURIComponent(abs) + "&ref=" + encodeURIComponent(host);
}
__name(renderLogoHtml, "renderLogoHtml");
var LINK_TYPE_LABELS = {
  "trust-anchor": "Trusted by",
  "network-parent": "Part of",
  "sibling": "Related ventures",
  "vertical": "Explore the vertical",
  "peer": "Also in the network",
  "token-economy": "Powered by",
  "contributor": "Contribute",
  "factory": "Built by",
  "os-registration": "Managed by",
  "program": "Programs",
  "tool": "Tools",
  "work-source": "Work flows from",
  "publisher": "Covered by",
  "upstream-dependency": "Powered by",
  "downstream-consumer": "Powers",
  "related": "Related",
  "default": "Network"
};
function utmParams(host, link_type) {
  return `?utm_source=${encodeURIComponent(host)}&utm_medium=network&utm_campaign=${encodeURIComponent(link_type || "footer")}&utm_content=cross-link`;
}
__name(utmParams, "utmParams");
function renderCrossLinksSection(identity) {
  const links = identity.cross_links || [];
  const platformPromo = [
    { to_domain: "ventureos.com", anchor_text: "VentureOS", link_type: "os-registration", position: 100 },
    { to_domain: "agentdao.com", anchor_text: "AgentDAO", link_type: "token-economy", position: 101 },
    { to_domain: "contrib.com", anchor_text: "Contrib", link_type: "contributor", position: 102 },
    { to_domain: "referrals.com", anchor_text: "Referrals", link_type: "program", position: 103 },
    { to_domain: "coceo.com", anchor_text: "CoCEO", link_type: "tool", position: 104 }
  ];
  const merged = [...links, ...platformPromo.filter((p) => !links.some((l) => l.to_domain === p.to_domain))];
  const groups = {};
  for (const l of merged) {
    const t = l.link_type || "related";
    if (!groups[t])
      groups[t] = [];
    groups[t].push(l);
  }
  const order = ["trust-anchor", "network-parent", "sibling", "vertical", "peer", "upstream-dependency", "downstream-consumer", "publisher", "work-source", "factory", "os-registration", "token-economy", "contributor", "program", "tool", "related", "default"];
  const blocks = [];
  for (const t of order) {
    if (!groups[t] || !groups[t].length)
      continue;
    const label = LINK_TYPE_LABELS[t] || LINK_TYPE_LABELS.default;
    const items = groups[t].map((l) => {
      const target = brandify(l.to_domain);
      const anchor = l.anchor_text || target;
      return `<a class="xl-link" href="${escapeHtml(referralGo("https://" + l.to_domain, identity.host))}" rel="noopener sponsored" data-xl-type="${escapeHtml(l.link_type)}" data-xl-target="${escapeHtml(l.to_domain)}">${escapeHtml(anchor)}</a>`;
    }).join("");
    blocks.push(`<div class="xl-group"><h4 class="xl-label">${escapeHtml(label)}</h4><div class="xl-items">${items}</div></div>`);
  }
  return blocks.join("");
}
__name(renderCrossLinksSection, "renderCrossLinksSection");
function renderJsonLd(identity) {
  const schemas = [];
  schemas.push({
    "@context": "https://schema.org",
    "@type": "WebSite",
    "name": identity.brand,
    "url": `https://${identity.host}/`,
    "description": identity.meta_description,
    "publisher": { "@type": "Organization", "name": "eCorp", "url": "https://ecorp.com" },
    "potentialAction": {
      "@type": "SubscribeAction",
      "target": `https://${identity.host}/api/newsletter`
    }
  });
  const isOs = identity.entity_type === "os";
  const orgType = isOs ? "Organization" : "Service";
  const orgSchema = {
    "@context": "https://schema.org",
    "@type": orgType,
    "name": identity.brand,
    "url": `https://${identity.host}/`,
    "description": identity.mission,
    "sameAs": (identity.cross_links || []).slice(0, 8).map((l) => `https://${l.to_domain}`)
  };
  if (!isOs)
    orgSchema.serviceType = identity.vertical;
  schemas.push(orgSchema);
  if (identity.cards && identity.cards.length > 0) {
    schemas.push({
      "@context": "https://schema.org",
      "@type": "Service",
      "provider": { "@type": "Organization", "name": identity.brand, "url": `https://${identity.host}/` },
      "serviceType": identity.vertical,
      "hasOfferCatalog": {
        "@type": "OfferCatalog",
        "name": `${identity.brand} Offerings`,
        "itemListElement": identity.cards.map((c, i) => ({
          "@type": "Offer",
          "position": i + 1,
          "itemOffered": { "@type": "Service", "name": c.h || c.title, "description": c.p || c.description }
        }))
      }
    });
  }
  if (identity.faqs && identity.faqs.length > 0) {
    schemas.push({
      "@context": "https://schema.org",
      "@type": "FAQPage",
      "mainEntity": identity.faqs.map((f) => ({
        "@type": "Question",
        "name": f.q || f.question,
        "acceptedAnswer": { "@type": "Answer", "text": f.a || f.answer }
      }))
    });
  }
  schemas.push({
    "@context": "https://schema.org",
    "@type": "BreadcrumbList",
    "itemListElement": [
      { "@type": "ListItem", "position": 1, "name": "VentureOS Network", "item": "https://ventureos.com/" },
      { "@type": "ListItem", "position": 2, "name": identity.brand, "item": `https://${identity.host}/` }
    ]
  });
  if (identity.extra_schema) {
    try {
      schemas.push(JSON.parse(identity.extra_schema));
    } catch (_) {
    }
  }
  return schemas.map((s) => `<script type="application/ld+json">${JSON.stringify(s)}<\/script>`).join("\n");
}
__name(renderJsonLd, "renderJsonLd");
function renderHTML(identity, posts) {
  const theme = identity.theme_color;
  const brandDisplay = identity.brand.replace(/\.(com|net|org|io|co|tv|ai)$/, "");
  const tld = "." + identity.brand.split(".").slice(1).join(".");
  const blogHtml = renderBlogSection(identity, posts || []);
  const cards = identity.cards.map((c) => `
    <article class="card">
      <div class="card-icon">${escapeHtml(c.i || c.icon || "\u2728")}</div>
      <h3 class="card-h">${escapeHtml(c.h || c.title)}</h3>
      <p class="card-p">${escapeHtml(c.p || c.description)}</p>
    </article>`).join("");
  const steps = identity.steps.map((s, i) => `
    <div class="step">
      <div class="step-num">${i + 1}</div>
      <div class="step-body">
        <h4>${escapeHtml(s.h || s.title)}</h4>
        <p>${escapeHtml(s.p || s.description)}</p>
      </div>
    </div>`).join("");
  const tickerItems = [...identity.ticker_hooks, ...identity.ticker_hooks].map((t) => `<span class="ticker-item"><span class="tick-dot">\u25CF</span> ${escapeHtml(t)}</span>`).join("");
  const crossLinksHtml = renderCrossLinksSection(identity);
  const faqHtml = identity.faqs && identity.faqs.length ? `
    <section id="faq" class="section faq-section">
      <h2 class="section-h">Frequently Asked</h2>
      <div class="faq-list">
        ${identity.faqs.map((f) => `<details class="faq-item"><summary>${escapeHtml(f.q || f.question)}</summary><p>${escapeHtml(f.a || f.answer)}</p></details>`).join("")}
      </div>
    </section>` : "";
  const gscMeta = identity.gsc_verification ? `<meta name="google-site-verification" content="${escapeHtml(identity.gsc_verification)}">` : "";
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>${escapeHtml(identity.meta_title)}</title>
<meta name="description" content="${escapeHtml(identity.meta_description)}">
<meta name="keywords" content="${escapeHtml(identity.keywords)}">
<meta name="robots" content="index, follow">
<meta name="theme-color" content="${escapeHtml(theme)}">
<link rel="canonical" href="${escapeHtml(identity.canonical_url)}">
${gscMeta}

<!-- Open Graph -->
<meta property="og:type" content="website">
<meta property="og:url" content="${escapeHtml(identity.canonical_url)}">
<meta property="og:site_name" content="${escapeHtml(identity.name)}">
<meta property="og:title" content="${escapeHtml(identity.meta_title)}">
<meta property="og:description" content="${escapeHtml(identity.meta_description)}">
<meta property="og:image" content="${escapeHtml(identity.og_image)}">

<!-- Twitter -->
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="${escapeHtml(identity.name)}">
<meta name="twitter:description" content="${escapeHtml(identity.meta_description)}">
<meta name="twitter:image" content="${escapeHtml(identity.og_image)}">

<!-- A2A discovery (agent-friendly) -->
<link rel="alternate" type="application/json" href="/.well-known/agent.json" title="${escapeHtml(identity.name)} agent card">
<link rel="alternate" type="application/agent+json" href="/.well-known/agent.json" title="${escapeHtml(identity.name)} A2A card">
<meta name="a2a:endpoint" content="/.well-known/agent.json">
<meta name="a2a:brand" content="${escapeHtml(identity.brand)}">
<meta name="a2a:vertical" content="${escapeHtml(identity.vertical)}">
<meta name="ecorp:network" content="VentureOS">

<!-- Favicon -->
<link rel="icon" type="image/svg+xml" href="/favicon.svg">

<!-- Fonts -->
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800;900&display=swap" rel="stylesheet">

${renderJsonLd(identity)}

<style>
:root {
  --theme: ${theme};
  --theme-soft: ${theme}15;
  --theme-glow: ${theme}33;
  --bg: #faf7f2;           /* warm cream */
  --surface: #ffffff;      /* card white */
  --surface-2: #f4efe7;    /* subtle warm tint */
  --border: #e8e0d2;
  --border-strong: #d8ceba;
  --ink: #1a1410;          /* warm near-black for text */
  --ink-2: #4a4038;
  --ink-3: #7a6f65;
  --shadow: 0 1px 2px rgba(26,20,16,.04), 0 8px 24px rgba(26,20,16,.06);
  --shadow-lg: 0 2px 4px rgba(26,20,16,.06), 0 18px 48px rgba(26,20,16,.1);
}
* { margin:0; padding:0; box-sizing:border-box; }
html { scroll-behavior:smooth; }
body { font-family:"Inter",system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--ink); line-height:1.6; -webkit-font-smoothing:antialiased; overflow-x:hidden; }

/* Header */
header { position:fixed; top:0; width:100%; z-index:100; background:rgba(250,247,242,.88); backdrop-filter:blur(20px); -webkit-backdrop-filter:blur(20px); border-bottom:1px solid var(--border); }
nav { max-width:1160px; margin:0 auto; padding:.9rem 1.75rem; display:flex; justify-content:space-between; align-items:center; }
.rc-logo { display:flex; flex-wrap:wrap; align-items:center; min-width:0; text-decoration:none; }
.rc-logo-sub { display:block; width:100%; font-size:.6rem; font-weight:600; letter-spacing:.09em; text-transform:uppercase; color:var(--ink-muted, #6b7280); line-height:1; margin-top:3px; text-decoration:none; }
.rc-logo img { height:36px; width:auto; max-width:min(210px,54vw); display:block; object-fit:contain; object-position:left center; }
.rc-logo-fallback { display:none; font-weight:800; font-size:1.05rem; letter-spacing:-0.02em; color:var(--ink); }
.nav-right { display:flex; align-items:center; gap:1.1rem; }
.nav-right a { color:var(--ink-2); text-decoration:none; font-size:.9rem; font-weight:500; transition:color .2s; }
.nav-right a:hover { color:var(--ink); }
.nav-cta { background:var(--theme); color:#fff!important; padding:.55rem 1.15rem; border-radius:10px; font-weight:600; font-size:.85rem!important; box-shadow:var(--shadow); transition:all .2s!important; }
.nav-cta:hover { filter:brightness(1.05); transform:translateY(-1px); box-shadow:var(--shadow-lg); }
.hamburger { display:none; background:none; border:none; cursor:pointer; padding:4px; }
.hamburger span { display:block; width:22px; height:2px; background:var(--ink-2); margin:5px 0; transition:all .3s; }
@media (max-width:980px) {
  .hamburger { display:block; }
  nav { position:relative; }
  .nav-right { display:none; position:absolute; top:100%; left:0; right:0; background:rgba(250,247,242,.98); flex-direction:column; align-items:stretch; padding:1rem 1.25rem 1.15rem; gap:.7rem; border-bottom:1px solid var(--border); box-shadow:var(--shadow); }
  .nav-right.open { display:flex; }
  .nav-right a[data-jbi] { text-align:center; margin:0 !important; }
  .nav-cta { text-align:center; }
}

/* Ticker */
.ticker { overflow:hidden; padding:.55rem 0; border-bottom:1px solid var(--border); background:var(--surface-2); margin-top:56px; }
.ticker-wrap { display:flex; animation:ticker 30s linear infinite; width:max-content; }
.ticker-item { white-space:nowrap; padding:0 2rem; font-size:.74rem; color:var(--ink-2); font-weight:500; }
.tick-dot { color:#16a34a; margin-right:.3rem; }
@keyframes ticker { 0% { transform:translateX(0); } 100% { transform:translateX(-50%); } }

/* Hero \u2014 FULL-BLEED cinematic. Image is the star. Text floats on glass panel. */
.hero-shell { max-width:1280px; margin:1.5rem auto 0; padding:0 1.25rem; }
.hero { position:relative; border-radius:28px; overflow:hidden; min-height:clamp(520px,64vh,720px); box-shadow:var(--shadow-lg); background:var(--ink); isolation:isolate; }
.hero-seo-img { position:absolute; width:1px; height:1px; overflow:hidden; clip:rect(0 0 0 0); clip-path:inset(50%); white-space:nowrap; border:0; }
.hero-brand { display:inline-block; font-size:.78rem; font-weight:700; letter-spacing:.08em; text-transform:uppercase; color:var(--theme); margin-right:.5rem; position:absolute; top:-1.5rem; left:0; }
@media (max-width:640px) { .hero-brand { position:static; display:block; margin-bottom:.3rem; } }
.hero-media { position:absolute; inset:0; background-image:url('${escapeHtml(identity.bg_image)}'); background-size:cover; background-position:center; transform:scale(1.02); animation:kenburns 28s ease-in-out infinite alternate; }
@keyframes kenburns { 0% { transform:scale(1.02) translate(0,0); } 100% { transform:scale(1.12) translate(-1%,-1%); } }
.hero-media::before { content:""; position:absolute; inset:0; background:linear-gradient(180deg, rgba(26,20,16,.10) 0%, rgba(26,20,16,.28) 40%, rgba(26,20,16,.72) 100%); }
.hero-media::after { content:""; position:absolute; inset:0; background:${theme}; mix-blend-mode:color; opacity:.08; }
.hero-copy {
  position:absolute; left:clamp(1.25rem,3vw,3rem); right:clamp(1.25rem,3vw,3rem); bottom:clamp(1.25rem,3vw,2.5rem);
  padding:2rem 2.2rem 2rem; border-radius:20px;
  background:rgba(255,253,250,.92); backdrop-filter:blur(18px) saturate(120%); -webkit-backdrop-filter:blur(18px) saturate(120%);
  border:1px solid rgba(255,255,255,.4);
  box-shadow:0 20px 60px rgba(26,20,16,.25), 0 2px 8px rgba(26,20,16,.1);
  max-width:640px;
  animation:riseIn .7s cubic-bezier(.2,.8,.2,1) .1s backwards;
}
@keyframes riseIn { from { opacity:0; transform:translateY(16px); } to { opacity:1; transform:translateY(0); } }
@media (max-width:720px) {
  .hero { min-height:0; border-radius:22px; }
  .hero-media { position:relative; height:210px; inset:auto; transform:none; animation:none; }
  .hero-copy { position:relative; left:auto; right:auto; bottom:auto; max-width:none; margin:-2.75rem .75rem .75rem; padding:1.35rem 1.15rem 1.2rem; }
  .hero-shell { padding:0 .75rem; }
}
.hero-breadcrumb { font-size:.68rem; font-weight:600; text-transform:uppercase; letter-spacing:.14em; color:var(--theme); margin-bottom:.75rem; display:flex; align-items:center; gap:.5rem; }
.hero-breadcrumb::after { content:""; height:1px; width:30px; background:var(--theme); opacity:.6; }
.hero-pill { display:inline-flex; align-items:center; gap:.4rem; background:var(--theme-soft); border:1px solid var(--theme); color:var(--theme); border-radius:100px; padding:.3rem .9rem; font-size:.7rem; font-weight:600; margin-bottom:1.1rem; width:fit-content; letter-spacing:.02em; }
.live-dot { width:6px; height:6px; border-radius:50%; background:#16a34a; animation:blink 2s ease-in-out infinite; }
@keyframes blink { 0%,100% { opacity:1; } 50% { opacity:.45; } }
.hero-copy h1 { font-size:clamp(1.8rem,3.6vw,2.75rem); font-weight:800; line-height:1.1; letter-spacing:-0.03em; margin-bottom:.85rem; color:var(--ink); }
.hero-copy h1 .hero-gradient { color:var(--theme); font-weight:900; }
.hero-sub { font-size:clamp(.95rem,1.1vw,1.05rem); color:var(--ink-2); margin-bottom:1.4rem; line-height:1.65; max-width:540px; }
.hero-form { max-width:100%; }
.email-row { display:flex; gap:.55rem; }
.email-row input { flex:1; padding:.82rem 1.05rem; border-radius:12px; border:1px solid var(--border-strong); background:var(--surface); color:var(--ink); font-size:.95rem; font-family:inherit; outline:none; transition:all .2s; }
.email-row input:focus { border-color:var(--theme); box-shadow:0 0 0 3px var(--theme-soft); }
.email-row input::placeholder { color:var(--ink-3); }
.email-row button { padding:.82rem 1.4rem; border-radius:12px; border:none; background:var(--theme); color:#fff; font-weight:700; font-size:.95rem; cursor:pointer; font-family:inherit; white-space:nowrap; box-shadow:var(--shadow); transition:all .2s; }
.email-row button:hover { filter:brightness(1.05); transform:translateY(-1px); box-shadow:var(--shadow-lg); }
.form-note { font-size:.73rem; color:var(--ink-3); margin-top:.65rem; }
.form-msg { margin-top:.65rem; font-size:.85rem; font-weight:600; display:none; }
.form-msg.ok { color:#16a34a; display:block; }
.form-msg.err { color:#dc2626; display:block; }
@media (max-width:720px) { .email-row { flex-direction:column; } .email-row button { width:100%; } }
.proof { display:flex; align-items:center; gap:.55rem; margin-top:1.25rem; padding:.55rem .85rem; background:var(--surface-2); border:1px solid var(--border); border-radius:100px; width:fit-content; max-width:100%; }
.proof-badge { display:flex; align-items:center; justify-content:center; width:18px; height:18px; border-radius:50%; background:var(--theme-soft); color:var(--theme); font-size:.55rem; }
.proof-text { font-size:.78rem; color:var(--ink-2); line-height:1.4; }
.proof-text strong { color:var(--ink); font-weight:700; }

/* Sections */
.section { max-width:1160px; margin:0 auto; padding:5rem 1.75rem 2.5rem; }
.section-h { font-size:clamp(1.7rem,3.2vw,2.1rem); font-weight:800; text-align:center; letter-spacing:-0.02em; margin-bottom:.5rem; color:var(--ink); }
.section-lede { text-align:center; color:var(--ink-2); max-width:620px; margin:0 auto 3rem; font-size:1rem; line-height:1.7; }
.section-label { font-size:.72rem; font-weight:700; text-transform:uppercase; letter-spacing:.12em; color:var(--theme); margin-bottom:.6rem; text-align:center; }

/* Cards */
.cards-grid { display:grid; grid-template-columns:repeat(3,1fr); gap:1.5rem; }
@media (max-width:768px) { .cards-grid { grid-template-columns:1fr; } }
.card { background:var(--surface); border:1px solid var(--border); border-radius:16px; padding:2rem 1.75rem; transition:all .25s; box-shadow:var(--shadow); }
.card:hover { border-color:var(--theme); transform:translateY(-3px); box-shadow:var(--shadow-lg); }
.card-icon { font-size:2rem; margin-bottom:.9rem; filter:drop-shadow(0 2px 4px rgba(26,20,16,.1)); }
.card-h { font-size:1.1rem; font-weight:700; margin-bottom:.55rem; color:var(--ink); letter-spacing:-0.01em; }
.card-p { font-size:.92rem; color:var(--ink-2); line-height:1.6; }

/* Steps */
.steps-section { max-width:760px; }
.steps { display:flex; flex-direction:column; gap:1.1rem; }
.step { display:flex; gap:1.25rem; align-items:flex-start; padding:1.2rem 1.4rem; border-radius:14px; background:var(--surface); border:1px solid var(--border); transition:all .25s; }
.step:hover { border-color:var(--theme); transform:translateX(3px); box-shadow:var(--shadow); }
.step-num { width:38px; height:38px; border-radius:10px; background:var(--theme-soft); border:1px solid var(--theme); display:flex; align-items:center; justify-content:center; font-size:.9rem; font-weight:800; color:var(--theme); flex-shrink:0; }
.step-body h4 { font-size:1rem; font-weight:700; margin-bottom:.25rem; color:var(--ink); }
.step-body p { font-size:.9rem; color:var(--ink-2); line-height:1.6; }

/* Network trust strip \u2014 sits right after hero, signals real network integration */
.netstrip { max-width:1280px; margin:2rem auto 0; padding:0 1.25rem; }
.netstrip-inner { display:flex; align-items:center; justify-content:space-between; gap:1.5rem; padding:1.1rem 1.75rem; background:var(--surface); border:1px solid var(--border); border-radius:16px; box-shadow:var(--shadow); flex-wrap:wrap; }
.netstrip-items { display:flex; align-items:center; gap:1.75rem; flex-wrap:wrap; }
.netstrip-item { display:flex; align-items:center; gap:.5rem; font-size:.8rem; color:var(--ink-2); font-weight:500; }
.netstrip-item .ck { color:#16a34a; font-size:.95rem; font-weight:700; }
.netstrip-item a { color:var(--ink); text-decoration:none; font-weight:600; border-bottom:1px dashed var(--border-strong); transition:border .2s, color .2s; }
.netstrip-item a:hover { color:var(--theme); border-bottom-color:var(--theme); }
.netstrip-count { font-size:.78rem; color:var(--ink-3); font-weight:500; white-space:nowrap; }
.netstrip-count strong { color:var(--ink); font-weight:700; }

/* Trust bar (legacy \u2014 keeping for section spacing compatibility) */
.trustbar { text-align:center; padding:2.5rem 1.75rem; background:var(--surface-2); border-top:1px solid var(--border); border-bottom:1px solid var(--border); }
.trust-items { max-width:1160px; margin:0 auto; display:flex; justify-content:center; gap:2.8rem; flex-wrap:wrap; }
.trust-items > div { display:flex; align-items:center; gap:.45rem; font-size:.85rem; color:var(--ink-2); font-weight:500; }
.check { color:#16a34a; font-size:1rem; }

/* About */
.about { max-width:760px; margin:0 auto; padding:4rem 1.75rem; text-align:center; }
.about-desc { font-size:1rem; color:var(--ink-2); margin-bottom:2rem; max-width:580px; margin-left:auto; margin-right:auto; line-height:1.75; }

/* Blog \u2014 "Latest reads" \u2014 3 cards from ContentAgent/BloggingAgent */
.blog-section { max-width:1160px; }
.blog-head { display:flex; justify-content:space-between; align-items:flex-end; margin-bottom:2rem; flex-wrap:wrap; gap:1rem; }
.blog-head .section-label { text-align:left; }
.blog-head h2 { text-align:left; margin-bottom:0; }
.blog-head-link { font-size:.82rem; color:var(--ink-2); text-decoration:none; font-weight:500; border-bottom:1px dashed var(--border-strong); transition:color .2s, border .2s; }
.blog-head-link:hover { color:var(--theme); border-bottom-color:var(--theme); }
.blog-head-link strong { color:var(--ink); font-weight:700; }
.blog-grid { display:grid; grid-template-columns:repeat(3,1fr); gap:1.5rem; }
@media (max-width:900px) { .blog-grid { grid-template-columns:repeat(2,1fr); } }
@media (max-width:640px) { .blog-grid { grid-template-columns:1fr; } }
.post-card { display:flex; flex-direction:column; background:var(--surface); border:1px solid var(--border); border-radius:16px; overflow:hidden; text-decoration:none; color:inherit; transition:all .25s; box-shadow:var(--shadow); }
.post-card:hover { border-color:var(--theme); transform:translateY(-3px); box-shadow:var(--shadow-lg); }
.post-cover { aspect-ratio:16/9; background-size:cover; background-position:center; background-color:var(--surface-2); position:relative; }
.post-cover::after { content:""; position:absolute; inset:0; background:${theme}15; mix-blend-mode:multiply; }
.post-body { padding:1.25rem 1.4rem 1.4rem; display:flex; flex-direction:column; gap:.6rem; flex:1; }
.post-meta { font-size:.72rem; color:var(--ink-3); display:flex; align-items:center; gap:.4rem; flex-wrap:wrap; }
.post-author { color:var(--theme); font-weight:600; }
.post-dot { opacity:.5; }
.post-title { font-size:1.05rem; font-weight:700; line-height:1.35; color:var(--ink); letter-spacing:-0.01em; display:-webkit-box; -webkit-line-clamp:2; -webkit-box-orient:vertical; overflow:hidden; }
.post-excerpt { font-size:.88rem; color:var(--ink-2); line-height:1.55; display:-webkit-box; -webkit-line-clamp:2; -webkit-box-orient:vertical; overflow:hidden; }
.post-cta { font-size:.82rem; color:var(--theme); font-weight:600; margin-top:auto; padding-top:.3rem; }

/* Cross-links \u2014 "Explore the Network" visual tile grid */
.xl-section { max-width:1160px; margin:4rem auto 2rem; padding:0 1.75rem; }
.xl-section-head { text-align:center; margin-bottom:2.5rem; }
.xl-section-head h2 { font-size:clamp(1.6rem,3vw,2rem); font-weight:800; letter-spacing:-0.02em; margin-bottom:.5rem; color:var(--ink); }
.xl-section-head p { color:var(--ink-2); font-size:.98rem; max-width:520px; margin:0 auto; line-height:1.65; }
.xl-wrap { max-width:1160px; margin:0 auto; padding:0 1.75rem; }
.xl-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(220px,1fr)); gap:1.25rem; }
.xl-group { background:var(--surface); border:1px solid var(--border); border-radius:16px; padding:1.4rem 1.5rem; transition:all .25s; }
.xl-group:hover { border-color:var(--theme); box-shadow:var(--shadow); transform:translateY(-2px); }
.xl-group h4 { font-size:.68rem; font-weight:700; text-transform:uppercase; letter-spacing:.14em; color:var(--theme); margin-bottom:.9rem; }
.xl-items { display:flex; flex-direction:column; gap:.55rem; }
.xl-link { color:var(--ink); text-decoration:none; font-size:.92rem; font-weight:600; transition:color .2s; display:flex; align-items:center; gap:.4rem; }
.xl-link::before { content:"\u2192"; color:var(--theme); opacity:.5; transition:opacity .2s, transform .2s; }
.xl-link:hover { color:var(--theme); }
.xl-link:hover::before { opacity:1; transform:translateX(3px); }

/* FAQ */
.faq-section { max-width:760px; }
.faq-list { display:flex; flex-direction:column; gap:.85rem; }
.faq-item { background:var(--surface); border:1px solid var(--border); border-radius:12px; padding:1.1rem 1.4rem; transition:border .2s; }
.faq-item:hover { border-color:var(--theme); }
.faq-item summary { cursor:pointer; font-weight:600; font-size:.98rem; list-style:none; color:var(--ink); }
.faq-item summary::-webkit-details-marker { display:none; }
.faq-item p { margin-top:.9rem; color:var(--ink-2); font-size:.92rem; line-height:1.65; }

/* Big CTA \u2014 warm glow panel */
.big-cta { max-width:680px; margin:0 auto; padding:4rem 1.75rem; text-align:center; }
.big-cta-panel { background:linear-gradient(135deg, var(--theme-soft) 0%, var(--surface) 100%); border:1px solid var(--theme); border-radius:20px; padding:3rem 2.5rem; box-shadow:var(--shadow-lg); }
.big-cta h2 { font-size:1.85rem; font-weight:800; letter-spacing:-0.02em; margin-bottom:.5rem; color:var(--ink); }
.big-cta p { color:var(--ink-2); font-size:1rem; margin-bottom:1.8rem; }

/* Footer */
footer { text-align:center; padding:3rem 1.75rem 2.5rem; border-top:1px solid var(--border); background:var(--surface-2); margin-top:3rem; }
.footer-nav { display:flex; gap:1.4rem; justify-content:center; margin-bottom:1rem; flex-wrap:wrap; }
.footer-nav a { color:var(--ink-2); text-decoration:none; font-size:.8rem; font-weight:500; transition:color .2s; }
.footer-nav a:hover { color:var(--theme); }
.footer-credit { font-size:.74rem; color:var(--ink-3); line-height:1.7; }
.footer-credit a { color:var(--ink-2); text-decoration:none; font-weight:500; }
.footer-credit a:hover { color:var(--theme); }
.footer-design { font-size:.68rem; color:var(--ink-3); margin-top:.5rem; }
.footer-design a { color:var(--ink-2); text-decoration:none; }
.footer-design a:hover { color:var(--theme); }

.quote-cta { background:linear-gradient(180deg, var(--surface) 0%, var(--theme-soft) 100%); border:1px solid var(--border); border-radius:24px; margin:1.5rem auto; padding:3rem 1.75rem; max-width:920px; box-shadow:var(--shadow); }
.match-form { display:grid; gap:.75rem; max-width:640px; margin:1.5rem auto 0; }
.match-row { display:grid; grid-template-columns:1fr 1fr; gap:.75rem; }
.match-input { width:100%; padding:.9rem 1rem; border-radius:12px; border:1px solid var(--border-strong); background:var(--surface); color:var(--ink); font-size:1rem; font-family:inherit; outline:none; }
.match-input:focus { border-color:var(--theme); box-shadow:0 0 0 3px var(--theme-soft); }
.match-input::placeholder { color:var(--ink-3); }
.match-submit { padding:.95rem 1.2rem; border-radius:12px; border:none; font-size:1rem; font-weight:700; cursor:pointer; background:var(--theme); color:#fff; font-family:inherit; box-shadow:var(--shadow); }
.match-submit:hover { filter:brightness(1.05); }
.match-submit:disabled { opacity:.7; cursor:progress; }
@media (max-width:640px) {
  .match-row { grid-template-columns:1fr; }
  .quote-cta { margin:1rem .75rem; padding:2rem 1.1rem; }
  .section { padding:3rem 1.1rem 1.5rem; }
  .big-cta { padding:2.5rem 1rem; }
  .big-cta-panel { padding:2rem 1.15rem; }
  .xl-section { padding:0 1.1rem; }
  .xl-wrap { padding:0; }
  .proof { border-radius:16px; }
  .proof-text { font-size:.74rem; }
}
${V4_PAGE_CSS}
</style>
<script src="https://analytics.vnoc.com/tracker.js" data-domain="${escapeHtml(identity.host)}" defer><\/script>
</head>
<body>
${renderHeader(identity, true)}

<div class="ticker"><div class="ticker-wrap">${tickerItems}</div></div>

<div class="hero-shell">
  <section class="hero">
    <!-- Crawler-visible hero image with SEO-rich alt text.
         Hidden visually (the CSS background on .hero-media is the actual render surface)
         but present in DOM for Google + agent crawlers. -->
    <img src="${escapeHtml(identity.bg_image)}"
         alt="${escapeHtml(identity.exact_match_keyword)} \u2014 ${escapeHtml(identity.brand)} \xB7 ${escapeHtml(titleCase(identity.vertical))}"
         class="hero-seo-img"
         loading="eager"
         fetchpriority="high"
         width="1920" height="1080" />
    <div class="hero-media" role="img" aria-label="${escapeHtml(identity.exact_match_keyword)} \u2014 ${escapeHtml(identity.brand)}"></div>${(() => { try { const u = new URL(String(identity.bg_image)); if (u.pathname !== "/media/hero.jpg") return ""; const hh = u.hostname.replace(/^www\./, ""); return `<a class="mb-hero-credit" href="https://mediabot.com/?ref=${hh}&utm_source=${hh}&utm_medium=hero_credit&utm_campaign=ecorp_media" rel="noopener" style="position:absolute;right:14px;bottom:10px;z-index:4;font:11px/1.3 Inter,system-ui,sans-serif;color:rgba(255,255,255,.82);text-decoration:none;text-shadow:0 1px 2px rgba(0,0,0,.55)">Image: MediaBot.com</a>`; } catch (e) { return ""; } })() /* MBCREDIT:v1 */}
    <div class="hero-copy">
      <div class="hero-breadcrumb">${escapeHtml(titleCase(identity.vertical))} \xB7 eCorp</div>
      <div class="hero-pill"><span class="live-dot"></span> Now accepting early members</div>
      <!-- H1 \u2014 brand is already in logo + hero_headline naturally. Exact-match keyword
           is in title, meta, and <img> alt. Avoiding brand duplication here. -->
      <h1>${escapeHtml(identity.hero_headline)} <span class="hero-gradient">${escapeHtml(identity.hero_subhead)}</span></h1>
      <p class="hero-sub">${escapeHtml(identity.hero_description)}</p>
      <div class="hero-form">
        <form class="email-row" onsubmit="return submitNewsletter(event,'hero')">
          <input type="email" id="email-hero" placeholder="your@email.com" required autocomplete="email">
          <button type="submit">${escapeHtml(identity.cta_primary.text)}</button>
        </form>
        <p class="form-note">Free for early members. No credit card required.</p>
        <div id="msg-hero" class="form-msg"></div>
      </div>
      <div class="proof">
        <div class="proof-badge"><span class="ck">\u25CF</span></div>
        <span class="proof-text">Part of the <strong>VentureOS</strong> network \u2014 <strong>20,000+</strong> smart entities online.</span>
      </div>
    </div>
  </section>
</div>

<div class="netstrip">
  <div class="netstrip-inner">
    <div class="netstrip-items">
      <div class="netstrip-item"><span class="ck">\u2713</span> Part of <a href="${escapeHtml(referralGo("https://ventureos.com", identity.host))}">VentureOS</a></div>
      <div class="netstrip-item"><span class="ck">\u2713</span> Secured by <a href="${escapeHtml(referralGo("https://securityagent.com", identity.host))}">SecurityAgent</a></div>
      <div class="netstrip-item"><span class="ck">\u2713</span> Paid via <a href="${escapeHtml(referralGo("https://paydirect.com", identity.host))}">PayDirect</a></div>
      ${identity.agent_primary && identity.agent_primary !== identity.host ? `<div class="netstrip-item"><span class="ck">\u2713</span> Agent: <a href="${escapeHtml(referralGo("https://" + identity.agent_primary, identity.host))}">${escapeHtml(brandify(identity.agent_primary))}</a></div>` : ""}
    </div>
    <div class="netstrip-count"><strong>20,000+</strong> smart entities online</div>
  </div>
</div>

<section id="what" class="section">
  <p class="section-label">What ${escapeHtml(identity.exact_match_keyword)} Does</p>
  <h2 class="section-h">${escapeHtml(identity.hero_headline)}</h2>
  <p class="section-lede">${escapeHtml(identity.mission)}</p>
  <div class="cards-grid">${cards}</div>
</section>

<section id="how" class="section steps-section">
  <p class="section-label">How ${escapeHtml(identity.exact_match_keyword)} Works</p>
  <h2 class="section-h">From signup to value in ${identity.steps.length} steps</h2>
  <div class="steps">${steps}</div>
</section>

<div class="trustbar">
  <div class="trust-items">
    <div><span class="check">\u2713</span> Free to start</div>
    <div><span class="check">\u2713</span> No credit card</div>
    <div><span class="check">\u2713</span> Part of 20,000+ network</div>
    <div><span class="check">\u2713</span> Agent-coordinated</div>
  </div>
</div>

<section id="about" class="about">
  <p class="section-label">About</p>
  <h2 class="section-h">What is ${escapeHtml(identity.brand)}?</h2>
  <p class="about-desc">${escapeHtml(identity.about)}</p>
</section>

<section id="quote" class="section quote-cta">
  <p class="section-label">Get matched</p>
  <h2 class="section-h">Tell us what you need</h2>
  <p class="section-lede">Partners respond. Transparent pricing. No surprises.</p>
  <form id="lead-form" class="match-form" onsubmit="return submitLead(event)">
    <div class="match-row">
      <input class="match-input" name="name" placeholder="Your name" required autocomplete="name">
      <input class="match-input" name="email" type="email" placeholder="Email" required autocomplete="email">
    </div>
    <div class="match-row">
      <input class="match-input" name="phone" placeholder="Phone (optional)" autocomplete="tel">
      <input class="match-input" name="zip" placeholder="ZIP code" autocomplete="postal-code" inputmode="numeric">
    </div>
    <input class="match-input" name="service_type" value="${escapeHtml(identity.exact_match_keyword)}" placeholder="What service do you need?">
    <textarea class="match-input" name="description" placeholder="Tell us about your project (optional)" rows="3"></textarea>
    <button type="submit" class="match-submit">Get Matched with Partners</button>
    <p id="lead-msg" class="form-msg"></p>
  </form>
</section>

${faqHtml}

${blogHtml}

<section class="xl-section">
  <div class="xl-section-head">
    <p class="section-label">Explore the Network</p>
    <h2>${escapeHtml(identity.name)} is one of 20,000+.</h2>
    <p>Every eCorp in the VentureOS network is purpose-built, agent-coordinated, and connected to the ones it depends on. Follow the threads.</p>
  </div>
  <div class="xl-wrap">
    <div class="xl-grid">${crossLinksHtml}</div>
  </div>
</section>

<section id="subscribe" class="big-cta">
  <div class="big-cta-panel">
    <h2>Ready to get started?</h2>
    <p>Join the ${escapeHtml(identity.brand)} early list.</p>
    <form class="email-row" onsubmit="return submitNewsletter(event,'cta')">
      <input type="email" id="email-cta" placeholder="your@email.com" required autocomplete="email">
      <button type="submit">Join Free</button>
    </form>
    <div id="msg-cta" class="form-msg"></div>
  </div>
</section>

${v4NetworkBlock(identity)}
${renderFooter(identity)}

<script>
async function submitNewsletter(e, ctx) {
  e.preventDefault();
  var ei = "email-" + ctx, mi = "msg-" + ctx;
  var em = (document.getElementById(ei).value || "").trim();
  var m = document.getElementById(mi);
  if (ctx === "hero") {
    if (!em || em.indexOf("@") < 1) {
      m.className = "form-msg err";
      m.textContent = "Enter a valid email.";
      return false;
    }
    var host = location.hostname.replace(/^www\\./, "");
    location.href = "https://www.domaindirectory.com/forms/newsletter/" + encodeURIComponent(host) + "?email=" + encodeURIComponent(em);
    return false;
  }
  m.className = "form-msg ok"; m.textContent = "Joining...";
  try {
    var r = await fetch("/api/newsletter", {
      method:"POST", headers:{"Content-Type":"application/json"},
      body: JSON.stringify({email:em, domain:"${escapeHtml(identity.host)}", source:"hero-form", context:ctx})
    });
    var d = await r.json();
    m.className = "form-msg ok";
    m.textContent = d.success ? "You're in. We'll be in touch soon." : (d.message || "You're already on the list.");
    document.getElementById(ei).value = "";
  } catch (err) {
    m.className = "form-msg err"; m.textContent = "Something went wrong. Try again.";
  }
  return false;
}

async function submitLead(e) {
  e.preventDefault();
  var f = e.target;
  var data = {};
  Array.prototype.forEach.call(f.elements, function(el){ if(el.name) data[el.name] = el.value; });
  data.domain = location.hostname;
  data.source = "universal-default-form";
  data.intent = "partner";
  var msg = document.getElementById("lead-msg");
  msg.style.display = "block";
  msg.className = "form-msg ok";
  msg.textContent = "Sending...";
  var btn = f.querySelector("button[type=submit]");
  if (btn) { btn.disabled = true; btn.textContent = "Sending..."; }
  try {
    var r = await fetch("/api/leads", {
      method: "POST",
      headers: {"Content-Type":"application/json"},
      body: JSON.stringify(data)
    });
    var d = await r.json();
    msg.className = "form-msg ok";
    msg.textContent = d.message || (d.success ? "Got it. Partners will reach out shortly." : "Something went wrong.");
    if (d.success) f.reset();
  } catch (err) {
    msg.className = "form-msg err"; msg.textContent = "Network error. Try again.";
  }
  if (btn) { btn.disabled = false; btn.textContent = "Get Matched with Partners"; }
  return false;
}

// Page-view beacon (fire-and-forget)
fetch("/api/pageview", {
  method:"POST", headers:{"Content-Type":"application/json"},
  body: JSON.stringify({domain:"${escapeHtml(identity.host)}", path:location.pathname, referrer:document.referrer})
}).catch(function(){});
// Cross-link click tracking
document.addEventListener("click", function(e){
  var a = e.target.closest("a.xl-link");
  if (!a) return;
  fetch("/api/pageview", {
    method:"POST", headers:{"Content-Type":"application/json"},
    body: JSON.stringify({domain:"${escapeHtml(identity.host)}", path:"cross-link-click", target:a.dataset.xlTarget, link_type:a.dataset.xlType})
  }).catch(function(){});
}, true);
<\/script>
<script>(function(){var d="${escapeHtml(identity.host)}";try{var m=location.search.match(/[?&]rref=(\d+)/);if(m)document.cookie="rref="+m[1]+";max-age=2592000;path=/;samesite=lax";}catch(e){}try{fetch("https://referrals.com/api/brand?domain="+encodeURIComponent(d)).then(function(r){return r.json()}).then(function(b){if(b&&b.in_network&&b.widgetUrl){var s=document.createElement("script");s.src=b.widgetUrl;s.async=true;document.head.appendChild(s);}}).catch(function(){})}catch(e){}})();<\/script>
<div id="vnoc-premium" style="display:none"></div>
<script>(function(){try{var d=location.hostname.replace(/^www\./,"");fetch("https://app.vnoc.com/api/lander/config?domain="+encodeURIComponent(d)).then(function(r){return r.json()}).then(function(c){var p=c&&c.embedded_product;if(!p||!p.paid_tier_url)return;var el=document.getElementById("vnoc-premium");if(!el)return;var u=p.paid_tier_url+(p.paid_tier_url.indexOf("?")>=0?"&":"?")+"utm_source=vnoc&utm_medium=lander&utm_domain="+encodeURIComponent(d)+"&utm_product="+encodeURIComponent(p.slug||"");el.style.cssText="margin:24px auto;max-width:720px;padding:16px 18px;border:1px solid rgba(0,0,0,.12);border-radius:10px;font:14px/1.45 system-ui,sans-serif";el.innerHTML="<strong>"+String(p.name||"Premium").replace(/[<>&]/g,"")+"</strong> — <a href=\""+u.replace(/"/g,"&quot;")+"\" rel=\"noopener\" target=\"_blank\">Continue</a>";el.style.display="block";}).catch(function(){})}catch(e){}})();<\/script></body>
</html>`;
}
__name(renderHTML, "renderHTML");
function renderAgentCard(identity) {
  return {
    "@context": "https://agentdao.com/agent.json",
    name: identity.name,
    brand: identity.brand,
    domain: identity.host,
    vertical: identity.vertical,
    tier: identity.tier,
    status: identity.status,
    parent: { name: "eCorp", url: "https://ecorp.com" },
    os: { name: "VentureOS", url: "https://ventureos.com" },
    orchestrator: { name: "VBot", url: "https://vbot.com" },
    registry: { name: "AgentDAO", url: "https://agentdao.com" },
    description: identity.mission,
    soul: {
      mission: identity.mission,
      tagline: identity.tagline,
      values: ["quality", "accountability", "velocity", "transparency", "network-effect"],
      voice: { tone: "professional", personality: "specialist", posture: "pro-first, value-creating, network-aware" }
    },
    specialist_agent: identity.agent_primary || null,
    capabilities: ["lander", "newsletter", "contact", "leads", "pageview-beacon", "cross-link-tracking", "a2a-card"],
    endpoints: {
      lander: `https://${identity.host}/`,
      newsletter: `https://${identity.host}/api/newsletter`,
      contact: `https://${identity.host}/api/contact`,
      leads: `https://${identity.host}/api/leads`,
      pageview: `https://${identity.host}/api/pageview`,
      sitemap: `https://${identity.host}/sitemap.xml`,
      agent_card: `https://${identity.host}/.well-known/agent.json`
    },
    economy: {
      payment_methods: ["USDC", "ADAO"],
      design_credit: {
        iDesigner: "https://idesigner.com",
        DesignBots: "https://designbots.com"
      }
    },
    cross_links: (identity.cross_links || []).map((l) => ({ to: l.to_domain, type: l.link_type, anchor: l.anchor_text, reason: l.link_reason, position: l.position })),
    content_version: identity.content_version,
    template: TEMPLATE,
    version: VERSION,
    updated: UPDATED,
    generated_at: (/* @__PURE__ */ new Date()).toISOString()
  };
}
__name(renderAgentCard, "renderAgentCard");
function renderSubpage(identity, kind) {
  const host = identity.host;
  const brand = identity.brand;
  const theme = identity.theme_color || "#7c3aed";
  const go = escapeHtml(referralGo("https://www.referrals.com", host));
  let label = "Legal";
  let title = "Terms";
  let description = "";
  let main = "";
  const v4 = V4_INNER_PAGES.includes(kind) ? v4Page(identity, kind) : null;
  if (kind === "404") {
    label = "Not found"; title = "This page is not here";
    description = "The page you asked for does not exist on " + brand + ".";
    main = `<p class="lede">That link does not lead anywhere on ${escapeHtml(brand)}. Try one of these instead:</p>
<div class="v4-grid"><a class="v4-card" href="/"><h3>Home</h3><p>Start at the front page.</p></a><a class="v4-card" href="/about"><h3>About</h3><p>What ${escapeHtml(brand)} does.</p></a><a class="v4-card" href="/contact"><h3>Contact</h3><p>Ask the team directly.</p></a></div>`;
  } else if (v4) {
    label = v4.label; title = v4.title; description = v4.description; main = v4.main + V4_FORM_JS;
  } else
  if (kind === "refer") {
    label = "Referral program";
    title = "Share " + brand;
    description = "Send " + brand + " to someone who wants it. Referral credit is tracked on referrals.com for " + host + ".";
    main = `<p class="lede">Send ${escapeHtml(brand)} to a buyer, partner, or builder. Referral credit stays with ${escapeHtml(brand)}.</p>
<figure class="shot"><img src="https://img.ventureos.com/hero/network-shared-win-1920.jpg" alt="People celebrating a shared win"><figcaption>Image: <a href="https://mediabot.com/?utm_source=referral-page&utm_medium=image_credit&utm_campaign=ecorp_media" rel="noopener">MediaBot.com</a></figcaption></figure>
<div class="steps">
  <div class="step"><div class="step-num">1</div><div class="step-body"><h3>Grab your link</h3><p>Use the referral widget to get a personal link for ${escapeHtml(brand)}.</p></div></div>
  <div class="step"><div class="step-num">2</div><div class="step-body"><h3>Share it</h3><p>Send it to anyone who would acquire, partner on, or join ${escapeHtml(brand)}.</p></div></div>
  <div class="step"><div class="step-num">3</div><div class="step-body"><h3>Get credit</h3><p>Qualified signups are recorded on referrals.com for this domain.</p></div></div>
</div>
<section><h2>Who to share it with</h2><div class="prose">
<p>The best referrals are people who would genuinely use ${escapeHtml(brand)}: a colleague looking for ${escapeHtml(String(identity.exact_match_keyword || brand).toLowerCase())}, a business that could partner or sponsor, or an investor who backs focused ventures. One good introduction is worth more than a hundred cold shares.</p>
<p>Referrals are how most good ventures on the eCorp network grow: a trusted introduction does more than any advertisement, and it costs the person you invite nothing. Everyone you refer gets the same welcome and the same direct line to the team as any other member.</p>
<p>Referring is simple: copy your personal link from the widget on this page, send it by email, message or social post, and the visit is tagged to you automatically. Nothing else is needed from you or the person you invite.</p>
<p>Your link is tracked for thirty days, so a person who visits now and signs up later is still credited to you. Credit and any rewards are shown in your Referrals.com dashboard.</p>
</div></section>
<p class="lede"><a class="nav-cta inline" href="${go}" rel="noopener sponsored">Open Referrals.com</a></p>
<script>(function(){var d=${JSON.stringify(host)};try{var m=location.search.match(/[?&]rref=(\\d+)/);if(m)document.cookie="rref="+m[1]+";max-age=2592000;path=/;samesite=lax";}catch(e){}try{fetch("https://referrals.com/api/brand?domain="+encodeURIComponent(d)).then(function(r){return r.json()}).then(function(b){if(b&&b.in_network&&b.widgetUrl){var s=document.createElement("script");s.src=b.widgetUrl;s.async=true;document.head.appendChild(s);}}).catch(function(){})}catch(e){}})();<\/script>`;
  } else if (kind === "privacy") {
    label = "Privacy";
    title = "How " + brand + " handles your information";
    description = "How " + brand + " handles the details you submit on " + host + ".";
    main = `<section><h2>What is collected</h2><div class="prose">
<p>${escapeHtml(brand)} stores only what you choose to send: your name, email address, and, where you add them, a phone number, company and message. Pages also record anonymous visit counts (page, referring site, country and whether the visit came from a person or an automated tool) so the team can see which pages help people.</p>
<p>Every form is screened for spam and abuse before anything is stored. Submissions that fail the screen are discarded.</p>
</div></section>
<section><h2>How it is used</h2><div class="prose">
<p>Your details are used to answer your request, to send the updates you signed up for, and to route partnership or sponsorship enquiries to the right person on the eCorp network. Inquiries are logged in the network's lead system so nothing is lost and every message gets a reply.</p>
<p>We do not sell your information. You can ask for your details to be removed at any time through the <a href="/contact">contact page</a>, and every email includes a way to stop further messages.</p>
</div></section>
<section><h2>Services this site uses</h2><div class="prose">
<p>The logo is served by BrandIdentity.com, images by MediaBot.com, referral links by Referrals.com and visit measurement by analytics.vnoc.com. Each receives only what it needs to do that job, and none of them is permitted to sell it.</p>
</div></section>`;
  } else {
    label = "Terms";
    title = "Terms of use for " + brand;
    description = "Terms for using " + brand + ".";
    main = `<section><h2>Using this site</h2><div class="prose">
<p>${escapeHtml(brand)} is an eCorp venture on the AgentDAO network, operated through VentureOS. You may read, share and use this site for lawful enquiries, partnerships, sponsorships and referrals. Please do not use the forms to send spam, scrape the site at a rate that harms other visitors, or impersonate anyone.</p>
<p>Content on this site is provided for general information. It is not legal, financial or professional advice, and you should check anything important with a qualified adviser before relying on it.</p>
</div></section>
<section><h2>Offers, partnerships and sponsorships</h2><div class="prose">
<p>A partnership, sponsorship or investor request sent through this site is an expression of interest, not a contract. An arrangement becomes binding only when both sides confirm it in writing. Sponsorship placements go live once payment clears and run for the period agreed.</p>
<p>Information on the Invest page is not an offer to sell, or a solicitation of an offer to buy, any security.</p>
</div></section>
<section><h2>Referrals and changes</h2><div class="prose">
<p>Referral links credit ${escapeHtml(brand)} on Referrals.com. These terms may be updated as the venture grows; the current version is always on this page. Questions go through the <a href="/contact">contact page</a>, and every message receives a reply from the team.</p>
<p>By continuing to use this site you agree to these terms. If any part of them cannot be enforced, the rest still applies.</p>
</div></section>`;
  }
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)} | ${escapeHtml(brand)}</title>
<meta name="description" content="${escapeHtml(description)}">
<link rel="canonical" href="https://${escapeHtml(host)}/${kind === "404" ? "" : kind}">${kind === "404" ? '<meta name="robots" content="noindex">' : ""}
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap" rel="stylesheet">
<script src="https://analytics.vnoc.com/tracker.js" data-domain="${escapeHtml(host)}" defer><\/script>
<style>
:root { --theme:${theme}; --theme-soft:${theme}15; --bg:#faf7f2; --surface:#fff; --surface-2:#f4efe7; --border:#e8e0d2; --border-strong:#d8ceba; --ink:#1a1410; --ink-2:#4a4038; --ink-3:#7a6f65; --shadow:0 1px 2px rgba(26,20,16,.04), 0 8px 24px rgba(26,20,16,.06); }
* { margin:0; padding:0; box-sizing:border-box; }
body { font-family:"Inter",system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--ink); line-height:1.6; }
header { position:sticky; top:0; z-index:100; background:rgba(250,247,242,.92); backdrop-filter:blur(20px); border-bottom:1px solid var(--border); }
nav { max-width:1160px; margin:0 auto; padding:.9rem 1.25rem; display:flex; justify-content:space-between; align-items:center; gap:1rem; }
.rc-logo { display:flex; flex-wrap:wrap; align-items:center; min-width:0; text-decoration:none; }
.rc-logo-sub { display:block; width:100%; font-size:.6rem; font-weight:600; letter-spacing:.09em; text-transform:uppercase; color:var(--ink-muted, #6b7280); line-height:1; margin-top:3px; text-decoration:none; }
.rc-logo img { height:36px; width:auto; max-width:min(210px,54vw); display:block; object-fit:contain; }
.rc-logo-fallback { display:none; font-weight:800; font-size:1.05rem; color:var(--ink); }
.nav-right { display:flex; align-items:center; gap:1.1rem; }
.nav-right a { color:var(--ink-2); text-decoration:none; font-size:.9rem; font-weight:500; }
.nav-cta { background:var(--theme); color:#fff!important; padding:.55rem 1.15rem; border-radius:10px; font-weight:600; font-size:.85rem!important; text-decoration:none; }
.nav-cta.inline { display:inline-block; margin-top:1.25rem; }
.hamburger { display:none; background:none; border:none; cursor:pointer; padding:4px; }
.hamburger span { display:block; width:22px; height:2px; background:var(--ink-2); margin:5px 0; }
@media (max-width:980px) {
  .hamburger { display:block; }
  nav { position:relative; }
  .nav-right { display:none; position:absolute; top:100%; left:0; right:0; background:rgba(250,247,242,.98); flex-direction:column; align-items:stretch; padding:1rem 1.25rem; gap:.7rem; border-bottom:1px solid var(--border); box-shadow:var(--shadow); }
  .nav-right.open { display:flex; }
  .nav-right a[data-jbi] { text-align:center; margin:0 !important; }
  .nav-cta { text-align:center; }
}
.subpage { max-width:760px; margin:0 auto; padding:2.5rem 1.25rem 3rem; }
.section-label { font-size:.72rem; font-weight:700; text-transform:uppercase; letter-spacing:.12em; color:var(--theme); margin-bottom:.6rem; }
.subpage h1 { font-size:clamp(1.8rem,4vw,2.6rem); font-weight:800; letter-spacing:-0.03em; line-height:1.15; margin-bottom:1rem; }
.lede { color:var(--ink-2); font-size:1.05rem; margin-bottom:1.4rem; }
.shot { margin:0 0 1.5rem; border-radius:18px; overflow:hidden; border:1px solid var(--border); background:var(--surface); box-shadow:var(--shadow); }
.shot img { display:block; width:100%; height:auto; max-height:420px; object-fit:cover; }
.shot figcaption { padding:.7rem 1rem; font-size:.75rem; color:var(--ink-3); }
.shot a { color:var(--ink-2); }
.steps { display:flex; flex-direction:column; gap:.85rem; }
.step { display:flex; gap:1rem; align-items:flex-start; padding:1rem 1.1rem; border-radius:14px; background:var(--surface); border:1px solid var(--border); }
.step-num { width:36px; height:36px; border-radius:10px; background:var(--theme-soft); border:1px solid var(--theme); display:flex; align-items:center; justify-content:center; font-weight:800; color:var(--theme); flex-shrink:0; }
.step h3 { font-size:1rem; margin-bottom:.2rem; }
.step p { color:var(--ink-2); font-size:.92rem; }
.prose { display:flex; flex-direction:column; gap:1rem; }
.prose p { color:var(--ink-2); }
.prose a { color:var(--theme); }
footer { text-align:center; padding:2.5rem 1.25rem 2rem; border-top:1px solid var(--border); background:var(--surface-2); }
.footer-nav { display:flex; gap:1.1rem; justify-content:center; margin-bottom:1rem; flex-wrap:wrap; }
.footer-nav a { color:var(--ink-2); text-decoration:none; font-size:.8rem; font-weight:500; }
.footer-credit, .footer-design { font-size:.74rem; color:var(--ink-3); }
.footer-credit a, .footer-design a { color:var(--ink-2); text-decoration:none; }
${V4_PAGE_CSS}
</style>
</head>
<body>
${renderHeader(identity, false)}
<main class="subpage">
  <p class="section-label">${escapeHtml(label)}</p>
  <h1>${escapeHtml(title)}</h1>
  ${main}
</main>
${renderFooter(identity)}
</body>
</html>`;
}
__name(renderSubpage, "renderSubpage");
function renderSitemap(host) {
  const ts = (/* @__PURE__ */ new Date()).toISOString().slice(0, 10);
  return `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://${host}/</loc><lastmod>${ts}</lastmod><changefreq>weekly</changefreq><priority>1.0</priority></url>
${V4_INNER_PAGES.map((p) => `  <url><loc>https://${host}/${p}</loc><lastmod>${ts}</lastmod><changefreq>monthly</changefreq><priority>0.8</priority></url>`).join("\n")}
  <url><loc>https://${host}/skill.md</loc><lastmod>${ts}</lastmod><changefreq>monthly</changefreq><priority>0.4</priority></url>
  <url><loc>https://${host}/refer</loc><lastmod>${ts}</lastmod><changefreq>monthly</changefreq><priority>0.7</priority></url>
  <url><loc>https://${host}/terms</loc><lastmod>${ts}</lastmod><changefreq>yearly</changefreq><priority>0.3</priority></url>
  <url><loc>https://${host}/privacy</loc><lastmod>${ts}</lastmod><changefreq>yearly</changefreq><priority>0.3</priority></url>
  <url><loc>https://${host}/.well-known/agent.json</loc><lastmod>${ts}</lastmod><changefreq>monthly</changefreq><priority>0.3</priority></url>
</urlset>`;
}
__name(renderSitemap, "renderSitemap");
function renderRobots(host) {
  return `User-agent: *
Allow: /
Disallow: /api/
Sitemap: https://${host}/sitemap.xml
`;
}
__name(renderRobots, "renderRobots");
function renderFavicon(identity) {
  const emoji = identity.emoji || "\u26A1";
  const color = identity.theme_color || "#f59e0b";
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="12" fill="${color}"/><text x="32" y="44" font-size="36" text-anchor="middle" font-family="system-ui,Arial">${emoji}</text></svg>`;
}
__name(renderFavicon, "renderFavicon");
function cors() {
  return {
    "access-control-allow-origin": "*",
    "access-control-allow-methods": "GET, POST, OPTIONS",
    "access-control-allow-headers": "Content-Type"
  };
}
__name(cors, "cors");
function jsonResp(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json", ...cors() }
  });
}
__name(jsonResp, "jsonResp");
function statsFanout(env, ctx, path, payload) {
  if (!env.STATSAGENT_URL)
    return;
  const url = env.STATSAGENT_URL.replace(/\/+$/, "") + path;
  const p = fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json", "authorization": `Bearer ${env.STATSAGENT_TOKEN || ""}` },
    body: JSON.stringify(payload)
  }).catch(() => {
  });
  if (ctx && ctx.waitUntil)
    ctx.waitUntil(p);
}
__name(statsFanout, "statsFanout");
function leadsGateFanout(env, ctx, payload) {
  if (!env.LEADS_INGEST_URL || !env.LEADS_INGEST_SECRET)
    return;
  const url = env.LEADS_INGEST_URL.replace(/\/+$/, "");
  const p = fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json", "authorization": `Bearer ${env.LEADS_INGEST_SECRET}` },
    body: JSON.stringify(payload)
  }).catch(() => {
  });
  if (ctx && ctx.waitUntil)
    ctx.waitUntil(p);
}
__name(leadsGateFanout, "leadsGateFanout");

function vnocRelay(ctx, payload, env) {
  try {
    const intentRaw = String(payload.intent || payload.source || "lead").toLowerCase();
    let intent = "lead";
    if (intentRaw === "partner" || intentRaw === "ipartner" || intentRaw === "partnership") intent = "partner";
    else if (intentRaw === "offer" || Number(payload.bid_price || payload.budget || 0) > 0) intent = "offer";
    else if (intentRaw === "newsletter" || intentRaw === "subscribe") intent = "newsletter";
    else if (intentRaw === "lead" || intentRaw === "inquire" || intentRaw === "contact") intent = "lead";
    const domain = String(payload.domain || "").replace(/^www\./, "");
    const key = (env && env.VNOC_KEY) || "265356da08295a639a9be58fa3e0e8b53a463d9e60d1bddb29aaba745ad9d4b0";
    const headers = { "content-type": "application/json", "x-vnoc-key": key };
    let p;
    if (intent === "newsletter") {
      p = fetch("https://api.vnoc.com/api/v1/newsletter", {
        method: "POST",
        headers,
        body: JSON.stringify({
          domain,
          email: payload.email || "",
          name: payload.name || "",
          phone: payload.phone || ""
        })
      }).catch((e) => console.error("[lander] vnoc-relay error: " + (e && e.message || e)));
    } else {
      const message = payload.message || payload.description || payload.subject || "";
      const parts = [];
      if (payload.budget) parts.push("Budget: " + payload.budget);
      if (payload.service_type) parts.push("Service: " + payload.service_type);
      if (message) parts.push(message);
      p = fetch("https://api.vnoc.com/api/v1/leads", {
        method: "POST",
        headers,
        body: JSON.stringify({
          domain,
          email: payload.email || "",
          name: payload.name || "",
          phone: payload.phone || "",
          company: payload.company || "",
          bid_price: payload.bid_price || payload.budget || 0,
          message: parts.join("\n") || ("Signup from " + domain),
          source: "universal-default:" + intent,
          intent,
          referrer: payload.referrer || ""
        })
      }).catch((e) => console.error("[lander] vnoc-relay error: " + (e && e.message || e)));
    }
    if (ctx && ctx.waitUntil) ctx.waitUntil(p);
  } catch (_) {}
}
__name(vnocRelay, "vnocRelay");
async function handleNewsletter(request, env, ctx, host) {
  try {
    const body = await request.json();
    const email = String(body.email || "").trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
      return jsonResp({ success: false, error: "invalid_email" }, 400);
    const payload = {
      domain: host,
      email,
      name: body.name || null,
      source: body.source || "newsletter",
      intent: "newsletter",
      context: body.context || null,
      referrer: request.headers.get("referer") || null,
      ua: request.headers.get("user-agent") || "",
      country: request.cf && request.cf.country || "",
      ts: (/* @__PURE__ */ new Date()).toISOString()
    };
    statsFanout(env, ctx, "/ingest/newsletter", payload);
    leadsGateFanout(env, ctx, payload);
    vnocRelay(ctx, payload, env);
    const db = env.LEADS_DB || env.DB;
    if (db) {
      try {
        await db.prepare(`INSERT OR IGNORE INTO newsletter_signups (domain, email, name, source, context, ts) VALUES (?,?,?,?,?,?)`).bind(host, email, payload.name, payload.source, payload.context, payload.ts).run();
      } catch (_) {
      }
    }
    return jsonResp({ success: true, message: "Subscribed." });
  } catch (e) {
    return jsonResp({ success: false, error: String(e && e.message || e) }, 400);
  }
}
__name(handleNewsletter, "handleNewsletter");
async function savePartnerLocal(env, payload) {
  const message = payload.message || payload.description || "Partner request";
  const stores = [env && env.LEADS_DB, env && env.DB].filter(Boolean);
  const seen = new Set();
  for (const db of stores) {
    if (seen.has(db)) continue;
    seen.add(db);
    try {
      await db.prepare(`INSERT INTO leads (domain, name, email, phone, zip, service_type, urgency, budget, description, referral_code, ts) VALUES (?,?,?,?,?,?,?,?,?,?,?)`).bind(payload.domain, payload.name, payload.email, payload.phone, payload.zip, payload.service_type, payload.urgency, payload.budget, payload.description, payload.referral_code, payload.ts).run();
    } catch (_) {
    }
    try {
      await db.prepare(`INSERT INTO contact_submissions (domain, name, email, phone, subject, message, type, ts) VALUES (?,?,?,?,?,?,?,?)`).bind(payload.domain, payload.name, payload.email, payload.phone, "partner", message, "partner", payload.ts).run();
    } catch (_) {
    }
  }
}
__name(savePartnerLocal, "savePartnerLocal");
async function handleLead(request, env, ctx, host) {
  try {
    const body = await request.json();
    const { name, email, phone, zip, service_type, urgency, budget, description, referral_code } = body;
    if (!name || !email)
      return jsonResp({ success: false, error: "name_and_email_required" }, 400);
    const notes = [];
    if (service_type) notes.push("Service: " + service_type);
    if (zip) notes.push("ZIP: " + zip);
    if (description) notes.push(description);
    const payload = {
      domain: host,
      name,
      email,
      phone: phone || null,
      zip: zip || null,
      service_type: service_type || null,
      intent: "partner",
      urgency: urgency || "normal",
      budget: budget || null,
      description: description || null,
      message: notes.join("\n"),
      referral_code: referral_code || null,
      referrer: request.headers.get("referer") || null,
      ua: request.headers.get("user-agent") || "",
      country: request.cf && request.cf.country || "",
      ts: (/* @__PURE__ */ new Date()).toISOString()
    };
    statsFanout(env, ctx, "/ingest/leads", payload);
    leadsGateFanout(env, ctx, payload);
    vnocRelay(ctx, payload, env);
    await savePartnerLocal(env, payload);
    return jsonResp({ success: true, message: "Partner request received.", domain: host });
  } catch (e) {
    return jsonResp({ success: false, error: String(e && e.message || e) }, 400);
  }
}
__name(handleLead, "handleLead");
async function handleContact(request, env, ctx, host) {
  try {
    const body = await request.json();
    const { name, email, phone, subject, message, type } = body;
    if (!name || !email || !message)
      return jsonResp({ success: false, error: "name_email_message_required" }, 400);
    const payload = {
      domain: host,
      name,
      email,
      phone: phone || null,
      subject: subject || null,
      message,
      type: type || "general",
      intent: (type === "partner" || type === "ipartner") ? "partner" : "lead",
      referrer: request.headers.get("referer") || null,
      ua: request.headers.get("user-agent") || "",
      country: request.cf && request.cf.country || "",
      ts: (/* @__PURE__ */ new Date()).toISOString()
    };
    statsFanout(env, ctx, "/ingest/contact", payload);
    leadsGateFanout(env, ctx, payload);
    vnocRelay(ctx, payload, env);
    const db = env.LEADS_DB || env.DB;
    if (db) {
      try {
        await db.prepare(`INSERT INTO contact_submissions (domain, name, email, phone, subject, message, type, ts) VALUES (?,?,?,?,?,?,?,?)`).bind(host, payload.name, payload.email, payload.phone, payload.subject, payload.message, payload.type, payload.ts).run();
      } catch (_) {
      }
    }
    return jsonResp({ success: true, message: "Message received." });
  } catch (e) {
    return jsonResp({ success: false, error: String(e && e.message || e) }, 400);
  }
}
__name(handleContact, "handleContact");
async function handlePageview(request, env, ctx, host) {
  try {
    const body = await request.json().catch(() => ({}));
    const payload = {
      domain: host,
      path: body.path || "/",
      referrer: body.referrer || request.headers.get("referer") || "",
      target: body.target || null,
      link_type: body.link_type || null,
      ua: request.headers.get("user-agent") || "",
      country: request.cf && request.cf.country || "",
      ts: (/* @__PURE__ */ new Date()).toISOString()
    };
    statsFanout(env, ctx, "/ingest/visits", payload);
    const db = env.LEADS_DB || env.DB;
    if (db) {
      try {
        await db.prepare(`INSERT INTO page_views (domain, path, referrer, target_domain, link_type, ua, country, ts) VALUES (?,?,?,?,?,?,?,?)`).bind(host, payload.path, payload.referrer, payload.target, payload.link_type, payload.ua, payload.country, payload.ts).run();
      } catch (_) {
      }
    }
    return jsonResp({ ok: true });
  } catch (_) {
    return jsonResp({ ok: false }, 400);
  }
}
__name(handlePageview, "handlePageview");

// ---- Skills Layer (ventureos-skills/1.0) — added 2026-09-01 -----------------
// Renders each eCorp lander's own portable SKILL.md from its live identity row.
// No tokenomics on public surfaces (HR1/HR12). CamelCase brand + subtitle (HR2).
var SKILL_HUB = "https://vbot.com/skills";
// Hosts explicitly held out of the Skills Layer by the Founder. Their responses
// stay byte-identical to pre-patch behaviour — the routes below never fire.
var SKILL_EXCLUDE = /* @__PURE__ */ new Set(["paydirect.com"]);
var SKILL_VERTICAL_CAPS = {
  agent: ["Run its specialist function for any venture in the network", "Expose that function over MCP / A2A so sister eCorps can call it", "Report task outcomes back to the network intelligence layer"],
  realty: ["Capture and qualify property-side demand", "Route enquiries to the right operator in the realty network", "Publish market-specific content for its niche"],
  service: ["Take structured service requests from visitors", "Match requests to providers across the eServices network", "Track the order through quote, acceptance and delivery"],
  finance: ["Qualify capital and funding enquiries", "Publish niche-specific financial explainers", "Route qualified interest to the deal desk"],
  health: ["Publish niche health and wellness resources", "Capture practitioner and patient-side interest", "Route enquiries to the right specialist surface"],
  news: ["Publish niche news and analysis for its subject", "Grow a subscriber base around that niche", "Feed notable signal to sister ventures"],
  channel: ["Programme content for its niche audience", "Convert audience into subscribers", "Amplify sister ventures' launches"],
  survey: ["Collect structured responses in its niche", "Turn responses into reportable data", "Publish findings back to the network"],
  challenge: ["Run challenges and leaderboards in its niche", "Convert participants into community members", "Reward performance through the bounty rails"],
  commerce: ["Turn attention into transactions", "Run catalog and checkout via PayDirect (USDC / x402)", "Score and route buyer intent"],
  eservices: ["Take structured service requests in its category", "Match each request to vetted providers in the eServices network", "Track the order from quote through delivery"],
  security: ["Watch the perimeter and surface what other tooling misses", "Turn findings into ranked, actionable remediation", "Escalate confirmed incidents to the network security desk"],
  venture: ["Assess and stage ventures for activation", "Track venture progress against its own goals", "Connect founders and operators to the network's capability"],
  bot: ["Run its named automation on demand for any venture", "Expose that automation over MCP / A2A for sister eCorps", "Report every run back to the network intelligence layer"],
  stream: ["Programme and publish a continuous feed for its subject", "Convert viewers into subscribers", "Syndicate standout segments to sister ventures"],
  os: ["Operate the platform layer other ventures are built on", "Hold the registry of record for what exists and its state", "Expose that state to agents and operators on demand"],
  analytics: ["Instrument every surface in the network and keep the numbers honest", "Report deltas and trends, not vanity totals", "Feed evidence into venture gate decisions"],
  directory: ["Curate and maintain listings a visitor can actually trust", "Route enquiries to the right listed operator", "Keep listing data current and de-duplicated"],
  marketplace: ["Match both sides of the exchange", "Handle settlement and reputation across the transaction", "Grow supply and demand in step"],
  "home-services": ["Capture homeowner intent for the job at hand", "Match it to qualified local providers", "Track the job from quote through completion"],
  _default: ["Serve the specific need its domain name promises", "Capture and route qualified visitor intent", "Cross-link value with its sister ventures"]
};
function skillCaps(v) { return SKILL_VERTICAL_CAPS[v] || SKILL_VERTICAL_CAPS._default; }
function skillMD(identity) {
  var host = identity.host;
  var brand = identity.brand || identity.name || host;
  var vert = identity.vertical || "venture";
  var mission = (identity.mission || (brand + " serves the " + vert + " niche its domain name promises")).replace(/\s+/g, " ").trim();
  var tagline = (identity.tagline || "").replace(/\s+/g, " ").trim();
  var caps = skillCaps(vert);
  var slug = host.replace(/\.[a-z]+$/, "").replace(/[^a-z0-9]+/gi, "-").toLowerCase();
  var lead = (tagline || mission); if (!/[.!?]$/.test(lead)) lead += ".";
  var desc = (brand + " — " + lead + " Use when a venture or agent needs " + vert +
    " capability from " + brand + ": call the endpoints below, or hire it onto a venture team in VNOC. An eCorp Venture in the VentureOS network.").replace(/"/g, "'").slice(0, 1000);
  var sibs = (identity.cross_links || []).slice(0, 6).map(function (l) {
    return "- " + l.to_domain + " (https://" + l.to_domain + "/skill.md)";
  }).join("\n");
  var agent = identity.agent_primary ? ("\n## Specialist agent\nPrimary: " + identity.agent_primary + "\n") : "";
  return "---\n" +
    "name: " + slug + "\n" +
    'description: "' + desc + '"\n' +
    "license: Proprietary — eCorp / VentureOS network\n" +
    "metadata:\n" +
    "  network: VentureOS\n" +
    "  registry: AgentDAO.com\n" +
    "  hub: " + SKILL_HUB + "\n" +
    "  brand: " + brand + "\n" +
    "  vertical: " + vert + "\n" +
    "  template: " + TEMPLATE + "\n" +
    "---\n\n" +
    "# " + brand + " — An eCorp Venture\n\n" +
    "## Mission\n" + mission + "\n\n" +
    (tagline ? "> " + tagline + "\n\n" : "") +
    "## Capabilities\n" + caps.map(function (c) { return "- " + c; }).join("\n") + "\n" + agent + "\n" +
    "## Call this venture\n" +
    "- `GET https://" + host + "/.well-known/agent.json` — identity and capabilities\n" +
    "- `POST https://" + host + "/api/leads` — {name, email, message} qualified enquiry\n" +
    "- `POST https://" + host + "/api/newsletter` — {email} subscribe\n" +
    "- `POST https://" + host + "/api/contact` — {name, email, message}\n" +
    "- Payment rails: USDC via x402 (external), ADAO (agent tasks) via PayDirect.com\n\n" +
    "## Hire it as a team member\n" +
    "Add " + brand + " to any venture team in VNOC (app.vnoc.com → Team) with the matching role skill from " + SKILL_HUB + ".\n\n" +
    (sibs ? "## Sister ventures\n" + sibs + "\n\n" : "") +
    "## Network\n" +
    "Registry: AgentDAO.com · Orchestration: VBot.com · Studio: VentureBuilder.com · OS: VentureOS.com · Skills Directory: " + SKILL_HUB + "\n";
}
__name(skillMD, "skillMD");
// ===================================================================
// Engine B v4 layer — every-page standard (HR23), Invest -> /invest + eCorp.com/invest,
// eCorp / CoCEO / AgentDAO block (HR4), branded 404, footer newsletter + asset ticker.
// Additive: reuses renderHeader / renderFooter / renderSubpage shell, never removes a
// component the v3 fleet already serves (ticker, MediaBot hero, card, MCP, VNOC slot, 2%).
// ===================================================================
var V4_INNER_PAGES = ["about", "join", "build", "invest", "contact", "sponsor"];
var V4_INVEST_FORM = "https://ecorp.com/invest";
var V4_SPONSOR_TIERS = [
  { name: "Bronze", price: "$500", what: "Your brand in the partner strip on this site, a do-follow link from the partner section, and a mention in the next network newsletter." },
  { name: "Silver", price: "$2,500", what: "Everything in Bronze, plus a featured card on the home page, placement across related sites in this vertical, and a quarterly results summary." },
  { name: "Gold", price: "$10,000", what: "Everything in Silver, plus category exclusivity on this site, a co-branded page, and first look at new sites launched in this vertical." }
];
function v4Kw(identity) {
  return String(identity.exact_match_keyword || identity.brand || identity.host).toLowerCase();
}
__name(v4Kw, "v4Kw");
function v4Cards(identity, n) {
  const cards = Array.isArray(identity.cards) ? identity.cards.filter((c) => c && (c.h || c.title)) : [];
  return cards.slice(0, n).map((c) => ({ h: String(c.h || c.title), p: String(c.p || c.description || "") }));
}
__name(v4Cards, "v4Cards");
function v4Form(identity, intent, fields, button) {
  const kw = escapeHtml(v4Kw(identity));
  const extra = fields.map((f) => f.type === "textarea"
    ? `<textarea name="${f.name}" rows="4" placeholder="${escapeHtml(f.ph)}"${f.req ? " required" : ""}></textarea>`
    : f.type === "select"
      ? `<select name="${f.name}">${f.options.map((o) => `<option>${escapeHtml(o)}</option>`).join("")}</select>`
      : `<input name="${f.name}" type="${f.type || "text"}" placeholder="${escapeHtml(f.ph)}"${f.req ? " required" : ""}>`).join("\n");
  return `<form class="v4-form" data-intent="${intent}" onsubmit="return v4Submit(event)">
${FG_HONEYPOT_HTML}
<input name="name" placeholder="Your name" required>
<input name="email" type="email" placeholder="you@company.com" required>
${extra}
<input type="hidden" name="service_type" value="${kw}">
<button type="submit" class="nav-cta">${escapeHtml(button)}</button>
<p class="v4-msg" role="status"></p>
</form>`;
}
__name(v4Form, "v4Form");
var V4_FORM_JS = `<script>
async function v4Submit(e){e.preventDefault();var f=e.target,d={},m=f.querySelector(".v4-msg"),b=f.querySelector("button[type=submit]");
Array.prototype.forEach.call(f.elements,function(el){if(el.name)d[el.name]=el.value;});
d.domain=location.hostname.replace(/^www\\./,"");d.intent=f.getAttribute("data-intent");d.source="v4-"+d.intent+"-page";
d.description=[d.intent&&("["+d.intent+"]"),d.tier&&("Tier: "+d.tier),d.company&&("Company: "+d.company),d.description].filter(Boolean).join(" ");
if(b){b.disabled=true;}m.textContent="Sending...";
try{var r=await fetch("/api/leads",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(d)});var j=await r.json();
m.textContent=j.success?"Received. A reply is on its way to your inbox.":(j.error==="name_and_email_required"?"Add your name and email.":"Something went wrong. Try again.");if(j.success)f.reset();}
catch(err){m.textContent="Something went wrong. Try again.";}if(b){b.disabled=false;}return false;}
<\/script>`;
function v4Page(identity, kind) {
  const b = escapeHtml(identity.brand);
  const kw = escapeHtml(v4Kw(identity));
  const mission = escapeHtml(identity.mission || identity.hero_description || "");
  const tagline = escapeHtml(identity.tagline || identity.hero_subhead || "");
  const cards = v4Cards(identity, 6);
  const cardHtml = cards.length ? `<div class="v4-grid">${cards.map((c) => `<div class="v4-card"><h3>${escapeHtml(c.h)}</h3><p>${escapeHtml(c.p)}</p></div>`).join("")}</div>` : "";
  const ecorp = escapeHtml(referralGo("https://ecorp.com", identity.host));
  const coceo = escapeHtml(referralGo("https://coceo.com", identity.host));
  const agentdao = escapeHtml(referralGo("https://agentdao.com", identity.host));
  const vb = escapeHtml(referralGo("https://venturebuilder.com", identity.host));
  const dd = escapeHtml(referralGo("https://domaindirectory.com", identity.host));
  const investForm = escapeHtml(referralGo(V4_INVEST_FORM, identity.host));
  if (kind === "about") return {
    label: "About", title: `${identity.brand}: ${identity.tagline && identity.tagline.length < 70 ? identity.tagline.replace(/[.!]+$/, "") : "a focused " + v4Kw(identity) + " venture"}`,
    description: `What ${identity.brand} is, who it serves, and why it exists.`,
    main: `<p class="lede">${mission || `${b} is built around one idea: make ${kw} simpler, faster and more trustworthy for the people who rely on it.`}</p>
<section><h2>What ${b} does</h2>
<p>${b} is a focused ${kw} venture. ${tagline ? tagline + " " : ""}Every page, tool and form on this site exists to help one kind of visitor get one kind of result, without noise and without a sales maze.</p>
${cardHtml}</section>
<section><h2>Who it is for</h2>
<p>${escapeHtml(identity.soul && identity.soul.hypothesis && identity.soul.hypothesis.market || `People and teams who need dependable ${v4Kw(identity)} and would rather work with a focused specialist than a general marketplace.`)}</p>
<p>If that sounds like you, the fastest way in is the <a href="/join">Join page</a>. If you run a business in this space, the <a href="/build">Build page</a> explains how to partner.</p></section>
<section><h2>How ${b} is run</h2>
<p>${b} is an <a href="${ecorp}">eCorp</a>: a venture with its own identity, purpose and working tools. Day-to-day operations are coordinated by its <a href="${coceo}">CoCEO</a> agent, and it runs on the <a href="${agentdao}">AgentDAO</a> network, where specialist agents handle analytics, security, search distribution and lead routing. That means fast replies, measured results and a site that keeps improving.</p></section>
<section><h2>Why it exists</h2>
<p>A great name deserves to do real work. ${b} turns its name into a service people can use today, and ${escapeHtml(IMPACT_NAME)} receives 2% of its net revenue, so every customer also funds impact beyond this site.</p></section>
<section><h2>Ask ${b} a question</h2>
<p>Not sure whether ${b} fits what you need? Ask, and the team will point you to the right place.</p>
${v4Form(identity, "about", [{ name: "description", type: "textarea", ph: "Your question" }], "Ask a question")}</section>`
  };
  if (kind === "join") return {
    label: "Join", title: `Get ${v4Kw(identity)} updates and early access from ${identity.brand}`,
    description: `Become a member of ${identity.brand}: updates, early access and a direct line to the team.`,
    main: `<p class="lede">Members get the ${kw} updates that matter, first access to new tools, and a direct line to the people running ${b}.</p>
<section><h2>What members get</h2>
<div class="v4-grid">
<div class="v4-card"><h3>The short brief</h3><p>A concise update when something in ${kw} changes, written for people who are busy and need the signal, not the noise.</p></div>
<div class="v4-card"><h3>Early access</h3><p>New features, offers and partner programs reach members first, before they appear anywhere else on the network.</p></div>
<div class="v4-card"><h3>A real reply</h3><p>Questions sent by members are answered by the ${b} team, with the network's specialist agents doing the legwork behind the scenes.</p></div>
</div></section>
<section><h2>How joining works</h2>
<p>Tell us your name and email, and what you are looking for. That one line about what you need decides what you hear about: product news, partner offers, or new sites in the same field. You will get a welcome reply, then only the messages you signed up for. You can leave at any time with one click.</p>
<p>Members also get first notice when ${b} adds a new service, opens a partner program or launches a related site on the eCorp network, along with the chance to try it before it is announced anywhere else.</p>
<p>Membership is free. There are no paid tiers hidden behind it and no sales calls; the point is to keep people who care about ${kw} close to the team building ${b}, so new tools are shaped by the people who will use them.</p>
<p>Members can also join the wider network directory at <a href="${dd}">DomainDirectory.com</a> to discover related ventures.</p>
${v4Form(identity, "join", [{ name: "description", type: "textarea", ph: `What are you looking for from ${identity.brand}?` }], "Join " + identity.brand)}</section>`
  };
  if (kind === "build") return {
    label: "Build", title: `Partner with ${identity.brand} to serve the ${v4Kw(identity)} market`,
    description: `Partner, supply or co-build on ${identity.brand}.`,
    main: `<p class="lede">${b} grows with partners: providers who serve its visitors, builders who add tools, and operators who want to run a ${kw} business on proven infrastructure.</p>
<section><h2>Ways to build here</h2>
<div class="v4-grid">
<div class="v4-card"><h3>Become a provider</h3><p>Serve the people who come to ${b} for ${kw}. Qualified requests are routed to partners who respond quickly and price clearly.</p></div>
<div class="v4-card"><h3>Add a tool</h3><p>Plug a product or API into ${b}. Every site on the network exposes MCP and A2A endpoints, so agents and apps can use what you build.</p></div>
<div class="v4-card"><h3>Operate a venture</h3><p>Run a focused business on ${b}'s brand with shared analytics, security, lead routing and payments already in place via <a href="${vb}">VentureBuilder.com</a>.</p></div>
</div></section>
<section><h2>How a partnership starts</h2>
<p>Send the short application below. The team reviews what you offer, where it fits on ${b}, and how visitors would benefit. If it is a match, you receive a one-page outline of the arrangement: what you provide, how requests reach you, how results are measured and how revenue is shared. Nothing goes live until both sides agree in writing.</p>
<p>Partners can start small, with one service or one integration, and grow into featured placement across related sites in the network as their results come in.</p></section>
<section><h2>What a good partner looks like</h2>
<p>Partners answer fast, quote honestly and keep their promises. In return they get qualified demand, a share of what they help create, and a place in a network that cross-promotes its best performers.</p>
${v4Form(identity, "build", [{ name: "company", ph: "Company or project" }, { name: "description", type: "textarea", ph: "What would you like to build or provide?" }], "Apply to build")}</section>`
  };
  if (kind === "invest") return {
    label: "Invest", title: `Back ${identity.brand} and the ${escapeHtml(identity.vertical && identity.vertical !== "general" ? identity.vertical : "eCorp")} portfolio behind it`,
    description: `Register interest in backing ${identity.brand} and ventures like it.`,
    main: `<p class="lede">${b} is one of a portfolio of focused ventures built on premium names. Investors back the network's growth and the ventures with the strongest traction.</p>
<section><h2>The thesis</h2>
<p>Premium names carry built-in trust and search demand. Each one becomes a working venture with its own identity, offer and measured results, then the ventures that earn traction get more capital and attention. ${b} sits in the ${escapeHtml(identity.vertical || "general")} part of that portfolio.</p>
<p>Every venture reports the same core numbers: visitors, members, leads and revenue. That lets investors compare ventures on evidence rather than stories.</p></section>
<section><h2>What investors receive</h2>
<p>Registered investors receive a periodic summary of the portfolio: which ventures are growing, what they earn, and where new capital would go next. Updates focus on evidence such as visitors, members, leads and revenue, so each venture can be judged on what it has actually done.</p></section>
<section><h2>Register your interest</h2>
<p>Investor relations for the whole network run through <a href="${ecorp}">eCorp.com</a>. Use the investor form there, or leave your details below and the team will follow up with information on ${b} and related ventures.</p>
<p><a class="nav-cta inline" href="${investForm}" rel="noopener">Open the eCorp.com investor form</a></p>
${v4Form(identity, "invest", [{ name: "description", type: "textarea", ph: "Ticket size, focus area or questions" }], "Register interest")}
<p class="v4-note">This page is for information and registering interest only. It is not an offer to sell, or a solicitation of an offer to buy, any security. Any investment would be made only through definitive documents provided directly to qualified parties.</p></section>`
  };
  if (kind === "contact") return {
    label: "Contact", title: `Talk to the team behind ${identity.brand}`,
    description: `Reach the ${identity.brand} team.`,
    main: `<p class="lede">Questions, partnership ideas and press requests all reach a person at ${b}. Use the form below and you will get a reply by email.</p>
<section><h2>What to send</h2>
<p>Tell us who you are and what you need. The more specific the request, the faster the right person can answer it. Partnership and sponsorship enquiries are routed to the network team, and general questions to the ${b} team.</p>
<div class="v4-grid">
<div class="v4-card"><h3>General questions</h3><p>Anything about ${kw} or how ${b} works.</p></div>
<div class="v4-card"><h3>Partners and sponsors</h3><p>See <a href="/build">Build</a> and <a href="/sponsor">Sponsor</a> for the programs, or ask here.</p></div>
<div class="v4-card"><h3>Investors</h3><p>Start at <a href="/invest">Invest</a> or the eCorp.com investor form.</p></div>
</div></section>
<section><h2>What happens next</h2>
<p>Every message is logged, screened for spam and routed to the right inbox within minutes. You receive an email confirming it arrived, and a person follows up. If your request is about a partnership or sponsorship, include your company name and the result you are after so the reply can be specific.</p>
<p>For anything time-sensitive, say so in your message and include the best way to reach you; urgent requests are flagged for a same-day reply where possible.</p>
<p>We never sell or share the details you send. See the <a href="/privacy">privacy page</a> for exactly how they are handled.</p></section>
<section><h2>Send a message</h2>
${v4Form(identity, "contact", [{ name: "phone", type: "tel", ph: "Phone (optional)" }, { name: "description", type: "textarea", ph: "How can we help?", req: true }], "Send message")}</section>`
  };
  if (kind === "sponsor") return {
    label: "Sponsor", title: `Put your brand in front of ${v4Kw(identity)} buyers on ${identity.brand}`,
    description: `Sponsorship tiers and pricing for ${identity.brand}.`,
    main: `<p class="lede">Put your brand in front of people who come to ${b} for ${kw}. Three clear tiers, published prices, no auction.</p>
<section><h2>Tiers and pricing</h2>
<div class="v4-grid">${V4_SPONSOR_TIERS.map((t) => `<div class="v4-card v4-tier"><h3>${t.name} <span>${t.price}</span></h3><p>${escapeHtml(t.what)}</p></div>`).join("")}</div>
<p>Prices are per site, per quarter. Network-wide packages across a whole vertical are available on request.</p></section>
<section><h2>What sponsors can expect</h2>
<p>Every placement is clearly labeled, matched to the topic of ${b}, and measured. Sponsors receive a short report each quarter showing impressions, clicks and the enquiries that came through their placement, so renewal decisions rest on results. Placements that do not fit the audience are declined, which keeps the site useful for visitors and valuable for the sponsors who are here.</p></section>
<section><h2>Reserve a tier</h2>
<p>Choose a tier and tell us about your brand. You will receive placement details and a payment link by email, and your sponsorship goes live once payment clears.</p>
${v4Form(identity, "sponsor", [{ name: "company", ph: "Brand or company", req: true }, { name: "tier", type: "select", options: V4_SPONSOR_TIERS.map((t) => t.name + " — " + t.price) }, { name: "description", type: "textarea", ph: "Anything we should know?" }], "Reserve this tier")}</section>`
  };
  return null;
}
__name(v4Page, "v4Page");
var V4_PAGE_CSS = `
.subpage section { margin:2rem 0 0; }
.subpage h2 { font-size:1.35rem; font-weight:800; letter-spacing:-0.02em; margin-bottom:.6rem; }
.subpage section p { color:var(--ink-2); margin-bottom:.8rem; }
.subpage section a { color:var(--theme); }
.v4-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:.85rem; margin:1rem 0; }
.v4-card { padding:1rem 1.1rem; border-radius:14px; background:var(--surface); border:1px solid var(--border); }
.v4-card h3 { font-size:1rem; margin-bottom:.3rem; }
.v4-card p { font-size:.92rem; margin:0; }
.v4-tier h3 span { float:right; color:var(--theme); }
.v4-form { display:grid; gap:.7rem; margin:1.2rem 0; padding:1.2rem; border-radius:16px; background:var(--surface); border:1px solid var(--border); }
.v4-form input, .v4-form textarea, .v4-form select { font:inherit; padding:.7rem .8rem; border-radius:10px; border:1px solid var(--border-strong); background:#fff; }
.v4-form button { justify-self:start; border:0; cursor:pointer; }
.v4-msg { font-size:.88rem; color:var(--ink-2); margin:0; }
.v4-note { font-size:.78rem; color:var(--ink-3); margin-top:1rem; }
.v4-ticker { overflow:hidden; white-space:nowrap; margin:0 auto 1rem; max-width:1160px; font-size:.78rem; color:var(--ink-2); }
.v4-ticker-wrap { display:inline-block; animation:v4tick 60s linear infinite; }
.v4-ticker a { color:var(--ink-2); text-decoration:none; margin:0 1.1rem; }
@keyframes v4tick { from { transform:translateX(0); } to { transform:translateX(-50%); } }
.v4-nl { display:flex; gap:.5rem; justify-content:center; flex-wrap:wrap; margin:0 auto 1rem; }
.v4-nl input { font:inherit; padding:.55rem .75rem; border-radius:10px; border:1px solid var(--border-strong); min-width:240px; }
.v4-nl button { border:0; cursor:pointer; }
.v4-network { max-width:1160px; margin:2.5rem auto; padding:1.6rem 1.4rem; border-radius:20px; background:var(--surface); border:1px solid var(--border); }
.v4-network h2 { font-size:1.4rem; font-weight:800; margin-bottom:.5rem; }
.v4-network p { color:var(--ink-2); }
`;
function v4FooterExtras(identity) {
  const links = (identity.cross_links || []).map((l) => l && l.to_domain).filter(Boolean);
  const ticker = links.length ? `<div class="v4-ticker" aria-label="Network ventures"><div class="v4-ticker-wrap">${links.concat(links).map((d) => `<a href="https://${escapeHtml(d)}${utmParams(identity.host, "ticker")}" rel="noopener">${escapeHtml(brandify(d))}</a>`).join("")}</div></div>` : "";
  const nl = escapeHtml(referralGo("https://newsletter.org", identity.host));
  return `${ticker}
<form class="v4-nl" onsubmit="return v4Nl(event)">${FG_HONEYPOT_HTML}<input type="email" name="email" placeholder="Get the network newsletter" required aria-label="Email for the network newsletter"><button type="submit" class="nav-cta">Subscribe</button></form>
<p class="footer-credit">Network newsletter by <a href="${nl}" rel="noopener">Newsletter.org</a> \xB7 <a href="/about">About</a> \xB7 <a href="/contact">Contact</a> \xB7 <a href="/sponsor">Sponsor</a> \xB7 <a href="/invest">Invest</a></p>
<script>async function v4Nl(e){e.preventDefault();var f=e.target,i=f.querySelector("input[name=email]"),b=f.querySelector("button");b.disabled=true;
try{var r=await fetch("/api/newsletter",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({email:i.value,source:"footer-newsletter",context:"newsletter.org"})});var j=await r.json();b.textContent=j.success?"Subscribed":"Try again";if(j.success)i.value="";}catch(err){b.textContent="Try again";}b.disabled=false;return false;}<\/script>`;
}
__name(v4FooterExtras, "v4FooterExtras");
function v4NetworkBlock(identity) {
  const b = escapeHtml(identity.brand);
  return `<section class="v4-network" id="network">
<p class="section-label">An eCorp venture</p>
<h2>${b} is an eCorp, managed by its CoCEO agent, on the AgentDAO network</h2>
<p>That means ${b} is run like a company, not parked like a name. Its <a href="${escapeHtml(referralGo("https://coceo.com", identity.host))}">CoCEO</a> agent coordinates the work, specialist agents on <a href="${escapeHtml(referralGo("https://agentdao.com", identity.host))}">AgentDAO</a> handle security, analytics and search, and <a href="${escapeHtml(referralGo("https://ecorp.com", identity.host))}">eCorp.com</a> keeps the record. For you, it means fast replies, a site that keeps improving, and 2% of revenue going to ${escapeHtml(IMPACT_NAME)}.</p>
</section>`;
}
__name(v4NetworkBlock, "v4NetworkBlock");
function v4NotFound(identity) {
  return renderSubpage(identity, "404");
}
__name(v4NotFound, "v4NotFound");
// VNOC card projection still carries legacy listing copy for many domains. Public card must follow
// HR1/HR4: no boilerplate, no token talk, no acquisition price (hubs never route to buy-this-domain).
var V4_BANNED_RE = /vibrant community|contrib token|token econom|tokenomic|exclusive community of like.minded|for sale|make an offer/i;
function v4SanitizeCard(card, host) {
  try {
    const brand = brandify(host);
    const s = card.soul || {};
    for (const k of Object.keys(s)) {
      if (typeof s[k] === "string" && V4_BANNED_RE.test(s[k])) delete s[k];
    }
    if (!s.mission) s.mission = `${brand} turns its name into a focused venture people can use today, with 2% of net revenue going to ${IMPACT_NAME}.`;
    card.soul = s;
    if (card.brand && (!card.brand.tagline || card.brand.tagline.toLowerCase() === String(host).toLowerCase() || V4_BANNED_RE.test(card.brand.tagline))) card.brand.tagline = `${brand}: ${card.brand.vertical && card.brand.vertical !== "General" ? card.brand.vertical : "focused"} venture on the AgentDAO network`;
    if (card.pricing) { delete card.pricing.acquisition; if (!Object.keys(card.pricing).filter((k) => k !== "currency").length) card.pricing.sponsorship = { bronze: 500, silver: 2500, gold: 10000, period: "quarter" }; }
    if (card.compliance && "no_sensitive_tokenomics" in card.compliance) { card.compliance.public_safe_economics = card.compliance.no_sensitive_tokenomics; delete card.compliance.no_sensitive_tokenomics; }
    const txt = JSON.stringify(card);
    if (V4_BANNED_RE.test(txt)) return JSON.parse(txt.replace(new RegExp(V4_BANNED_RE.source, "gi"), ""));
  } catch (_) {}
  return card;
}
__name(v4SanitizeCard, "v4SanitizeCard");

function v4PageView(env, ctx, request, host, path) {
  const db = env.LEADS_DB || env.DB;
  if (!db) return;
  const ts = (/* @__PURE__ */ new Date()).toISOString(), ref = request.headers.get("referer") || "", ua = request.headers.get("user-agent") || "", cc = request.cf && request.cf.country || "";
  let ct = null;
  try { ct = classifyTraffic(request, host); } catch (_) {}
  const p = (async () => {
    if (ct) {
      try {
        await db.prepare(`INSERT INTO page_views (domain, path, referrer, ua, country, ts, is_bot, bot_reason, verified_bot, bot_score, asn) VALUES (?,?,?,?,?,?,?,?,?,?,?)`).bind(host, path, ref, ua, cc, ts, ct.is_bot, ct.bot_reason, ct.verified_bot, ct.bot_score, ct.asn).run();
        return;
      } catch (_) { /* this shard's page_views has no bot columns: fall back */ }
    }
    await db.prepare(`INSERT INTO page_views (domain, path, referrer, ua, country, ts) VALUES (?,?,?,?,?,?)`).bind(host, path, ref, ua, cc, ts).run().catch(() => {});
  })();
  if (ctx && ctx.waitUntil) ctx.waitUntil(p);
}
__name(v4PageView, "v4PageView");
var worker_default = {
  async fetch(request, env, ctx) {
    if (new URL(request.url).pathname === "/media/hero.jpg")
      return mediabotHero(request, env, ctx);
    const __vg = await __vosSpamGate(request, env, ctx);
    if (__vg) return __vg;

    const url = new URL(request.url);
    let host = url.hostname.toLowerCase().replace(/^www\./, "");
    // Beta preview only: on *.workers.dev, render a real domain via ?__host=example.com (remembered in a cookie).
    let __setPreview = null;
    if (host.endsWith(".workers.dev")) {
      const q = url.searchParams.get("__host");
      const ck = ((request.headers.get("cookie") || "").match(/(?:^|;\s*)__host=([a-z0-9.-]+)/i) || [])[1];
      const ph = String(q || ck || "").toLowerCase().replace(/^www\./, "");
      if (/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(ph)) { host = ph; if (q) __setPreview = ph; }
    }
    const pathEarly = url.pathname;
    if (__setPreview) {
      url.searchParams.delete("__host");
      return new Response(null, { status: 302, headers: { "location": url.pathname + url.search, "set-cookie": `__host=${__setPreview}; Path=/; Max-Age=3600; SameSite=Lax; Secure` } });
    }
    if (request.method === "GET" && (pathEarly === "/" || pathEarly === "/index.html")) {
      const _ec = caches.default;
      const _ck = new Request("https://" + host + "/__page_" + VERSION + "__", { method: "GET" });
      const _hit = await _ec.match(_ck);
      if (_hit)
        return _hit;
    }
    const path = url.pathname;
    const method = request.method;
    if (path === "/.well-known/security.txt") {
      return new Response("Contact: mailto:security@vnoc.com\nExpires: 2027-01-01T00:00:00.000Z\nPreferred-Languages: en\n", { headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "public, max-age=86400" } });
    }
    if (PROTECTED_DOMAINS.has(host) && path !== "/.well-known/agent.json" && (SKILL_EXCLUDE.has(host) || (path !== "/skill.md" && path !== "/.well-known/skill.md" && path !== "/api/skill"))) {
      return new Response(null, { status: 302, headers: { "location": `https://${host}/`, "x-amber-skip": "protected-domain" } });
    }
    if (method === "OPTIONS")
      return new Response(null, { status: 204, headers: cors() });
    try {
      if (method === "POST" && path === "/api/newsletter") {
        const identity = await loadIdentity(host, env);
        return handleNewsletter(request, env, ctx, identity.host);
      }
      if (method === "POST" && path === "/api/leads") {
        const identity = await loadIdentity(host, env);
        return handleLead(request, env, ctx, identity.host);
      }
      if (method === "POST" && path === "/api/contact") {
        const identity = await loadIdentity(host, env);
        return handleContact(request, env, ctx, identity.host);
      }
      if (method === "POST" && path === "/api/pageview") {
        return handlePageview(request, env, ctx, host);
      }
      if ((path === "/skill.md" || path === "/.well-known/skill.md") && !SKILL_EXCLUDE.has(host)) {
        const identity = await loadIdentity(host, env);
        return new Response(skillMD(identity), {
          headers: { "content-type": "text/markdown; charset=utf-8", "cache-control": "public, max-age=600", ...cors() }
        });
      }
      if (path === "/api/skill" && !SKILL_EXCLUDE.has(host)) {
        return new Response(JSON.stringify({ ok: true, domain: host, skill: "https://" + host + "/skill.md", hub: SKILL_HUB }), {
          headers: { "content-type": "application/json; charset=utf-8", ...cors() }
        });
      }
      if (path === "/api/status" || path === "/api/mcp" || path === "/api/a2a" || path === "/api/x402") {
        const identity = await loadIdentity(host, env);
        if (path === "/api/status") return jsonResp(seStatus(identity));
        if (path === "/api/mcp") return handleMcp(request, env, ctx, identity);
        if (path === "/api/a2a") return handleA2a(request, env, ctx, identity);
        return handleX402(request, env, identity);
      }
      if (path === "/.well-known/agent.json") {

        // One public truth: VNOC card projection of the same manifest as /domains/manifest.
        try {
          const domain = String(host || "").toLowerCase().replace(/^www\./, "");
          const res = await fetch(
            "https://app.vnoc.com/api/v1/mcp/domains/card?domain=" + encodeURIComponent(domain),
            { signal: AbortSignal.timeout(4000) }
          );
          if (res.ok) {
            let card = await res.json();
            if (card && card.schema === "ecorp-smart-entity/2.0") {
              card = v4SanitizeCard(card, host);
              return new Response(JSON.stringify(card, null, 2), {
                headers: { "content-type": "application/json; charset=utf-8", "cache-control": "public, max-age=300", ...cors() }
              });
            }
          }
        } catch (_) { /* fall through to local card */ }

        const identity = await loadIdentity(host, env);
        return new Response(JSON.stringify(renderAgentCardV2(identity), null, 2), {
          headers: { "content-type": "application/json; charset=utf-8", "cache-control": "public, max-age=300", ...cors() }
        });
      }
      if (path === "/sitemap.xml") {
        return new Response(renderSitemap(host), {
          headers: { "content-type": "application/xml; charset=utf-8", "cache-control": "public, max-age=3600" }
        });
      }
      if (path === "/robots.txt") {
        return new Response(renderRobots(host), {
          headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "public, max-age=86400" }
        });
      }
      const _sub = path.replace(/\/+$/, "").slice(1);
      if (_sub === "related") return new Response(null, { status: 301, headers: { "location": "/about" } });
      if (method === "GET" && (_sub === "refer" || _sub === "terms" || _sub === "privacy" || V4_INNER_PAGES.includes(_sub))) {
        const identity = await loadIdentity(host, env);
        v4PageView(env, ctx, request, identity.host, "/" + _sub);
        return new Response(renderSubpage(identity, _sub), {
          headers: { "content-type": "text/html; charset=utf-8", "cache-control": "public, max-age=3600", "x-version": VERSION, "x-template": TEMPLATE }
        });
      }
      if (path === "/favicon.svg") {
        const identity = await loadIdentity(host, env);
        return new Response(renderFavicon(identity), {
          headers: { "content-type": "image/svg+xml", "cache-control": "public, max-age=31536000, immutable" }
        });
      }
      if (path === "/" || path === "/index.html") {
        let identity, posts = [];
        try {
          identity = await Promise.race([
            loadIdentity(host, env),
            new Promise((_, rej) => setTimeout(() => rej(new Error("d1_timeout")), 1500))
          ]);
        } catch (_e) {
          identity = await loadIdentity(host, {});
        }
        try {
          posts = await Promise.race([
            loadBlogPosts(identity.host, identity.vertical, env, 3),
            new Promise((_, rej) => setTimeout(() => rej(new Error("posts_timeout")), 800))
          ]);
        } catch (_e) {
          posts = [];
        }
        statsFanout(env, ctx, "/ingest/visits", {
          domain: identity.host,
          path: "/",
          referrer: request.headers.get("referer") || "",
          ua: request.headers.get("user-agent") || "",
          country: request.cf && request.cf.country || "",
          server_side: true,
          ts: (/* @__PURE__ */ new Date()).toISOString()
        });
        const db = env.LEADS_DB || env.DB;
        if (db) {
          v4PageView(env, ctx, request, identity.host, "/");
        }
        const _pr = new Response(renderHTML(identity, posts), {
          headers: {
            "content-type": "text/html; charset=utf-8",
            "cache-control": "public, max-age=3600, s-maxage=3600",
            "x-template": TEMPLATE,
            "x-version": VERSION,
            "x-vertical": identity.vertical,
            "x-tier": String(identity.tier),
            "x-soul-source": identity.soul.provenance,
            "x-playloop-layer": identity.soul.playloop_layer,
            "x-cache-status": "MISS"
          }
        });
        if (request.method === "GET" && ctx) {
          const _ec2 = caches.default;
          const _ck2 = new Request("https://" + host + "/__page_" + VERSION + "__", { method: "GET" });
          ctx.waitUntil(_ec2.put(_ck2, _pr.clone()));
        }
        return _pr;
      }
      if (method === "GET" || method === "HEAD") {
        let identity;
        try { identity = await loadIdentity(host, env); } catch (_e) { identity = await loadIdentity(host, {}); }
        return new Response(v4NotFound(identity), { status: 404, headers: { "content-type": "text/html; charset=utf-8", "cache-control": "public, max-age=600", "x-version": VERSION } });
      }
      return jsonResp({ success: false, error: "not_found" }, 404);
    } catch (e) {
      return new Response("Internal error: " + (e && e.message || e), { status: 500 });
    }
  }
};
export {
  worker_default as default
};
//# sourceMappingURL=worker.js.map
