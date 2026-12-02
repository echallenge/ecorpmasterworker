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
