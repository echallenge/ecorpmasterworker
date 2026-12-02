# Engine B: the universal eCorp lander (v4)

One codebase for the 9 Engine B shard workers on the Admin Cloudflare account
(04366e6a…). About 6,000 domains, all at or under 1,000 per shard.

| Shard | Domains (2026-12-01 census) |
|---|---|
| universal-overflow-1 | 842 |
| universal-default | 841 |
| universal-overflow-2 | 793 |
| amber-lander-v3 | 732 |
| amber-lander-canary | 699 |
| universal-overflow-3 | 644 |
| identity-lander-v2 | 546 |
| identity-lander | 528 |
| amber-lander-v2 | 367 |

## Layout

- `shards/<worker>/worker.js`: the live code of each shard as of 2026-12-01. This is the rollback copy and the record of what each shard had.
- `src/worker.js`: the canonical v4 build. The same file is deployed to every shard. Each shard keeps its own bindings.
- `src/v4_layer.js`: the new v4 code, also spliced into `src/worker.js`.
- `tools/smoke.mjs`: an offline test of every page against the v8 site standard and the keep-list.

## How the build was made

The base is `universal-default` (live 2026-10-29). It already has the shared header, footer and sub-page shell, the VNOC lead relay and the VNOC premium-product slot. The pieces below were ported in from the other shards so that every shard gets the union:

| Ported from | What |
|---|---|
| universal-overflow-1 | Traffic tagging (`classifyTraffic`), eCorp Form Protection v1.4/1.5 (`formGuard`, rate limits, email deliverability, identity spoofing, capture ledger), the newer `brandify`, and the skills layer (`/skill.md`, `/api/skill`) |

## Kept unchanged

The scrolling ticker, the MediaBot hero (`/media/hero.jpg`), "An eCorp Venture" linking to eCorp.com, Agent Card v2 (taken from VNOC first, local card as fallback), `/api/status`, MCP, A2A, x402, the 2% line to SavingTheWorld.org, the VentureOS badge, the blog feed, cross-links, the VNOC premium slot, the analytics tracker and pageview beacon, the spam guard, `/refer`, `/terms` and `/privacy`.

## Added in v4

- **Real pages for every domain, all in the same shell as the home page:** `/about`, `/join`, `/build`, `/invest`, `/contact` and `/sponsor`. Each has its own h1, at least 1,200 characters of copy, at least 2 sections and a form. Forms post to `/api/leads` with an intent, go through the spam gate and Form Protection, and are stored in `leads` and relayed to VNOC.
- **Header:** Join, Build and Invest now point to the domain's own pages, plus About, Sponsor, Contact and one "Join Free" button. The Invest link no longer goes to eshares.com (HR1). `/invest` links to the investor form at **eCorp.com/invest** and includes the not-an-offer notice.
- **Home page:** an eCorp / CoCEO / AgentDAO network block (HR4). The filler filter no longer removes "eCorp Smart Entity".
- **Footer:** a network asset ticker built from the domain's cross-links, a newsletter signup credited to Newsletter.org, and links to About, Contact, Sponsor and Invest.
- **Sponsorship tiers on `/sponsor`:** Bronze $500, Silver $2,500 and Gold $10,000, per site per quarter.
- **Unknown paths:** a branded 404 page instead of a 302 redirect to home.
- **Sitemap:** lists the real pages instead of `#how` and `#about` anchors.
- **Page views:** every page is logged with bot/human tags. Shards whose `page_views` table has no bot columns fall back to the plain insert.
- **Version:** `VERSION 4.0.0`, `TEMPLATE engine-b-v4`, edge cache key `__page_v4__`.

## Open items (not in v4.0)

1. **Content wave:** the derived copy still makes claims nobody has verified ("verified roofer network", "20,000+ smart entities", "63+ specialist agents"). Fix it in the data with trusted generator tags. No redeploy is needed.
2. **brandify:** `FLEET_BRANDS` now holds 1,803 CamelCase fixes for Engine B domains (DomainSeek.com, BarterCentral.com, AngelMag.com, and so on). The 48 names still uncertain are in `docs/brand-review.csv` waiting for approval.
3. **Numeric names** (02380.com) still render "Smart Entity" titles. They need the meaning-resolver.
4. **Sponsor checkout:** `/sponsor` reserves a tier through a form. A real PayDirect Buy link needs a product per tier.
5. **Footer contact email:** for now the footer links to `/contact`. A per-domain address needs Email Routing for each domain.
6. **Hard-coded VNOC key:** `vnocRelay` still has a fallback key in the source. It needs rotating, then moving to `env.VNOC_KEY` only.

## Deploy

Deploy to a beta worker first. Then roll out one shard at a time with `PUT /accounts/{id}/workers/scripts/{shard}` and `keep_bindings`, asserting the binding count before and after. After each shard, run `verify_venture` on sampled domains and check the keep-list. If anything on the keep-list is missing, roll back from `shards/<worker>/worker.js`.
