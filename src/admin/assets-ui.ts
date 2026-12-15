/**
 * Copied from flowplan-admin (src/web/assets-ui.ts, no shared package): the
 * look of flowplan.org and the billing pages, made compact for a work surface:
 * paper and ink, one ultramarine accent, the ultramarine → violet gradient
 * only on the primary action, Inter for the interface and Inter Tight for
 * headings, hairline cards with 22 px corners, pill buttons, 44 px fields,
 * mono eyebrows and the navy dark mode. Tokens, base, shell and the shared
 * components of ui.ts; the relay's own styles (charts, sign-in) follow in
 * assets.ts. Parts the relay does not use (search, language and theme
 * switches, profile menu, project navigation, overview, run detail, stat
 * tiles) are left out.
 */

/* Dark: used twice, for "Automatic" on a dark system and for the explicit choice. */
const DARK = `--bg:#121220;--surface:#1a1a2b;--sidebar:#0f0f1b;--hover:#26263a;--border:#2b2b42;--hairline:#3a3a5c;
--card:#1b1b2c;--text:#ececf6;--muted:#a2a4c0;--secondary:#b8b9d4;
--blue:#a9abff;--blue-light:#26264a;--accent-strong:#c3c5ff;--link:#a9abff;--violet:#c4a8ff;--on-accent:#121220;--signal:#ff8a5c;
--ok:#86dea9;--ok-bg:#15291f;--warn:#f0d273;--warn-bg:#2a2512;--err:#ff8f86;--err-bg:#3d1a18;
--info:#c3c5ff;--info-bg:#26264a;--neutral:#b8b9d4;--neutral-bg:#26263a;
--dot-ok:#4ccf82;--dot-warn:#f0c02f;--dot-err:#ff6b61;--dot-info:#a9abff;--dot-neutral:#5d5f7e;
--danger:#ff8f86;--danger-solid:#c4362b;--live:#4ccf82;--strip-none:#2b2b42;
--chart-1:#8f93ff;--chart-2:#ff8a5c;--chart-3:#3fbf7f;--chart-4:#e3b23c;--chart-5:#e07aa5;
--chart-other:#5d5f7e;--chart-grid:#2b2b42;--chart-text:#a2a4c0;--chart-wash:.2;
--shadow:0 1px 2px rgb(0 0 0/.3);--shadow-pop:0 18px 44px -20px rgb(0 0 0/.8);--shadow-accent:0 10px 26px -14px rgb(169 171 255/.45);
--tile-shadow:none;--field-focus:#a9abff;--field-ring:rgb(169 171 255/.22);color-scheme:dark`;

export const UI_CSS = `
:root{
--bg:#fbfaf7;--surface:#f4f2ec;--sidebar:#f1efe8;--hover:#ebe8e0;--border:#e9e7f1;--hairline:#d6d3f5;
--card:#fff;--text:#17172b;--muted:#5b5d7a;--secondary:#4b4d68;
--blue:#4146e6;--blue-light:#ecebff;--accent-strong:#2f33b8;--link:#2f33b8;--violet:#6a3fe0;--on-accent:#fff;--signal:#f0663a;
--gradient:linear-gradient(120deg,#4146e6,#6a3fe0);
--ok:#11643a;--ok-bg:#e8f6ee;--warn:#6b4f00;--warn-bg:#fff8dc;--err:#b42318;--err-bg:#fdecea;
--info:#2f33b8;--info-bg:#ecebff;--neutral:#4b4d68;--neutral-bg:#f1efe8;
--dot-ok:#1f9d55;--dot-warn:#e0a100;--dot-err:#d92d20;--dot-info:#4146e6;--dot-neutral:#b3b2c4;
--danger:#b42318;--danger-solid:#b42318;--live:#1f9d55;--strip-none:#e9e7f1;
--chart-1:#4146e6;--chart-2:#eb6834;--chart-3:#1baf7a;--chart-4:#e0a100;--chart-5:#e87ba4;
--chart-other:#a9a8bb;--chart-grid:#ebe8e0;--chart-text:#5b5d7a;--chart-wash:.12;
--shadow:0 1px 2px rgb(20 20 42/.03);--shadow-pop:0 18px 40px -18px rgb(20 20 42/.3);--shadow-accent:0 10px 24px -12px rgb(65 70 230/.55);
--tile-shadow:var(--shadow);--field-focus:#4146e6;--field-ring:rgb(65 70 230/.16);
--radius:12px;--radius-card:22px;--ease-out:cubic-bezier(.2,.8,.2,1);
--font-ui:"Inter",ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
--font-display:"Inter Tight","Inter",ui-sans-serif,system-ui,sans-serif;
--font-mono:"JetBrains Mono",ui-monospace,"SF Mono",Menlo,Consolas,monospace;
--sidebar-w:248px;--topbar-h:56px;--bottom-h:60px;
color-scheme:light;font-family:var(--font-ui);font-feature-settings:"cv11","ss03";
-webkit-text-size-adjust:100%;text-size-adjust:100%}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){${DARK}}}
:root[data-theme="dark"]{${DARK}}

/* ---------- Base ---------- */
*{box-sizing:border-box}
[hidden]{display:none!important}
html{background:var(--bg)}
body{margin:0;color:var(--text);background:var(--bg);font-size:14px;line-height:1.5;-webkit-font-smoothing:antialiased}
a{color:var(--link);text-decoration:none;text-underline-offset:3px}a:hover{text-decoration:underline}
p{margin:0 0 14px}
h1,h2,h3{font-family:var(--font-display);line-height:1.2;letter-spacing:-.01em;margin:0 0 14px;text-wrap:balance}
h1{font-size:30px;font-weight:650;letter-spacing:-.02em;line-height:1.1}
h2{font-size:17px;font-weight:650}h3{font-size:14px;font-weight:650;margin:0 0 4px}
ul{margin:0 0 14px;padding-left:20px}li{margin:3px 0}
code,.mono,.tag{font-family:var(--font-mono);font-size:12px}
code{padding:1px 6px;border:1px solid var(--border);border-radius:6px;background:var(--surface);overflow-wrap:anywhere}
small,.small{font-size:12.5px}
.muted{color:var(--muted)}.secondary{color:var(--secondary)}
.fine{font-size:12px;color:var(--muted)}
.nowrap{white-space:nowrap}.break{overflow-wrap:anywhere}
.num,time,.tabular{font-variant-numeric:tabular-nums}
.num{text-align:right}
.icon{display:inline-block;flex-shrink:0;vertical-align:-.2em}
.sr-only{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}
.skip{position:absolute;left:12px;top:-60px;z-index:60;padding:8px 12px;border-radius:10px;background:var(--blue);color:var(--on-accent)}
.skip:focus{top:12px}
:focus-visible{outline:2px solid var(--blue);outline-offset:3px;border-radius:6px}
a.ext .icon{margin-left:4px;color:var(--muted);vertical-align:-.1em}
.truncate{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0}
.eyebrow{display:block;margin:0 0 6px;font-family:var(--font-mono);font-size:11.5px;font-weight:500;letter-spacing:.12em;text-transform:uppercase;color:var(--blue)}
.text-warn{color:var(--warn)}.text-err{color:var(--err)}

/* ---------- Buttons and fields: pills, 44 px fields with an accent ring ---------- */
.button{display:inline-flex;align-items:center;justify-content:center;gap:8px;min-height:40px;padding:8px 18px;
border:1px solid var(--border);border-radius:999px;background:var(--card);color:var(--text);font:inherit;font-weight:550;
line-height:1.2;white-space:nowrap;cursor:pointer;text-decoration:none;-webkit-tap-highlight-color:transparent;
transition:background-color .2s var(--ease-out),border-color .2s var(--ease-out),box-shadow .2s var(--ease-out),translate .2s var(--ease-out)}
.button:hover{border-color:var(--hairline);text-decoration:none;translate:0 -1px}
.button .icon{width:16px;height:16px}
.button.primary{background:var(--gradient);border-color:transparent;color:#fff;font-weight:600;box-shadow:var(--shadow-accent)}
.button.primary:hover{background:var(--gradient);border-color:transparent;box-shadow:0 14px 30px -12px rgb(65 70 230/.7)}
.button.compact,.button.small{min-height:34px;padding:5px 14px;font-size:13px}
.button.ghost{background:transparent;border-color:transparent}.button.ghost:hover{background:var(--hover)}
.button.wide{width:100%}
.button.danger{border-color:color-mix(in srgb,var(--err) 40%,var(--border));color:var(--danger)}
.button.primary.danger{background:var(--danger-solid);border-color:var(--danger-solid);color:#fff;box-shadow:none}
.button.primary.danger:hover{background:color-mix(in srgb,var(--danger-solid) 88%,#000)}
.button[disabled]{opacity:.5;cursor:not-allowed;translate:none}
.button .n{min-width:18px;padding:0 6px;border-radius:999px;background:var(--blue);color:var(--on-accent);font-size:11px;font-weight:650;line-height:18px}
@media (pointer:coarse){.button,.button.compact,.button.small{min-height:44px}}
.icon-button{position:relative;display:inline-grid;place-items:center;width:36px;height:36px;padding:0;border:0;border-radius:999px;
background:none;color:var(--secondary);cursor:pointer;text-decoration:none}
.icon-button:hover{background:var(--hover);color:var(--text);text-decoration:none}
@media (pointer:coarse){.icon-button{width:44px;height:44px}}
/* Tooltips of icon-only controls (data-tip; the accessible name is aria-label). */
@media (hover:hover){[data-tip]:hover::after,[data-tip]:focus-visible::after{content:attr(data-tip);position:absolute;top:calc(100% + 6px);right:0;z-index:70;padding:4px 9px;border-radius:8px;background:var(--text);color:var(--bg);font:500 12px/1.4 var(--font-ui);white-space:nowrap;pointer-events:none}}
select,input,textarea{font:inherit;color:inherit;background:var(--card);border:1px solid var(--border);border-radius:var(--radius);
min-height:40px;padding:7px 12px;min-width:0;outline:none;transition:border-color .15s var(--ease-out),box-shadow .15s var(--ease-out)}
input[type="checkbox"],input[type="radio"]{min-height:0}
select:focus,input:focus,textarea:focus{border-color:var(--field-focus);box-shadow:0 0 0 4px var(--field-ring)}
@media (pointer:coarse){select,input:not([type="checkbox"]):not([type="radio"]){min-height:44px}}

/* ---------- Shell ---------- */
.app{display:grid;grid-template-columns:var(--sidebar-w) minmax(0,1fr);min-height:100dvh;background:linear-gradient(to right,var(--sidebar) calc(var(--sidebar-w) - 1px),var(--border) calc(var(--sidebar-w) - 1px) var(--sidebar-w),transparent var(--sidebar-w))}
.sidebar{position:sticky;top:0;display:flex;flex-direction:column;height:100dvh;background:var(--sidebar);border-right:1px solid var(--border)}
.sidebar-top{display:flex;align-items:center;height:var(--topbar-h);padding:0 18px}
.brand{display:flex;align-items:center;gap:9px;color:var(--text)!important;font-family:var(--font-display);font-size:19px;font-weight:650;letter-spacing:-.03em;min-width:0}
.brand:hover{text-decoration:none}
.brand small{align-self:flex-end;margin-bottom:2px;color:var(--muted);font-family:var(--font-mono);font-size:10.5px;font-weight:500;letter-spacing:.1em;text-transform:uppercase}
.brand-mark{display:block;flex-shrink:0;border-radius:28%;box-shadow:0 1px 2px #1d1a4a26,0 4px 12px -4px #4146e659}
.sidebar-scroll{flex:1;overflow-y:auto;overscroll-behavior:contain;padding:6px 10px 12px}
.main-nav{display:grid;gap:2px}
.nav-sec,.nav-sub>a,.nav-project{display:flex;align-items:center;gap:10px;min-height:36px;padding:6px 10px;border-radius:10px;color:var(--secondary);font-size:14px;font-weight:500}
.nav-sec:hover,.nav-sub>a:hover,.nav-project:hover{background:var(--hover);color:var(--text);text-decoration:none}
.nav-sec .icon{color:var(--muted)}
.count{margin-left:auto;min-width:20px;padding:0 6px;border-radius:999px;background:var(--err-bg);color:var(--err);font-size:11px;font-weight:650;line-height:18px;text-align:center;font-variant-numeric:tabular-nums}
.count.warn{background:var(--warn-bg);color:var(--warn)}.count.info{background:var(--info-bg);color:var(--info)}
.nav-dot{width:8px;height:8px;border-radius:50%;margin-left:auto;flex:none;background:var(--dot-neutral)}
.nav-dot.ok{background:var(--dot-ok)}.nav-dot.warn{background:var(--dot-warn)}.nav-dot.error{background:var(--dot-err)}.nav-dot.info{background:var(--dot-info);animation:pulse-dot 1.4s ease-in-out infinite}
.sidebar-user{display:flex;align-items:center;gap:10px;width:100%;margin:0;padding:12px 14px;border:0;border-top:1px solid var(--border);background:none;color:var(--text);font:inherit;text-align:left;cursor:pointer}
.sidebar-user:hover,.sidebar-user.current{background:var(--hover)}
.sidebar-user>.icon{color:var(--muted)}
.avatar{display:inline-grid;place-items:center;flex-shrink:0;width:30px;height:30px;border-radius:50%;background:var(--gradient);color:#fff;font-size:13px;font-weight:650;text-transform:uppercase}
.who{display:grid;min-width:0;flex:1;line-height:1.3}
.who strong{overflow:hidden;font-size:13px;font-weight:600;text-overflow:ellipsis;white-space:nowrap}
.who small{overflow:hidden;color:var(--muted);font-size:11.5px;text-overflow:ellipsis;white-space:nowrap}
.content{min-width:0;display:flex;flex-direction:column}
.topbar{position:sticky;top:0;z-index:20;display:flex;align-items:center;justify-content:space-between;gap:14px;height:var(--topbar-h);padding:0 20px 0 32px;border-bottom:1px solid var(--border);background:color-mix(in srgb,var(--bg) 86%,transparent);backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px)}
.breadcrumb{display:flex;align-items:center;gap:8px;min-width:0;font-size:13px;white-space:nowrap;overflow:hidden}
.breadcrumb a{color:var(--muted)}
.breadcrumb [aria-current]{color:var(--text);font-weight:550;overflow:hidden;text-overflow:ellipsis}
.breadcrumb .sep{color:var(--hairline)}
.topbar-tools{display:flex;align-items:center;gap:6px}
.avatar-button{display:none;padding:0;border:0;background:none;cursor:pointer;border-radius:50%}
.live-note{display:flex;align-items:center;gap:7px;margin-right:6px;color:var(--secondary);font-size:12px;white-space:nowrap}
.live-note::before{content:"";width:7px;height:7px;border-radius:50%;background:var(--dot-neutral)}
.live-note[data-state="live"]::before{background:var(--live);box-shadow:0 0 0 3px color-mix(in srgb,var(--live) 22%,transparent);animation:live-breathe 2s ease-in-out infinite}
.live-note[data-state="offline"]::before{background:var(--dot-err)}
@keyframes live-breathe{50%{box-shadow:0 0 0 6px transparent}}
main.page{width:100%;max-width:1240px;margin:0 auto;padding:28px 40px 72px}
.mobile-brand{display:none}
.section-tabs{display:none}
.bottom-bar{display:none}

/* ---------- Page header: eyebrow, title, one status line, actions ---------- */
.ph{display:flex;align-items:flex-end;flex-wrap:wrap;gap:12px 20px;margin:0 0 22px}
.ph-text{flex:1 1 360px;min-width:0}
.ph h1{margin:0}
.ph-status{margin-top:10px;color:var(--secondary)}
.ph-status>p{margin:0}
.ph-lede{margin:0 0 8px!important;max-width:80ch;color:var(--secondary);font-size:14.5px}
.eyebrow a{color:inherit!important}
.ph-actions{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin-left:auto}
.action-bar{display:none}
.status-line{display:flex;flex-wrap:wrap;align-items:center;gap:6px 18px;margin:0;color:var(--secondary);font-size:13.5px}
.st{display:inline-flex;align-items:center;gap:7px;color:var(--secondary)!important;white-space:nowrap}
a.st:hover{color:var(--text)!important;text-decoration:none}
a.st:hover strong{text-decoration:underline;text-underline-offset:3px}
.st strong{color:var(--text);font-weight:650;font-variant-numeric:tabular-nums}
.st.error strong{color:var(--err)}.st.warn strong{color:var(--warn)}
.dot{display:inline-block;width:8px;height:8px;flex:none;border-radius:50%;background:var(--dot-neutral)}
.dot.ok{background:var(--dot-ok)}.dot.warn{background:var(--dot-warn)}.dot.error{background:var(--dot-err)}.dot.info{background:var(--dot-info)}
.dot.info.pulse,.st.info .dot{animation:pulse-dot 1.6s ease-in-out infinite}
/* The old page head (pages not yet converted): icon, title, text, actions. */
.page-head{display:flex;align-items:center;gap:16px;margin-bottom:22px}
.page-head h1{margin:0 0 4px;font-size:28px}
.page-head p{margin:0;color:var(--secondary);max-width:80ch}
.page-head>div:not(.head-actions){flex:1 1 0;min-width:0}
.head-icon{display:grid;place-items:center;flex-shrink:0;width:44px;height:44px;border-radius:14px;background:var(--blue-light);color:var(--blue)}
.head-actions{margin-left:auto;display:flex;flex-wrap:wrap;align-items:center;gap:8px}
.crumbs{display:flex;flex-wrap:wrap;align-items:center;gap:6px;margin:0 0 14px;color:var(--muted);font-size:13px}
.crumbs a{color:var(--secondary)}.crumbs .icon{color:var(--muted)}
.group-title{display:flex;align-items:center;justify-content:space-between;gap:12px;margin:30px 2px 10px;color:var(--muted);font-family:var(--font-mono);font-size:11.5px;font-weight:500;letter-spacing:.12em;text-transform:uppercase}
.group-title a{font-family:var(--font-ui);font-size:12.5px;font-weight:500;letter-spacing:0;text-transform:none}
.section-label{margin:4px 2px 10px;color:var(--muted);font-family:var(--font-mono);font-size:11.5px;font-weight:500;letter-spacing:.12em;text-transform:uppercase}

/* ---------- Notices, badges, labels ---------- */
.callout{display:flex;align-items:flex-start;gap:10px;margin:0 0 14px;padding:11px 14px;border:1px solid color-mix(in srgb,var(--blue) 18%,transparent);border-radius:14px;background:var(--blue-light);color:var(--text);font-size:13.5px}
.callout>.icon{margin-top:1px;color:var(--blue)}
.callout p{margin:0}
.callout.ok{background:var(--ok-bg);border-color:color-mix(in srgb,var(--ok) 20%,transparent)}.callout.ok>.icon{color:var(--ok)}
.callout.warn{background:var(--warn-bg);border-color:color-mix(in srgb,var(--warn) 22%,transparent)}.callout.warn>.icon{color:var(--warn)}
.callout.error{background:var(--err-bg);border-color:color-mix(in srgb,var(--err) 28%,transparent)}.callout.error>.icon{color:var(--err)}
.callout>span,.callout>strong{min-width:0}
.badge{display:inline-flex;align-items:center;gap:6px;min-height:22px;padding:1px 9px;border-radius:999px;font-size:12px;font-weight:550;
white-space:nowrap;background:var(--neutral-bg);color:var(--neutral);vertical-align:middle}
.badge::before{content:"";width:6px;height:6px;border-radius:50%;background:currentColor;flex:none}
.badge.plain::before{display:none}
.badge.ok{background:var(--ok-bg);color:var(--ok)}.badge.warn{background:var(--warn-bg);color:var(--warn)}
.badge.error{background:var(--err-bg);color:var(--err)}.badge.info{background:var(--info-bg);color:var(--info)}
.badge.running::before{animation:pulse-dot 1.2s ease-in-out infinite}
@keyframes pulse-dot{50%{opacity:.3}}
.label{display:inline-flex;align-items:center;gap:5px;max-width:160px;padding:0 8px;border:1px solid var(--border);border-radius:999px;color:var(--secondary);font-size:11.5px;line-height:19px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.label i{width:7px;height:7px;border-radius:50%;background:var(--chart-other);flex:none}
.tag{display:inline-block;padding:1px 7px;border:1px solid var(--border);border-radius:6px;background:var(--surface);white-space:nowrap;color:var(--secondary)}
.tag.accent{border-color:color-mix(in srgb,var(--blue) 35%,var(--border));background:var(--blue-light);color:var(--blue)}
.new-dot{display:inline-block;width:7px;height:7px;margin-right:6px;border-radius:50%;background:var(--signal);vertical-align:1px}
tr.is-new td:first-child{box-shadow:inset 3px 0 0 var(--signal)}
.labels{display:inline-flex;flex-wrap:wrap;gap:4px;vertical-align:middle}

/* ---------- Cards: hairline, 22 px corners ---------- */
.card{min-width:0;margin:0 0 16px;border:1px solid var(--border);border-radius:var(--radius-card);background:var(--card);box-shadow:var(--shadow)}
.card-head{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;padding:16px 20px 12px}
.card-head h2{display:flex;align-items:center;gap:8px;margin:0;font-size:17px}
.card-head h2 .icon{color:var(--muted)}
.card-head .eyebrow{margin-bottom:4px}
.card-head>div:first-child{flex:1;min-width:0}
.card-head p{max-width:72ch;margin:3px 0 0;color:var(--secondary);font-size:13px}
.card-body{padding:0 20px 18px}
.card-body>:last-child{margin-bottom:0}
.card-body+.card-body{padding-top:14px;border-top:1px solid var(--border)}
.table-scroll+.card-body,.list+.card-body{padding-top:16px;border-top:1px solid var(--border)}
.fix-link{display:inline-flex;align-items:center;gap:4px;font-size:13px;font-weight:550;white-space:nowrap}
.grid2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px;align-items:start;margin-bottom:16px}
.grid2>.card{margin:0}
.grid3{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:16px;align-items:start;margin-bottom:16px}
.grid3>.card{margin:0}
.tone-icon{display:grid;place-items:center;flex:none;width:34px;height:34px;border-radius:10px;background:var(--neutral-bg);color:var(--neutral)}
.ok>.tone-icon,.ok>*>.tone-icon,.tone-icon.ok{background:var(--ok-bg);color:var(--ok)}
.warn>.tone-icon,.warn>*>.tone-icon,.tone-icon.warn{background:var(--warn-bg);color:var(--warn)}
.error>.tone-icon,.error>*>.tone-icon,.tone-icon.error{background:var(--err-bg);color:var(--err)}
.info>.tone-icon,.info>*>.tone-icon,.tone-icon.info{background:var(--info-bg);color:var(--blue)}
/* Folding cards: <details class="card fold">. */
details.card>summary{list-style:none;cursor:pointer}
details.card>summary::-webkit-details-marker{display:none}
.fold-head{align-items:center}
.fold-side{display:flex;align-items:center;gap:10px;flex:none}
.fold-chevron{display:grid;place-items:center;width:30px;height:30px;border-radius:999px;color:var(--muted);transition:transform .2s var(--ease-out)}
details.card[open]>summary .fold-chevron{transform:rotate(180deg)}
details.card:not([open])>summary{padding-bottom:16px}
details.card>summary:hover .fold-chevron{background:var(--hover);color:var(--text)}

/* ---------- Tabs (section pages on phones, in-page views everywhere) ---------- */
.tabs,.section-tabs{position:relative;align-items:center;min-width:0}
.tabs{display:flex;margin:0 0 16px;border-bottom:1px solid var(--border)}
.tabs-track{display:flex;gap:4px;min-width:0;overflow-x:auto;scrollbar-width:none;scroll-behavior:smooth;-webkit-overflow-scrolling:touch}
.tabs-track::-webkit-scrollbar{display:none}
.tab{position:relative;display:inline-flex;align-items:center;gap:7px;flex:none;min-height:44px;padding:0 12px;color:var(--secondary)!important;font-size:14px;font-weight:550;white-space:nowrap}
.tab:hover{color:var(--text)!important;text-decoration:none}
.tab[aria-current="page"]{color:var(--text)!important}
.tab[aria-current="page"]::after{content:"";position:absolute;left:10px;right:10px;bottom:-1px;height:2px;border-radius:2px;background:var(--gradient)}
.tab .n{color:var(--muted);font-size:12px;font-weight:500;font-variant-numeric:tabular-nums}
.tab .count{margin-left:0}
.tabs-arrow{position:absolute;top:0;bottom:0;z-index:2;display:none;place-items:center;width:40px;padding:0;border:0;color:var(--text);cursor:pointer}
.tabs-arrow.prev{left:0;background:linear-gradient(90deg,var(--bg) 55%,transparent)}
.tabs-arrow.next{right:0;background:linear-gradient(270deg,var(--bg) 55%,transparent)}
[data-more~="left"]>.tabs-arrow.prev,[data-more~="right"]>.tabs-arrow.next{display:grid}
/* Without script the fades still hint at more: a mask on the scrolling track. */
.tabs-track{mask-image:linear-gradient(90deg,#000 calc(100% - 24px),transparent);-webkit-mask-image:linear-gradient(90deg,#000 calc(100% - 24px),transparent)}
[data-more]>.tabs-track{mask-image:none;-webkit-mask-image:none}
.segmented{display:inline-flex;max-width:100%;overflow-x:auto;scrollbar-width:none;gap:2px;padding:3px;border:1px solid var(--border);border-radius:999px;background:var(--card)}
.segmented a{display:inline-flex;align-items:center;gap:6px;min-height:30px;padding:2px 12px;border-radius:999px;color:var(--secondary)!important;font-size:13px;font-weight:550;white-space:nowrap}
.segmented a:hover{text-decoration:none;color:var(--text)!important;background:var(--hover)}
.segmented a[aria-current="true"]{background:var(--text);color:var(--bg)!important}
.segmented.small a{min-height:28px;padding:2px 9px;font-size:12px}
@media (pointer:coarse){html .segmented a{min-height:44px}}

/* ---------- Data list: a table on desktop, cards on phones ---------- */
.dl-cards{display:none}
.dl-table{border-top:1px solid var(--border);overflow-x:auto}
.dl-table td.dl-title{min-width:180px;white-space:nowrap}
.dl-title{display:flex;align-items:center;gap:10px}
td.dl-title{display:table-cell}
td.dl-title>.dot{margin-right:10px;vertical-align:middle}
.dl-name{display:inline-grid;min-width:0;vertical-align:middle}
.dl-name strong{font-weight:600}
.dl-name strong a,.dl-card-title a{color:var(--text)!important}
.dl-name small{color:var(--muted);font-size:12.5px}
.dl-status{width:1%;white-space:nowrap}

/* ---------- Tables ---------- */
.table-scroll{position:relative;overflow-x:auto;border-top:1px solid var(--border);-webkit-overflow-scrolling:touch}
.card>.table-scroll:last-child,.card>.dl-table:last-child{border-radius:0 0 var(--radius-card) var(--radius-card);overflow:hidden}
table{width:100%;border-collapse:collapse;font-size:13.5px}
th{padding:9px 12px;border-bottom:1px solid var(--border);background:var(--surface);color:var(--muted);font-family:var(--font-mono);font-size:11px;font-weight:500;letter-spacing:.08em;text-transform:uppercase;text-align:left;white-space:nowrap}
td{padding:10px 12px;border-bottom:1px solid var(--border);vertical-align:middle}
tr:last-child td{border-bottom:0}
tbody tr:hover td{background:color-mix(in srgb,var(--surface) 55%,transparent)}
:is(th,td):first-child{padding-left:20px}:is(th,td):last-child{padding-right:20px}
th.num{text-align:right}
td.mono{color:var(--secondary)}
td .sub{display:block;color:var(--muted);font-size:12px}
td.title-cell{max-width:440px}
td.title-cell a,td.title-cell strong{font-weight:550}
td.empty{padding:22px;color:var(--muted);text-align:center}

/* ---------- Lists inside cards ---------- */
.list{display:grid;margin:0;padding:0;list-style:none;border-top:1px solid var(--border)}
.list>li{display:flex;align-items:center;gap:12px;min-width:0;margin:0;padding:11px 20px;border-top:1px solid var(--border)}
.list>li:first-child{border-top:0}
.list .grow{flex:1 1 auto;min-width:0}
.list .grow strong{display:block;font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.list .grow small{display:block;color:var(--secondary);font-size:12.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.list .grow small.wrap{white-space:normal}
.list .meta{display:flex;align-items:center;gap:10px;flex:none;color:var(--muted);font-size:12.5px;white-space:nowrap}
.status-dot{display:inline-block;width:8px;height:8px;flex:none;border-radius:50%;background:var(--dot-neutral)}
.status-dot.ok{background:var(--dot-ok)}.status-dot.error{background:var(--dot-err)}.status-dot.warn{background:var(--dot-warn)}.status-dot.info{background:var(--dot-info)}
.kv{display:grid;grid-template-columns:auto 1fr;gap:4px 16px;margin:0;font-size:13px}
.kv dt{color:var(--secondary)}.kv dd{margin:0;min-width:0;overflow-wrap:anywhere;font-variant-numeric:tabular-nums}
.kv.wide{grid-template-columns:minmax(140px,max-content) minmax(0,1fr);gap:9px 18px;font-size:13.5px}

/* ---------- Empty and loading ---------- */
.empty{display:flex;align-items:center;gap:12px;margin:0;padding:14px 16px;border:1px dashed var(--hairline);border-radius:16px;color:var(--secondary)}
.empty .tone-icon{background:var(--surface);color:var(--muted)}
.empty strong{color:var(--text);font-weight:600}
.empty p{margin:2px 0 0;font-size:13px}
.card-body .empty{margin-top:2px}
.state-note{display:inline-flex;align-items:center;gap:6px;color:var(--muted);font-size:12.5px}
.state-note .icon{color:var(--muted)}
.stale{display:flex;align-items:center;gap:8px;margin:0 20px 14px;padding:8px 12px;border-radius:12px;background:var(--warn-bg);color:var(--warn);font-size:12.5px}
.all-clear{display:flex;align-items:center;gap:10px;margin:0 0 16px;padding:12px 16px;border:1px solid color-mix(in srgb,var(--ok) 22%,var(--border));border-radius:16px;background:var(--ok-bg);color:var(--ok);font-size:13.5px}
.all-clear strong{font-weight:620}.all-clear span{color:var(--text)}
.sk{display:block;height:14px;border-radius:6px;background:linear-gradient(90deg,var(--hover) 0%,color-mix(in srgb,var(--hover) 35%,var(--bg)) 50%,var(--hover) 100%);background-size:200% 100%;animation:skeleton-shimmer 1.4s ease-in-out infinite}
.sk-lines{display:grid;gap:12px;padding:6px 20px 20px}
.sk-row{display:grid;grid-template-columns:2fr 1fr 1fr;gap:10px}
.sk-row .sk{height:22px}
.sk-tile{height:92px;border-radius:12px}
@keyframes skeleton-shimmer{0%{background-position:100% 0}100%{background-position:-100% 0}}

/* ---------- Chips, filters ---------- */
.toolbar{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin:0 0 14px}
.toolbar label{display:inline-flex;align-items:center;gap:6px;color:var(--secondary);font-size:12.5px}
.chips{display:flex;flex-wrap:wrap;gap:6px}
.chip{display:inline-flex;align-items:center;gap:6px;min-height:32px;padding:3px 12px;border:1px solid var(--border);border-radius:999px;background:var(--card);color:var(--secondary)!important;font-size:13px;font-weight:500}
.chip:hover{border-color:var(--hairline);color:var(--text)!important;text-decoration:none}
.chip[aria-current="true"]{border-color:color-mix(in srgb,var(--blue) 40%,var(--border));background:var(--blue-light);color:var(--accent-strong)!important}
.chip .n{color:var(--muted);font-variant-numeric:tabular-nums}
.chip-button{display:inline-flex;align-items:center;gap:6px;min-height:32px;padding:3px 12px;border:1px solid var(--border);border-radius:999px;background:var(--card);color:var(--text);font:inherit;font-size:13px;font-weight:500;cursor:pointer}
.chip-button:hover{border-color:var(--hairline);background:var(--hover)}
@media (pointer:coarse){.chip,.chip-button{min-height:40px}}
.filters{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin:0 0 14px}
.filters .search,.filter-sheet .search{display:flex;align-items:center;gap:6px;flex:1 1 240px;min-width:0;padding:0 12px;border:1px solid var(--border);border-radius:var(--radius);background:var(--card);color:var(--muted)}
.filters .search:focus-within,.filter-sheet .search:focus-within{border-color:var(--field-focus);box-shadow:0 0 0 4px var(--field-ring)}
.filters .search input,.filter-sheet .search input{flex:1;min-width:0;border:0;padding:7px 0;background:none;box-shadow:none}
.filters select{max-width:200px}
.field-inline{display:inline-flex;min-width:0}
.field-inline .fl{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}
.fb{margin:0 0 16px}
.fb-phone{display:none}
.filter-sheet{position:static;inset:auto;display:flex;flex-wrap:wrap;align-items:center;gap:8px;width:auto;height:auto;margin:0;padding:0;overflow:visible;border:0;background:none;color:inherit}
.filter-sheet .sheet-head{display:none}
.fb-fields{display:flex;flex:1;flex-wrap:wrap;align-items:center;gap:8px;min-width:0}
.fb-fields select{max-width:210px}
.fb-actions{display:flex;align-items:center;gap:6px}
.filter-sheet .primary-phone{display:none}
.active-chip{color:var(--accent-strong)!important;background:var(--blue-light);border-color:color-mix(in srgb,var(--blue) 30%,var(--border))}
.active-chip .icon{color:var(--muted)}

/* ---------- Forms in sections, with a save bar ---------- */
.form-section{margin:0 0 16px;padding:18px 20px 20px;border:1px solid var(--border);border-radius:var(--radius-card);background:var(--card)}
.form-section>header{margin-bottom:14px}
.form-section>header h2{margin:0;font-size:17px}
.form-section>header p{margin:3px 0 0;color:var(--secondary);font-size:13px}
.fs-body{display:grid;gap:14px}
.save-bar{position:sticky;bottom:12px;z-index:15;display:flex;align-items:center;justify-content:flex-end;gap:12px;margin:8px 0 0;padding:10px 12px 10px 18px;border:1px solid var(--border);border-radius:999px;background:color-mix(in srgb,var(--card) 92%,transparent);backdrop-filter:blur(10px);-webkit-backdrop-filter:blur(10px);box-shadow:var(--shadow-pop)}
.save-note{margin-right:auto;color:var(--muted);font-size:13px}

/* ---------- Menus ---------- */
.item-menu{position:relative;margin-left:4px}
.item-menu>summary{width:32px;height:32px;list-style:none;color:var(--muted)}
.item-menu>summary::-webkit-details-marker{display:none}
.item-menu[open]>summary{background:var(--hover);color:var(--text)}
.menu-panel{position:absolute;right:0;top:calc(100% + 6px);z-index:30;display:grid;gap:10px;width:min(320px,calc(100vw - 32px));padding:12px;border:1px solid var(--border);border-radius:16px;background:var(--card);box-shadow:var(--shadow-pop);white-space:normal;font-size:13px}
.menu-title,.menu-panel .menu-title{margin:0;font-weight:620;color:var(--text)}
.menu-note,.menu-panel .menu-note{margin:0;color:var(--muted);font-size:12px}

.menu-panel .grabber{display:none}

/* ---------- Motion ---------- */
@keyframes sheet-in{from{transform:translateY(24px);opacity:.4}}

/* ---------- Phones ---------- */
@media (max-width:767px){
:root{--topbar-h:52px}
.app{display:block;background:none;padding-bottom:calc(var(--bottom-h) + env(safe-area-inset-bottom))}
.sidebar{display:none}
.topbar{height:calc(var(--topbar-h) + env(safe-area-inset-top));padding:env(safe-area-inset-top) max(8px,env(safe-area-inset-right)) 0 max(16px,env(safe-area-inset-left));gap:8px}
.topbar .breadcrumb,.topbar .live-note span{display:none}
.mobile-brand{display:flex;align-items:center;gap:9px;min-width:0;color:var(--text)!important;font-family:var(--font-display);font-size:18px;font-weight:650;letter-spacing:-.02em}
.mobile-brand span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.mobile-brand:hover{text-decoration:none}
.avatar-button{display:grid;place-items:center;width:44px;height:44px}
.live-note{margin-right:0}
.section-tabs{position:sticky;top:calc(var(--topbar-h) + env(safe-area-inset-top));z-index:19;display:flex;padding:0 max(6px,env(safe-area-inset-right)) 0 max(6px,env(safe-area-inset-left));border-bottom:1px solid var(--border);background:color-mix(in srgb,var(--bg) 92%,transparent);backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px)}
main.page{padding:18px max(16px,env(safe-area-inset-right)) 32px max(16px,env(safe-area-inset-left))}
main.page:has(.action-bar){padding-bottom:96px}
h1,.ph h1{font-size:25px}
.ph{margin-bottom:18px}
.ph-text{flex-basis:100%}
.ph-actions{margin-left:0}
.ph-actions:not(:has(>:not(.ph-primary))){display:none}
.ph-primary{display:none}
.action-bar{position:fixed;left:0;right:0;bottom:calc(var(--bottom-h) + env(safe-area-inset-bottom));z-index:42;display:flex;gap:8px;padding:10px max(16px,env(safe-area-inset-right)) 10px max(16px,env(safe-area-inset-left));border-top:1px solid var(--border);background:color-mix(in srgb,var(--bg) 92%,transparent);backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px)}
.action-bar>*,.action-bar form{flex:1}
.action-bar .button{width:100%;min-height:46px}
.status-line{gap:6px 14px;font-size:13px}
.page-head{flex-wrap:wrap;gap:12px 14px;margin-bottom:18px}
.page-head h1{font-size:24px}
.head-icon{width:38px;height:38px;border-radius:12px}
.head-actions{margin-left:0;width:100%}
.grid2,.grid3{grid-template-columns:minmax(0,1fr)}
.card{border-radius:18px}
.card>.table-scroll:last-child,.card>.dl-table:last-child{border-radius:0 0 18px 18px}
.card-head{padding:14px 16px 10px}.card-body{padding:0 16px 16px}
details.card:not([open])>summary{padding-bottom:14px}
.list>li{padding:11px 16px;flex-wrap:wrap;row-gap:6px}
.list .grow{flex-basis:calc(100% - 30px)}
.list .meta{width:100%;flex-wrap:wrap;padding-left:21px}
.kv.wide{grid-template-columns:minmax(0,1fr);gap:2px 0}
.kv.wide dt{margin-top:8px;font-size:12px}.kv.wide dt:first-child{margin-top:0}
:is(th,td):first-child{padding-left:16px}:is(th,td):last-child{padding-right:16px}
.table-scroll>table{min-width:620px}
.stale{margin:0 16px 12px}
.dl-table{display:none}
.dl-cards{display:grid;margin:0;padding:0;list-style:none;border-top:1px solid var(--border)}
.dl-card{display:grid;gap:6px;min-width:0;margin:0;padding:12px 16px;border-top:1px solid var(--border)}
.dl-card:first-child{border-top:0}
.dl-card-head{display:flex;align-items:center;gap:9px;min-width:0}
.dl-card-title{flex:1;min-width:0;font-weight:600;overflow-wrap:anywhere}
.dl-card-status{flex:none;margin-left:auto}
.dl-card-sub{margin:0;color:var(--muted);font-size:12.5px;overflow-wrap:anywhere}
.dl-values{display:flex;flex-wrap:wrap;gap:4px 18px;margin:0;font-size:13px}
.dl-values>div{display:flex;gap:6px;min-width:0}
.dl-values dt{color:var(--muted)}.dl-values dd{margin:0;min-width:0;overflow-wrap:anywhere;font-variant-numeric:tabular-nums}
.dl-more>summary{display:inline-flex;align-items:center;gap:4px;min-height:44px;margin:-6px 0;color:var(--accent-strong);font-size:13px;font-weight:550;cursor:pointer;list-style:none}
.dl-more>summary::-webkit-details-marker{display:none}
.dl-more[open]>summary .icon{transform:rotate(180deg)}
.dl-more .kv{padding:6px 0 4px}
.fb-phone{display:flex;flex-wrap:wrap;align-items:center;gap:8px}
.fb-chips{display:contents}
.filter-sheet{position:fixed;inset:auto 0 0 0;display:none;margin:0;width:100%;max-width:none;max-height:calc(100dvh - 56px);overflow-y:auto;overscroll-behavior:contain;flex-direction:column;align-items:stretch;gap:12px;padding:0 18px max(18px,env(safe-area-inset-bottom));border:1px solid var(--border);border-bottom:0;border-radius:22px 22px 0 0;background:var(--card);box-shadow:var(--shadow-pop);animation:sheet-in .22s var(--ease-out)}
.filter-sheet:popover-open{display:flex}
.filter-sheet::backdrop{background:#0006}
.filter-sheet .sheet-head{position:sticky;top:0;z-index:1;display:flex;align-items:center;justify-content:space-between;margin:0 -18px;padding:18px 10px 6px 18px;background:var(--card)}
.filter-sheet .sheet-head h2{margin:0;font-size:18px}
.filter-sheet .grabber{position:absolute;left:50%;top:7px;translate:-50% 0;display:block;width:36px;height:4px;border-radius:2px;background:var(--border)}
.fb-fields{flex-direction:column;align-items:stretch}
.fb-fields .search{flex:none;min-height:44px}
.fb-fields .field-inline{display:grid;gap:4px}
.fb-fields .field-inline .fl{position:static;width:auto;height:auto;clip-path:none;color:var(--muted);font-size:12px;font-weight:550}
.fb-fields select{max-width:none;width:100%}
.fb-actions{position:sticky;bottom:0;padding-top:6px;background:var(--card)}
.filter-sheet .primary-phone{display:inline-flex;flex:1;min-height:46px;background:var(--gradient);border-color:transparent;color:#fff}
.form-section{padding:16px;border-radius:18px}
.save-bar{bottom:calc(var(--bottom-h) + env(safe-area-inset-bottom) + 10px);border-radius:18px}
.save-bar .button{flex:1}
.bottom-bar{position:fixed;left:0;right:0;bottom:0;z-index:43;display:flex;align-items:stretch;height:calc(var(--bottom-h) + env(safe-area-inset-bottom));padding:0 env(safe-area-inset-right) env(safe-area-inset-bottom) env(safe-area-inset-left);background:color-mix(in srgb,var(--sidebar) 94%,transparent);backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px);border-top:1px solid var(--border)}
.bottom-tab{flex:1 1 0;min-width:0;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:3px;padding:4px 1px;color:var(--muted)!important;font-size:10.5px;font-weight:550;line-height:1.1;-webkit-tap-highlight-color:transparent}
.bottom-tab>span:last-child{max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.bottom-tab:hover{text-decoration:none}
.bottom-tab:focus-visible{outline-offset:-4px;border-radius:12px}
.bottom-tab[aria-current="page"]{color:var(--accent-strong)!important}
:root[data-theme="dark"] .bottom-tab[aria-current="page"]{color:var(--blue)!important}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]) .bottom-tab[aria-current="page"]{color:var(--blue)!important}}
.bottom-tab[aria-current="page"] .bottom-icon{background:var(--blue-light)}
.bottom-icon{position:relative;display:grid;place-items:center;width:46px;height:28px;border-radius:999px}
.bottom-badge{position:absolute;top:-4px;left:28px;min-width:17px;height:17px;padding:0 4px;border-radius:9px;border:2px solid var(--sidebar);background:var(--dot-err);color:#fff;font-size:10px;font-weight:700;line-height:13px;text-align:center;font-variant-numeric:tabular-nums;box-sizing:content-box}
.bottom-badge.warn{background:var(--dot-warn);color:#1d1a05}.bottom-badge.info{background:var(--dot-info)}
.export-menu[open]>summary::before{content:"";position:fixed;inset:0;z-index:44;background:#0006;cursor:default}
.export-menu>.menu-panel{position:fixed;left:0;right:0;top:auto;bottom:0;z-index:45;width:auto;max-height:calc(100dvh - 56px);overflow-y:auto;overscroll-behavior:contain;gap:12px;padding:0 18px max(18px,env(safe-area-inset-bottom));border-bottom:0;border-radius:22px 22px 0 0;font-size:14px;animation:sheet-in .22s var(--ease-out)}
.menu-panel .grabber{display:block;justify-self:center;width:36px;height:4px;margin:8px 0 2px;border-radius:2px;background:var(--border)}
.menu-panel .menu-title{font-size:16px;letter-spacing:-.01em}
html .segmented a,html .star-control .segmented a{min-height:44px}
html .item-menu>summary{width:44px;height:44px}
.filters .search{flex-basis:100%}.filters select{max-width:none}
.filters .field-inline{flex:1 1 calc(50% - 8px)}.filters .field-inline select{width:100%}
.menu-list{margin:0 -8px}
.menu-item{padding:11px 10px}
}
@media (min-width:768px){.crumbs{display:none}}
@media print{.sidebar,.topbar,.live-toast,.bottom-bar,.section-tabs,.action-bar{display:none!important}.app{display:block}}
`;
