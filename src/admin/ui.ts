/**
 * Shared building blocks of the admin pages, taken from flowplan-admin
 * (src/web/ui.ts, docs/ui.md; English only here): plain functions that return
 * HTML with the classes of the stylesheet (assets-ui.ts). No inline styles or
 * scripts (CSP); what moves on the client is wired by data attributes the
 * page script knows (data-scroll-hints, data-autosubmit, data-fold).
 *
 * The idea of each page: focus first (page header with one status line and
 * the main action), then the one main list, everything else folded or in a
 * tab – details on demand.
 */
import { fmtNum, html, type SafeHtml } from "./html.ts";
import { type IconName, icon } from "./icons.ts";

export type Tone = "ok" | "warn" | "error" | "info" | "neutral" | "";

// ---- page header ------------------------------------------------------------------

export interface PageHeader {
  /** Small mono label above the title (the section or the parent page). */
  eyebrow?: string | SafeHtml;
  title: string | SafeHtml;
  /** One line under the title: usually `statusLine(…)`, or a short text. */
  status?: SafeHtml | string;
  /** Secondary actions, right of the title (small buttons, menus). */
  actions?: SafeHtml | "";
  /**
   * The main action (one `.button.primary`, a link or a one-button form).
   * On desktop it sits with the actions; on phones in a fixed bar above the
   * tab bar, always with its text. It is rendered twice (one copy hidden per
   * width), so it must not carry ids.
   */
  primary?: SafeHtml | "";
}

export function pageHeader(h: PageHeader): SafeHtml {
  const side = h.actions || h.primary;
  return html`<header class="ph">
  <div class="ph-text">${h.eyebrow ? html`<p class="eyebrow">${h.eyebrow}</p>` : ""}<h1 class="break">${h.title}</h1>${h.status ? html`<div class="ph-status">${h.status}</div>` : ""}</div>
  ${side ? html`<div class="ph-actions">${h.actions ?? ""}${h.primary ? html`<span class="ph-primary">${h.primary}</span>` : ""}</div>` : ""}
  ${h.primary ? html`<div class="action-bar">${h.primary}</div>` : ""}
</header>`;
}

// ---- status line ---------------------------------------------------------------------

export interface StatusItem {
  tone: Tone;
  /** The figure, bold (a number, "6/7", "88 %"). */
  value?: string | number | SafeHtml;
  /** What it counts ("erreichbar", "fehlgeschlagen"). */
  text: string | SafeHtml;
  href?: string;
  /** The figure as a number: counts up on first paint (data-count). */
  count?: number;
  /** For the live-update highlight. */
  key?: string;
  title?: string;
}

/** Key figures inline with a status dot each – replaces walls of stat tiles. */
export function statusLine(items: StatusItem[], label?: string): SafeHtml {
  const shown = items.filter(Boolean);
  if (!shown.length) return html``;
  return html`<p class="status-line"${label ? html` aria-label="${label}"` : ""}>${shown.map(
    (i) => {
      const inner = html`<span class="dot ${i.tone}" aria-hidden="true"></span>${i.value !== undefined && i.value !== "" ? html`<strong${i.count !== undefined ? html` data-count="${i.count}"` : ""}>${typeof i.value === "number" ? String(i.value) : i.value}</strong> ` : ""}${i.text}`;
      const attrs = html`${i.key ? html` data-key="${i.key}"` : ""}${i.title ? html` title="${i.title}"` : ""}`;
      return i.href
        ? html`<a class="st ${i.tone}" href="${i.href}"${attrs}>${inner}</a>`
        : html`<span class="st ${i.tone}"${attrs}>${inner}</span>`;
    },
  )}</p>`;
}

/** A status dot alone (8 px). */
export function dot(tone: Tone, title?: string): SafeHtml {
  return html`<span class="dot ${tone}"${title ? html` title="${title}"` : ""} aria-hidden="${title ? "false" : "true"}"></span>`;
}

/** A status badge (the dot is part of the badge). */
export function badge(label: string, tone: Tone = ""): SafeHtml {
  return html`<span class="badge${tone ? ` ${tone}` : ""}">${label}</span>`;
}

/** An empty state: icon, title, one line. */
export function empty(title: string, text: string | SafeHtml, name: IconName = "tray"): SafeHtml {
  return html`<div class="empty"><span class="tone-icon" aria-hidden="true">${icon(name, 18)}</span><div><strong>${title}</strong><p>${text}</p></div></div>`;
}

// ---- cards ------------------------------------------------------------------------------

export interface CardOpts {
  id?: string;
  title?: string | SafeHtml;
  /** Mono label above the title. */
  eyebrow?: string;
  icon?: IconName;
  /** One short line under the title. */
  description?: string | SafeHtml;
  /** Right side of the head: a count badge, a link, a menu. */
  extra?: SafeHtml | "";
  /** Content; wrap text in `<div class="card-body">`, lists and tables go in directly. */
  body: SafeHtml | "";
  cls?: string;
  /** "open"/"closed": a folding card (<details>); folded on phones unless the viewer opened it. */
  fold?: "open" | "closed";
  key?: string;
}

export function card(o: CardOpts): SafeHtml {
  const head = o.title
    ? html`<div>${o.eyebrow ? html`<p class="eyebrow">${o.eyebrow}</p>` : ""}<h2>${o.icon ? icon(o.icon, 17) : ""}${o.title}</h2>${o.description ? html`<p>${o.description}</p>` : ""}</div>`
    : "";
  const key = o.key ? html` data-key="${o.key}"` : "";
  if (o.fold)
    return html`<details class="card fold${o.cls ? ` ${o.cls}` : ""}"${o.id ? html` id="${o.id}"` : ""}${key} data-fold${o.fold === "open" ? html` open` : ""}><summary class="card-head fold-head">${head}<span class="fold-side">${o.extra ?? ""}<span class="fold-chevron" aria-hidden="true">${icon("caretDown", 16)}</span></span></summary>${o.body}</details>`;
  return html`<section class="card${o.cls ? ` ${o.cls}` : ""}"${o.id ? html` id="${o.id}"` : ""}${key}>${head || o.extra ? html`<header class="card-head">${head}${o.extra ?? ""}</header>` : ""}${o.body}</section>`;
}

// ---- tabs and segmented switches --------------------------------------------------------

export interface TabItem {
  label: string;
  href: string;
  current?: boolean;
  count?: number;
  icon?: IconName;
}

/**
 * In-page tabs (views of one page, e.g. a list and a board). A horizontal
 * row that scrolls on narrow screens, with fades and arrows that show more
 * tabs follow; the current tab is scrolled into view.
 */
export function tabs(label: string, items: TabItem[]): SafeHtml {
  return html`<nav class="tabs" aria-label="${label}" data-scroll-hints><button type="button" class="tabs-arrow prev" data-scroll-by="-1" tabindex="-1" aria-hidden="true">${icon("caretLeft", 16)}</button><div class="tabs-track">${items.map(
    (t) =>
      html`<a class="tab" href="${t.href}"${t.current ? html` aria-current="page"` : ""}>${t.icon ? icon(t.icon, 15) : ""}${t.label}${t.count !== undefined ? html`<span class="n">${fmtNum(t.count)}</span>` : ""}</a>`,
  )}</div><button type="button" class="tabs-arrow next" data-scroll-by="1" tabindex="-1" aria-hidden="true">${icon("caretRight", 16)}</button></nav>`;
}

/** A pill switch between a few states of the same view (range, layout). Links, no script. */
export function segmented(label: string, items: TabItem[], cls = ""): SafeHtml {
  return html`<nav class="segmented${cls ? ` ${cls}` : ""}" aria-label="${label}">${items.map(
    (t) =>
      html`<a href="${t.href}"${t.current ? html` aria-current="true"` : ""}>${t.icon ? icon(t.icon, 15) : ""}${t.label}</a>`,
  )}</nav>`;
}

// ---- data list: a table on desktop, cards on phones --------------------------------------

export interface Column {
  key: string;
  label: string;
  num?: boolean;
  /** A shorter label for the phone card (default: `label`). */
  short?: string;
  /**
   * On the phone card: "value" (default) shows it among the 2–3 values under
   * the title, "more" moves it into the folded details, "hide" leaves it out.
   * Values beyond the third go into the details as well.
   */
  card?: "value" | "more" | "hide";
  cls?: string;
}

export interface Row {
  key: string;
  /** The row's name (a link, usually). */
  title: SafeHtml | string;
  /** A short second line under the title. */
  sub?: SafeHtml | string;
  /** The row's state as a dot … */
  tone?: Tone;
  /** … and/or a badge (right of the title on the card, first column in the table). */
  status?: SafeHtml | "";
  cells: Record<string, SafeHtml | string | number>;
  /** Row actions (a menu or a small button): last column, and in the card's head. */
  actions?: SafeHtml | "";
  cls?: string;
}

export interface DataList {
  /** Accessible name of the table and the card list. */
  label: string;
  /** Header of the title column. */
  titleLabel: string;
  /** Header of the status column (when rows have a status). */
  statusLabel?: string;
  columns: Column[];
  rows: Row[];
  /** Shown instead when there are no rows. */
  empty?: SafeHtml;
  cls?: string;
}

const cellText = (v: SafeHtml | string | number | undefined) =>
  v === undefined || v === "" ? "–" : typeof v === "number" ? String(v) : v;

/**
 * One list, two renderings: a table on wide screens and a card list on
 * phones (title, status, 2–3 values, the rest folded into details) – never
 * sideways scrolling. Both are in the page; CSS shows one per width.
 */
export function dataList(d: DataList): SafeHtml {
  if (!d.rows.length) return d.empty ?? html``;
  const withStatus = d.rows.some((r) => r.status);
  const withActions = d.rows.some((r) => r.actions);
  const valueCols = d.columns.filter((c) => (c.card ?? "value") === "value").slice(0, 3);
  const moreCols = d.columns.filter(
    (c) => c.card === "more" || ((c.card ?? "value") === "value" && !valueCols.includes(c)),
  );
  const tone = (r: Row) =>
    r.tone ? html`<span class="dot ${r.tone}" aria-hidden="true"></span>` : "";
  const table = html`<div class="dl-table${d.cls ? ` ${d.cls}` : ""}"><table aria-label="${d.label}"><thead><tr>${withStatus ? html`<th scope="col">${d.statusLabel ?? "Status"}</th>` : ""}<th scope="col">${d.titleLabel}</th>${d.columns.map((c) => html`<th scope="col"${c.num ? html` class="num"` : ""}>${c.label}</th>`)}${withActions ? html`<th scope="col"><span class="sr-only">Actions</span></th>` : ""}</tr></thead><tbody>${d.rows.map(
    (r) =>
      html`<tr data-key="${r.key}"${r.cls ? html` class="${r.cls}"` : ""}>${withStatus ? html`<td class="dl-status">${r.status ?? ""}</td>` : ""}<td class="dl-title">${tone(r)}<span class="dl-name"><strong>${r.title}</strong>${r.sub ? html`<small>${r.sub}</small>` : ""}</span></td>${d.columns.map(
        (c) =>
          html`<td class="${[c.num ? "num" : "", c.cls ?? ""].filter(Boolean).join(" ")}">${cellText(r.cells[c.key])}</td>`,
      )}${withActions ? html`<td class="dl-actions">${r.actions ?? ""}</td>` : ""}</tr>`,
  )}</tbody></table></div>`;
  const cards = html`<ul class="dl-cards${d.cls ? ` ${d.cls}` : ""}" aria-label="${d.label}">${d.rows.map(
    (r) => {
      const more = moreCols.filter((c) => r.cells[c.key] !== undefined && r.cells[c.key] !== "");
      return html`<li class="dl-card${r.cls ? ` ${r.cls}` : ""}" data-key="c:${r.key}"><div class="dl-card-head">${tone(r)}<strong class="dl-card-title">${r.title}</strong>${r.status ? html`<span class="dl-card-status">${r.status}</span>` : ""}${r.actions ? html`<span class="dl-card-actions">${r.actions}</span>` : ""}</div>${r.sub ? html`<p class="dl-card-sub">${r.sub}</p>` : ""}${
        valueCols.length
          ? html`<dl class="dl-values">${valueCols.map((c) => html`<div><dt>${c.short ?? c.label}</dt><dd>${cellText(r.cells[c.key])}</dd></div>`)}</dl>`
          : ""
      }${more.length ? html`<details class="dl-more"><summary>Details${icon("caretDown", 14)}</summary><dl class="kv">${more.map((c) => html`<dt>${c.short ?? c.label}</dt><dd>${cellText(r.cells[c.key])}</dd>`)}</dl></details>` : ""}</li>`;
    },
  )}</ul>`;
  return html`${table}${cards}`;
}

// ---- filters ----------------------------------------------------------------------------

export interface ActiveFilter {
  label: string;
  /** The same page without this filter. */
  removeHref: string;
}

export interface FilterBar {
  /** Unique on the page (the bottom sheet's id). */
  id: string;
  action: string;
  label: string;
  /** A search field first (see `searchField`), then selects (see `selectField`). */
  fields: SafeHtml;
  /** Hidden inputs that keep the rest of the query. */
  hidden?: SafeHtml | "";
  active: ActiveFilter[];
  resetHref?: string;
}

/**
 * Filters: inline on wide screens (submitting on change); on phones a
 * "Filter" button with the number of active filters, the active filters as
 * removable chips, and the form in a bottom sheet.
 */
export function filterBar(f: FilterBar): SafeHtml {
  const n = f.active.length;
  return html`<div class="fb">
  <div class="fb-phone"><button type="button" class="button small" popovertarget="${f.id}">${icon("funnel", 15)}Filter${n ? html`<span class="n">${n}</span>` : ""}</button>${
    n
      ? html`<span class="fb-chips">${f.active.map((a) => html`<a class="chip active-chip" href="${a.removeHref}" aria-label="Remove filter: ${a.label}">${a.label}${icon("x", 12)}</a>`)}</span>`
      : ""
  }</div>
  <form id="${f.id}" class="filter-sheet" popover method="get" action="${f.action}" role="search" aria-label="${f.label}" data-autosubmit>
    <div class="sheet-head"><span class="grabber" aria-hidden="true"></span><h2>Filter</h2><button type="button" class="icon-button" popovertarget="${f.id}" popovertargetaction="hide" aria-label="Close">${icon("x", 18)}</button></div>
    <div class="fb-fields">${f.fields}${f.hidden ?? ""}</div>
    <div class="fb-actions"><button class="button small primary-phone" type="submit">${icon("funnel", 15)}<span>Apply</span></button>${f.resetHref && n ? html`<a class="button small ghost" href="${f.resetHref}">Reset</a>` : ""}</div>
  </form>
</div>`;
}

export function searchField(name: string, value: string, placeholder: string): SafeHtml {
  return html`<label class="search"><span class="sr-only">Search</span>${icon("magnifyingGlass", 16)}<input type="search" name="${name}" value="${value}" placeholder="${placeholder}" maxlength="100"></label>`;
}

export function selectField(
  name: string,
  label: string,
  value: string | null,
  options: Array<[value: string, label: string]>,
  allLabel: string | null,
): SafeHtml {
  return html`<label class="field-inline"><span class="fl">${label}</span><select name="${name}" aria-label="${label}">${allLabel !== null ? html`<option value="">${allLabel}</option>` : ""}${options.map(([v, l]) => html`<option value="${v}"${value === v ? html` selected` : ""}>${l}</option>`)}</select></label>`;
}

// ---- forms ------------------------------------------------------------------------------

/** A titled group of a long form. */
export function formSection(o: {
  id?: string;
  title: string;
  description?: string | SafeHtml;
  body: SafeHtml;
}): SafeHtml {
  return html`<section class="form-section"${o.id ? html` id="${o.id}"` : ""}><header><h2>${o.title}</h2>${o.description ? html`<p>${o.description}</p>` : ""}</header><div class="fs-body">${o.body}</div></section>`;
}

/** The save bar at the end of a long form: sticks to the bottom while the form scrolls. */
export function saveBar(o: {
  label: string;
  note?: string | SafeHtml;
  extra?: SafeHtml | "";
}): SafeHtml {
  return html`<div class="save-bar">${o.note ? html`<span class="save-note">${o.note}</span>` : ""}${o.extra ?? ""}<button type="submit" class="button primary">${icon("checkCircle", 16)}${o.label}</button></div>`;
}

// ---- small pieces ------------------------------------------------------------------------

/** A tinted message (ok, warn, error, info). */
export function notice(tone: "ok" | "warn" | "error" | "info", body: SafeHtml | string): SafeHtml {
  const ic: IconName =
    tone === "ok"
      ? "checkCircle"
      : tone === "warn"
        ? "warning"
        : tone === "error"
          ? "warningCircle"
          : "info";
  return html`<p class="callout ${tone === "info" ? "" : tone}">${icon(ic, 17)}<span>${body}</span></p>`;
}

/**
 * A button with only an icon: always has an accessible name and a tooltip
 * (CSS, from data-tip). Prefer a text label where there is room.
 */
export function iconButton(o: {
  icon: IconName;
  label: string;
  href?: string;
  /** For a <button>: its type and attributes (e.g. popovertarget). */
  type?: "button" | "submit";
  attrs?: SafeHtml;
  cls?: string;
}): SafeHtml {
  const cls = `icon-button${o.cls ? ` ${o.cls}` : ""}`;
  return o.href
    ? html`<a class="${cls}" href="${o.href}" aria-label="${o.label}" data-tip="${o.label}"${o.attrs ?? ""}>${icon(o.icon, 18)}</a>`
    : html`<button type="${o.type ?? "button"}" class="${cls}" aria-label="${o.label}" data-tip="${o.label}"${o.attrs ?? ""}>${icon(o.icon, 18)}</button>`;
}

/** A small menu behind a button (a <details>; a bottom sheet on phones). Works without script. */
export function menu(o: {
  label: string;
  icon?: IconName;
  title: string;
  body: SafeHtml;
  align?: "start" | "end";
  note?: string;
}): SafeHtml {
  return html`<details class="export-menu ${o.align ?? "end"}"><summary class="button small">${o.icon ? icon(o.icon, 15) : ""}${o.label}${icon("caretDown", 13)}</summary><div class="menu-panel"><span class="grabber" aria-hidden="true"></span><p class="menu-title">${o.title}</p>${o.body}${o.note ? html`<p class="menu-note">${o.note}</p>` : ""}</div></details>`;
}

/** A link that reads "Label →" (to a fuller page). */
export function moreLink(label: string, href: string): SafeHtml {
  return html`<a class="fix-link" href="${href}">${label}${icon("arrowRight", 14)}</a>`;
}
