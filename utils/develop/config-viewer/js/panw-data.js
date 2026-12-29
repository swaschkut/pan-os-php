/*
 * pan-os-php config viewer - browser part, the tab "PANW data" (#page=panw-data&source=<source>): public data of Palo
 * Alto Networks (pan-os-php PanwData: release notes, security advisories, …) - one tab per source, the same for every
 * user: a table with the filters the source names. Administrators: update (a run of the installation - network for runs,
 * the hosts on the allow list), upload of a zip of type=panw-data pack (without internet), back to the data of the image.
 * A new source in pan-os-php appears here without a change of this page (columns / filters come with the data).
 * A live source (Threat Vault) is asked with the user's own key on every query: no update, no upload - only the query.
 * The support portal (accounts, assets, members) is shown from the user's own copy (fast): a sync (a run in the
 * background, with the user's sign-in) fills it - now, in full, or automatically every 24 h per CSP account.
 * Sources of one group (Hardware, End of life) share a button; their labels are tabs below it. Facets of a source
 * (e.g. the families of the hardware) are buttons above the table; pictures of the data (front panel) are shown from
 * GET panw-data/<source>/images/<name>.
 * A source with a calculator (the credits estimators) shows a form above its table (panwCalcCard - the fields come with
 * the data as well).
 */
'use strict';

const PANW_LIMIT = 100;

async function showPanwData(sourceId, preset) {
    const list = await api('GET', 'panw-data');
    if (!list.sources.length) { main(el('div', { class: 'card' }, el('h2', { text: 'PANW data' }), el('p', { class: 'muted', text: 'No sources.' }))); return; }
    const src = list.sources.find(s => s.id === sourceId) || list.sources[0];
    setPlace(Object.assign({ page: 'panw-data', source: src.id }, src.id === 'licences' && preset && preset.view ? { view: preset.view } : {}));
    // the hardware has a second view of the same data: the explorer (families as tiles, one page per model)
    const explorer = src.id === 'hardware' && !!preset && preset.view === 'explorer';
    const tabs = el('div', {}, panwUpdateAll(list, src), panwTabs(list, src, explorer, (preset && preset.view) || ''));
    if (src.store) { panwStorePage(list, src, tabs, preset); return; }
    if (src.id === 'support-updates') { panwUpdatesPage(list, src, tabs, preset); return; }
    if (src.live) { panwLivePage(list, src, tabs, preset); return; }
    const meta = src.meta;
    const state = meta ? (src.where === 'installation' ? 'Data of this installation' : 'Data shipped with pan-os-php') + ' - updated ' + fmtTime(meta.updated)
        + (meta.origin ? ' (' + meta.origin + (meta.by ? ', ' + meta.by : '') + ')' : '')
        + (meta.releases !== undefined ? ' - ' + meta.releases + ' releases' : '') + (meta.issues !== undefined ? ', ' + meta.issues + ' issues' : '')
        + (meta.rows !== undefined ? ' - ' + meta.rows + ' rows' : '') + (meta.families !== undefined ? ', ' + meta.families + ' families' : '')
        + (meta.pictures !== undefined ? ', ' + meta.pictures + ' pictures' : '')
        : 'No data yet' + (list.admin ? ' - update or upload below.' : ' - an administrator updates it.');
    const info = el('div', { class: 'card' }, el('h2', { text: src.title }), el('p', { class: 'muted', text: src.description }), el('p', { text: state }),
        // where the data comes from and when it was downloaded (a source that reads a file of a third party: a price list)
        // (also shown with the licences of a model in the explorer and with a composition: panwOrigin)
        meta && Array.isArray(meta.sources) && meta.sources.length ? el('div', { class: 'panw-origin' }, el('b', { text: 'Origin of the data' }),
            meta.sources.map(o => el('div', {}, (meta.sources.length > 1 ? 'List ' + o.n + ': ' : ''),
                /^https:\/\//.test(o.url || '') ? el('a', { href: o.url, target: '_blank', rel: 'noopener noreferrer', text: o.url }) : String(o.url || ''),
                ' - downloaded ' + fmtTime(o.fetched) + (o.effective ? ' - list effective ' + o.effective : '') + (o.rows !== undefined ? ' - ' + o.rows + ' part numbers' : ''))),
            el('div', { class: 'muted', text: 'List prices of the list named here - no offer; the texts of "Includes" of a subscription are a summary of pan-os-php.' })) : null,
        meta && meta.versions && meta.versions.length ? el('p', { class: 'muted', text: 'Versions: ' + meta.versions.map(v => v.version + (v.eol ? ' (EoL)' : '') + (v.listed === false ? ' (not listed any more)' : '')).join(', ') }) : null,
        meta && meta.warnings && meta.warnings.length ? el('details', {}, el('summary', { text: meta.warnings.length + ' warnings of the last update' }),
            el('ul', {}, meta.warnings.slice(0, 50).map(w => el('li', { text: w })))) : null,
        list.admin ? panwAdminPart(list, src) : null);
    if (src.layout === 'compare') { await panwComparePage(src, tabs, info, meta, preset || {}); return; }
    if (explorer) { await panwExplorerPage(src, tabs, info, meta, preset, !!list.admin); return; }
    // the licences: the composition of an offer is a page of its own (the other views: the table below)
    if (src.id === 'licences' && preset && preset.view === 'composition') { await panwLicencePage(src, tabs, info, meta, preset); return; }
    // filters of the source; the table below
    const inputs = {};
    const filterNodes = Object.entries(src.filters).map(([k, f]) => {
        const v = (preset && preset[k]) || '';
        inputs[k] = f.kind === 'choice' ? el('select', {}, el('option', { value: '', text: 'all' }), (f.choices || []).map(c => el('option', { value: c, text: (f.labels || {})[c] || c, selected: c === v })))
            // 'list': the values of the data as a drop-down (filled by the first answer, grouped), e.g. the PAN-OS versions
            : f.list ? el('select', {}, el('option', { value: '', text: 'all' }), v ? el('option', { value: v, text: v, selected: true }) : null)
            : el('input', { value: v, autocomplete: 'off' });
        if (f.list) inputs[k].addEventListener('change', () => run(async () => { offset = 0; await load(); }));
        return field(f.label, inputs[k]);
    });
    const body = el('div', {});
    const facetBox = el('div', {});
    let offset = 0;
    async function load() {
        const q = new URLSearchParams({ offset: String(offset), limit: String(PANW_LIMIT) });
        for (const [k, i] of Object.entries(inputs)) if (i.value.trim() !== '') q.set(k, i.value.trim());
        const t = await api('GET', 'panw-data/' + encodeURIComponent(src.id) + '?' + q.toString());
        // the drop-downs of the values of the data (filter with 'list')
        for (const [k, f] of Object.entries(src.filters)) {
            if (!f.list || !t.choices || !t.choices[k]) continue;
            const sel = inputs[k];
            const cur = sel.value;
            const groups = new Map();
            for (const c of t.choices[k]) { if (!groups.has(c.group)) groups.set(c.group, []); groups.get(c.group).push(c); }
            sel.replaceChildren(el('option', { value: '', text: 'all' }), ...[...groups.entries()].map(([g, list]) => el('optgroup', { label: g },
                list.map(c => el('option', { value: c.value, text: c.label, selected: c.value === cur })))));
            if (cur && sel.value !== cur) sel.append(el('option', { value: cur, text: cur, selected: true }));
        }
        // facets: one button per value (e.g. a family of the hardware) - sets the filter of the same name
        facetBox.replaceChildren(...Object.entries(t.facets || {}).filter(([k]) => inputs[k]).map(([k, vals]) => el('div', { class: 'panw-facets' },
            el('span', { class: 'muted', text: (src.filters[k] || {}).label || k }),
            el('button', { type: 'button', class: inputs[k].value === '' ? 'on' : '', text: 'all', onclick: () => run(async () => { inputs[k].value = ''; offset = 0; await load(); }) }),
            vals.map(v => el('button', { type: 'button', class: inputs[k].value === v ? 'on' : '', text: v,
                onclick: () => run(async () => { inputs[k].value = v; offset = 0; await load(); }) })))));
        // one facet chosen: the picture of its rows (e.g. the family) above the table
        const chosen = Object.keys(t.facets || {}).some(k => inputs[k] && inputs[k].value !== '');
        const pic = chosen && t.rows.length && t.rows[0].picture ? t.rows[0].picture : '';
        const pager = el('div', { class: 'row' },
            el('span', { class: 'muted', text: t.total === 0 ? 'nothing found' : (t.offset + 1) + ' - ' + (t.offset + t.rows.length) + ' of ' + t.total }),
            t.offset > 0 ? el('button', { type: 'button', text: 'Previous', onclick: () => run(async () => { offset = Math.max(0, offset - PANW_LIMIT); await load(); }) }) : null,
            t.offset + t.rows.length < t.total ? el('button', { type: 'button', text: 'Next', onclick: () => run(async () => { offset += PANW_LIMIT; await load(); }) }) : null);
        // the hardware: a click on a model shows its panels and components above the table (one model found: at once)
        const modelBox = el('div', {});
        const showModel = src.id === 'hardware' ? (r) => {
            modelBox.replaceChildren(panwModelCard(src.id, r, () => modelBox.replaceChildren()));
            modelBox.scrollIntoView({ block: 'nearest' });
        } : null;
        if (showModel && t.rows.length === 1) modelBox.replaceChildren(panwModelCard(src.id, t.rows[0], () => modelBox.replaceChildren()));
        body.replaceChildren(...[pic ? el('div', { class: 'panw-family' }, panwImage(src.id, pic, 'panw-picture'),
            el('h3', { text: Object.keys(t.facets).map(k => inputs[k] && inputs[k].value).filter(Boolean).join(' / ') })) : null,
            modelBox, pager, t.rows.length === 0 ? null : panwRows(t, src.id, showModel)].filter(Boolean));
    }
    const search = el('form', { class: 'card', onsubmit: (ev) => { ev.preventDefault(); run(async () => { offset = 0; await load(); }); } },
        el('div', { class: 'row' }, filterNodes, el('button', { class: 'primary', type: 'submit', text: 'Show' }), panwExportLinks(src.id, inputs)), facetBox, body);
    main(el('h2', { text: 'PANW data' }), el('p', { class: 'muted', text: 'Public data of Palo Alto Networks, kept by this installation - the same for every user.' }),
        tabs, info, src.calc && src.id !== 'licences' ? panwCalcCard(src) : null, meta ? [search] : []);
    if (meta) await load();
}

// the calculator of a source (the credits estimators): its fields come as data (number, choice, multi, bool, counts;
// 'for': the field / choice belongs to these values of another field, e.g. the product); POST panw-data/<source>/calc -
// the same calculation as the command line (type=panw-data source=<id> calc)
function panwCalcCard(src) {
    const form = src.calc;
    const parts = {};
    const fits = (fr) => !fr || Object.entries(fr).every(([k, vals]) => !parts[k] || vals.includes(parts[k].value()));
    const groupsOf = (choices) => {
        const g = new Map();
        for (const c of choices || []) { const n = c.group || ''; if (!g.has(n)) g.set(n, []); g.get(n).push(c); }
        return [...g.entries()];
    };
    for (const [k, f] of Object.entries(form)) {
        const p = { f };
        if (f.kind === 'number') {
            const i = el('input', { type: 'number', min: String(f.min !== undefined ? f.min : 0), max: f.max !== undefined ? String(f.max) : null, step: 'any', value: String(f.default !== undefined ? f.default : 0) });
            p.node = field(f.label, i); p.value = () => i.value.trim(); p.input = () => i.value.trim();
        } else if (f.kind === 'choice') {
            const opts = [];
            const sel = el('select', {}, f.default === '' ? el('option', { value: '', text: '-' }) : null, groupsOf(f.choices).map(([g, list]) => {
                const os = list.map(c => { const o = el('option', { value: c.value, text: c.label, selected: c.value === f.default }); o.panwFor = c.for; opts.push(o); return o; });
                return g ? el('optgroup', { label: g }, os) : os;
            }).flat());
            p.node = field(f.label, sel); p.value = () => sel.value; p.input = () => sel.value;
            p.refresh = (prod) => {
                for (const o of opts) o.hidden = !!o.panwFor && !o.panwFor.includes(prod);
                // a value of two products (e.g. the SKU tier base): the option of the product chosen
                const cur = sel.selectedOptions[0];
                if (cur && cur.hidden) { const same = opts.find(o => !o.hidden && o.value === cur.value) || opts.find(o => !o.hidden); if (same) same.selected = true; else sel.value = ''; }
            };
        } else if (f.kind === 'multi') {
            const boxes = [];
            const groups = groupsOf(f.choices).map(([g, list]) => el('div', { class: 'panw-calc-group' }, g ? el('span', { class: 'muted', text: g }) : null,
                list.map(c => { const b = el('input', { type: 'checkbox', value: c.value, checked: (f.default || []).includes(c.value) }); const l = el('label', { class: 'panw-calc-check' }, b, ' ' + c.label);
                    boxes.push({ b, l, c }); return l; })));
            p.node = el('fieldset', { class: 'panw-calc-multi' }, el('legend', { text: f.label }), groups);
            p.groups = groups;
            p.input = () => boxes.filter(x => x.b.checked && !x.l.hidden).map(x => x.b.value);
            p.refresh = (prod) => {
                for (const x of boxes) x.l.hidden = !!x.c.for && !x.c.for.includes(prod);
                for (const g of groups) g.hidden = [...g.querySelectorAll('label')].every(l => l.hidden);
            };
        } else if (f.kind === 'bool') {
            const b = el('input', { type: 'checkbox', checked: !!f.default });
            p.node = el('label', { class: 'panw-calc-check' }, b, ' ' + f.label); p.value = () => (b.checked ? 'yes' : 'no'); p.input = () => b.checked;
        } else if (f.kind === 'counts') {
            const nums = [];
            p.node = el('fieldset', { class: 'panw-calc-multi' }, el('legend', { text: f.label }), groupsOf(f.choices).map(([g, list]) => el('details', { open: true },
                el('summary', { text: g || f.label }), el('div', { class: 'panw-calc-counts' }, list.map(c => {
                    const i = el('input', { type: 'number', min: '0', step: '1', value: '0', 'aria-label': c.label });
                    nums.push({ i, c });
                    return el('label', {}, i, ' ' + c.label);
                })))));
            p.input = () => { const o = {}; for (const x of nums) { const n = parseInt(x.i.value, 10); if (n > 0) o[x.c.value] = String(n); } return o; };
        } else continue;
        if (f.help) p.node.title = f.help;
        parts[k] = p;
    }
    const result = el('div', {});
    function refresh() {
        const prod = parts.product ? parts.product.value() : '';
        for (const p of Object.values(parts)) {
            p.node.hidden = !fits(p.f.for);
            if (p.refresh) p.refresh(prod);
        }
    }
    for (const p of Object.values(parts)) p.node.addEventListener('change', refresh);
    async function calc() {
        const input = {};
        for (const [k, p] of Object.entries(parts)) if (!p.node.hidden) input[k] = p.input();
        const t = await api('POST', 'panw-data/' + encodeURIComponent(src.id) + '/calc', { input });
        result.replaceChildren(...[el('h3', { text: t.title }),
            table(['', ''], t.summary.map(x => el('tr', {}, el('th', { text: x.label }), el('td', { text: x.value })))),
            t.warnings.length ? el('ul', { class: 'muted' }, t.warnings.map(w => el('li', { text: w }))) : null,
            panwRows(t, src.id),
            el('p', { class: 'muted', text: 'An estimate with the values of the page of Palo Alto Networks (data of ' + fmtTime(src.meta.updated) + '), no offer. Command line: type=panw-data source=' + src.id + ' calc …' })].filter(Boolean));
    }
    const card = el('form', { class: 'card panw-calc', onsubmit: (ev) => { ev.preventDefault(); run(calc); } },
        el('h3', { text: 'Calculator' }),
        el('div', { class: 'row' }, Object.values(parts).filter(p => !['multi', 'counts'].includes(p.f.kind)).map(p => p.node)),
        Object.values(parts).filter(p => ['multi', 'counts'].includes(p.f.kind)).map(p => p.node),
        el('div', { class: 'row' }, el('button', { class: 'primary', type: 'submit', text: 'Calculate' })), result);
    refresh();
    return card;
}

// export of the rows of the query (every row, not only the page shown): CSV / JSON - the same filters as the table
function panwExportLinks(srcId, inputs, labels) {
    const href = (format) => {
        const q = new URLSearchParams({ format });
        for (const [k, i] of Object.entries(inputs)) if (!(labels && labels[k] && labels[k].hidden) && i.value.trim() !== '') q.set(k, i.value.trim());
        return API + '/panw-data/' + encodeURIComponent(srcId) + '/export?' + q.toString();
    };
    const a = (format, text) => el('a', { class: 'button', href: '#', text, title: 'every row of this query as a file (' + format.toUpperCase() + ')',
        onclick: (ev) => { ev.currentTarget.href = href(format); } , download: '' });
    return el('span', { class: 'row' }, el('span', { class: 'muted', text: 'Export:' }), a('csv', 'CSV'), a('json', 'JSON'));
}

// the tabs: one button per group of sources; the sources of the chosen group as a second row (their labels)
const PANW_LICENCE_VIEWS = [['overview', 'Overview', 'what a licence covers, what it replaced, its bundles, models and the price of one year'],
    ['part numbers', 'Part numbers', 'every part number of the price list with term, renewal, HA pair and list prices'],
    ['matrix', 'Matrix', 'model x licence: the list price of one year per model'],
    ['composition', 'Composition', 'a main product (one device or an HA pair), the licences and support that can be added, the list prices']];
function panwTabs(list, src, explorer, view) {
    const groups = [];
    for (const s of list.sources) {
        const g = s.group || s.title;
        let e = groups.find(x => x.name === g);
        if (!e) groups.push(e = { name: g, sources: [] });
        e.sources.push(s);
    }
    const mine = groups.find(g => g.sources.includes(src));
    return el('div', {},
        el('div', { class: 'tabs' }, groups.map(g => el('button', { type: 'button', class: g === mine ? 'on' : '', text: g.name,
            onclick: () => run(() => showPanwData(g.sources[0].id)) }))),
        mine && (mine.sources.length > 1 || src.id === 'licences') ? el('div', { class: 'tabs panw-sub' }, mine.sources.flatMap(s => s.id === 'licences'
            // the licences: one button per view of the same data
            ? PANW_LICENCE_VIEWS.map(([v, label, title]) => el('button', { type: 'button', class: s.id === src.id && (view || 'overview') === v ? 'on' : '', text: label, title,
                onclick: () => run(() => showPanwData('licences', { view: v })) }))
            : [el('button', { type: 'button', class: s.id === src.id && !explorer ? 'on' : '',
            text: s.label || s.title, onclick: () => run(() => showPanwData(s.id)) }),
            // the explorer: a second view of the hardware (no source of its own - the same data)
            s.id === 'hardware' ? el('button', { type: 'button', class: explorer ? 'on' : '', text: 'Explorer', title: 'families as tiles, one page per model: panels, components, key figures, limits',
                onclick: () => run(() => showPanwData('hardware', { view: 'explorer' })) }) : null])) : null);
    // (flatMap: el() takes its children one level deep - a list inside the list would be shown as text)
}

// a picture of the data of a source (served by the viewer; click: the picture large in a window of its own)
function panwImage(sourceId, name, cls) {
    const src = API + '/panw-data/' + encodeURIComponent(sourceId) + '/images/' + encodeURIComponent(name);
    return el('img', { src, alt: name, loading: 'lazy', class: cls, title: 'click: show large', onclick: () => panwImageWindow(src, name) });
}

// the window with one picture: closed by Escape, the button, a click on the picture or next to the window
function panwImageWindow(src, name) {
    const onKey = (ev) => { if (ev.key === 'Escape') close(); };
    function close() { document.removeEventListener('keydown', onKey); overlay.remove(); }
    const box = el('div', { class: 'objwin panw-imagewin', role: 'dialog', 'aria-modal': 'true', 'aria-label': name },
        el('div', { class: 'row' }, el('span', { class: 'muted', text: name }), el('span', { class: 'grow' }),
            el('button', { type: 'button', text: 'Close', onclick: close })),
        el('img', { src, alt: name, class: 'panw-large', title: 'click: close', onclick: close }));
    const overlay = el('div', { class: 'objoverlay', onclick: (ev) => { if (ev.target === overlay) close(); } }, box);
    document.addEventListener('keydown', onKey);
    document.body.append(overlay);
    box.querySelector('button').focus();
}

// one model of the hardware: the views (product picture of its family, front panel, back panel - the drawings of the
// hardware reference) and next to the drawing its components, numbered as in the drawing (the rows of the panel table
// of the reference: data ports, HA, management, console, USB, LEDs, drives, fans, power). A click on a component shows
// its description below the drawing. Everything is the data of the source (row.front / back / picture / parts / shared).
function panwModelCard(sourceId, r, close, opts) {
    opts = opts || {};
    const list = (v) => Array.isArray(v) ? v : [];
    const parts = list(r.parts).filter(c => c && typeof c === 'object');
    const pins = r.pins && typeof r.pins === 'object' ? r.pins : {};
    const views = [
        r.picture ? { id: 'product', label: 'Product view', files: [r.picture], side: 'front', shared: [], exact: false, note: 'Picture of the family ' + r.family + '.' } : null,
        list(r.front).length ? { id: 'front', label: 'Front panel', files: list(r.front), side: 'front', shared: list(r.shared), exact: !!r.front_exact } : null,
        list(r.back).length ? { id: 'back', label: 'Back panel', files: list(r.back), side: 'back', shared: list(r.shared_back), exact: !!r.back_exact } : null,
    ].filter(Boolean);
    // the cards of a chassis (network / data processing / management card ...): a view each, with its drawing and components
    for (const c of list(r.cards).filter(x => x && typeof x.id === 'string'))
        views.push({ id: c.id, label: String(c.label || c.title || 'Card'), title: String(c.title || ''), files: list(c.files), side: c.id, shared: [], exact: true,
            note: list(c.files).length ? '' : 'No drawing of this card in the data.' });
    // components without a drawing of their panel: still listed
    for (const side of ['front', 'back'])
        if (!views.some(v => v.id === side) && parts.some(c => c.panel === side))
            views.push({ id: side, label: side === 'front' ? 'Front panel' : 'Back panel', files: [], side, shared: [], exact: false, note: 'No drawing of this panel in the data.' });
    let view = views.find(v => v.id === (opts.panel || 'front')) || views.find(v => v.id === 'front') || views[0] || null;
    // the components chosen (one from the list, or all of a marker)
    let chosen = opts.part ? parts.filter(c => c.panel + ':' + c.item === opts.part) : [];
    let placing = false;
    let placed = 0;
    // a panel the reference draws twice - with AC and with DC power supplies (the name of the drawing says so): one at a time
    const supplyOf = (n) => { const m = /(^|[-_])(ac|dc)([-_.]|$)/i.exec(String((r.names || {})[n] || n)); return m ? m[2].toUpperCase() : ''; };
    let supply = opts.supply === 'DC' ? 'DC' : 'AC';
    const tabs = el('div', { class: 'tabs panw-model-tabs' });
    const stage = el('div', { class: 'panw-model-stage' });
    const guide = el('div', { class: 'panw-model-guide' });
    const detail = el('div', { class: 'panw-model-detail' });
    const placeBox = el('pre', { class: 'panw-model-place', hidden: true });
    const short = (c) => String(c.summary || '').replace(/(\d+)x(?= |$)/g, '$1 \u00d7');
    // a drawing with its markers: buttons over the picture, their position (percent of the drawing) set by script - the
    // page allows no inline style in the markup. Placing markers: a click on the drawing prints its position instead
    const canvas = (n) => {
        const img = panwImage(sourceId, n, 'panw-model-image');
        const box = el('div', { class: 'panw-model-canvas' }, img);
        if (view.id === 'product') return box;
        for (const pin of list(pins[view.side]).filter(x => x && x.file === n)) {
            const items = list(pin.items).map(String);
            const b = el('button', { type: 'button', class: 'panw-model-pin' + (chosen.some(c => items.includes(String(c.item))) ? ' on' : ''), text: String(pin.n),
                title: parts.filter(c => c.panel === view.side && items.includes(String(c.item))).map(c => c.name).join(' / '),
                onclick: () => { const hit = parts.filter(c => c.panel === view.side && items.includes(String(c.item))); chosen = hit.length && hit.every(c => chosen.includes(c)) ? [] : hit; draw(); } });
            b.style.left = Number(pin.x) + '%';
            b.style.top = Number(pin.y) + '%';
            box.append(b);
        }
        if (placing) img.addEventListener('click', (ev) => {
            ev.stopImmediatePropagation();
            const q = img.getBoundingClientRect();
            placeBox.textContent += ((r.names || {})[n] || n.replace(/\.[a-z]+$/, '')) + '.json:  { "n": "' + (++placed) + '", "x": ' + (100 * (ev.clientX - q.left) / q.width).toFixed(2)
                + ', "y": ' + (100 * (ev.clientY - q.top) / q.height).toFixed(2) + ', "items": ["' + placed + '"] },\n';
        }, true);
        return box;
    };
    function draw() {
        tabs.replaceChildren(...views.map(v => el('button', { type: 'button', class: v === view ? 'on' : '', text: v.label, onclick: () => { view = v; chosen = []; draw(); } })));
        if (!view) { stage.replaceChildren(el('p', { class: 'muted', text: 'No picture and no component of this model in the data (a family with a PDF only, or a chassis).' })); guide.replaceChildren(); detail.replaceChildren(); return; }
        const mine = parts.filter(c => c.panel === view.side);
        const both = ['AC', 'DC'].every(k => view.files.some(n => supplyOf(n) === k));
        const files = both ? view.files.filter(n => ['', supply].includes(supplyOf(n))) : view.files;
        // (replaceChildren writes a null as the text "null": only nodes)
        stage.replaceChildren(...[
            both ? el('div', { class: 'tabs panw-model-supply' }, ['AC', 'DC'].flatMap(k => [el('button', { type: 'button', class: k === supply ? 'on' : '', text: k + ' power',
                title: 'the drawing of the model with ' + k + ' power supplies', onclick: () => { supply = k; draw(); } })])) : null,
            ...files.map(canvas),
            both && supply === 'DC' ? el('p', { class: 'muted', text: 'The table of components of the hardware reference is the one of the AC model - the DC model has DC power supplies / DC power entry modules in their place.' }) : null,
            view.note ? el('p', { class: 'muted', text: view.note }) : null,
            view.shared.length > 1 ? el('p', { class: 'panw-model-shared' }, el('b', { text: 'Shared drawing' }), ' \u00b7 ' + view.shared.join(' / ')) : null,
            view.files.length && !view.exact && view.id !== 'product' ? el('p', { class: 'muted', text: 'The reference names no model for this drawing - it is the one of the family.' }) : null].filter(Boolean));
        guide.replaceChildren(el('div', { class: 'row' }, el('h3', { text: view.side === 'front' ? 'Front panel components' : view.side === 'back' ? 'Back panel components' : (view.title || view.label) + ' components' }), el('span', { class: 'grow' }),
            chosen.length ? el('button', { type: 'button', text: 'All', onclick: () => { chosen = []; draw(); } }) : null),
            mine.length === 0 ? el('p', { class: 'muted', text: 'The hardware reference has no table of the components of this ' + (view.side === 'front' || view.side === 'back' ? 'panel' : 'card') + ' (or one of another form).' })
                : el('ol', { class: 'panw-model-parts' }, mine.map(c => el('li', { class: chosen.includes(c) ? 'on' : '' },
                    el('button', { type: 'button', onclick: () => { chosen = chosen.length === 1 && chosen[0] === c ? [] : [c]; draw(); } },
                        el('span', { class: 'panw-model-item', text: String(c.item || '') }),
                        el('span', { class: 'panw-model-name' }, el('b', { text: String(c.name || '') }), short(c) ? el('span', { class: 'muted', text: short(c) }) : null))))));
        const shown = chosen.filter(c => c.panel === view.side);
        detail.replaceChildren(...(shown.length ? shown.map(c => el('div', {}, el('span', { class: 'panw-model-category', text: String(c.category || '') }), el('b', { text: ' ' + c.item + ' \u00b7 ' + c.name }),
            short(c) ? el('span', { text: '  ' + short(c) }) : null, el('p', { text: String(c.text || '') })))
            : [el('p', { class: 'muted', text: mine.length ? 'Select a number or a component: the numbers are the ones of the hardware reference.' : '' })]));
        if (opts.onView) opts.onView(view.id, shown.length === 1 ? shown[0].panel + ':' + shown[0].item : '');
    }
    draw();
    // the key figures of the model (rows of the source Compare marked as key figure) - none: nothing shown
    const figures = el('div', { class: 'panw-model-figures' });
    const key = String(r.model || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
    if (key) api('GET', 'panw-data/product-comparison?limit=500&products=' + encodeURIComponent(key)).then(t => {
        const rows = (t.rows || []).filter(x => x.figure && x.short && x.short.p0);
        if (rows.length) figures.replaceChildren(...rows.map(x => el('div', { class: 'panw-model-figure', title: x.feature + (x.details ? ' - ' + x.details : '') },
            el('span', { class: 'muted', text: x.figure }), el('b', { text: x.short.p0 }))),
            el('button', { type: 'button', text: 'Compare', title: 'this model in Compare: add others there', onclick: () => run(() => showPanwData('product-comparison', { products: key })) }));
        if (opts.onCompare) opts.onCompare(t);
    }).catch(() => {});
    const eol = r.end_of_sale || r.end_of_life;
    const link = (l) => l && /^https:\/\//.test(l.url || '') ? el('a', { href: l.url, target: '_blank', rel: 'noopener noreferrer', text: l.text || 'open' }) : null;
    return el('div', { class: 'card panw-model' },
        el('div', { class: 'row' }, el('h3', { text: r.model }), el('span', { class: 'muted', text: r.family + ' \u00b7 ' + r.kind + (r.reviewed ? ' \u00b7 data reviewed ' + r.reviewed : '') }), el('span', { class: 'badge', text: r.state }),
            r.power ? el('span', { class: 'badge', title: 'power supplies (electrical specifications of the hardware reference)', text: String(r.power) + ' power' }) : null,
            el('span', { class: 'grow' }), close ? el('button', { type: 'button', text: 'Close', onclick: close }) : null),
        eol ? el('div', { class: 'panw-model-eol' }, [['End of sale', r.end_of_sale], ['End of life', r.end_of_life], ['Last supported OS', r.last_os], ['Replacement', r.replacement]]
            .filter(x => x[1]).map(x => el('span', {}, el('span', { class: 'muted', text: x[0] + ' ' }), el('b', { text: String(x[1]) })))) : null,
        figures, list(r.notes).map(n => el('p', { class: 'panw-model-note', text: String(n) })),
        tabs, el('div', { class: 'panw-model-body' }, el('div', { class: 'panw-model-left' }, stage, detail), guide),
        panwModelSpecs(r),
        el('div', { class: 'row panw-model-foot' }, el('span', { class: 'muted', text: 'Drawings and components: hardware reference of Palo Alto Networks. Some drawings cover several models - read the list of this model.' }),
            el('span', { class: 'grow' }),
            opts.place ? el('button', { type: 'button', class: 'small', text: 'Marker positions', title: 'click on a drawing: its position in percent, for lib/resources/panw-hardware/drawings/<picture>.json',
                onclick: () => { placing = !placing; placeBox.hidden = !placing; if (placing && !placeBox.textContent) placeBox.textContent = 'Click on a drawing - one line per click for "pins" of lib/resources/panw-hardware/drawings/<picture>.json\n'; draw(); } }) : null,
            opts.links === false ? null : list(r.links).slice(0, 4).map(link)),
        placeBox);
}

// the specifications of a model (hardware reference: electrical - power supplies AC / DC, input voltage, power consumption -,
// physical, environmental, miscellaneous): a block per page, opened: electrical. None in the data: nothing
function panwModelSpecs(r) {
    const specs = (Array.isArray(r.specs) ? r.specs : []).filter(s => s && typeof s === 'object');
    if (!specs.length) return null;
    const order = ['electrical', 'physical', 'environmental', 'miscellaneous'];
    specs.sort((a, b) => order.indexOf(a.kind) - order.indexOf(b.kind));
    const lines = (ls) => el('div', { class: 'panw-spec-lines' }, (Array.isArray(ls) ? ls : []).map(l => el('div', { class: 'panw-spec-line d' + Math.max(0, Math.min(4, Number(l.d) || 0)), text: String(l.t || '') })));
    return el('div', { class: 'panw-model-specs' }, el('h3', { text: 'Specifications' }), specs.map((s, i) => el('details', { open: s.kind === 'electrical' && specs.findIndex(x => x.kind === 'electrical') === i },
        el('summary', {}, el('b', { text: String(s.title || s.kind) }), el('span', { class: 'muted', text: '  ' + String(s.kind || '') })),
        Array.isArray(s.items)
            ? el('table', { class: 'panw-spec' }, el('tbody', {}, s.items.map(it => el('tr', {}, el('th', { text: String(it.name || '') }), el('td', {}, lines(it.lines))))))
            : el('table', { class: 'panw-spec' }, el('thead', {}, el('tr', {}, (s.columns || []).map(c => el('th', { text: String(c) })))),
                el('tbody', {}, (s.rows || []).map(row => el('tr', {}, (row || []).map(c => el('td', { text: String(c) })))))),
        /^https:\/\//.test(s.page || '') ? el('p', {}, el('a', { href: s.page, target: '_blank', rel: 'noopener noreferrer', text: 'Hardware reference' })) : null)));
}

// where the data of a source comes from (meta.sources: the price lists of the licences) as one line
function panwOrigin(meta) {
    return (meta && Array.isArray(meta.sources) ? meta.sources : []).map(o => String(o.url || '').replace(/^https:\/\//, '') + ' - downloaded ' + fmtTime(o.fetched)
        + (o.effective ? ', effective ' + o.effective : '')).join('; ');
}
function panwMoney(v) {
    return v === null || v === undefined || v === '' || isNaN(Number(v)) ? '' : Number(v).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
}

// the licences of a model in the explorer (source licences): its bundles, subscriptions and support levels with the list
// price of one year for one device and for the HA device of a pair, where the prices come from; "Compose an offer" opens
// the composition with this model. No price list in the installation: nothing
function panwModelLicences(model) {
    const box = el('div', {});
    api('GET', 'panw-data/licences?limit=200&model=' + encodeURIComponent(model)).then(t => {
        if (!t.meta) return;
        const head = el('div', { class: 'row' }, el('h3', { text: 'Licences' }), el('span', { class: 'grow' }),
            el('button', { type: 'button', text: 'Compose an offer', title: model + ': main product, HA pair, licences, support - with list prices',
                onclick: () => run(() => showPanwData('licences', { view: 'composition', model })) }));
        if (!t.rows.length) {
            box.replaceChildren(el('div', { class: 'card' }, head, el('p', { class: 'muted', text: model + ' is not in the price list (' + panwOrigin(t.meta) + ').' })));
            return;
        }
        const kinds = ['Bundle', 'Subscription', 'Support'];
        box.replaceChildren(el('div', { class: 'card' }, head,
            el('div', { class: 'tablewrap' }, el('table', { class: 'panw-compare' }, el('thead', {}, el('tr', {}, ['Licence', 'Includes', 'USD / year', 'USD / year HA device', 'Replaces'].map(h => el('th', { text: h })))),
                el('tbody', {}, kinds.flatMap(k => {
                    const list = t.rows.filter(r => r.kind === k);
                    return list.length ? [el('tr', { class: 'panw-group' }, el('th', { colspan: '5', text: k === 'Support' ? 'Support' : k + 's' })),
                        ...list.map(r => el('tr', {}, el('td', { text: r.licence }), el('td', { class: 'wrap muted', text: (r.includes || []).join('; ') }),
                            el('td', { text: panwMoney(r.usd_from) }), el('td', { text: panwMoney(r.usd_ha_from) }), el('td', { text: r.replaces || '' })))] : [];
                })))),
            el('p', { class: 'muted', text: 'List prices of ' + panwOrigin(t.meta) + ' - no offer. "Includes" of a subscription: a summary of pan-os-php.' })));
    }).catch(() => {});
    return box;
}

// the composition of an offer (#page=panw-data&source=licences&view=composition&model=…): a model and its main product,
// one device or an HA pair (the second device with the HA part numbers), how many, term, renewal; then the licences and
// support levels that can be added to it with their prices, and what is chosen with the total. The calculation is the one
// of the command line (POST panw-data/licences/calc = type=panw-data source=licences calc)
async function panwLicencePage(src, tabs, info, meta, preset) {
    const head = [el('h2', { text: 'PANW data' }), el('p', { class: 'muted', text: 'Public data of Palo Alto Networks, kept by this installation - the same for every user.' }), tabs];
    const form = src.calc;
    if (!meta || !form) { main(...head, info, el('p', { class: 'muted', text: 'No price list yet - an administrator updates "Licences".' })); return; }
    const st = { model: preset.model || '', product: preset.product || '', lab: preset.lab === '1', ha: preset.ha === '1', quantity: Math.max(1, Math.min(1000, parseInt(preset.quantity || '1', 10) || 1)),
        term: ['1', '3', '5'].includes(preset.term) ? preset.term : '1', renewal: preset.renewal === '1',
        subscriptions: String(preset.subscriptions || '').split(',').filter(Boolean), support: preset.support || '', extras: {} };
    const option = (c, cur) => el('option', { value: c.value, text: c.label, selected: c.value === cur });
    const grouped = (choices, cur) => {
        const g = new Map();
        for (const c of choices || []) { const n = c.group || ''; if (!g.has(n)) g.set(n, []); g.get(n).push(c); }
        return [...g.entries()].map(([name, list]) => name ? el('optgroup', { label: name }, list.map(c => option(c, cur))) : list.map(c => option(c, cur))).flat();
    };
    const modelSel = el('select', { 'aria-label': 'model' }, el('option', { value: '', text: '- choose a model -' }), grouped(form.model.choices, st.model));
    const productSel = el('select', { 'aria-label': 'main product' });
    const ha = el('input', { type: 'checkbox', checked: st.ha });
    const lab = el('input', { type: 'checkbox', checked: st.lab });
    const qty = el('input', { type: 'number', min: '1', max: '1000', step: '1', value: String(st.quantity), class: 'panw-qty' });
    const term = el('select', {}, form.term.choices.map(c => option(c, st.term)));
    const renewal = el('input', { type: 'checkbox', checked: st.renewal });
    const support = el('select', {}, el('option', { value: '', text: 'none' }), form.support.choices.map(c => option(c, st.support)));
    const extraSku = el('input', { placeholder: 'part number, e.g. PAN-PA-440-VSYS-1', autocomplete: 'off', spellcheck: 'false', class: 'panw-extra' });
    const extraN = el('input', { type: 'number', min: '1', max: '10000', step: '1', value: '1', class: 'panw-qty', 'aria-label': 'count' });
    const out = el('div', {});
    function fillProducts() {
        // the main products of the model - with "lab unit" its lab units
        const mine = (form.product.choices || []).filter(c => (c.for || []).includes(st.model) && !!c.lab === st.lab);
        if (!mine.some(c => c.value === st.product)) st.product = mine.length ? mine[0].value : '';
        productSel.replaceChildren(...(mine.length ? mine.map(c => option(c, st.product)) : [el('option', { value: '', text: st.model ? (st.lab ? 'no lab unit in the list - lab licences and support only' : 'no main product in the list - licences and support only') : '-' })]));
        productSel.disabled = mine.length < 2;
    }
    function place() {
        const p = { page: 'panw-data', source: 'licences', view: 'composition' };
        if (st.model) p.model = st.model;
        if (st.product) p.product = st.product;
        if (st.lab) p.lab = '1';
        if (st.ha) p.ha = '1';
        if (st.quantity > 1) p.quantity = String(st.quantity);
        if (st.term !== '1') p.term = st.term;
        if (st.renewal) p.renewal = '1';
        if (st.subscriptions.length) p.subscriptions = st.subscriptions.join(',');
        if (st.support) p.support = st.support;
        setPlace(p);
    }
    const cli = () => 'pan-os-php type=panw-data source=licences calc model=' + st.model + (st.product ? ' product=' + st.product : '') + (st.lab ? ' lab=yes' : '') + (st.ha ? ' ha=yes' : '')
        + (st.quantity > 1 ? ' quantity=' + st.quantity : '') + ' term=' + st.term + (st.renewal ? ' renewal=yes' : '')
        + (st.subscriptions.length ? ' subscriptions=' + st.subscriptions.join(',') : '') + (st.support ? ' support=' + st.support : '')
        + (Object.keys(st.extras).length ? ' extras=' + Object.entries(st.extras).map(([k, n]) => k + ':' + n).join(',') : '');
    async function calc() {
        place();
        if (!st.model) { out.replaceChildren(el('p', { class: 'muted', text: 'Choose a model: then its main product, the licences and support levels that can be added, and the list prices.' })); return; }
        let t;
        try {
            t = await api('POST', 'panw-data/licences/calc', { input: { model: st.model, product: st.product, lab: st.lab, ha: st.ha, quantity: st.quantity, term: st.term, renewal: st.renewal,
                subscriptions: st.subscriptions, support: st.support, extras: st.extras } });
        } catch (e) { out.replaceChildren(el('p', { class: 'error', text: String(e && e.message ? e.message : e) })); return; }
        const chosen = t.rows.filter(r => r.section === 'Selection');
        const total = t.rows.find(r => r.section === 'Total') || {};
        const more = t.rows.filter(r => r.section === 'Can be added');
        const remove = (r) => {
            if (r.kind === 'Support' && r.code === st.support && !(r.sku in st.extras)) st.support = '';
            else if (r.sku in st.extras) delete st.extras[r.sku];
            else st.subscriptions = st.subscriptions.filter(c => c !== r.code);
            run(calc);
        };
        const removable = (r) => r.sku in st.extras || ((r.kind === 'Bundle' || r.kind === 'Subscription') && st.subscriptions.includes(r.code)) || (r.kind === 'Support' && r.code === st.support);
        const add = (r) => { if (r.kind === 'Support') st.support = r.code; else if (!st.subscriptions.includes(r.code)) st.subscriptions.push(r.code); support.value = st.support; run(calc); };
        const kinds = [['Bundle', 'Bundles'], ['Subscription', 'Subscriptions'], ['Support', 'Support']];
        out.replaceChildren(...[
            el('h3', { text: t.title }),
            el('div', { class: 'panw-model-figures' }, t.summary.map(x => el('div', { class: 'panw-model-figure' }, el('span', { class: 'muted', text: x.label }), el('b', { text: x.value })))),
            t.warnings.length ? el('ul', { class: 'panw-warnings' }, t.warnings.map(w => el('li', { text: w }))) : null,
            el('div', { class: 'tablewrap' }, el('table', { class: 'panw-offer' },
                el('thead', {}, el('tr', {}, ['Item', 'Part number', 'Quantity', 'USD each', 'USD', 'CAD', 'Note', ''].map(h => el('th', { text: h })))),
                el('tbody', {}, chosen.map(r => el('tr', {}, el('td', { class: 'wrap', text: r.item }), el('td', { text: r.sku }), el('td', { text: String(r.qty) }),
                    el('td', { text: panwMoney(r.usd_unit) }), el('td', { text: panwMoney(r.usd) }), el('td', { text: panwMoney(r.cad) }), el('td', { class: 'wrap muted', text: r.note || '' }),
                    el('td', {}, removable(r) ? el('button', { type: 'button', class: 'small', text: 'Remove', onclick: () => remove(r) }) : null))),
                    el('tr', { class: 'panw-total' }, el('th', { colspan: '4', text: 'Total' }), el('th', { text: panwMoney(total.usd) }), el('th', { text: panwMoney(total.cad) }), el('th', { colspan: '2' }))))),
            el('h3', { text: 'Can be added' + (st.ha ? ' (price of the first device / of the HA device)' : '') }),
            more.length === 0 ? el('p', { class: 'muted', text: 'Nothing more for ' + st.model + ' with this term in the price list.' }) : null,
            ...kinds.map(([k, label]) => {
                const list = more.filter(r => r.kind === k);
                return list.length ? el('div', { class: 'panw-addable' }, el('h4', { text: label }), list.map(r => el('div', { class: 'panw-addable-item' + (r.note && r.note.indexOf('part of ') === 0 ? ' muted' : '') },
                    el('div', { class: 'row' }, el('b', { text: r.item }), el('span', { class: 'muted', text: r.sku }), el('span', { class: 'grow' }),
                        el('span', { text: 'USD ' + panwMoney(r.usd_unit) + (st.ha && r.usd_ha !== null ? ' / ' + panwMoney(r.usd_ha) : '') }),
                        el('button', { type: 'button', class: 'small', text: k === 'Support' && st.support ? 'Instead' : 'Add', onclick: () => add(r) })),
                    (r.includes || []).length ? el('div', { class: 'muted', text: r.includes.join(' \u00b7 ') }) : null,
                    r.note ? el('div', { class: 'muted', text: r.note }) : null))) : null;
            }),
            el('p', { class: 'muted', text: 'List prices of ' + panwOrigin(meta) + ' - no offer. Command line: ' + cli() })].filter(Boolean));
    }
    modelSel.addEventListener('change', () => { st.model = modelSel.value; fillProducts(); run(calc); });
    productSel.addEventListener('change', () => { st.product = productSel.value; run(calc); });
    ha.addEventListener('change', () => { st.ha = ha.checked; run(calc); });
    // a lab unit: other main products and licences - the chosen licences of the other kind stay (a warning where the list has none)
    lab.addEventListener('change', () => { st.lab = lab.checked; st.product = ''; fillProducts(); run(calc); });
    qty.addEventListener('change', () => { st.quantity = Math.max(1, Math.min(1000, parseInt(qty.value, 10) || 1)); qty.value = String(st.quantity); run(calc); });
    term.addEventListener('change', () => { st.term = term.value; run(calc); });
    renewal.addEventListener('change', () => { st.renewal = renewal.checked; run(calc); });
    support.addEventListener('change', () => { st.support = support.value; run(calc); });
    const addExtra = el('button', { type: 'button', text: 'Add part number', onclick: () => {
        const sku = extraSku.value.trim().toUpperCase();
        if (!sku) return;
        st.extras[sku] = Math.max(1, parseInt(extraN.value, 10) || 1);
        extraSku.value = '';
        run(calc);
    } });
    fillProducts();
    main(...head, info, el('div', { class: 'card panw-composition' }, el('h3', { text: 'Composition' }),
        el('div', { class: 'row' }, field('Model', modelSel), field('Main product', productSel)),
        el('div', { class: 'row' }, el('label', { class: 'panw-calc-check' }, lab, ' lab unit'), el('label', { class: 'panw-calc-check' }, ha, ' HA pair / cluster of two devices'), field('How many (firewalls, or HA pairs)', qty), field('Term', term),
            el('label', { class: 'panw-calc-check' }, renewal, ' renewal (no hardware)'), field('Support', support)),
        el('div', { class: 'row' }, field('Further part number', extraSku), field('Count', extraN), addExtra)), out);
    await calc();
}

// the explorer of the hardware (the second view of the source "hardware", #page=panw-data&source=hardware&view=explorer):
// the families as tiles with their models and a search; a model (&model=<key>) as a page - life cycle, key figures, the
// views with components and markers (panwModelCard), the capacity limits of the source Compare with a filter and the
// requirement check, the documents. Everything is the data the tabs Hardware and Compare show - prepared per model.
async function panwExplorerPage(src, tabs, info, meta, preset, admin) {
    const keyOf = (m) => String(m || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
    const head = [el('h2', { text: 'PANW data' }), el('p', { class: 'muted', text: 'Public data of Palo Alto Networks, kept by this installation - the same for every user.' }), tabs];
    if (!meta) { main(...head, info); return; }
    const rows = [];
    for (let offset = 0; ; offset += 500) {
        const t = await api('GET', 'panw-data/hardware?limit=500&offset=' + offset);
        rows.push(...t.rows);
        if (offset + 500 >= t.total || !t.rows.length) break;
    }
    const open = (model, more) => run(() => showPanwData('hardware', Object.assign({ view: 'explorer' }, model ? { model } : {}, more || {})));
    const model = preset.model ? rows.find(r => keyOf(r.model) === keyOf(preset.model)) : null;
    if (model) {
        const place = (panel, part) => setPlace(Object.assign({ page: 'panw-data', source: 'hardware', view: 'explorer', model: keyOf(model.model) }, panel && panel !== 'front' ? { panel } : {}, part ? { part } : {}));
        const limits = el('div', {});
        const change = el('select', { 'aria-label': 'change model' }, rows.map(r => el('option', { value: keyOf(r.model), text: r.model + (r.end_of_sale ? ' \u00b7 end of sale' : ''), selected: r === model })));
        change.addEventListener('change', () => open(change.value));
        const card = panwModelCard('hardware', model, null, { place: admin, panel: preset.panel, part: preset.part, onView: place, links: false, onCompare: (t) => {
            // the capacity limits: the rows of the comparison of this model, by group, with a filter
            const groups = new Map();
            for (const x of t.rows) {
                if (x.group === 'Product' || x.group === 'Data ports' || x.group === 'VM-Series' || typeof x.p0 !== 'string' || x.p0 === '') continue;
                if (!groups.has(x.group)) groups.set(x.group, []);
                groups.get(x.group).push(x);
            }
            const total = [...groups.values()].reduce((n, g) => n + g.length, 0);
            if (!total) return;
            const find = el('input', { type: 'search', placeholder: 'Filter limits, e.g. address, NAT', autocomplete: 'off', 'aria-label': 'filter limits' });
            const count = el('span', { class: 'muted', text: total + ' of ' + total + ' limits' });
            const bodies = [...groups.entries()].map(([g, list]) => ({ rows: list.map(x => ({ hay: (g + ' ' + x.feature).toLowerCase(),
                tr: el('tr', {}, el('td', { class: 'wrap', title: x.details || '', text: x.feature }), el('td', { class: 'wrap', text: x.p0 })) })),
                head: el('tr', { class: 'panw-group' }, el('th', { colspan: '2', text: g }, (t.groups || {})[g] ? el('div', { class: 'muted', text: t.groups[g] }) : null)) }));
            find.addEventListener('input', () => {
                const words = find.value.toLowerCase().split(/\s+/).filter(Boolean);
                let shown = 0;
                for (const b of bodies) {
                    let any = false;
                    for (const x of b.rows) { const hit = words.every(w => x.hay.includes(w)); x.tr.hidden = !hit; if (hit) { any = true; shown++; } }
                    b.head.hidden = !any;
                }
                count.textContent = shown + ' of ' + total + ' limits';
            });
            const data = t.rows.find(x => x.group === 'Product' && x.feature === 'Data');
            limits.replaceChildren(el('div', { class: 'card' }, el('div', { class: 'row' }, el('h3', { text: 'Capacity limits' }), el('span', { class: 'grow' }), find), count,
                data && typeof data.p0 === 'string' ? el('p', { class: 'muted', text: 'Values: ' + data.p0 + '. Separate benchmarks of the vendor - traffic, enabled services and configuration change the result.' }) : null,
                panwRequirementCheck(t, ['p0']),
                el('div', { class: 'tablewrap' }, el('table', { class: 'panw-compare' }, el('thead', {}, el('tr', {}, el('th', { text: 'Resource' }), el('th', { text: 'Limit' }))),
                    el('tbody', {}, bodies.flatMap(b => [b.head, ...b.rows.map(x => x.tr)]))))));
        } });
        const docs = (Array.isArray(model.links) ? model.links : []).filter(l => l && /^https:\/\//.test(l.url || ''));
        main(...head, el('div', { class: 'row panw-explorer-nav' }, el('button', { type: 'button', text: '\u2190 All families', onclick: () => open(null) }),
            el('span', { class: 'muted', text: model.family }), el('span', { class: 'grow' }), field('Change model', change)),
            card, limits, panwModelLicences(model.model),
            docs.length ? el('div', { class: 'card' }, el('h3', { text: 'Vendor references' }), el('ul', {}, docs.map(l => el('li', {}, el('a', { href: l.url, target: '_blank', rel: 'noopener noreferrer', text: l.text || 'open' }))))) : null,
            admin && Array.isArray(model.missing) && model.missing.length ? el('p', { class: 'muted', text: 'Data check: ' + model.missing.join('; ') }) : null);
        return;
    }
    // the overview: per kind the families that are sold, then the ones at their end of sale
    setPlace({ page: 'panw-data', source: 'hardware', view: 'explorer' });
    const find = el('input', { type: 'search', placeholder: 'Search models, e.g. 3410', autocomplete: 'off', 'aria-label': 'search models', value: preset.q || '' });
    const box = el('div', {});
    const kinds = [];
    for (const r of rows) {
        let k = kinds.find(x => x.name === r.kind);
        if (!k) kinds.push(k = { name: r.kind, families: [] });
        let f = k.families.find(x => x.name === r.family);
        if (!f) k.families.push(f = { name: r.family, models: [] });
        f.models.push(r);
    }
    function draw() {
        const words = find.value.toLowerCase().split(/\s+/).filter(Boolean);
        const out = [];
        for (const k of kinds) {
            const tiles = { current: [], ended: [] };
            for (const f of k.families) {
                const models = f.models.filter(r => words.every(w => (r.model + ' ' + f.name).toLowerCase().includes(w)));
                if (!models.length) continue;
                const eos = f.models.filter(r => r.end_of_sale).length;
                const pic = (f.models.find(r => r.picture) || {}).picture;
                tiles[eos === f.models.length ? 'ended' : 'current'].push(el('div', { class: 'panw-tile' },
                    pic ? el('img', { src: API + '/panw-data/hardware/images/' + encodeURIComponent(pic), alt: '', loading: 'lazy' }) : el('div', { class: 'panw-tile-nopic' }),
                    el('h3', {}, f.name, ' ', el('span', { class: 'muted', text: f.models.length + (f.models.length === 1 ? ' model' : ' models') })),
                    eos > 0 && eos < f.models.length ? el('p', { class: 'badge', text: 'End of sale announced for some models' }) : null,
                    el('div', { class: 'panw-tile-models' }, models.map(r => el('button', { type: 'button', class: 'panw-model-link', text: r.model, title: r.end_of_sale ? 'end of sale ' + r.end_of_sale : '', onclick: () => open(keyOf(r.model)) })))));
            }
            if (tiles.current.length) out.push(el('h3', { text: k.name }), el('div', { class: 'panw-tiles' }, tiles.current));
            if (tiles.ended.length) out.push(el('h3', { text: k.name + ' - end of sale' }), el('div', { class: 'panw-tiles' }, tiles.ended));
        }
        box.replaceChildren(...(out.length ? out : [el('p', { class: 'muted', text: 'No model found.' })]));
    }
    find.addEventListener('input', draw);
    draw();
    const gaps = rows.filter(r => Array.isArray(r.missing) && r.missing.length);
    main(...head, el('div', { class: 'card' }, el('div', { class: 'row' }, el('h2', { text: 'Hardware explorer' }), el('span', { class: 'grow' }), find),
        el('p', { class: 'muted', text: 'Choose a model: panels, components, key figures, limits, life cycle. The data of the tabs Hardware and Compare, prepared per model'
            + (meta.updated ? ' - updated ' + fmtTime(meta.updated) : '') + '.' }),
        admin && gaps.length ? el('details', {}, el('summary', { text: 'Data check: ' + gaps.length + ' models with gaps' }),
            el('ul', {}, gaps.map(r => el('li', {}, el('button', { type: 'button', class: 'panw-model-link', text: r.model, onclick: () => open(keyOf(r.model)) }), ' - ' + r.missing.join('; '))))) : null,
        box));
}

// the rows of a table of PANW data (columns of the source; 'url': a link; 'links': list of text / url; 'front': pictures)
function panwRows(t, sourceId, onModel) {
    const cols = Object.entries(t.columns);
    const link = (url, text) => url && /^https:\/\//.test(url) ? el('a', { href: url, target: '_blank', rel: 'noopener noreferrer', text: text }) : null;
    return table(cols.map(c => c[1]), t.rows.map(r => el('tr', {}, cols.map(([k]) =>
        k === 'url' ? el('td', {}, link(r.url, 'open'))
            : k === 'links' ? el('td', { class: 'wrap' }, (Array.isArray(r.links) ? r.links : []).map(l => el('div', {}, link(l && l.url, (l && l.text) || 'open'))))
            : k === 'front' ? el('td', {}, (Array.isArray(r.front) ? r.front : []).map(n => panwImage(sourceId, n, 'panw-front')))
            : k === 'model' && onModel ? el('td', {}, el('button', { type: 'button', class: 'panw-model-link', text: String(r.model || ''), title: 'panels and components of ' + r.model, onclick: () => onModel(r) }))
            : el('td', { class: k === 'policy' ? 'wrap panw-lines' : ['affected', 'fixed', 'ports'].includes(k) ? 'panw-lines panw-versions' : typeof r[k] === 'string' && r[k].includes('\n') ? 'wrap panw-lines' : ['text', 'description', 'title', 'name', 'products', 'details', 'last_os', 'replacement', 'notes', 'includes', 'models', 'bundles', 'source'].includes(k) ? 'wrap' : '',
                text: Array.isArray(r[k]) ? r[k].join(', ') : String(r[k] === undefined || r[k] === null ? '' : r[k]) })))));
}

// troubleshooting of the live queries (sign-in sources): the last queries of the user - each request with its status,
// time, size and the field names of the answer (no secrets, no values); as a file for the support
function panwTraceBox(srcId) {
    const box = el('details', { class: 'card' });
    const list = el('div', {});
    box.append(el('summary', { text: 'Troubleshooting: the last queries' }),
        el('p', { class: 'muted', text: 'What the last queries asked Palo Alto Networks: each request (address without values), status, time, size, the field names of the answer - '
            + 'never a password, a token, a cookie or a value of an answer. Kept for you only (the last 10).' }),
        el('a', { class: 'button', href: API + '/panw-data/trace?download=1', download: '', text: 'Download (JSON)' }), list);
    box.refresh = async () => {
        if (!box.open) return;
        try {
            const t = await api('GET', 'panw-data/trace');
            list.replaceChildren(...(t.queries || []).map(q => el('details', {},
                el('summary', { text: fmtTime(q.at) + ' - ' + q.source + ' - ' + q.outcome + ' (' + q.ms + ' ms, ' + (q.requests || []).length + ' requests)' }),
                el('pre', { class: 'wrap', text: JSON.stringify(q, null, 1) }))));
            if (!(t.queries || []).length) list.replaceChildren(el('p', { class: 'muted', text: 'no live query yet' }));
        } catch (e) { list.replaceChildren(el('p', { class: 'error', text: (e && e.message) || String(e) })); }
    };
    box.addEventListener('toggle', () => box.refresh());
    return box;
}

// a live source: the user's own key (named entry of My API keys) - every query asks Palo Alto Networks
function panwLivePage(list, src, tabs, preset) {
    const traceBox = panwTraceBox(src.id);
    const refused = (src.hosts || []).filter(h => h.refused);
    const state = !src.key_ok ? (src.key === 'panw-sso-session' ? 'Not signed in - sign in below (the same as Account, Palo Alto Networks sign-in).' : 'Your API key is missing: Account, My API keys - named entry ' + src.key + '.')
        : refused.length ? 'Not possible now: ' + refused.map(h => h.refused).join('; ')
        : src.key === 'panw-sso-session' ? 'Asked live with your Palo Alto Networks sign-in (Account, Palo Alto Networks sign-in).'
        : 'Asked live with your API key (' + src.key + ').';
    // the fields: a choice 'what' (the kind of query) shows only the fields that belong to it ('for')
    const inputs = {}, labels = {};
    const filterNodes = Object.entries(src.filters).map(([k, f]) => {
        const v = (preset && preset[k]) || '';
        inputs[k] = f.kind === 'choice' ? el('select', {}, f.required ? null : el('option', { value: '', text: 'any' }),
            (f.choices || []).map((c, n) => el('option', { value: c, text: (f.labels && f.labels[n]) || c, selected: c === v })))
            // 'list': a drop-down filled by the answer (choices), e.g. the CSP accounts and the assets of the support portal
            : f.list ? el('select', {}, el('option', { value: '', text: f.empty || 'any' }), v ? el('option', { value: v, text: v, selected: true }) : null)
            : el('input', { value: v, autocomplete: 'off' });
        labels[k] = field(f.label, inputs[k]);
        return labels[k];
    });
    const shown = () => {
        const what = inputs.what ? inputs.what.value : null;
        for (const [k, f] of Object.entries(src.filters)) labels[k].hidden = !!(what !== null && f.for && !f.for.includes(what));
    };
    if (inputs.what) inputs.what.addEventListener('change', shown);
    shown();
    const body = el('div', {});
    let offset = 0;
    async function load() {
        const q = new URLSearchParams({ offset: String(offset), limit: String(PANW_LIMIT) });
        for (const [k, i] of Object.entries(inputs)) if (!labels[k].hidden && i.value.trim() !== '') q.set(k, i.value.trim());
        body.replaceChildren(el('p', { class: 'muted', text: 'asking ...' }));
        const t = await api('GET', 'panw-data/' + encodeURIComponent(src.id) + '?' + q.toString());
        // the drop-downs of 'list' filters: the offers of the answer (grouped where they have a group)
        for (const [k, f] of Object.entries(src.filters)) {
            if (!f.list || !t.choices || !Array.isArray(t.choices[k])) continue;
            const sel = inputs[k], cur = sel.value, groups = new Map();
            for (const c of t.choices[k]) { const g = c.group || ''; if (!groups.has(g)) groups.set(g, []); groups.get(g).push(c); }
            const opt = (c) => el('option', { value: c.value, text: c.label || c.value, selected: c.value === cur });
            sel.replaceChildren(el('option', { value: '', text: f.empty || 'any' }), ...[...groups.entries()].map(([g, list]) => g ? el('optgroup', { label: g }, list.map(opt)) : list.map(opt)).flat());
            if (cur && sel.value !== cur) sel.append(el('option', { value: cur, text: cur, selected: true }));
        }
        const info = t.info || {};
        const left = info.day_remaining !== undefined ? ' - ' + info.day_remaining + ' queries of your key left today' : '';
        // what the answer says besides the rows: the state of a CVE, a link (https only), notes of a release
        const facts = el('div', {},
            info.cve_status ? el('p', {}, 'CVE status: ', el('b', { text: info.cve_status }), info.link && /^https:\/\//.test(info.link)
                ? el('span', {}, ' - ', el('a', { href: info.link, target: '_blank', rel: 'noopener noreferrer', text: 'NVD' })) : null) : null,
            info.release_time ? el('p', { class: 'muted', text: 'released ' + info.release_time }) : null,
            // the support portal: the CSP account asked and the accounts of the user (Account Selector of the portal)
            info.csp ? el('p', { class: 'muted', text: 'CSP account ' + info.csp + (Array.isArray(info.accounts) && info.accounts.length
                ? ' - your accounts: ' + info.accounts.map(a => a.name.indexOf(a.id) === 0 ? a.name : a.id + ' ' + a.name).join(', ') : '') }) : null,
            Array.isArray(info.notes) && info.notes.length ? el('details', {}, el('summary', { text: 'Notes of the release' }), info.notes.map(n => el('p', { class: 'wrap', text: n }))) : null);
        body.replaceChildren(facts, el('div', { class: 'row' },
            el('span', { class: 'muted', text: (t.total === 0 ? 'nothing found' : (t.offset + 1) + ' - ' + (t.offset + t.rows.length) + ' of ' + t.total) + left }),
            t.offset > 0 ? el('button', { type: 'button', text: 'Previous', onclick: () => run(async () => { offset = Math.max(0, offset - PANW_LIMIT); await load(); }) }) : null,
            t.offset + t.rows.length < t.total ? el('button', { type: 'button', text: 'Next', onclick: () => run(async () => { offset += PANW_LIMIT; await load(); }) }) : null),
            ...(t.rows.length ? [panwRows(t, src.id)] : []));
    }
    main(el('h2', { text: 'PANW data' }), el('p', { class: 'muted', text: 'Public data of Palo Alto Networks, kept by this installation - the same for every user.' }), tabs,
        el('div', { class: 'card' }, el('h2', { text: src.title }), el('p', { class: 'muted', text: src.description }), el('p', { text: state })),
        // the Threat Vault website, the support portal: the sign-in right here (the same card as in Account)
        src.key === 'panw-sso-session' ? el('div', { id: 'panw-sso-slot' }) : [],
        src.key_ok && !refused.length ? [el('form', { class: 'card', onsubmit: (ev) => { ev.preventDefault(); run(async () => { offset = 0; try { await load(); } catch (e) { body.replaceChildren(el('p', { class: 'error', text: (e && e.message) || String(e) })); throw e; } finally { traceBox.refresh(); } }); } },
            el('div', { class: 'row' }, filterNodes, el('button', { class: 'primary', type: 'submit', text: 'Ask' }), panwExportLinks(src.id, inputs, labels)), body), traceBox] : []);
    // a drop-down of a 'list' filter changed: ask again (another account: its assets - the choice of an asset goes back to all)
    for (const [k, f] of Object.entries(src.filters)) {
        if (!f.list) continue;
        inputs[k].addEventListener('change', () => run(async () => {
            if (k === 'csp' && inputs.serial) inputs.serial.value = '';
            offset = 0; await load();
        }));
    }
    // nothing to type first (only drop-downs): asked right away - the drop-downs get their offers
    if (src.key_ok && !refused.length && !Object.values(src.filters).some(f => f.required && f.kind !== 'choice'))
        run(async () => { try { await load(); } catch (e) { body.replaceChildren(el('p', { class: 'error', text: (e && e.message) || String(e) })); } finally { traceBox.refresh(); } });
    const slot = document.getElementById('panw-sso-slot');
    if (slot) panwSsoCard(() => showPanwData(src.id), src.group === 'Support portal (sign-in)' ? 'support-portal' : 'threat-vault').then(c => slot.replaceWith(c))
        .catch(e => slot.replaceWith(el('div', { class: 'card' }, el('p', { class: 'error', text: 'Palo Alto Networks sign-in not available: ' + ((e && e.message) || e) }))));
}

// the support portal: the user's own copy (synced) - its state per CSP account, the sync (now / full / automatic), the
// table with drop-downs (CSP account, asset) and search, export of the copy, one asset again (live)
function panwStorePage(list, src, tabs, preset) {
    const traceBox = panwTraceBox(src.id);
    const inputs = {}, labels = {};
    const v = (k) => (preset && preset[k]) || '';
    if (src.id !== 'support-accounts') inputs.csp = el('select', {}, el('option', { value: v('csp'), text: v('csp') || 'default account' }));
    const every = src.id === 'support-devices' ? 'every device' : 'every asset';
    if (src.id === 'support-assets' || src.id === 'support-devices') inputs.serial = el('select', {}, el('option', { value: '', text: every }), v('serial') ? el('option', { value: v('serial'), text: v('serial'), selected: true }) : null);
    inputs.q = el('input', { value: v('q'), autocomplete: 'off', placeholder: 'any field' });
    if (inputs.csp) labels.csp = field('CSP account', inputs.csp);
    if (inputs.serial) labels.serial = field(src.id === 'support-devices' ? 'Device' : 'Asset', inputs.serial);
    labels.q = field('Search', inputs.q);
    const status = el('div', { class: 'card' });
    const body = el('div', {});
    let offset = 0, timer = null, shownCsp = '';
    const fill = (sel, offers, empty) => {
        const cur = sel.value, groups = new Map();
        for (const c of offers || []) { const g = c.group || ''; if (!groups.has(g)) groups.set(g, []); groups.get(g).push(c); }
        const opt = (c) => el('option', { value: c.value, text: c.label || c.value, selected: c.value === cur });
        sel.replaceChildren(el('option', { value: '', text: empty }), ...[...groups.entries()].map(([g, l]) => g ? el('optgroup', { label: g }, l.map(opt)) : l.map(opt)).flat());
        if (cur && sel.value !== cur) sel.append(el('option', { value: cur, text: cur, selected: true }));
    };
    const ago = (t) => t ? fmtTime(t) : 'never';
    async function showStatus() {
        const st = await api('GET', 'panw-data/support');
        const csp = shownCsp || st.default || '';
        const m = (st.copies && st.copies[csp]) || {};
        const runs = st.runs || [];
        const busy = runs.filter(r => r.what !== 'download' && (r.state === 'queued' || r.state === 'running' || r.state === 'waiting'));
        const refused = (st.hosts || []).filter(h => h.refused);
        const canSync = st.signed_in && !refused.length;
        const sync = (full) => run(async () => { await api('POST', 'panw-data/support/sync', { csp: inputs.csp ? inputs.csp.value : '', full }); await showStatus(); });
        const last = runs.find(r => r.what !== 'download' && (r.csp === csp || (r.csp === '' && csp === st.default)));
        status.replaceChildren(...[el('h2', { text: 'Your copy of the support portal' + (csp ? ' - CSP account ' + csp : '') }),
            el('p', { class: 'muted', text: 'Shown and exported from your copy (encrypted, only for you) - not asked at the portal on every view. A sync reads the portal in the background with your sign-in; '
                + 'it goes on where it stopped and asks only for what is missing or older than a day. Full sync: everything again.' }),
            el('p', {}, el('b', { text: 'As of: ' }), ago(m.synced_at), m.state ? ' (' + m.state + ')' : '',
                m.assets !== undefined ? ' - ' + m.assets + ' assets, ' + (m.with_details || 0) + ' with licences / address' + (m.details_failed ? ', ' + m.details_failed + ' failed' : '') : '',
                m.members !== undefined ? ', ' + m.members + ' members' : '', m.seconds !== undefined ? ' - took ' + m.seconds + ' s' : ''),
            st.accounts_at ? el('p', { class: 'muted', text: 'Accounts as of ' + ago(st.accounts_at) + ' (' + (st.accounts || []).length + ')' }) : null,
            m.error ? el('p', { class: 'error', text: m.error }) : null,
            !st.signed_in ? el('p', { class: 'error', text: 'Not signed in - sign in below for the sync (Sign in for: Customer support portal). Your copy stays readable.' }) : null,
            refused.length ? el('p', { class: 'error', text: 'Sync not possible now: ' + refused.map(h => h.refused).join('; ') }) : null,
            busy.length ? el('p', {}, el('b', { text: 'Sync ' + busy[0].state + ' ' }), busy[0].csp ? '(CSP ' + busy[0].csp + ') ' : '', 'since ' + fmtTime(busy[0].started || busy[0].created) + ' - the page follows it.')
                : last && last.state === 'failed' ? el('p', { class: 'error', text: 'Last sync failed ' + fmtTime(last.finished) + (last.error ? ': ' + last.error : '') }) : null,
            Array.isArray(m.log) && m.log.length ? el('details', {}, el('summary', { text: 'Log of the last sync' }), el('pre', { class: 'wrap', text: m.log.join('\n') })) : null,
            el('div', { class: 'row' },
                el('button', { type: 'button', class: 'primary', text: 'Sync now', disabled: !canSync || busy.length > 0, onclick: () => sync(false) }),
                el('button', { type: 'button', text: 'Full sync', disabled: !canSync || busy.length > 0, title: 'every asset with its licences and address again', onclick: () => sync(true) }),
                csp ? el('label', { class: 'row', title: 'a sync of this CSP account every ' + Math.round((st.every || 86400) / 3600) + ' h (with your sign-in - while it is valid)' },
                    el('input', { type: 'checkbox', checked: !!m.auto, onchange: (ev) => run(async () => { await api('PUT', 'panw-data/support/auto', { csp, on: ev.target.checked }); await showStatus(); }) }),
                    'automatic sync every ' + Math.round((st.every || 86400) / 3600) + ' h') : null)].filter(x => x));
        clearTimeout(timer);
        if (busy.length) timer = setTimeout(() => { if (status.isConnected) run(async () => { await showStatus(); await load(); }); }, 4000);
    }
    async function load() {
        const q = new URLSearchParams({ offset: String(offset), limit: String(PANW_LIMIT) });
        for (const [k, i] of Object.entries(inputs)) if (i.value.trim() !== '') q.set(k, i.value.trim());
        const t = await api('GET', 'panw-data/' + encodeURIComponent(src.id) + '?' + q.toString());
        if (inputs.csp && t.choices && t.choices.csp) fill(inputs.csp, t.choices.csp, 'default account');
        if (inputs.serial && t.choices && t.choices.serial) fill(inputs.serial, t.choices.serial, every);
        shownCsp = t.csp || '';
        const serial = inputs.serial ? inputs.serial.value : '';
        body.replaceChildren(el('div', { class: 'row' },
            el('span', { class: 'muted', text: t.total === 0 ? (t.meta && t.meta.synced_at ? 'nothing found' : 'nothing in your copy yet - Sync now') : (t.offset + 1) + ' - ' + (t.offset + t.rows.length) + ' of ' + t.total }),
            t.offset > 0 ? el('button', { type: 'button', text: 'Previous', onclick: () => run(async () => { offset = Math.max(0, offset - PANW_LIMIT); await load(); }) }) : null,
            t.offset + t.rows.length < t.total ? el('button', { type: 'button', text: 'Next', onclick: () => run(async () => { offset += PANW_LIMIT; await load(); }) }) : null,
            serial && shownCsp && src.id === 'support-assets' ? el('button', { type: 'button', text: 'Refresh this asset', title: 'its licences and address again from the portal, now',
                onclick: () => run(async () => { try { await api('POST', 'panw-data/support/refresh', { csp: shownCsp, serial }); } finally { traceBox.refresh(); } await load(); }) }) : null,
            // the licence files of every firewall shown (one after the other, each row shows its state)
            src.id === 'support-devices' && shownCsp && t.rows.length ? el('button', { type: 'button', class: 'primary',
                text: 'Fetch licence files of ' + (t.rows.length === 1 ? 'this firewall' : 'all ' + t.rows.length + ' firewalls shown'),
                title: 'the licence files from the portal, now (kept in your copy) - for firewalls without internet', onclick: (ev) => fetchAll(ev.currentTarget) }) : null,
            // the pages of plug-ins about a CSP account (anchor support-account): a link each
            ...(src.id === 'support-devices' && shownCsp ? pluginAnchors('support-account', { csp: shownCsp }).map(a =>
                el('a', { class: 'button', target: '_blank', rel: 'noopener', text: a.title, href: a.href })) : [])),
            t.rows.length ? (src.id === 'support-devices' ? devicesTable(t) : panwRows(t, src.id)) : null);
    }
    // support-devices: per firewall at the end of its row - Fetch (the licence files from the portal) and the zip of them
    const licRows = new Map();
    function devicesTable(t) {
        licRows.clear();
        const tbl = panwRows(t, src.id);
        tbl.querySelector('thead tr').append(el('th', { class: 'panw-sticky-end', text: 'Fetch / zip' }));
        [...tbl.querySelectorAll('tbody tr')].forEach((tr, i) => {
            const r = t.rows[i];
            if (!r) return;
            // serial number and model: the page of a plug-in about a device (anchor support-device), in a tab of its own
            const dp = pluginAnchors('support-device', { csp: shownCsp, serial: r.serial })[0];
            if (dp) for (const [i, k] of Object.keys(t.columns).entries())
                if (['serial', 'model'].includes(k) && tr.children[i] && r[k])
                    tr.children[i].replaceChildren(el('a', { href: dp.href, target: '_blank', rel: 'noopener', text: r[k], title: dp.title + ': ' + r.serial }));
            const lic = panwLicences(shownCsp, r.serial, r.files_at || '', tr, () => traceBox.refresh());
            tr.append(lic.node);
            licRows.set(r.serial, lic);
        });
        return tbl;
    }
    async function fetchAll(btn) {
        btn.disabled = true;
        const rows = [...licRows.keys()];
        try {
            for (let i = 0; i < rows.length; i++) {
                btn.textContent = 'Fetching ' + (i + 1) + ' of ' + rows.length + ' …';
                await licRows.get(rows[i]).fetch();
            }
        } finally {
            btn.disabled = false;
            btn.textContent = 'Fetch licence files again (' + rows.length + ')';
        }
    }
    const reload = () => run(async () => { offset = 0; await load(); await showStatus(); });
    main(el('h2', { text: 'PANW data' }), el('p', { class: 'muted', text: 'Public data of Palo Alto Networks, kept by this installation - the support portal: your own copy.' }), tabs,
        el('div', { class: 'card' }, el('h2', { text: src.title }), el('p', { class: 'muted', text: src.description })),
        status, el('div', { id: 'panw-sso-slot' }),
        el('form', { class: 'card', onsubmit: (ev) => { ev.preventDefault(); reload(); } },
            el('div', { class: 'row' }, Object.values(labels), el('button', { class: 'primary', type: 'submit', text: 'Show' }), panwExportLinks(src.id, inputs, {})), body),
        cspShareCard(src.id), traceBox);
    if (inputs.csp) inputs.csp.addEventListener('change', () => { if (inputs.serial) inputs.serial.value = ''; reload(); });
    if (inputs.serial) inputs.serial.addEventListener('change', reload);
    run(async () => {
        try { await load(); } catch (e) { body.replaceChildren(el('p', { class: 'error', text: (e && e.message) || String(e) })); }
        try { await showStatus(); } catch (e) { status.replaceChildren(el('p', { class: 'error', text: (e && e.message) || String(e) })); }
    });
    const slot = document.getElementById('panw-sso-slot');
    if (slot) panwSsoCard(() => showPanwData(src.id), 'support-portal').then(c => slot.replaceWith(c))
        .catch(e => slot.replaceWith(el('div', { class: 'card' }, el('p', { class: 'error', text: 'Palo Alto Networks sign-in not available: ' + ((e && e.message) || e) }))));
}

// CSP accounts shared per CSP account id (todo/mcp-server.md, step 4b): what I share with whom (read / sync, parts), and
// the accounts others share with me - their rows from the copy of the owner, a sync with the sign-in of the owner
function cspShareCard(srcId) {
    const card = el('div', { class: 'card' }, el('h2', { text: 'Shared CSP accounts' }), el('p', { class: 'muted', text: 'loading…' }));
    const rows = el('div', {});
    const partOf = { 'support-accounts': 'accounts', 'support-assets': 'assets', 'support-members': 'members', 'support-devices': 'devices' };
    async function draw() {
        const [sh, acc] = await Promise.all([api('GET', 'csp/shares'), api('GET', 'csp/accounts')]);
        const own = acc.accounts.filter(a => a.own);
        const sCsp = el('select', {}, own.map(a => el('option', { value: a.csp, text: a.csp + (a.name ? ' - ' + a.name : '') })));
        const sUser = el('input', { autocomplete: 'off', placeholder: 'user name or * for every user', required: true, size: 22 });
        const sSync = el('input', { type: 'checkbox' });
        const sParts = Object.fromEntries(sh.parts.map(p => [p, el('input', { type: 'checkbox', checked: p !== 'members' && p !== 'devices' })]));
        const show = (a, part) => run(async () => {
            const q = new URLSearchParams({ owner: a.owner, limit: '200' });
            const t = await api('GET', 'csp/' + a.csp + '/' + part + '?' + q.toString());
            rows.replaceChildren(el('h3', { text: 'CSP ' + a.csp + ' of ' + a.owner + ' - ' + part + ' (' + t.total + ')' }), t.rows.length ? panwRows(t, srcId) : el('p', { class: 'muted', text: 'nothing in the copy' }));
        });
        card.replaceChildren(el('h2', { text: 'Shared CSP accounts' }),
            el('p', { class: 'muted', text: 'Share the copy of one of your CSP accounts with another user of this installation (or every user): read = the parts you choose (members are people, devices hold auth codes - both off by default), sync = a sync of the account with your sign-in (it is never shared). Taking a share back works at once, also for API tokens.' }),
            own.length === 0 ? el('p', { class: 'muted', text: 'Nothing to share yet: sync one of your CSP accounts first.' }) :
            el('form', { class: 'row', onsubmit: (ev) => { ev.preventDefault(); run(async () => {
                await api('POST', 'csp/shares', { csp: sCsp.value, user: sUser.value.trim(), perms: sSync.checked ? ['read', 'sync'] : ['read'], parts: Object.keys(sParts).filter(p => sParts[p].checked) });
                sUser.value = ''; await draw(); message('shared');
            }); } }, field('CSP account', sCsp), field('With', sUser), ...Object.entries(sParts).map(([p, c]) => field(p, c)), field('also sync', sSync),
                el('button', { class: 'primary', type: 'submit', text: 'Share' })),
            sh.mine.length === 0 ? el('p', { class: 'muted', text: 'You share nothing.' }) :
            table(['CSP account', 'With', 'Rights', 'Parts', 'Since', ''], sh.mine.map(s => el('tr', {}, el('td', { text: s.csp }), el('td', { text: s.user === '*' ? 'every user' : s.user }),
                el('td', { text: s.perms.join(', ') }), el('td', { text: s.parts.join(', ') }), el('td', { text: fmtTime(s.created) }),
                el('td', {}, el('button', { class: 'danger', type: 'button', text: 'Take back', onclick: () => run(async () => { await api('DELETE', 'csp/shares/' + s.id); await draw(); }) }))))),
            el('h3', { text: 'Shared with you' }),
            sh.with_me.length === 0 ? el('p', { class: 'muted', text: 'Nobody shares a CSP account with you.' }) :
            table(['CSP account', 'Owner', 'Rights', 'As of', ''], sh.with_me.map(a => el('tr', {}, el('td', { text: a.csp + (a.name ? ' - ' + a.name : '') }), el('td', { text: a.owner }),
                el('td', { text: a.perms.join(', ') }), el('td', { text: a.synced_at ? fmtTime(a.synced_at) + (a.state ? ' (' + a.state + ')' : '') : 'never' }),
                el('td', {}, el('div', { class: 'row' }, a.parts.map(p => el('button', { type: 'button', text: p, class: partOf[srcId] === p ? 'primary' : '', onclick: () => show(a, p) })),
                    a.perms.includes('sync') ? el('button', { type: 'button', text: 'Sync', title: 'with the sign-in of ' + a.owner, onclick: () => run(async () => {
                        await api('POST', 'csp/' + a.csp + '/sync', { owner: a.owner }); message('sync of CSP ' + a.csp + ' started (sign-in of ' + a.owner + ')');
                    }) }) : null))))),
            rows);
    }
    run(async () => { try { await draw(); } catch (e) { card.replaceChildren(el('h2', { text: 'Shared CSP accounts' }), el('p', { class: 'error', text: (e && e.message) || String(e) })); } });
    return card;
}

// the Updates page of the support portal (live, with the user's sign-in): software / dynamic updates of the CSP account;
// a file into this installation (a run - the SHA-256 of the portal checked), the files downloaded so far
// the download of an update file of the support portal into this installation, its state in the row of the file
// (starting, queued, downloading, in the viewer with a link, failed with the reason and Retry) - the Updates page and the
// device page. ctx(): {csp, kind, content} of the list; onFiles(f): the list of files of the installation after each
// look; alive(): the page is still shown (else no further look). POST panw-data/support/download, GET panw-data/support/files.
function panwDownloads(ctx, onFiles, alive) {
    const st = { files: new Map(), runs: new Map(), errors: new Map() };
    const cells = new Map();
    let timer = null;
    const fileHref = (x) => API + '/panw-data/support/files/' + encodeURIComponent(x.folder) + '/' + encodeURIComponent(x.file);
    const shown = () => (alive && alive()) || [...cells.values()].some(c => c.td.isConnected);
    function paint(file) {
        const c = cells.get(file);
        if (!c) return;
        const run1 = st.runs.get(file), have = st.files.get(file), err = st.errors.get(file);
        const busy = c.starting || (run1 && ['waiting', 'queued', 'running'].includes(run1.state));
        const failed = !busy && !have && !!(err || (run1 && run1.state === 'failed'));
        c.tr.classList.toggle('panw-row-busy', !!busy);
        c.tr.classList.toggle('panw-row-done', !busy && !!have);
        c.tr.classList.toggle('panw-row-failed', failed);
        if (busy) c.td.replaceChildren(el('span', { class: 'panw-row-state', text: c.starting ? 'Starting …' : run1.state === 'running' ? 'Downloading …' : 'Queued …' }));
        else if (have) c.td.replaceChildren(el('a', { href: fileHref(have), download: '', text: 'In the viewer ✓', title: 'downloaded ' + fmtTime(have.at) + (have.by ? ' by ' + have.by : '') + ' - click: save it' }));
        else c.td.replaceChildren(...[el('button', { type: 'button', class: 'primary', text: failed ? 'Retry' : 'Download',
                title: 'Download to the viewer: into this installation (a run in the background), the SHA-256 checked - then in "Files in this installation" for every user',
                onclick: (ev) => { ev.currentTarget.disabled = true; start(c.r); } }),
            failed ? el('div', { class: 'error panw-row-state', text: err || ('failed ' + fmtTime(run1.finished) + (run1.error ? ': ' + run1.error : '')) }) : null].filter(Boolean));
    }
    async function refresh() {
        const f = await api('GET', 'panw-data/support/files');
        st.files = new Map((f.files || []).map(x => [x.file, x]));
        st.runs = new Map();
        for (const r of (f.runs || []).slice().sort((a, b) => (b.created || b.finished || 0) - (a.created || a.finished || 0))) if (!st.runs.has(r.file)) st.runs.set(r.file, r);
        for (const k of cells.keys()) paint(k);
        if (onFiles) onFiles(f);
        clearTimeout(timer);
        if ((f.runs || []).some(r => ['waiting', 'queued', 'running'].includes(r.state))) timer = setTimeout(() => { if (shown()) refresh().catch(() => {}); }, 3000);
        return f;
    }
    async function start(r) {
        const c = cells.get(r.file);
        st.errors.delete(r.file);
        if (c) { c.starting = true; paint(r.file); }
        try {
            const x = ctx();
            await api('POST', 'panw-data/support/download', { csp: x.csp || '', kind: x.kind, content: x.content || '', file: r.file });
        } catch (e) {
            st.errors.set(r.file, (e && e.message) || String(e));
        } finally {
            if (c) c.starting = false;
        }
        try { await refresh(); } catch (e) { paint(r.file); }
    }
    return {
        // the cell of a row (put it into the row): its state, the button
        cell(r, tr) { const td = el('td', { class: 'panw-row-action' }); cells.set(r.file, { tr, td, r, starting: false }); paint(r.file); return td; },
        clear() { cells.clear(); },
        refresh
    };
}

// the licence files of one firewall of the copy: Fetch (from the portal, now) and Zip, the state in the row / box
// (fetching, the number of files, the reason of an error) - the Devices list and the device page.
// POST panw-data/support/licences, GET panw-data/support/licences?csp=&serial= (zip). after(): e.g. the troubleshooting box.
function panwLicences(csp, serial, at, tr, after) {
    const box = el(tr ? 'td' : 'div', { class: 'panw-row-action' + (tr ? ' panw-sticky-end' : '') });
    const c = { state: '', at: at || '', note: at ? 'fetched ' + at : '' };
    function paint() {
        const host = tr || box;
        host.classList.toggle('panw-row-busy', c.state === 'busy');
        host.classList.toggle('panw-row-done', c.state === 'done');
        host.classList.toggle('panw-row-failed', c.state === 'failed');
        const zip = c.at ? el('a', { class: 'button', download: '', href: API + '/panw-data/support/licences?' + new URLSearchParams({ csp, serial }).toString(),
            text: 'Zip', title: 'the licence files of ' + serial + ' (fetched ' + c.at + ') - upload into the firewall: Device > Licenses > Manually upload license key' }) : null;
        box.replaceChildren(...[c.state === 'busy' ? el('span', { class: 'panw-row-state', text: 'Fetching …' })
            : el('button', { type: 'button', text: c.at ? 'Fetch again' : 'Fetch', title: 'the licence files of ' + serial + ' from the portal, now (kept in your copy)', onclick: () => fetch1() }),
            zip, c.note ? el('div', { class: (c.state === 'failed' ? 'error ' : 'muted ') + 'panw-row-state', text: c.note }) : null].filter(Boolean));
    }
    async function fetch1() {
        if (c.state === 'busy') return;
        c.state = 'busy'; c.note = ''; paint();
        try {
            const res = await api('POST', 'panw-data/support/licences', { csp, serial });
            const bad = (res.files || []).filter(f => f.error);
            const ok = (res.files || []).length - bad.length;
            c.at = fmtTime(res.at || 0);
            c.state = bad.length ? 'failed' : 'done';
            c.note = ok + ' licence file' + (ok === 1 ? '' : 's') + (bad.length ? ', not: ' + bad.map(f => f.name + ' (' + f.error + ')').join('; ') : '');
        } catch (e) {
            c.state = 'failed'; c.note = (e && e.message) || String(e);
        } finally {
            if (after) after();
        }
        paint();
    }
    paint();
    return { node: box, fetch: fetch1 };
}

function panwUpdatesPage(list, src, tabs, preset) {
    const traceBox = panwTraceBox(src.id);
    const v = (k, d) => (preset && preset[k]) || d || '';
    const inputs = {
        csp: el('select', {}, el('option', { value: v('csp'), text: v('csp') || 'default account' })),
        kind: el('select', {}, ['software', 'dynamic'].map(k => el('option', { value: k, text: k === 'software' ? 'Software updates' : 'Dynamic updates', selected: v('kind', 'software') === k }))),
        content: el('select', {}, el('option', { value: v('content'), text: v('content') || 'the first one' })),
        // base images: x.y.0 of each release (or the first of x.y when x.y.0 is gone); latest: the newest of each x.y
        release: el('select', {}, [['all', 'all releases'], ['preferred', 'preferred only'], ['base', 'base images (x.y.0)'], ['latest', 'latest of each x.y'], ['base-latest', 'base images + latest']]
            .map(([k, t]) => el('option', { value: k, text: t, selected: v('release', 'all') === k }))),
        q: el('input', { value: v('q'), autocomplete: 'off', placeholder: 'version, file' })
    };
    const body = el('div', {});
    const files = el('div', { class: 'card' });
    let info = {};
    // the download of each file of the list, its state shown in its row (panwDownloads - the same on the device page)
    const dl = panwDownloads(() => ({ csp: info.csp || '', kind: info.kind || inputs.kind.value, content: info.content || inputs.content.value }), (f) => renderFiles(f), () => files.isConnected);
    const fill = (sel, offers, empty) => {
        const cur = sel.value, groups = new Map();
        for (const c of offers || []) { const g = c.group || ''; if (!groups.has(g)) groups.set(g, []); groups.get(g).push(c); }
        const opt = (c) => el('option', { value: c.value, text: c.label || c.value, selected: c.value === cur });
        sel.replaceChildren(...(empty !== null ? [el('option', { value: '', text: empty })] : []), ...[...groups.entries()].map(([g, l]) => g ? el('optgroup', { label: g }, l.map(opt)) : l.map(opt)).flat());
    };
    const size = (b) => b >= 1073741824 ? (b / 1073741824).toFixed(1) + ' GB' : (b / 1048576).toFixed(1) + ' MB';
    const showFiles = () => dl.refresh();
    function renderFiles(f) {
        const busy = (f.runs || []).filter(r => ['waiting', 'queued', 'running'].includes(r.state));
        const failed = (f.runs || []).filter(r => r.state === 'failed').slice(0, 3);
        files.replaceChildren(...[el('h2', { text: 'Files in this installation' }),
            el('p', { class: 'muted', text: 'Downloaded from the Updates page with the sign-in of who fetched them, the SHA-256 checked against the portal. For firewalls and Panorama '
                + 'without internet (Device > Software / Dynamic Updates > Upload).' + (f.free !== null ? ' Free space: ' + size(f.free) + '.' : '') }),
            busy.length ? el('p', {}, el('b', { text: 'Downloading: ' }), busy.map(r => r.file + ' (' + r.state + ')').join(', '), ' - the page follows it.') : null,
            failed.map(r => el('p', { class: 'error', text: 'Download of ' + r.file + ' failed ' + fmtTime(r.finished) + (r.error ? ': ' + r.error : '') })),
            (f.files || []).length ? table(['File', 'Kind', 'Size', 'SHA-256', 'Downloaded', ''], f.files.map(x => el('tr', {},
                el('td', {}, el('a', { href: API + '/panw-data/support/files/' + encodeURIComponent(x.folder) + '/' + encodeURIComponent(x.file), download: '', text: x.file })),
                el('td', { text: x.folder }), el('td', { text: size(x.bytes) }), el('td', { class: 'wrap', text: x.sha256 }), el('td', { text: fmtTime(x.at) + (x.by ? ' - ' + x.by : '') }),
                el('td', {}, x.mine || list.admin ? el('button', { type: 'button', text: 'Remove', onclick: () => run(async () => {
                    if (!(await ask('Remove ' + x.file + ' from this installation?'))) return;
                    await api('DELETE', 'panw-data/support/files/' + encodeURIComponent(x.folder) + '/' + encodeURIComponent(x.file)); await showFiles(); }) }) : null)))) : el('p', { class: 'muted', text: 'none yet' })].flat().filter(x => x));
    }
    async function load() {
        const q = new URLSearchParams({ offset: '0', limit: '200' });
        for (const [k, i] of Object.entries(inputs)) if (i.value.trim() !== '') q.set(k, i.value.trim());
        const t = await api('GET', 'panw-data/' + encodeURIComponent(src.id) + '?' + q.toString());
        if (t.choices && t.choices.csp) fill(inputs.csp, t.choices.csp, 'default account');
        if (t.choices && t.choices.content) fill(inputs.content, t.choices.content, null);
        info = t.info || {};
        if (info.content) inputs.content.value = info.content;
        const cols = Object.entries(t.columns).filter(([k]) => !['md5', 'models'].includes(k));
        dl.clear();
        body.replaceChildren(el('p', { class: 'muted', text: t.total + ' files - ' + (info.content_label || '') }),
            // the download first (next to the version), the release notes as a link that opens a page of its own
            // each row shows what happens with its file (starting, queued, downloading, in the viewer, failed)
            t.rows.length ? table([''].concat(cols.map(c => c[1])), t.rows.map(r => {
                const tr = el('tr', {}, cols.map(([k]) => k === 'notes'
                    ? el('td', {}, r.notes && /^https:\/\//.test(r.notes) ? el('a', { href: r.notes, target: '_blank', rel: 'noopener noreferrer', text: 'Release notes' }) : null)
                    : el('td', { class: k === 'sha256' ? 'wrap' : '', text: String(r[k] === undefined || r[k] === null ? '' : r[k]) })));
                tr.prepend(dl.cell(r, tr));
                return tr;
            })) : '');
    }
    const reload = () => run(async () => { try { await load(); } finally { traceBox.refresh(); } });
    const refused = (src.hosts || []).filter(h => h.refused);
    main(el('h2', { text: 'PANW data' }), tabs,
        el('div', { class: 'card' }, el('h2', { text: src.title }), el('p', { class: 'muted', text: src.description }),
            !src.key_ok ? el('p', { class: 'error', text: 'Not signed in - sign in below (Sign in for: Customer support portal).' }) : null,
            refused.length ? el('p', { class: 'error', text: 'Not possible now: ' + refused.map(h => h.refused).join('; ') }) : null),
        el('div', { id: 'panw-sso-slot' }),
        el('form', { class: 'card', onsubmit: (ev) => { ev.preventDefault(); reload(); } },
            el('div', { class: 'row' }, field('CSP account', inputs.csp), field('Kind', inputs.kind), field('Platform / content', inputs.content), field('Releases', inputs.release),
                field('Search', inputs.q), el('button', { class: 'primary', type: 'submit', text: 'Show' })), body),
        files, traceBox);
    // dynamic updates have no base images (only all / latest)
    const releaseFits = () => {
        const dyn = inputs.kind.value === 'dynamic';
        for (const o of inputs.release.options) o.hidden = dyn && ['preferred', 'base', 'base-latest'].includes(o.value);
        if (inputs.release.selectedOptions[0] && inputs.release.selectedOptions[0].hidden) inputs.release.value = inputs.release.value === 'base' || inputs.release.value === 'base-latest' ? 'latest' : 'all';
    };
    releaseFits();
    inputs.kind.addEventListener('change', () => { releaseFits(); inputs.content.replaceChildren(el('option', { value: '', text: 'the first one' })); reload(); });
    inputs.release.addEventListener('change', reload);
    inputs.content.addEventListener('change', reload);
    inputs.csp.addEventListener('change', reload);
    run(async () => { try { await showFiles(); } catch (e) { files.replaceChildren(el('p', { class: 'error', text: (e && e.message) || String(e) })); } });
    if (src.key_ok && !refused.length) reload();
    const slot = document.getElementById('panw-sso-slot');
    if (slot) panwSsoCard(() => showPanwData(src.id), 'support-portal').then(c => slot.replaceWith(c))
        .catch(e => slot.replaceWith(el('div', { class: 'card' }, el('p', { class: 'error', text: 'Palo Alto Networks sign-in not available: ' + ((e && e.message) || e) }))));
}

// administrators: update (run of the installation), upload (zip of type=panw-data pack), back to the image, last run
function panwAdminPart(list, src) {
    const full = el('input', { type: 'checkbox' });
    // a source with addresses of its own (the price lists of the licences): one address per line - empty: the lists of the
    // last update; the first list wins, the others are compared with it (column Lists)
    const lists = src.start ? el('textarea', { rows: '3', class: 'panw-lists', autocomplete: 'off', spellcheck: 'false',
        placeholder: 'https://… one address per line - empty: the lists of the last update (first update: the list of pan-os-php); "default": the list of pan-os-php' }) : null;
    if (lists) lists.value = (src.meta && Array.isArray(src.meta.sources) ? src.meta.sources : []).map(o => o.url).join('\n');
    const file = el('input', { type: 'file', accept: '.zip', required: true });
    const refused = (src.hosts || []).filter(h => h.refused);
    const reload = async (msg) => { await showPanwData(src.id); if (msg) message(msg); };
    const last = (src.runs || [])[0];
    return el('div', {}, el('h3', { text: 'Update' + (list.is_admin ? ' (admin)' : ' (you may update)') }),
        el('p', { class: 'muted', text: 'Downloads from ' + (src.hosts || []).map(h => h.host).join(', ') + ' (network for runs, the host on the allow list). Without internet: on a computer with internet '
            + 'pan-os-php type=panw-data source=' + src.id + ' update, then pack=<file.zip> - and upload the zip here.' }),
        refused.length ? el('p', { class: 'muted', text: 'Update not possible now: ' + refused.map(h => h.refused).join('; ') }) : null,
        lists ? field('Price lists (one address per line; every host on the allow list)', lists) : null,
        el('div', { class: 'row' },
            el('button', { type: 'button', disabled: refused.length > 0, text: 'Update now', onclick: () => run(async () => {
                const body = { full: full.checked };
                if (lists && lists.value.trim() !== '') body.start = lists.value.split(/\s+/).filter(Boolean);
                await api('POST', 'panw-data/' + encodeURIComponent(src.id) + '/runs', body); await reload('update queued - see the last run below');
            }) }),
            el('label', {}, full, ' everything again (also what is cached)'),
            el('form', { class: 'row', onsubmit: (ev) => { ev.preventDefault(); run(async () => {
                const fd = new FormData(); fd.append('file', file.files[0]); message('uploading ...');
                await api('POST', 'panw-data/' + encodeURIComponent(src.id), fd); await reload('data installed');
            }); } }, field('Upload zip (type=panw-data pack)', file), el('button', { type: 'submit', text: 'Upload' })),
            src.where === 'installation' ? el('button', { class: 'danger', type: 'button', text: 'Back to the image', onclick: () => run(async () => {
                await api('DELETE', 'panw-data/' + encodeURIComponent(src.id)); await reload();
            }) }) : null),
        last ? el('div', { class: 'muted' }, 'last run ' + fmtTime(last.created) + ': ', el('span', { class: 'badge' + (last.state === 'failed' ? ' oom' : ''), text: last.state }),
            last.error ? ' ' + last.error : '', ' ', list.is_admin && (last.state === 'done' || last.state === 'failed')
                ? el('a', { href: API + '/projects/' + list.pid + '/runs/' + last.jid + '/files/run.log', text: 'run.log' }) : null,
            last.state === 'queued' || last.state === 'running' ? el('button', { type: 'button', text: 'Refresh', onclick: () => run(() => showPanwData(src.id)) }) : null) : null);
}

// a source of layout 'compare' (firewalls side by side): choose the models (search + list grouped by family, chips),
// one column per model; rows grouped (notes of the group), differences marked, "only differences"
async function panwComparePage(src, tabs, info, meta, preset) {
    const max = (src.filters.products && src.filters.products.max) || 8;
    let chosen = (preset.products || '').split(',').map(x => x.trim()).filter(Boolean);
    let choices = [];
    const onlyDiff = el('input', { type: 'checkbox', checked: preset.differences === '1' });
    const rowSearch = el('input', { type: 'search', placeholder: 'e.g. throughput, rulebase', autocomplete: 'off', value: preset.q || '' });
    const find = el('input', { type: 'search', placeholder: 'model or family (e.g. 3440, PA-3200, VM)', autocomplete: 'off', 'aria-label': 'search a model' });
    const pick = el('select', { size: '10', class: 'panw-pick', 'aria-label': 'models' });
    const chips = el('div', { class: 'panw-chips' });
    const body = el('div', {});
    const label = (k) => { const c = choices.find(x => x.value === k); return c ? c.label : k; };
    function fillPick() {
        const words = find.value.toLowerCase().split(/\s+/).filter(Boolean);
        const groups = new Map();
        for (const c of choices) {
            if (chosen.includes(c.value)) continue;
            const hay = (c.label + ' ' + c.group + ' ' + c.value).toLowerCase();
            if (!words.every(w => hay.includes(w))) continue;
            if (!groups.has(c.group)) groups.set(c.group, []);
            groups.get(c.group).push(c);
        }
        pick.replaceChildren(...[...groups.entries()].map(([g, list]) => el('optgroup', { label: g }, list.map(c => el('option', { value: c.value, text: c.label })))));
    }
    function fillChips() {
        chips.replaceChildren(...chosen.map(k => el('span', { class: 'badge panw-chip' }, label(k),
            el('button', { type: 'button', class: 'small', text: '×', title: 'remove ' + label(k), 'aria-label': 'remove ' + label(k),
                onclick: () => run(async () => { chosen = chosen.filter(x => x !== k); await load(); }) }))),
            ...(chosen.length ? [el('button', { type: 'button', class: 'small', text: 'remove all', onclick: () => run(async () => { chosen = []; await load(); }) })]
                : [el('span', { class: 'muted', text: 'none yet' })]));
    }
    const add = () => run(async () => {
        const vals = [...pick.selectedOptions].map(o => o.value);
        if (!vals.length) return;
        for (const v of vals) if (!chosen.includes(v) && chosen.length < max) chosen.push(v);
        find.value = '';
        await load();
    });
    pick.addEventListener('dblclick', add);
    pick.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') { ev.preventDefault(); add(); } });
    find.addEventListener('input', fillPick);
    // Enter in the search: the model chosen in the list, else the first one; arrow down: into the list
    find.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter') { ev.preventDefault(); if (!pick.selectedOptions.length && pick.options.length) pick.options[0].selected = true; if (pick.selectedOptions.length) add(); }
        if (ev.key === 'ArrowDown' && pick.options.length) { ev.preventDefault(); pick.focus(); if (!pick.selectedOptions.length) pick.options[0].selected = true; }
    });
    onlyDiff.addEventListener('change', () => run(load));
    rowSearch.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') { ev.preventDefault(); run(load); } });
    async function load() {
        const q = new URLSearchParams({ offset: '0', limit: '500' });
        if (chosen.length) q.set('products', chosen.join(','));
        if (onlyDiff.checked) q.set('differences', '1');
        if (rowSearch.value.trim()) q.set('q', rowSearch.value.trim());
        const t = await api('GET', 'panw-data/' + encodeURIComponent(src.id) + '?' + q.toString());
        choices = (t.choices && t.choices.products) || [];
        const known = new Set(choices.map(c => c.value));
        chosen = chosen.filter(k => known.has(k)).slice(0, max);
        setPlace(Object.assign({ page: 'panw-data', source: src.id }, chosen.length ? { products: chosen.join(',') } : {}, onlyDiff.checked ? { differences: '1' } : {}));
        fillChips();
        fillPick();
        const cols = Object.keys(t.columns).filter(k => /^p\d+$/.test(k));
        if (!cols.length) { body.replaceChildren(el('p', { class: 'muted', text: 'Choose up to ' + max + ' models: search, then double-click (or Enter) in the list.' })); return; }
        const cell = (v) => {
            if (Array.isArray(v)) {
                if (v.length && v[0] && v[0].image) return el('td', {}, v.map(x => panwImage(x.source, x.image, 'panw-front')));
                if (v.length && v[0] && v[0].url) return el('td', { class: 'wrap' }, v.map(l => el('div', {}, /^https:\/\//.test(l.url) ? el('a', { href: l.url, target: '_blank', rel: 'noopener noreferrer', text: l.text || 'open' }) : null)));
                return el('td', { class: 'wrap', text: v.join(', ') });
            }
            // a value of more lines (the data ports): one line each
            return el('td', { class: typeof v === 'string' && v.includes('\n') ? 'wrap panw-lines panw-versions' : 'wrap', text: v === '' || v === null || v === undefined ? '–' : String(v) });
        };
        const head = el('tr', {}, el('th', { text: 'Feature' }), cols.map((k, i) => el('th', {}, t.columns[k], ' ',
            el('button', { type: 'button', class: 'small', text: '×', title: 'remove', 'aria-label': 'remove ' + t.columns[k], onclick: () => run(async () => { chosen.splice(i, 1); await load(); }) }))));
        const rows = [];
        let group = null;
        for (const r of t.rows) {
            if (r.group !== group) {
                group = r.group;
                const note = (t.groups || {})[group];
                rows.push(el('tr', { class: 'panw-group' }, el('th', { colspan: String(cols.length + 1), text: group }, note ? el('div', { class: 'muted', text: note }) : null)));
            }
            // a row of numbers: a bar below each value (its share of the largest value of the row; <progress>: the page
            // allows no inline style)
            const bar = (k, i) => r.num && typeof r.num[k] === 'number' && r.num.max > 0
                ? el('td', { class: 'wrap' }, String(r[k]), el('progress', { class: 'panw-bar panw-bar-' + (i % 4), max: '100', value: String(Math.max(1, Math.round(100 * r.num[k] / r.num.max))), 'aria-hidden': 'true' })) : cell(r[k]);
            rows.push(el('tr', { class: r.differs && cols.length > 1 ? 'panw-diff' : '' }, el('td', { class: 'wrap', title: r.details || '' }, r.feature, r.details ? el('span', { class: 'muted', text: ' *' }) : null),
                cols.map(bar)));
        }
        body.replaceChildren(panwRequirementCheck(t, cols), el('p', { class: 'muted', text: 'Rows with different values are marked. * hover for a note.' + (t.total === 0 ? ' Nothing found.' : '') }),
            el('div', { class: 'tablewrap' }, el('table', { class: 'panw-compare' }, el('thead', {}, head), el('tbody', {}, rows))));
    }
    const pickCard = el('div', { class: 'card' },
        el('div', { class: 'row panw-pickrow' },
            el('div', { class: 'panw-col' }, el('span', { class: 'muted', text: 'Add models (up to ' + max + ')' }), find, pick,
                el('div', { class: 'row' }, el('button', { type: 'button', class: 'primary', text: 'Add', onclick: add }),
                    el('span', { class: 'muted', text: 'Enter, double-click or Add' }))),
            el('div', { class: 'panw-col' }, el('span', { class: 'muted', text: 'Chosen' }), chips,
                el('label', { class: 'panw-check' }, onlyDiff, ' only rows with differences'),
                el('span', { class: 'muted', text: 'Search a row' }), rowSearch)),
        body);
    main(el('h2', { text: 'PANW data' }), el('p', { class: 'muted', text: 'Public data of Palo Alto Networks, kept by this installation - the same for every user.' }),
        tabs, info, meta ? [pickCard] : []);
    if (meta) await load();
}

// compare: a requirement against a limit of the models chosen - the limit (a row of plain numbers: rules, objects,
// sessions, …), what is needed today and the growth expected; per model what remains. Calculated in the page from the
// numbers of the rows (num); nothing is stored.
function panwRequirementCheck(t, cols) {
    const limits = t.rows.filter(r => r.num && r.num.unit === '');
    if (!limits.length) return null;
    const metric = el('select', {}, limits.map((r, i) => el('option', { value: String(i), text: r.feature })));
    const need = el('input', { type: 'number', min: '0', step: '1', value: '' , placeholder: 'e.g. 9000' });
    const growth = el('input', { type: 'number', min: '0', max: '1000', step: '1', value: '20' });
    const out = el('div', {});
    const fmt = (n) => Math.round(n).toLocaleString('en-US');
    function calc() {
        const r = limits[Number(metric.value)] || limits[0];
        const n = Number(need.value), g = Math.max(0, Number(growth.value) || 0);
        if (!(n > 0)) { out.replaceChildren(el('p', { class: 'muted', text: 'Enter what you need today.' })); return; }
        const projected = Math.ceil(n * (1 + g / 100));
        out.replaceChildren(el('p', {}, el('b', { text: 'Projected requirement: ' + fmt(projected) }), ' (' + fmt(n) + ' plus ' + g + ' % growth, rounded up)'),
            el('div', { class: 'panw-req-models' }, cols.map(k => {
                const limit = r.num[k];
                if (typeof limit !== 'number') return el('div', { class: 'panw-req-model' }, el('span', { class: 'muted', text: t.columns[k] }), el('p', { class: 'muted', text: 'no value' }));
                const left = limit - projected;
                return el('div', { class: 'panw-req-model' }, el('span', { class: 'muted', text: t.columns[k] }),
                    el('p', { class: left >= 0 ? 'panw-req-ok' : 'panw-req-over', text: left >= 0 ? fmt(left) + ' remaining' : fmt(-left) + ' over the limit' }),
                    el('progress', { class: 'panw-bar panw-bar-wide ' + (left >= 0 ? 'panw-bar-ok' : 'panw-bar-over'), max: '100', value: String(Math.min(100, Math.max(1, Math.round(100 * projected / limit)))), 'aria-hidden': 'true' }),
                    el('span', { class: 'muted', text: fmt(projected) + ' / ' + fmt(limit) }));
            })),
            el('p', { class: 'muted', text: 'Limits of the product comparison of Palo Alto Networks. Confirm model, PAN-OS release and licence before choosing hardware.' }));
    }
    for (const i of [metric, need, growth]) i.addEventListener('input', calc);
    calc();
    return el('details', { class: 'panw-req' }, el('summary', { text: 'Check a requirement with growth' }),
        el('div', { class: 'row' }, field('Limit', metric), field('Needed today', need), field('Expected growth (%)', growth)), out);
}

// above the tabs: export of all PANW data (every user: one zip with the date of the export); "Update all" and the import
// of an export (administrator / user allowed to update). Threat Vault (live), the sign-in and keys are never in it.
function panwUpdateAll(list, src) {
    const exp = list.sources.some(s => s.meta) ? el('a', { class: 'button', href: API + '/panw-data/export', download: '', text: 'Export',
        title: 'every source with data as one zip (panw-data-export-<date>.zip) - for another viewer, or one without internet; without Threat Vault (asked live), sign-in and keys' })
        : el('button', { type: 'button', text: 'Export', disabled: true, title: 'no source has data yet' });
    if (!list.admin) return el('div', { class: 'row panw-update-all' }, exp);
    const full = el('input', { type: 'checkbox' });
    const running = list.sources.filter(s => (s.runs || []).some(r => r.state === 'queued' || r.state === 'running')).length;
    const file = el('input', { type: 'file', accept: '.zip,application/zip', 'aria-label': 'export of PANW data (zip)' });
    const newer = el('input', { type: 'checkbox', checked: true });
    const day = t => t ? fmtTime(t) : '?';
    return el('div', { class: 'row panw-update-all' },
        el('button', { type: 'button', class: 'primary', text: 'Update all', title: 'download every source of PANW data again (a run each)', onclick: () => run(async () => {
            if (!(await ask('Update every source of PANW data now (one run each)?'))) return;
            const r = await api('POST', 'panw-data/runs', { full: full.checked });
            await showPanwData(src.id);
            message(r.queued.length + ' update(s) queued' + (r.skipped.length ? ' - not now: ' + r.skipped.map(x => x.title + ' (' + x.why + ')').join('; ') : ''), r.skipped.length ? 'error' : undefined);
        }) }),
        el('label', {}, full, ' everything again (also what is cached)'),
        running ? el('span', { class: 'muted', text: running + ' update(s) queued / running' }) : null,
        running ? el('button', { type: 'button', text: 'Refresh', onclick: () => run(() => showPanwData(src.id)) }) : null,
        exp,
        el('details', { class: 'moreopts' }, el('summary', { text: 'Import an export' }),
        el('form', { class: 'row', onsubmit: (ev) => { ev.preventDefault(); run(async () => {
            if (!file.files.length) throw new Error('choose an export (panw-data-export-<date>.zip)');
            if (!(await ask('Import this export of PANW data into the installation?' + (newer.checked ? ' Only sources newer than the installed ones.' : ' It replaces the data of every source it has.')))) return;
            const fd = new FormData(); fd.append('file', file.files[0]); fd.append('newer', newer.checked ? '1' : ''); message('importing ...');
            const r = await api('POST', 'panw-data/import', fd);
            await showPanwData(src.id);
            const by = st => Object.entries(r.sources).filter(([, x]) => x.state === st);
            const parts = ['export of ' + day(r.exported) + ': ' + by('installed').length + ' source(s) imported'];
            if (by('installed').length) parts.push(by('installed').map(([id, x]) => id + ' (' + day(x.updated) + ')').join(', '));
            if (by('older').length) parts.push('kept (installed data is the same or newer): ' + by('older').map(([id, x]) => id + ' (export ' + day(x.updated) + ', installed ' + day(x.installed) + ')').join(', '));
            if (by('unknown').length) parts.push('not known to this pan-os-php: ' + by('unknown').map(([id]) => id).join(', '));
            message(parts.join(' - '));
        }); } }, field('Export (zip)', file), el('label', {}, newer, ' only newer sources'), el('button', { type: 'submit', text: 'Import' }))));
}
