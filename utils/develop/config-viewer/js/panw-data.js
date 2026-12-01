/*
 * pan-os-php config viewer - browser part, the tab "PANW data" (#page=panw-data&source=<source>): public data of Palo
 * Alto Networks (pan-os-php PanwData: release notes, security advisories, …) - one tab per source, the same for every
 * user: a table with the filters the source names. Administrators: update (a run of the installation - network for runs,
 * the hosts on the allow list), upload of a zip of type=panw-data pack (without internet), back to the data of the image.
 * A new source in pan-os-php appears here without a change of this page (columns / filters come with the data).
 * A live source (Threat Vault) is asked with the user's own key on every query: no update, no upload - only the query.
 * Sources of one group (Hardware, End of life) share a button; their labels are tabs below it. Facets of a source
 * (e.g. the families of the hardware) are buttons above the table; pictures of the data (front panel) are shown from
 * GET panw-data/<source>/images/<name>.
 */
'use strict';

const PANW_LIMIT = 100;

async function showPanwData(sourceId, preset) {
    const list = await api('GET', 'panw-data');
    if (!list.sources.length) { main(el('div', { class: 'card' }, el('h2', { text: 'PANW data' }), el('p', { class: 'muted', text: 'No sources.' }))); return; }
    const src = list.sources.find(s => s.id === sourceId) || list.sources[0];
    setPlace({ page: 'panw-data', source: src.id });
    const tabs = panwTabs(list, src);
    if (src.live) { panwLivePage(list, src, tabs, preset); return; }
    const meta = src.meta;
    const state = meta ? (src.where === 'installation' ? 'Data of this installation' : 'Data shipped with pan-os-php') + ' - updated ' + fmtTime(meta.updated)
        + (meta.origin ? ' (' + meta.origin + (meta.by ? ', ' + meta.by : '') + ')' : '')
        + (meta.releases !== undefined ? ' - ' + meta.releases + ' releases' : '') + (meta.issues !== undefined ? ', ' + meta.issues + ' issues' : '')
        + (meta.rows !== undefined ? ' - ' + meta.rows + ' rows' : '') + (meta.families !== undefined ? ', ' + meta.families + ' families' : '')
        + (meta.pictures !== undefined ? ', ' + meta.pictures + ' pictures' : '')
        : 'No data yet' + (list.admin ? ' - update or upload below.' : ' - an administrator updates it.');
    const info = el('div', { class: 'card' }, el('h2', { text: src.title }), el('p', { class: 'muted', text: src.description }), el('p', { text: state }),
        meta && meta.versions && meta.versions.length ? el('p', { class: 'muted', text: 'Versions: ' + meta.versions.map(v => v.version + (v.eol ? ' (EoL)' : '') + (v.listed === false ? ' (not listed any more)' : '')).join(', ') }) : null,
        meta && meta.warnings && meta.warnings.length ? el('details', {}, el('summary', { text: meta.warnings.length + ' warnings of the last update' }),
            el('ul', {}, meta.warnings.slice(0, 50).map(w => el('li', { text: w })))) : null,
        list.admin ? panwAdminPart(list, src) : null);
    // filters of the source; the table below
    const inputs = {};
    const filterNodes = Object.entries(src.filters).map(([k, f]) => {
        const v = (preset && preset[k]) || '';
        inputs[k] = f.kind === 'choice' ? el('select', {}, el('option', { value: '', text: 'all' }), (f.choices || []).map(c => el('option', { value: c, text: c, selected: c === v })))
            : el('input', { value: v, autocomplete: 'off' });
        return field(f.label, inputs[k]);
    });
    const body = el('div', {});
    const facetBox = el('div', {});
    let offset = 0;
    async function load() {
        const q = new URLSearchParams({ offset: String(offset), limit: String(PANW_LIMIT) });
        for (const [k, i] of Object.entries(inputs)) if (i.value.trim() !== '') q.set(k, i.value.trim());
        const t = await api('GET', 'panw-data/' + encodeURIComponent(src.id) + '?' + q.toString());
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
        body.replaceChildren(...[pic ? el('div', { class: 'panw-family' }, panwImage(src.id, pic, 'panw-picture'),
            el('h3', { text: Object.keys(t.facets).map(k => inputs[k] && inputs[k].value).filter(Boolean).join(' / ') })) : null,
            pager, t.rows.length === 0 ? null : panwRows(t, src.id)].filter(Boolean));
    }
    const search = el('form', { class: 'card', onsubmit: (ev) => { ev.preventDefault(); run(async () => { offset = 0; await load(); }); } },
        el('div', { class: 'row' }, filterNodes, el('button', { class: 'primary', type: 'submit', text: 'Show' })), facetBox, body);
    main(el('h2', { text: 'PANW data' }), el('p', { class: 'muted', text: 'Public data of Palo Alto Networks, kept by this installation - the same for every user.' }),
        tabs, info, meta ? [search] : []);
    if (meta) await load();
}

// the tabs: one button per group of sources; the sources of the chosen group as a second row (their labels)
function panwTabs(list, src) {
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
        mine && mine.sources.length > 1 ? el('div', { class: 'tabs panw-sub' }, mine.sources.map(s => el('button', { type: 'button', class: s.id === src.id ? 'on' : '',
            text: s.label || s.title, onclick: () => run(() => showPanwData(s.id)) }))) : null);
}

// a picture of the data of a source (served by the viewer; click: larger)
function panwImage(sourceId, name, cls) {
    return el('img', { src: API + '/panw-data/' + encodeURIComponent(sourceId) + '/images/' + encodeURIComponent(name), alt: name, loading: 'lazy',
        class: cls, onclick: (ev) => ev.target.classList.toggle('big') });
}

// the rows of a table of PANW data (columns of the source; 'url': a link; 'links': list of text / url; 'front': pictures)
function panwRows(t, sourceId) {
    const cols = Object.entries(t.columns);
    const link = (url, text) => url && /^https:\/\//.test(url) ? el('a', { href: url, target: '_blank', rel: 'noopener noreferrer', text: text }) : null;
    return table(cols.map(c => c[1]), t.rows.map(r => el('tr', {}, cols.map(([k]) =>
        k === 'url' ? el('td', {}, link(r.url, 'open'))
            : k === 'links' ? el('td', { class: 'wrap' }, (Array.isArray(r.links) ? r.links : []).map(l => el('div', {}, link(l && l.url, (l && l.text) || 'open'))))
            : k === 'front' ? el('td', {}, (Array.isArray(r.front) ? r.front : []).map(n => panwImage(sourceId, n, 'panw-front')))
            : el('td', { class: ['text', 'description', 'title', 'name', 'affected', 'fixed', 'products', 'details', 'last_os', 'replacement', 'notes'].includes(k) ? 'wrap' : '',
                text: Array.isArray(r[k]) ? r[k].join(', ') : String(r[k] === undefined || r[k] === null ? '' : r[k]) })))));
}

// a live source: the user's own key (named entry of My API keys) - every query asks Palo Alto Networks
function panwLivePage(list, src, tabs, preset) {
    const refused = (src.hosts || []).filter(h => h.refused);
    const state = !src.key_ok ? 'Your API key is missing: Account, My API keys - named entry ' + src.key + '.'
        : refused.length ? 'Not possible now: ' + refused.map(h => h.refused).join('; ')
        : 'Asked live with your API key (' + src.key + ').';
    // the fields: a choice 'what' (the kind of query) shows only the fields that belong to it ('for')
    const inputs = {}, labels = {};
    const filterNodes = Object.entries(src.filters).map(([k, f]) => {
        const v = (preset && preset[k]) || '';
        inputs[k] = f.kind === 'choice' ? el('select', {}, f.required ? null : el('option', { value: '', text: 'any' }),
            (f.choices || []).map((c, n) => el('option', { value: c, text: (f.labels && f.labels[n]) || c, selected: c === v })))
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
        const info = t.info || {};
        const left = info.day_remaining !== undefined ? ' - ' + info.day_remaining + ' queries of your key left today' : '';
        // what the answer says besides the rows: the state of a CVE, a link (https only), notes of a release
        const facts = el('div', {},
            info.cve_status ? el('p', {}, 'CVE status: ', el('b', { text: info.cve_status }), info.link && /^https:\/\//.test(info.link)
                ? el('span', {}, ' - ', el('a', { href: info.link, target: '_blank', rel: 'noopener noreferrer', text: 'NVD' })) : null) : null,
            info.release_time ? el('p', { class: 'muted', text: 'released ' + info.release_time }) : null,
            Array.isArray(info.notes) && info.notes.length ? el('details', {}, el('summary', { text: 'Notes of the release' }), info.notes.map(n => el('p', { class: 'wrap', text: n }))) : null);
        body.replaceChildren(facts, el('div', { class: 'row' },
            el('span', { class: 'muted', text: (t.total === 0 ? 'nothing found' : (t.offset + 1) + ' - ' + (t.offset + t.rows.length) + ' of ' + t.total) + left }),
            t.offset > 0 ? el('button', { type: 'button', text: 'Previous', onclick: () => run(async () => { offset = Math.max(0, offset - PANW_LIMIT); await load(); }) }) : null,
            t.offset + t.rows.length < t.total ? el('button', { type: 'button', text: 'Next', onclick: () => run(async () => { offset += PANW_LIMIT; await load(); }) }) : null),
            t.rows.length ? panwRows(t, src.id) : null);
    }
    main(el('h2', { text: 'PANW data' }), el('p', { class: 'muted', text: 'Public data of Palo Alto Networks, kept by this installation - the same for every user.' }), tabs,
        el('div', { class: 'card' }, el('h2', { text: src.title }), el('p', { class: 'muted', text: src.description }), el('p', { text: state })),
        src.key_ok && !refused.length ? [el('form', { class: 'card', onsubmit: (ev) => { ev.preventDefault(); run(async () => { offset = 0; try { await load(); } catch (e) { body.replaceChildren(); throw e; } }); } },
            el('div', { class: 'row' }, filterNodes, el('button', { class: 'primary', type: 'submit', text: 'Ask' })), body)] : []);
}

// administrators: update (run of the installation), upload (zip of type=panw-data pack), back to the image, last run
function panwAdminPart(list, src) {
    const full = el('input', { type: 'checkbox' });
    const file = el('input', { type: 'file', accept: '.zip', required: true });
    const refused = (src.hosts || []).filter(h => h.refused);
    const reload = async (msg) => { await showPanwData(src.id); if (msg) message(msg); };
    const last = (src.runs || [])[0];
    return el('div', {}, el('h3', { text: 'Update (admin)' }),
        el('p', { class: 'muted', text: 'Downloads from ' + (src.hosts || []).map(h => h.host).join(', ') + ' (network for runs, the host on the allow list). Without internet: on a computer with internet '
            + 'pan-os-php type=panw-data source=' + src.id + ' update, then pack=<file.zip> - and upload the zip here.' }),
        refused.length ? el('p', { class: 'muted', text: 'Update not possible now: ' + refused.map(h => h.refused).join('; ') }) : null,
        el('div', { class: 'row' },
            el('button', { type: 'button', disabled: refused.length > 0, text: 'Update now', onclick: () => run(async () => {
                await api('POST', 'panw-data/' + encodeURIComponent(src.id) + '/runs', { full: full.checked }); await reload('update queued - see the last run below');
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
            last.error ? ' ' + last.error : '', ' ', last.state === 'done' || last.state === 'failed'
                ? el('a', { href: API + '/projects/' + list.pid + '/runs/' + last.jid + '/files/run.log', text: 'run.log' }) : null,
            last.state === 'queued' || last.state === 'running' ? el('button', { type: 'button', text: 'Refresh', onclick: () => run(() => showPanwData(src.id)) }) : null) : null);
}
