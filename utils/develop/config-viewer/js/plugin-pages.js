/*
 * pan-os-php config viewer - browser part, pages of plug-ins (interface 2): forms, tables, approval steps, matrices,
 * reports; global pages of plug-ins (#page=plugin&key=…) and the links to them (anchors).
 * Part of app.js in a file of its own: declarations only (functions, constants) - nothing runs when the file is
 * loaded. index.html loads the parts before app.js, which holds the helpers, the viewer / editor and the start.
 */
'use strict';

// ---------------------------------------------------------------- pages of plug-ins (interface 2)
// The plug-in describes its blocks; the viewer draws them - a plug-in brings no script for the page. Form: typed fields,
// value = stored value, else the default of the plug-in; the hint of the plug-in (e.g. "tenant A: …") below the field.
function pluginPageCard(base, key, meta) {
    const body = el('div', {}, el('p', { class: 'muted', text: 'loading…' }));
    const card = el('div', { class: 'card' }, el('h2', { text: meta.title }), body);
    // a global page: its own address (plugin-pages/<key>) and the parameters of the page
    const path = meta.path || (base + '/pages/' + key);
    const load = () => run(async () => {
        const pg = await api('GET', path + (meta.query ? '?' + meta.query : ''));
        body.replaceChildren(pg.text ? el('p', { class: 'muted', text: pg.text }) : '',
            ...pg.blocks.map(b => b.kind === 'report' ? pluginReportBlock(path, meta.query || '', b, load)
                : b.kind === 'table' ? pluginTableBlock(base, key, b, pg.write, load)
                : b.kind === 'matrix' ? pluginMatrixBlock(base, key, b, load)
                : b.kind === 'approval' ? pluginApprovalBlock(base, key, b, pg.write, load) : pluginFormBlock(base, key, b, pg.write, load)));
    });
    load();
    return card;
}

function pluginFormBlock(base, key, b, canWrite, reload) {
    const inputs = {}, errs = {};
    const stored = b.saved_at !== null;
    const rows = b.fields.map(f => {
        const d = b.defaults[f.name] || {};
        const v = stored ? b.values[f.name] : d.value;
        const input = pluginInput(f, v, false);
        input.disabled = !canWrite;
        inputs[f.name] = input;
        errs[f.name] = el('div', { class: 'fielderror' });
        return el('div', { class: 'pfield' }, el('label', {}, f.label + (f.required ? ' *' : ''), input),
            d.hint ? el('div', { class: 'muted', text: d.hint }) : null, f.help ? el('div', { class: 'muted', text: f.help }) : null, errs[f.name]);
    });
    const formErr = el('div', { class: 'fielderror' });
    const valueOf = f => inputs[f.name].valueOf2();
    const save = () => run(async () => {
        Object.values(errs).forEach(e => e.textContent = ''); formErr.textContent = '';
        const values = {}; b.fields.forEach(f => { values[f.name] = valueOf(f); });
        try {
            await api('PUT', base + '/pages/' + key + '/blocks/' + b.name, { values });
        } catch (e) {
            if (e.fields) { Object.entries(e.fields).forEach(([k, m]) => { (errs[k] || formErr).textContent = m; }); throw new Error(b.title + ': ' + e.message); }
            throw e;
        }
        message(b.title + ': saved'); reload();
    });
    return el('div', { class: 'pblock' }, el('h3', { text: b.title }), b.text ? el('p', { class: 'muted', text: b.text }) : null,
        b.error ? el('div', { class: 'fielderror', text: b.error }) : null,
        el('div', { class: 'pfields' }, rows), formErr,
        el('div', { class: 'row' }, canWrite ? el('button', { class: 'primary', type: 'button', text: 'Save', onclick: save }) : null,
            el('span', { class: 'muted', text: stored ? 'saved by ' + (b.saved_by || '?') + ', ' + fmtTime(b.saved_at) : 'not saved yet - the values shown are the defaults of the plug-in' })));
}

// an input for a value of a field (form) or a cell (table); list: one entry per line (form) / separated by , (table)
function pluginInput(f, v, inTable) {
    let input;
    if (f.type === 'select' || f.type === 'file') {
        // file: a project file of a kind (the options are the files of the project) - upload one under "Project files"
        // a file: the time of its upload with the name (two uploads can have one name)
        const times = f.times || {};
        input = el('select', {}, f.required && f.type === 'select' ? null : el('option', { value: '', text: f.type === 'file' ? '- choose a file -' : '-' }),
            Object.entries(f.options || {}).map(([o, label]) => { const x = el('option', { value: o, text: label + (times[o] ? ' (' + fmtTime(times[o]) + ')' : '') }); x.selected = o === v; return x; }));
    } else if (f.type === 'images') {
        // pan-os-php images of the installation (VIEWER_RUN_IMAGES) and the one of the viewer: one or more - a check box
        // each (a list with several selected entries is easily read as "one chosen"). The field sits in a <label>: a
        // click on the text of an entry toggles that entry, not the first box of the label
        const boxes = Object.entries(f.options || {}).map(([o, label]) => {
            const box = el('input', { type: 'checkbox', value: o }); box.checked = Array.isArray(v) && v.includes(o);
            return el('span', { class: 'imagecheck', onclick: e => { if (e.target !== box) { e.preventDefault(); if (!box.disabled) box.checked = !box.checked; } } }, box, ' ', label);
        });
        input = el('div', { class: 'imagechecks' }, boxes);
        Object.defineProperty(input, 'disabled', { set: x => boxes.forEach(b => { b.firstChild.disabled = x; }) });
    } else if (f.type === 'bool') {
        input = el('input', { type: 'checkbox' }); input.checked = v === true;
    } else if (f.type === 'list' && !inTable) {
        input = el('textarea', { rows: 4, placeholder: 'one ' + (f.item === 'text' ? 'entry' : f.item) + ' per line' }); input.value = Array.isArray(v) ? v.join('\n') : '';
    } else {
        input = el('input', { type: f.type === 'int' || f.type === 'asn' ? 'number' : 'text', maxlength: f.type === 'list' ? 20000 : (f.max || 300),
            placeholder: f.type === 'list' ? 'a, b, …' : ({ ipv4: 'a.b.c.d', 'ipv4-cidr': 'a.b.c.d/n', 'ipv6-cidr': 'x::/n', asn: 'AS number', hostname: 'host.example.com' }[f.type] || '') });
        input.value = v === null || v === undefined ? '' : Array.isArray(v) ? v.join(', ') : String(v);
    }
    input.valueOf2 = () => f.type === 'bool' ? input.checked
        : f.type === 'images' ? [...input.querySelectorAll('input:checked')].map(x => x.value)
        : f.type === 'list' ? input.value.split(inTable ? ',' : '\n').map(x => x.trim()).filter(x => x !== '') : input.value;
    return input;
}
// a column with "lines": one entry per line - a list, or a text with line breaks
const pluginLines = v => v === null || v === undefined || v === '' ? [] : Array.isArray(v) ? v.map(String) : String(v).split('\n');
// in the table: the first 8 lines, the rest under "details" (a click on the row)
const PLUGIN_LINES_MAX = 8;
function pluginLinesCell(v) {
    const lines = pluginLines(v);
    return el('td', { class: 'plines', title: lines.join('\n') }, lines.slice(0, PLUGIN_LINES_MAX).map(l => el('div', { text: l })),
        lines.length > PLUGIN_LINES_MAX ? el('div', { class: 'muted', text: '… ' + (lines.length - PLUGIN_LINES_MAX) + ' more - details' }) : null);
}
const pluginShow = v => v === null || v === undefined ? '' : Array.isArray(v) ? v.join(', ') : v === true ? 'yes' : v === false ? 'no' : String(v);

// approval of a plan of a plug-in: the areas of the newest plan (the result of a run), approved / rejected one by one;
// bound to that plan - a new plan starts without decisions. The run that needs it starts only when all are approved.
function pluginApprovalBlock(base, key, b, canWrite, reload) {
    const errs = {}, notes = {};
    const decide = (id, decision) => run(async () => {
        Object.values(errs).forEach(e => e.textContent = '');
        try {
            await api('PUT', base + '/pages/' + key + '/blocks/' + b.name, { decisions: { [id]: { decision, note: notes[id] ? notes[id].value : '' } } });
        } catch (e) {
            if (e.fields) { Object.entries(e.fields).forEach(([k, m]) => { if (errs[k]) errs[k].textContent = m; }); throw new Error(b.title + ': ' + e.message); }
            throw e;
        }
        reload();
    });
    const badge = a => a.decision === 'approve' ? el('span', { class: 'badge ok', text: 'approved' }) : a.decision === 'reject' ? el('span', { class: 'badge warn', text: 'rejected' })
        : el('span', { class: 'badge', text: 'open' });
    const rows = b.areas.map(a => {
        errs[a.id] = el('div', { class: 'fielderror' });
        notes[a.id] = el('input', { maxlength: 300, placeholder: 'note', value: a.note || '' }); notes[a.id].disabled = !canWrite;
        return el('tr', {}, el('td', {}, el('strong', { text: a.title }), a.summary ? el('div', { class: 'muted', text: a.summary }) : null),
            el('td', { text: a.count === null ? '' : String(a.count) }),
            el('td', {}, badge(a), a.by ? el('div', { class: 'muted', text: a.by + ', ' + fmtTime(a.at) }) : null),
            el('td', {}, notes[a.id], errs[a.id]),
            el('td', {}, canWrite ? [el('button', { type: 'button', text: 'Approve', onclick: () => decide(a.id, 'approve') }), ' ',
                el('button', { type: 'button', class: 'danger', text: 'Reject', onclick: () => decide(a.id, 'reject') }), ' ',
                a.decision ? el('button', { type: 'button', text: 'Clear', onclick: () => decide(a.id, 'clear') }) : null] : null));
    });
    const done = b.areas.filter(a => a.decision === 'approve').length;
    return el('div', { class: 'pblock' }, el('h3', { text: b.title }), b.text ? el('p', { class: 'muted', text: b.text }) : null,
        b.error ? el('div', { class: 'fielderror', text: b.error }) : null,
        b.plan === null ? el('p', { class: 'muted', text: 'No plan yet - start the run "' + b.run_title + '" (Runs).' })
            : el('p', { class: 'muted', text: 'Plan: run ' + b.plan.jid.slice(0, 8) + ' by ' + (b.plan.by || '?') + ', ' + fmtTime(b.plan.finished) + ' (content ' + b.plan.hash + ')'
                + (b.four_eyes ? ' - four eyes: approved by another person than ' + (b.plan.by || '?') : '') }),
        b.areas.length ? el('div', { class: 'scmscroll' }, table(['Area', 'Entries', 'Decision', 'Note', ''], rows)) : null,
        b.plan !== null ? el('p', { class: b.complete ? 'notice' : 'muted', text: b.complete ? 'All ' + b.areas.length + ' areas approved - the run that needs this approval can start.'
            : done + ' of ' + b.areas.length + ' areas approved - the run that needs this approval starts only when all are.' }) : null);
}

// a table of a plug-in: its rows, editable columns; stored are the changes per row - the value of the plug-in below a
// changed cell; a filter for long tables (every MU IP pool, every tunnel)
function pluginTableBlock(base, key, b, canWrite, reload) {
    const cells = {}, errs = {}, trs = [];
    // a long value is cut in its cell: the whole of it in the tooltip, and every column of a row in full in the panel
    // under the table (a click on the row or on "details"; again: closed)
    const panel = el('div', { class: 'pdetails', hidden: true });
    let shown = null;
    const showRow = (tr, r) => {
        if (shown) shown.classList.remove('pshown');
        if (shown === tr) { shown = null; panel.hidden = true; return; }
        shown = tr; tr.classList.add('pshown');
        panel.replaceChildren(el('div', { class: 'row' }, el('strong', { text: 'Row in full' }),
                el('button', { class: 'small', type: 'button', text: 'close', onclick: () => showRow(tr, r) })),
            el('dl', {}, b.fields.map(f => [el('dt', { text: f.label }), el('dd', { text: (f.lines ? pluginLines(r.value[f.name]).join('\n') : pluginShow(r.value[f.name])) || '-' })]).flat()));
        panel.hidden = false;
        panel.scrollIntoView({ block: 'nearest' });
    };
    const formErr = el('div', { class: 'fielderror' });
    const head = el('tr', {}, b.fields.map(f => el('th', { text: f.label + (f.edit ? ' ✎' : ''), title: f.help || '' })), el('th', {}));
    const body = el('tbody', {}, b.rows.map(r => {
        const rowErr = el('div', { class: 'fielderror' });
        errs[r.key] = rowErr;
        const toggle = el('button', { class: 'small', type: 'button', text: 'details', title: 'every column of the row in full, under the table' });
        const tr = el('tr', {}, b.fields.map(f => {
            if (!f.edit && f.lines) return pluginLinesCell(r.value[f.name]);
            if (!f.edit) return el('td', { text: pluginShow(r.value[f.name]), title: pluginShow(r.value[f.name]) });
            const input = pluginInput(f, r.value[f.name], true);
            input.disabled = !canWrite;
            cells[r.key + '/' + f.name] = { f, input };
            errs[r.key + '/' + f.name] = el('div', { class: 'fielderror' });
            const changed = r.changed.includes(f.name);
            return el('td', { class: changed ? 'pchanged' : '' }, input,
                changed ? el('div', { class: 'muted', text: 'source: ' + (pluginShow(r.source[f.name]) || '-') }) : null, errs[r.key + '/' + f.name]);
        }), el('td', {}, toggle, rowErr));
        tr.classList.add('pclick');
        toggle.addEventListener('click', ev => { ev.stopPropagation(); showRow(tr, r); });
        // a click on the row, not on an input of an editable column (or a selection of text)
        tr.addEventListener('click', ev => {
            if (ev.target.closest('input, select, textarea, button, a, label') || String(window.getSelection()) !== '') return;
            showRow(tr, r);
        });
        tr.searchText = (r.key + ' ' + b.fields.map(f => pluginShow(r.value[f.name])).join(' ')).toLowerCase();
        trs.push(tr);
        return tr;
    }));
    const filter = el('input', { placeholder: 'filter', class: 'narrow' });
    const count = el('span', { class: 'muted', text: b.rows.length + ' rows' });
    filter.addEventListener('input', () => {
        const q = filter.value.trim().toLowerCase(); let n = 0;
        trs.forEach(tr => { tr.hidden = q !== '' && !tr.searchText.includes(q); if (!tr.hidden) n++; });
        count.textContent = (q === '' ? '' : n + ' of ') + b.rows.length + ' rows';
    });
    const save = () => run(async () => {
        Object.values(errs).forEach(e => e.textContent = ''); formErr.textContent = '';
        const rows = {};
        Object.entries(cells).forEach(([id, c]) => { const [k] = [id.slice(0, id.lastIndexOf('/'))]; (rows[k] = rows[k] || {})[c.f.name] = c.input.valueOf2(); });
        try {
            await api('PUT', base + '/pages/' + key + '/blocks/' + b.name, { rows });
        } catch (e) {
            if (e.fields) { Object.entries(e.fields).forEach(([k, m]) => { (errs[k] || formErr).textContent = m; }); throw new Error(b.title + ': ' + e.message); }
            throw e;
        }
        message(b.title + ': saved'); reload();
    });
    return el('div', { class: 'pblock' }, el('h3', { text: b.title }), b.text ? el('p', { class: 'muted', text: b.text }) : null,
        b.error ? el('div', { class: 'fielderror', text: b.error }) : null,
        el('div', { class: 'row' }, filter, count),
        el('div', { class: 'scmscroll' }, el('table', { class: 'ptable' }, el('thead', {}, head), body)), panel, formErr,
        el('div', { class: 'row' }, canWrite && b.rows.length ? el('button', { class: 'primary', type: 'button', text: 'Save', onclick: save }) : null,
            el('span', { class: 'muted', text: b.saved_at ? 'changes saved by ' + (b.saved_by || '?') + ', ' + fmtTime(b.saved_at) : 'no changes yet - the values are the ones of the plug-in' })));
}

// a matrix of a plug-in (read only): rows x columns, a state per cell - e.g. configurations x pan-os-php images. A cell can
// name a run of the project: its files open in a tab (js/run-file.js)
const PLUGIN_MATRIX_BADGE = { ok: 'badge ok', fail: 'badge warn', warn: 'badge dirty', old: 'badge dirty', running: 'badge', none: '' };
// a time of a matrix (cell / row): short, in the time of the browser
function pluginMatrixTime(ts) {
    return ts ? new Date(ts * 1000).toLocaleString([], { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' }) : '';
}

// what the last start from a matrix did, shown once after the page is drawn again: block => text
const pluginMatrixNotes = {};

function pluginMatrixBlock(base, key, b, reload) {
    const pid = decodeURIComponent(base.split('/')[1]);
    const id = base + '/' + key + '/' + b.name;
    // a run of a cell / the runs of an action: the server computes the matrix again and starts what it offers now
    const start = (body, what) => run(async () => {
        const r = await api('POST', base + '/pages/' + key + '/blocks/' + b.name + '/run', body);
        // an action that saves project files (e.g. diff filters)
        if (r.saved !== undefined) {
            pluginMatrixNotes[id] = { ok: r.errors.length === 0, text: what + ': ' + r.saved + ' project file(s) saved' + (r.files.length ? ' (' + r.files.map(f => f.name).join(', ') + ')' : '')
                + (r.removed ? ', ' + r.removed + ' removed' : '') + (r.errors.length ? ' - ' + r.errors.join('; ') : '') };
            reload();
            return;
        }
        if (r.deleted !== undefined) {
            pluginMatrixNotes[id] = { ok: r.errors.length === 0, text: what + ': ' + r.deleted + ' run(s) deleted' + (r.kept ? ', ' + r.kept + ' kept (still open / not allowed)' : '')
                + (r.errors.length ? ' - ' + r.errors.join('; ') : '') };
            reload();
            return;
        }
        pluginMatrixNotes[id] = { ok: r.errors.length === 0, text: what + ': ' + r.started.length + ' run(s) started'
            + (r.waiting ? ' (' + r.waiting + ' wait for room in the queue - they start by themselves)' : '')
            + (r.not_started ? ', ' + r.not_started + ' not started' : '') + (r.errors.length ? ' - ' + r.errors.join('; ') : '') };
        reload();
    });
    const text = c => (c.text || c.state) + (c.at ? ' ' + pluginMatrixTime(c.at) : '');
    const links = c => {
        // the log of a failed run opens with the search for its errors
        const a = (c.run ? c.files : []).map(f => el('a', { href: runFileLink(pid, c.run, f, c.state === 'fail' && /\.log$/.test(f) ? RUN_FILE_PRESETS[0][1] : null), target: '_blank', rel: 'noopener',
            title: 'open ' + f + ' in a new tab', text: f.split('/').pop() }));
        // a finished diff run: its differences by object (in a new tab)
        if (c.diff) a.unshift(el('a', { href: diffViewLink(pid, c.run), target: '_blank', rel: 'noopener', title: 'the differences by object, in a new tab', text: 'diff view' }));
        // the figures of the two runs of the cell compared (the compare of the list of runs, in a new tab)
        if (c.compare) a.push(el('a', { href: location.pathname + '#' + new URLSearchParams({ p: pid, stats: c.compare[0], other: c.compare[1] }).toString(),
            target: '_blank', rel: 'noopener', title: 'compare the figures of the two runs in a new tab', text: 'stats' }));
        return a.length ? el('div', { class: 'matrixfiles' }, a) : null;
    };
    const cell = (r, col, c) => el('td', { title: (c.title || '') + (c.at ? (c.title ? ' - ' : '') + fmtTime(c.at) : '') || null },
        c.state === 'none' && !c.text ? el('span', { class: 'muted', text: '-' }) : el('span', { class: PLUGIN_MATRIX_BADGE[c.state] || 'badge', text: text(c) }),
        c.action ? [' ', el('button', { type: 'button', class: 'small', text: c.action, title: 'start the run of this cell',
            onclick: () => start({ row: r.key, column: col.key }, r.label + ' / ' + col.label) })] : null,
        links(c));
    const sub = r => [r.sub, r.at ? pluginMatrixTime(r.at) : ''].filter(x => x).join(' - ');
    // an action starts runs, deletes runs (with their result files - always asked) or saves project files (a file of the
    // same name and kind is replaced - asked)
    const actions = (b.actions || []).map(a => el('button', { type: 'button', class: a.kind === 'delete' ? 'danger' : null, text: a.label + ' (' + a.count + ')', title: a.title || null, disabled: a.count === 0,
        onclick: () => {
            const ask = a.kind === 'delete' ? a.label + ': delete ' + a.count + ' run(s) with their result files?'
                : a.kind === 'files' ? a.label + ': save ' + a.count + ' project file(s)? A project file of the same name and kind is replaced.'
                : (a.count > 1 ? a.label + ': start ' + a.count + ' runs?' : null);
            if (ask && !confirm(ask)) return;
            start({ action: a.name }, a.label);
        } }));
    const note = pluginMatrixNotes[id];
    delete pluginMatrixNotes[id];
    const node = el('div', { class: 'pblock' }, el('h3', { text: b.title }), b.text ? el('p', { class: 'muted', text: b.text }) : null,
        b.error ? el('div', { class: 'fielderror', text: b.error }) : null,
        b.note ? el('p', { class: 'notice', text: b.note }) : null,
        note ? el('p', { class: note.ok ? 'notice' : 'fielderror', text: note.text }) : null,
        actions.length ? el('div', { class: 'row' }, actions) : null,
        b.rows.length === 0 ? (b.error ? null : el('p', { class: 'muted', text: 'nothing to show yet' })) :
        el('div', { class: 'tablewrap' }, el('table', { class: 'plain matrix' },
            el('thead', {}, el('tr', {}, el('th', { text: '' }), b.columns.map(c => el('th', { text: c.label, title: c.title || null })))),
            el('tbody', {}, b.rows.map(r => el('tr', {}, el('td', { class: 'wrap' }, el('b', { text: r.label }), sub(r) ? el('div', { class: 'muted', text: sub(r) }) : null),
                r.cells.map((c, i) => cell(r, b.columns[i], c))))))));
    // while a run of the matrix runs: drawn again every 10 seconds, as long as the page is shown
    if (b.rows.some(r => r.cells.some(c => c.state === 'running')))
        setTimeout(() => { if (node.isConnected) reload(); }, 10000);
    return node;
}

// ---------------------------------------------------------------- reports of plug-ins (block kind report) and global pages
// The plug-in builds sections (facts, tables, notes) as data; the viewer draws them. A cell is a text or { text, href,
// title, class, download (a file of the Updates page of the support portal: the download button of PANW data), licences
// (the licence files of a device: Fetch / Zip) }. Actions: buttons the server runs (with one of the user's API keys when
// the action asks for one); exports: the report as a file.

// the message of the last action of a report, shown once after the page is drawn again: path/block => text
const pluginReportMsg = new Map();

function pluginReportCell(v, tr) {
    if (v === null || v === undefined || typeof v !== 'object') return el('span', { text: String(v === null || v === undefined ? '' : v) });
    const cls = v.class ? 'plugin-report-' + v.class : '';
    const parts = [];
    if (v.href) parts.push(el('a', Object.assign({ href: v.href, text: v.text, title: v.title || '', class: cls },
        /^https:\/\//.test(v.href) ? { target: '_blank', rel: 'noopener noreferrer' } : {})));
    else if (v.text !== '') parts.push(el('span', { text: v.text, title: v.title || '', class: cls }));
    // a file of the Updates page: the same download button as on the Updates page (into the viewer, for every user)
    if (v.download) {
        const holder = tr || el('div', {});
        const dl = panwDownloads(() => ({ csp: v.download.csp || '', kind: v.download.kind, content: v.download.content }), null, () => holder.isConnected);
        // the cell of the Updates page (it repaints itself), shown inline next to the text
        const td = dl.cell({ file: v.download.file, version: v.download.version }, holder);
        td.classList.add('plugin-report-download');
        parts.push(td);
        dl.refresh().catch(() => {});
    }
    // the licence files of a device: Fetch (from the portal, into the user's copy) and Zip
    if (v.licences) parts.push(panwLicences(v.licences.csp, v.licences.serial, v.licences.at || '', null, null).node);
    return el('span', {}, ...parts);
}

function pluginReportBlock(path, query, b, reload) {
    const qs = (extra) => {
        const u = new URLSearchParams(query || '');
        for (const [k, v] of Object.entries(extra || {})) u.set(k, v);
        const t = u.toString();
        return t ? '?' + t : '';
    };
    const r = b.report || {};
    const msgKey = path + '/' + b.name;
    const msg = el('span', {});
    if (pluginReportMsg.has(msgKey)) { msg.replaceChildren(el('span', { class: 'muted', text: pluginReportMsg.get(msgKey) })); pluginReportMsg.delete(msgKey); }
    const keys = b.keys || [];
    const keyPick = keys.length ? el('select', { title: 'one of your API keys (Account, My API keys) - the plug-in never gets the key' },
        keys.map(k => el('option', { value: k.kid, text: k.label + ' - ' + k.target + (k.port ? ':' + k.port : '') + (k.project ? ' (used by this project)' : '') }))) : null;
    const actions = (b.actions || []).map(a => {
        const inputs = {};
        const fields = Object.entries(a.fields || {}).map(([n, label]) => {
            const sel = el('select', {}, ((r.options || {})[n] || []).map(o => el('option', { value: o.value, text: o.label })));
            inputs[n] = sel;
            return el('label', {}, label + ' ', sel);
        });
        const btn = el('button', { type: 'button', text: a.label, title: a.title || '' });
        btn.addEventListener('click', async () => {
            if (a.key && !keyPick) { msg.replaceChildren(el('span', { class: 'error', text: 'no API key of yours - Account, My API keys' })); return; }
            if (a.confirm && !confirm(a.confirm)) return;
            btn.disabled = true;
            msg.replaceChildren(el('span', { class: 'panw-row-state', text: a.label + ' …' }));
            try {
                const res = await api('POST', path + '/blocks/' + b.name + '/action' + qs(), { action: a.name, kid: a.key ? keyPick.value : '',
                    values: Object.fromEntries(Object.entries(inputs).map(([n, sel]) => [n, sel.value])) });
                pluginReportMsg.set(msgKey, res.message || 'done');
                reload();
            } catch (e) {
                msg.replaceChildren(el('span', { class: 'error', text: (e && e.message) || String(e) }));
                btn.disabled = false;
            }
        });
        return el('span', { class: 'row' }, ...fields, btn);
    });
    const exports = (b.formats || []).map(f => el('a', { class: 'button', download: '', text: 'Export ' + f.toUpperCase(),
        href: API + '/' + path + '/blocks/' + b.name + '/export' + qs({ format: f }) }));
    const summary = Object.keys(r.summary || {}).length ? el('table', { class: 'plain' }, el('tbody', {},
        el('tr', {}, Object.keys(r.summary).map(k => el('th', { text: k.replace(/_/g, ' ') }))),
        el('tr', {}, Object.values(r.summary).map(v => el('td', { text: v }))))) : null;
    const sections = (r.sections || []).map(s => {
        const facts = (s.facts || []).length ? el('table', { class: 'plain plugin-report-facts' }, el('tbody', {},
            s.facts.map(f => el('tr', {}, el('th', { text: f.label }), el('td', { class: 'wrap' }, pluginReportCell(f.value)))))) : null;
        let tbl = null;
        if (s.table) {
            const cols = Object.keys(s.table.columns || {});
            const rows = (s.table.rows || []).map(row => {
                const tr = el('tr', { class: row._class ? 'plugin-report-row-' + row._class : '' });
                // long texts wrap, short ones (versions, serial numbers) stay on one line
                const len = (v) => String(v && typeof v === 'object' ? v.text : (v === null || v === undefined ? '' : v)).length;
                tr.append(...cols.map(k => el('td', { class: len(row[k]) > 40 ? 'wrap' : 'nowrap' }, pluginReportCell(row[k], tr))));
                return tr;
            });
            tbl = rows.length ? el('div', { class: 'tablewrap' }, table(Object.values(s.table.columns), rows)) : el('p', { class: 'muted', text: 'none' });
        }
        return el('div', { class: 'plugin-report-section' + (s.class ? ' plugin-report-' + s.class : '') }, s.title ? el('h3', { text: s.title }) : null,
            s.text ? el('p', { class: 'muted', text: s.text }) : null, facts, tbl, ...(s.notes || []).map(n => el('p', { class: 'muted', text: n })));
    });
    return el('div', { class: 'plugin-report' }, el('h3', { text: b.title }), b.text ? el('p', { class: 'muted', text: b.text }) : null,
        b.error ? el('p', { class: 'error', text: b.error }) : null,
        actions.length || exports.length ? el('div', { class: 'row' }, keyPick, ...actions, ...exports, msg) : msg,
        summary, (r.notes || []).length ? el('ul', { class: 'muted' }, r.notes.map(n => el('li', { text: n }))) : null, ...sections);
}

// the global pages of plug-ins for an anchor (support-device: a device of the support portal, support-account: a CSP
// account): title and address of each
function pluginAnchors(anchor, params) {
    const pages = ((state.meta || {}).plugins || {}).pages || {};
    return Object.entries(pages).filter(([, pg]) => pg.scope === 'global' && pg.anchor === anchor)
        .map(([key, pg]) => ({ title: pg.title, href: '#' + new URLSearchParams(Object.assign({ page: 'plugin', key }, params)).toString() }));
}

// a global page of a plug-in: #page=plugin&key=<plugin>-<page>&<params of the page>
async function showPluginGlobalPage(key, h) {
    const meta = (((state.meta || {}).plugins || {}).pages || {})[key];
    if (!meta || meta.scope !== 'global') { main(el('p', { class: 'error', text: 'This page of a plug-in is not here (not installed or not licensed).' })); return; }
    const params = {};
    for (const n of meta.params || []) if (h.get(n)) params[n] = h.get(n);
    setPlace(Object.assign({ page: 'plugin', key }, params));
    main(pluginPageCard(null, key, Object.assign({}, meta, { path: 'plugin-pages/' + key, query: new URLSearchParams(params).toString() })));
}

