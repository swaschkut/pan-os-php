/*
 * pan-os-php config viewer - browser part, pages of plug-ins (interface 2): forms, tables, approval steps, reviews, matrices,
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
                : b.kind === 'approval' ? pluginApprovalBlock(base, key, b, pg.write, load)
                : b.kind === 'review' ? pluginReviewBlock(base, key, b, pg.write) : pluginFormBlock(base, key, b, pg.write, load)));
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
    const store = async () => {
        Object.values(errs).forEach(e => e.textContent = ''); formErr.textContent = '';
        const values = {}; b.fields.forEach(f => { values[f.name] = valueOf(f); });
        try {
            await api('PUT', base + '/pages/' + key + '/blocks/' + b.name, { values });
        } catch (e) {
            if (e.fields) { Object.entries(e.fields).forEach(([k, m]) => { (errs[k] || formErr).textContent = m; }); throw new Error(b.title + ': ' + e.message); }
            throw e;
        }
    };
    const save = () => run(async () => { await store(); message(b.title + ': saved'); reload(); });
    const title = el('h3', { text: b.title });
    const presets = base + '/pages/' + key + '/blocks/' + b.name + '/presets', noted = presets in pluginPresetNotes;
    const parts = [b.text ? el('p', { class: 'muted', text: b.text }) : null,
        b.error ? el('div', { class: 'fielderror', text: b.error }) : null,
        b.presets ? pluginPresets(presets, canWrite, stored, store, reload) : null,
        el('div', { class: 'pfields' }, rows), formErr,
        el('div', { class: 'row' }, canWrite ? el('button', { class: 'primary', type: 'button', text: 'Save', onclick: save }) : null,
            el('span', { class: 'muted', text: stored ? 'saved by ' + (b.saved_by || '?') + ', ' + fmtTime(b.saved_at) : 'not saved yet - the values shown are the defaults of the plug-in' }))];
    // settings that are set once: folded as soon as they are saved
    return b.folded && stored && !b.error ? el('details', { class: 'pblock pfold', open: noted }, el('summary', {}, title), ...parts) : el('div', { class: 'pblock' }, title, ...parts);
}

// templates of the settings of a form, of this user: for every project with this page; exported as a file for another user
// what the last click did, shown once after the page is drawn again: address => text
const pluginPresetNotes = {};
function pluginPresets(url, canWrite, stored, store, reload) {
    const pick = el('select'), file = el('input', { type: 'file', accept: '.json,application/json', hidden: true, 'aria-label': 'exported template' });
    let list = [];
    const chosen = () => list.find(x => x.sid === pick.value);
    const button = (text, title, onclick, cls) => el('button', { type: 'button', class: cls || null, text, title, onclick: () => run(onclick) });
    const load = button('Load', 'the settings of this project become the ones of the template', async () => {
        const t = chosen();
        if (stored && !(await ask('Load "' + t.name + '"? The settings of this project are replaced.', { ok: 'Load' }))) return;
        const r = await api('POST', url + '/' + t.sid);
        pluginPresetNotes[url] = ('"' + t.name + '" loaded' + (r.added.length ? ' - added to the project files: ' + r.added.join(', ') : '')
            + (r.images.length ? ' - left out, no image of this installation: ' + r.images.join(', ') : ''));
        reload();
    });
    const out = button('Export', 'the template as a file, for another user or another installation', async () => {
        const t = chosen();
        if (t.files.length && !(await ask('Export "' + t.name + '"? The file holds the content of: ' + t.files.join(', ') + '. Share it only with someone who may have them.', { ok: 'Export' }))) return;
        const a = el('a', { href: 'api.php/' + url + '/' + t.sid, download: '' });
        document.body.append(a); a.click(); a.remove();
    });
    const del = button('Delete', 'delete this template of mine', async () => {
        const t = chosen();
        if (await ask('Delete the template "' + t.name + '"?')) { await api('DELETE', url + '/' + t.sid); await show(); }
    }, 'danger');
    const show = async sid => {
        list = (await api('GET', url)).presets;
        pick.replaceChildren(...(list.length ? list.map(t => el('option', { value: t.sid, text: t.name })) : [el('option', { value: '', text: '- none yet -' })]));
        if (sid) pick.value = sid;
        pick.disabled = out.disabled = del.disabled = !list.length;
        load.disabled = !list.length || !canWrite;
    };
    const add = button('Save as template', canWrite ? 'saves the settings and keeps them with their files for my other projects' : 'the saved settings with their files, for my own projects', async () => {
        const name = ((await askText('Name of the template', '')) || '').trim();
        if (name === '') return;
        const replace = list.some(t => t.name === name);
        if (replace && !(await ask('Replace the template "' + name + '"?', { ok: 'Replace' }))) return;
        if (canWrite) await store();
        const r = await api('POST', url, { name, replace });
        if (!canWrite) { message('template "' + r.name + '" saved'); await show(r.sid); return; }
        pluginPresetNotes[url] = 'template "' + r.name + '" saved'; reload();
    });
    file.addEventListener('change', () => run(async () => {
        if (!file.files.length) return;
        const fd = new FormData(); fd.append('file', file.files[0]); file.value = '';
        const r = await api('POST', url + '/import', fd);
        message('template "' + r.name + '" imported');
        await show(r.sid);
    }));
    run(() => show());
    const note = pluginPresetNotes[url];
    delete pluginPresetNotes[url];
    return el('div', {}, note ? el('p', { class: 'notice', text: note }) : null, el('div', { class: 'row ppresets' }, field('My templates', pick), load, out, del, add, button('Import', 'a template another user exported', async () => file.click()), file));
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

// review of the result of a run of a plug-in (the operations of a plan): every item with before / after, ticked =
// approved. Ticks are changes on the page until "Save approvals"; ticking takes the items an item needs with it,
// unticking the items that need it. Bound to that result - a new one starts without approvals. What is open, the filter
// and the unsaved ticks survive the redraw after a save.
const pluginReviewKeep = new Map();
function pluginReviewBlock(base, key, b, canWrite) {
    const id = base + '/' + key + '/' + b.name;
    const prev = pluginReviewKeep.get(id);
    const keep = prev && prev.token === b.token ? prev : { token: b.token, open: null, filter: '', pending: {} };
    pluginReviewKeep.set(id, keep);
    // four eyes: the person who made the result does not approve it (the server refuses it as well) - taking back is possible
    const planner = !!(b.plan && b.four_eyes && b.plan.by === state.user);
    const byId = Object.fromEntries(b.items.map(i => [i.id, i]));
    const dependents = {}; b.items.forEach(i => i.needs.forEach(n => (dependents[n] = dependents[n] || []).push(i.id)));
    const can = b.items.filter(i => i.locked === null);
    Object.keys(keep.pending).forEach(k => { if (!byId[k] || byId[k].locked !== null || keep.pending[k] === (byId[k].approved !== null)) delete keep.pending[k]; });
    const on = i => i in keep.pending ? keep.pending[i] : byId[i].approved !== null;
    const set = (i, v) => {
        if (!byId[i] || byId[i].locked !== null || on(i) === v) return;
        if (v === (byId[i].approved !== null)) delete keep.pending[i]; else keep.pending[i] = v;
        if (v) byId[i].needs.forEach(n => set(n, true)); else (dependents[i] || []).forEach(d => set(d, false));
    };
    // areas (first part of the group) and groups, in the order of the items
    const areas = []; const seen = {};
    b.items.forEach(i => {
        const a = i.group[0], g = i.group.slice(1).join(' \u00b7 ') || a;
        if (!seen[a]) { seen[a] = { name: a, groups: [], g: {} }; areas.push(seen[a]); }
        if (!seen[a].g[g]) { seen[a].g[g] = { name: g, key: a + '\n' + g, items: [] }; seen[a].groups.push(seen[a].g[g]); }
        seen[a].g[g].items.push(i);
    });
    if (keep.open === null) { keep.open = new Set(); areas.forEach(a => { keep.open.add(a.name); a.groups.forEach(g => { if (g.items.length <= 25) keep.open.add(g.key); }); }); }

    const boxes = [], counters = [];
    const status = el('span', { class: 'muted' }), count = el('strong', {});
    const saveBtn = el('button', { type: 'button', class: 'primary', text: 'Save approvals' }), dropBtn = el('button', { type: 'button', text: 'Discard changes' });
    const paint = () => {
        boxes.forEach(x => x());
        counters.forEach(x => x());
        const n = can.filter(i => on(i.id)).length, changes = Object.keys(keep.pending).length, waits = b.items.length - can.length;
        count.textContent = n + ' of ' + can.length + ' approved' + (waits ? ' \u00b7 ' + waits + ' can not be approved' : '');
        saveBtn.disabled = !changes; dropBtn.disabled = !changes;
        status.textContent = changes ? changes + ' change' + (changes === 1 ? '' : 's') + ' not saved yet' : (b.saved_by ? 'saved by ' + b.saved_by + ', ' + fmtTime(b.saved_at) : '');
    };
    const tri = (box, ids) => () => { const n = ids.filter(on).length; box.checked = n === ids.length && n > 0; box.indeterminate = n > 0 && n < ids.length; box.disabled = !canWrite || !ids.length || (planner && n === 0); };
    const text = v => v === null ? '(not set)' : Array.isArray(v) ? (v.length ? v.join('\n') : '(empty list)') : v;
    // two lists of plain values: what leaves is struck through, what comes is bold, what stays is muted
    const cells = (before, after) => {
        if (!Array.isArray(before) || !Array.isArray(after))
            return [el('td', { class: 'rvv rvbefore', text: text(before) }), el('td', { class: 'rvv rvafter', text: text(after) })];
        const part = (own, other, cls) => own.length ? own.flatMap((x, n) => [n ? '\n' : null, el('span', { class: other.includes(x) ? 'muted' : cls, text: x })]) : ['(empty list)'];
        return [el('td', { class: 'rvv rvbefore' }, part(before, after, 'rvrm')), el('td', { class: 'rvv rvafter' }, part(after, before, 'rvad'))];
    };
    const itemNode = i => {
        const box = el('input', { type: 'checkbox', 'aria-label': (i.badge + ' ' + i.title).trim() + (i.locked ? ' - can not be approved' : '') });
        const who = el('span', { class: 'muted' });
        if (i.locked !== null) box.disabled = true;
        else {
            box.addEventListener('change', () => { set(i.id, box.checked); paint(); });
            boxes.push(() => { box.checked = on(i.id); box.disabled = !canWrite || (planner && !box.checked); node.classList.toggle('rvoff', !box.checked);
                who.textContent = i.id in keep.pending ? (keep.pending[i.id] ? 'ticked - not saved yet' : 'unticked - not saved yet') : i.approved ? 'approved by ' + i.approved.by + ', ' + fmtTime(i.approved.at) : ''; });
        }
        const detail = i.fields.length ? el('div', { class: 'scmscroll' }, el('table', { class: 'rvtable' }, el('tr', {}, el('th', { text: 'Field' }), el('th', { text: 'Today' }), el('th', { text: 'After' })),
                i.fields.map(f => f.kept ? el('tr', { class: 'rvkept' }, el('td', { class: 'rvk', text: f.name }), el('td', { class: 'rvv', text: text(f.before) }), el('td', { class: 'rvv', text: 'not changed - the value of today is kept' }))
                    : el('tr', {}, el('td', { class: 'rvk' }, f.name, f.hint ? el('span', { class: 'muted', text: ' (' + f.hint + ')' }) : null), cells(f.before, f.after)))))
            : i.values.length ? el('div', { class: 'scmscroll' }, el('table', { class: 'rvtable' }, el('tr', {}, el('th', { text: 'Field' }), el('th', { text: i.values_title })),
                i.values.map(f => el('tr', {}, el('td', { class: 'rvk', text: f.name }), el('td', { class: 'rvv rvafter', text: text(f.value) }))))) : null;
        const notes = [].concat(i.needs.length ? ['needs ' + i.needs.join(', ')] : [], i.notes);
        const node = el('div', { class: 'rvitem' + (i.locked !== null ? ' rvlocked' : ''), 'data-text': (i.title + ' ' + i.text + ' ' + i.id + ' ' + i.fields.map(f => f.name).join(' ')).toLowerCase() },
            box, el('div', { class: 'rvbody' },
                el('div', { class: 'rvline' }, i.badge ? el('span', { class: 'badge rv' + (i.tone || 'none'), text: i.badge }) : null, el('strong', { text: i.title }), el('span', { class: 'muted rvid', text: i.id }),
                    i.text ? el('span', { class: 'muted', text: i.text }) : null, who),
                i.locked !== null ? el('div', { class: 'fielderror', text: 'Can not be approved: ' + i.locked }) : null, detail,
                notes.length ? el('div', { class: 'muted rvnote', text: notes.join(' \u00b7 ') }) : null));
        return node;
    };
    const fold = (cls, name, ids, openKey, fill) => {
        const box = el('input', { type: 'checkbox', 'aria-label': name });
        const n = el('span', { class: 'muted rvn' });
        const approvable = ids.filter(i => byId[i].locked === null);
        boxes.push(tri(box, approvable));
        counters.push(() => { n.textContent = approvable.filter(on).length + ' / ' + approvable.length + (ids.length > approvable.length ? ' (+' + (ids.length - approvable.length) + ' not approvable)' : ''); });
        box.addEventListener('click', e => e.stopPropagation());   // a tick in the summary does not fold the section
        box.addEventListener('change', () => { approvable.forEach(i => set(i, planner ? false : box.checked)); paint(); });
        const body = el('div', {});
        let filled = false;
        const d = el('details', { class: cls }, el('summary', {}, box, el('span', { text: name }), n), body);
        const ensure = () => { if (!filled) { filled = true; body.append(...fill()); paint(); filter(); } };
        d.ensure = ensure;
        d.addEventListener('toggle', () => { if (d.open) { keep.open.add(openKey); ensure(); } else keep.open.delete(openKey); });
        if (keep.open.has(openKey)) { d.open = true; filled = true; body.append(...fill()); }
        return d;
    };
    const folds = [];
    const tree = areas.map(a => fold('rvarea', a.name, a.groups.flatMap(g => g.items.map(i => i.id)), a.name,
        () => a.groups.map(g => { const f = fold('rvgrp', g.name, g.items.map(i => i.id), g.key, () => g.items.map(itemNode)); folds.push(f); return f; })));
    const filterIn = el('input', { type: 'search', placeholder: 'Filter by name / field', 'aria-label': 'Filter the items', value: keep.filter });
    const root = el('div', { class: 'pblock review' });
    // a filter looks into every group: the groups that are still closed are filled first
    const filter = () => {
        const f = keep.filter;
        root.querySelectorAll('.rvitem').forEach(x => x.classList.toggle('rvhide', !!f && !x.dataset.text.includes(f)));
        root.querySelectorAll('details.rvgrp').forEach(g => g.classList.toggle('rvhide', !!f && !g.querySelector('.rvitem:not(.rvhide)')));
        root.querySelectorAll('details.rvarea').forEach(a => a.classList.toggle('rvhide', !!f && !a.querySelector('.rvitem:not(.rvhide)')));
    };
    filterIn.addEventListener('input', () => { keep.filter = filterIn.value.trim().toLowerCase(); if (keep.filter) { tree.forEach(t => t.ensure()); folds.forEach(g => g.ensure()); } filter();
        // what the filter finds is shown: its group and area are opened
        if (keep.filter) root.querySelectorAll('details.rvarea:not(.rvhide), details.rvgrp:not(.rvhide)').forEach(d => { d.open = true; }); });
    const shown = () => keep.filter ? can.filter(i => (i.title + ' ' + i.text + ' ' + i.id + ' ' + i.fields.map(f => f.name).join(' ')).toLowerCase().includes(keep.filter)) : can;
    const redraw = nb => { root.replaceWith(pluginReviewBlock(base, key, nb, canWrite)); };
    saveBtn.addEventListener('click', () => run(async () => {
        const approve = Object.keys(keep.pending).filter(k => keep.pending[k]), clear = Object.keys(keep.pending).filter(k => !keep.pending[k]);
        let nb;
        try { nb = await api('PUT', base + '/pages/' + key + '/blocks/' + b.name, { plan: b.token, approve, clear }); }
        catch (e) { if (e.fields) throw new Error(b.title + ': ' + Object.entries(e.fields).slice(0, 5).map(([k, m]) => k + ' - ' + m).join('; ')); throw e; }
        keep.pending = {};
        redraw(nb);
        message(b.title + ': ' + approve.length + ' approved, ' + clear.length + ' taken back');
    }));
    dropBtn.addEventListener('click', () => { keep.pending = {}; paint(); });
    root.append(el('h3', { text: b.title }), b.text ? el('p', { class: 'muted', text: b.text }) : '',
        b.error ? el('div', { class: 'fielderror', text: b.error }) : '',
        b.plan === null ? el('p', { class: 'muted', text: 'Nothing to review yet - start the run "' + b.run_title + '".' })
            : el('p', { class: 'muted', text: 'Result: run ' + b.plan.jid.slice(0, 8) + ' by ' + (b.plan.by || '?') + ', ' + fmtTime(b.plan.finished) + ' (content ' + b.plan.hash + ')'
                + (b.four_eyes ? ' - four eyes: approved by another person than ' + (b.plan.by || '?') : '') }),
        planner ? el('p', { class: 'notice', text: 'Four eyes: you made this result - another member of the project approves it. You can take approvals back.' }) : '',
        b.head.length ? el('div', { class: 'rvhead' }, b.head.map(h => el('div', {}, el('b', { text: h.label }), el('div', { text: h.value }), h.sub ? el('div', { class: 'muted', text: h.sub }) : null))) : '');
    if (b.items.length) {
        root.append(el('div', { class: 'rvbar' }, count, filterIn,
            canWrite ? [planner ? null : el('button', { type: 'button', text: 'Tick all shown', onclick: () => { shown().forEach(i => set(i.id, true)); paint(); } }),
                el('button', { type: 'button', text: 'Untick all shown', onclick: () => { shown().forEach(i => set(i.id, false)); paint(); } }), saveBtn, dropBtn] : null, status), ...tree);
    } else if (b.plan !== null && !b.error) root.append(el('p', { class: 'muted', text: 'This result has nothing that can be approved.' }));
    if (b.excluded.length) root.append(el('h3', { text: 'Not part of the review' }),
        el('p', { class: 'muted', text: b.excluded.reduce((n, x) => n + x.count, 0) + ' entries that are never sent, by reason.' }),
        el('div', { class: 'scmscroll' }, table(['Group', 'Action', 'Reason', 'Entries'], b.excluded.map(x => el('tr', {}, el('td', { text: x.group }), el('td', { text: x.badge }), el('td', { text: x.reason }),
            el('td', {}, el('details', {}, el('summary', { text: String(x.count) }), el('div', { class: 'rvnames', text: x.names.join('\n') + (x.count > x.names.length ? '\n… ' + (x.count - x.names.length) + ' more' : '') }))))))));
    b.sections.forEach(sec => root.append(el('h3', { text: sec.title }), sec.text ? el('p', { class: 'muted', text: sec.text }) : '',
        sec.rows.length ? el('div', { class: 'scmscroll' }, table(sec.columns, sec.rows.map(r => el('tr', {}, r.map(c => el('td', { text: c })))))) : '',
        sec.lines.length ? el('ul', {}, sec.lines.map(l => el('li', { text: l }))) : ''));
    paint(); filter();
    return root;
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
            onclick: async () => { if (c.confirm && !(await ask(c.confirm))) return; start({ row: r.key, column: col.key }, r.label + ' / ' + col.label); } })] : null,
        links(c));
    const sub = r => [r.sub, r.at ? pluginMatrixTime(r.at) : ''].filter(x => x).join(' - ');
    // an action starts runs, deletes runs (with their result files - always asked) or saves project files (a file of the
    // same name and kind is replaced - asked)
    const actions = (b.actions || []).map(a => el('button', { type: 'button', class: a.kind === 'delete' ? 'danger' : null, text: a.label + ' (' + a.count + ')', title: a.title || null, disabled: a.count === 0,
        onclick: async () => {
            const question = a.kind === 'delete' ? a.label + ': delete ' + a.count + ' run(s) with their result files?'
                : a.kind === 'files' ? a.label + ': save ' + a.count + ' project file(s)? A project file of the same name and kind is replaced.'
                : (a.count > 1 ? a.label + ': start ' + a.count + ' runs?' : null);
            if (question && !(await ask(question, a.kind === 'delete' ? { ok: 'Delete', danger: true } : {}))) return;
            start({ action: a.name }, a.label);
        } }));
    const note = pluginMatrixNotes[id];
    delete pluginMatrixNotes[id];
    const view = b.overview && b.rows.length ? pluginMatrixOverview(id, b, { start, links, text, sub, cell, report: 'api.php/' + base + '/pages/' + key + '/blocks/' + b.name + '/export?format=html' }) : null;
    const node = el('div', { class: 'pblock' }, el('h3', { text: b.title }),
        b.text ? (view ? el('details', { class: 'phelp' }, el('summary', { text: 'How to read this' }), el('p', { class: 'muted', text: b.text })) : el('p', { class: 'muted', text: b.text })) : null,
        b.error ? el('div', { class: 'fielderror', text: b.error }) : null,
        b.note ? el('p', { class: 'notice', text: b.note }) : null,
        note ? el('p', { class: note.ok ? 'notice' : 'fielderror', text: note.text }) : null,
        view ? view.head : null,
        // the overview: only what there is to start now
        actions.filter(x => !view || !x.disabled).length ? el('div', { class: 'row' }, actions.filter(x => !view || !x.disabled)) : null,
        view ? view.table : b.rows.length === 0 ? (b.error ? null : el('p', { class: 'muted', text: 'nothing to show yet' })) :
        el('div', { class: 'tablewrap' }, el('table', { class: 'plain matrix' },
            el('thead', {}, el('tr', {}, el('th', { text: '' }), b.columns.map(c => el('th', { text: c.label, title: c.title || null })))),
            el('tbody', {}, b.rows.map(r => el('tr', {}, el('td', { class: 'wrap' }, el('b', { text: r.label }), sub(r) ? el('div', { class: 'muted', text: sub(r) }) : null),
                r.cells.map((c, i) => cell(r, b.columns[i], c))))))));
    // while a run of the matrix runs: drawn again every 10 seconds, as long as the page is shown
    if (b.rows.some(r => r.cells.some(c => c.state === 'running')))
        setTimeout(() => { if (node.isConnected) reload(); }, 10000);
    return node;
}

// A matrix as an overview (cells() gives "overview"): how many rows are ok / changed / failed / open - a click shows only
// these -, one line per row with the result first and a short word per cell, and everything else of a row (times, files,
// buttons, what changed) when it is opened. What is opened and filtered stays when the page is drawn again.
const PLUGIN_MATRIX_SIGN = { ok: '✓', warn: '≠', fail: '✗', running: '…', old: '↻', none: '–' };
const pluginMatrixViews = {};
function pluginMatrixOverview(id, b, o) {
    const view = pluginMatrixViews[id] = pluginMatrixViews[id] || { open: new Set(), only: null };
    const labels = b.overview.labels, ri = b.columns.findIndex(c => c.key === b.overview.result);
    const order = ['fail', 'warn', 'running', 'none', 'ok'];
    const kind = r => r.cells.some(c => c.state === 'fail') ? 'fail' : r.cells.some(c => c.state === 'running') ? 'running' : ['ok', 'warn'].includes(r.cells[ri].state) ? r.cells[ri].state : 'none';
    const count = Object.fromEntries(order.map(k => [k, b.rows.filter(r => kind(r) === k).length]));
    if (view.only && !count[view.only]) view.only = null;
    const chip = (state, text, title) => el('span', { class: 'mxchip mx-' + state, title: title || null }, el('span', { class: 'mxsign', 'aria-hidden': 'true', text: PLUGIN_MATRIX_SIGN[state] || '–' }), text ? ' ' + text : null);
    const startButton = (r, col, c) => c.action ? el('button', { type: 'button', class: 'small', text: c.action, title: 'start the run of this cell',
        onclick: async ev => { ev.stopPropagation(); if (c.confirm && !(await ask(c.confirm))) return; o.start({ row: r.key, column: col.key }, r.label + ' / ' + col.label); } }) : null;
    const tip = c => [c.text, c.title, c.at ? fmtTime(c.at) : ''].filter(x => x).join(' - ');
    const others = b.columns.map((c, i) => [c, i]).filter(([, i]) => i !== ri);
    const tiles = el('div', { class: 'mxtiles', role: 'group', 'aria-label': 'show only' });
    const body = el('tbody', {});
    // everything of a row: each cell in full, then what changed
    const detail = r => el('tr', { class: 'mxdetail' }, el('td', { colspan: others.length + 2 }, el('div', { class: 'mxbox' },
        el('div', { class: 'mxfull' }, others.map(([col, i]) => { const c = r.cells[i]; return el('div', { class: 'mxitem' }, el('b', { text: col.label }),
            el('div', {}, c.state === 'none' && !c.text ? el('span', { class: 'muted', text: c.title || 'nothing yet' }) : chip(c.state, c.text || c.state, c.title), c.at ? el('span', { class: 'muted', text: ' ' + pluginMatrixTime(c.at) }) : null, ' ', startButton(r, col, c)), o.links(c)); })),
        r.details.map(d => el('div', { class: 'mxchange' }, el('div', {}, chip(d.state, d.title), d.text ? el('span', { class: 'muted', text: ' ' + d.text }) : null),
            d.lines.length ? el('ul', {}, d.lines.slice(0, 12).map(l => el('li', { text: l }))) : null,
            d.lines.length > 12 ? el('details', {}, el('summary', { text: (d.lines.length - 12 + d.more) + ' more' }), el('ul', {}, d.lines.slice(12).map(l => el('li', { text: l })), d.more ? el('li', { class: 'muted', text: '… ' + d.more + ' more - see the diff view' }) : null)) : null)),
        r.details.length || kind(r) !== 'ok' ? null : el('p', { class: 'muted', text: 'No difference.' }))));
    const draw = () => {
        tiles.replaceChildren(...[[null, b.rows.length, 'all'], ...order.filter(k => count[k]).map(k => [k, count[k], labels[k]])].map(([k, n, word]) =>
            el('button', { type: 'button', class: 'mxtile' + (k ? ' mx-' + k : ''), 'aria-pressed': view.only === k ? 'true' : 'false', onclick: () => { view.only = k; draw(); } },
                el('b', { text: String(n) }), ' ' + word)));
        const rows = b.rows.filter(r => !view.only || kind(r) === view.only);
        body.replaceChildren(...rows.flatMap(r => {
            const open = view.open.has(r.key), k = kind(r), res = r.cells[ri];
            const flip = () => { if (open) view.open.delete(r.key); else view.open.add(r.key); draw(); const x = body.querySelector('[data-row="' + CSS.escape(r.key) + '"] .mxopen'); if (x) x.focus({ preventScroll: true }); };
            const tr = el('tr', { class: 'mxrow' + (open ? ' pshown' : ''), 'data-row': r.key, onclick: ev => { if (!ev.target.closest('a, button') && String(getSelection()) === '') flip(); } },
                el('td', {}, chip(k, labels[k], tip(res))),
                el('td', { class: 'mxname' }, el('button', { type: 'button', class: 'mxopen', 'aria-expanded': open ? 'true' : 'false', title: [r.label, o.sub(r)].filter(x => x).join(' - '), onclick: flip }, el('span', { 'aria-hidden': 'true', text: open ? '▾ ' : '▸ ' }), r.label)),
                others.map(([col, i]) => { const c = r.cells[i]; return el('td', {}, c.state === 'none' && c.action ? null : chip(c.state, c.short === null ? (c.state === 'ok' ? '' : c.text) : c.short, tip(c)), c.action ? [' ', startButton(r, col, c)] : null); }));
            return open ? [tr, detail(r)] : [tr];
        }));
    };
    draw();
    const all = el('button', { type: 'button', class: 'small', text: 'open / close all', onclick: () => { const any = view.open.size > 0; view.open.clear(); if (!any) b.rows.forEach(r => view.open.add(r.key)); draw(); } });
    // every row in one file: to open without the viewer, with check marks for the review
    const report = b.report ? el('a', { class: 'button', href: o.report, download: '', title: 'all of it as one HTML file to review: sections to open, check marks and remarks that are saved in a copy of the file', text: 'Download report' }) : null;
    return { head: el('div', { class: 'row mxhead' }, tiles, all, report),
        table: el('div', { class: 'tablewrap mxwrap' }, el('table', { class: 'plain mxtable' }, el('thead', {}, el('tr', {}, el('th', { text: b.columns[ri].label, title: b.columns[ri].title || null }), el('th', { class: 'mxname', text: b.overview.rows }),
            others.map(([c, i]) => { const n = b.rows.filter(r => r.cells[i].state === 'ok').length; return el('th', { title: c.title || null }, c.label, el('div', { class: 'mxsum', text: n + ' of ' + b.rows.length + ' ok' })); }))), body)) };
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
            if (a.confirm && !(await ask(a.confirm))) return;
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
    const card = pluginPageCard(null, key, Object.assign({}, meta, { path: 'plugin-pages/' + key, query: new URLSearchParams(params).toString() }));
    main(card);
    pageOutline(card);
}

