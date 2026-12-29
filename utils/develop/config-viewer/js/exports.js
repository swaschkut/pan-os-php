/*
 * pan-os-php config viewer - browser part, exports: a list as a file and the tab "Exports" of a project.
 * Part of app.js in a file of its own: declarations only (functions, constants) - nothing runs when the file is
 * loaded. index.html loads the parts before app.js, which holds the helpers, the viewer / editor and the start.
 */
'use strict';

// ---------------------------------------------------------------- export of a list (viewer)
// The actions of pan-os-php that write a file (exportToExcel, exportToHtml, exportSPtoHTML, url-category-table, …):
// meta.types[type].exports. The export is a run of type "export" on the saved version, with the query of the list
// (type, location, filter, rule / profile / device type, template); the viewer names the file. Its result is in the tab
// "Exports" of the project. o: { pid, cid(), type(), query(), dirty(), allowed }
function exportBox(o) {
    const box = el('details', { class: 'extracols exportbox' });
    function draw() {
        const exp = (state.meta.types[o.type()] || {}).exports || {};
        const names = Object.keys(exp);
        box.hidden = !o.allowed || names.length === 0;
        if (box.hidden) { box.replaceChildren(); return; }
        const action = el('select', { 'aria-label': 'export' }, names.map(n => el('option', { value: n, text: n + ' (' + exp[n].format.toUpperCase() + ')' })));
        const argsBox = el('div', {});
        let readers = [];
        function drawArgs() {
            const def = exp[action.value];
            readers = [];
            argsBox.replaceChildren(...def.args.map(a => {
                if (a.choices) {
                    // a pipe separated list: checkboxes; nothing ticked = the default of the action
                    const boxes = a.choices.map(c => el('input', { type: 'checkbox', value: c }));
                    readers.push([a.name, () => boxes.filter(b => b.checked).map(b => b.value)]);
                    return el('div', {}, el('div', { class: 'muted', text: a.name }), el('div', { class: 'checks' }, boxes.map(b => el('label', { title: a.help || null }, b, ' ' + b.value))));
                }
                const inp = el('input', { placeholder: a.default, autocomplete: 'off', spellcheck: false, maxlength: 200, title: a.help || null });
                readers.push([a.name, () => inp.value.trim()]);
                return field(a.name, inp);
            }));
        }
        const help = el('p', { class: 'muted' });
        const drawHelp = () => { help.textContent = 'pan-os-php ' + action.value + ' on the saved version, with the location and filter of this list. The file goes to the tab "Exports" of the project (HTML opens in the browser, Excel / CSV download).'; };
        action.addEventListener('change', () => { drawArgs(); drawHelp(); });
        drawArgs();
        drawHelp();
        const go = el('button', { type: 'button', class: 'primary', text: 'Export', onclick: () => run(async () => {
            if (o.dirty() && !(await ask('The export runs on the saved version - the unsaved changes are not in it. Export anyway?'))) return;
            const q = o.query();
            const body = { action: action.value, args: {} };
            for (const k of ['type', 'location', 'filter', 'ruletype', 'securityprofiletype', 'profiletype', 'devicetype', 'template']) if (q.get(k)) body[k] = q.get(k);
            for (const [n, read] of readers) { const v = read(); if (Array.isArray(v) ? v.length : v !== '') body.args[n] = v; }
            await api('POST', 'projects/' + o.pid + '/configs/' + o.cid() + '/export/runs', body);
            message('export queued - its file is in the tab "Exports" of the project');
        }) });
        box.replaceChildren(el('summary', { text: 'Export as file' }), el('div', { class: 'row' }, field('Export', action), go), argsBox, help);
    }
    box.draw = draw;
    return box;
}

// ---------------------------------------------------------------- tab "Exports" of a project
// the exports of all versions (or of one), newest first; a finished export with its files (HTML in a tab of its own -
// the sandboxed view of the runs -, the others download); delete as a run
async function exportsTab(base, pid, configs) {
    const card = el('div', { class: 'card' }, el('h2', { text: 'Exports' }));
    const pick = el('select', { 'aria-label': 'version' }, el('option', { value: '', text: 'all versions' }),
        configs.map(c => el('option', { value: c.cid, text: c.name + ' (' + fmtTime(c.created) + ')' })));
    const list = el('div', {});
    let timer = null;
    const what = (x) => x ? [x.type + (x.ruletype && x.ruletype !== 'any' ? ' / ' + x.ruletype : '') + (x.securityprofiletype && x.securityprofiletype !== 'any' ? ' / ' + x.securityprofiletype : '')
        + (x.devicetype && x.devicetype !== 'any' ? ' / ' + x.devicetype : ''), x.action, x.location ? 'location ' + x.location : null, x.template ? 'template ' + x.template : null].filter(Boolean).join(' - ') : '';
    async function draw() {
        if (timer) { clearTimeout(timer); timer = null; }
        if (!card.isConnected && list.childNodes.length) return;
        const ex = (await api('GET', base + '/exports' + (pick.value ? '?cid=' + encodeURIComponent(pick.value) : ''))).exports || [];
        list.replaceChildren(ex.length === 0 ? el('p', { class: 'muted', text: 'No export yet - in the list of a version: "Export as file".' }) : table(['When', 'What', 'Filter', 'Extra', 'Version', 'By', 'State', 'File', ''],
            ex.map(r => {
                const x = r.export || {};
                const open = ['waiting', 'queued', 'running'].includes(r.state);
                const extra = Object.entries(x.args || {}).filter(([, v]) => v && v !== '*NONE*' && v !== '*none*').map(([k, v]) => k + ': ' + v).join(', ');
                // the file of the export (not run.log, not the cache of pan-os-php in the folder of the run)
                const files = (r.files || []).filter(f => x.file ? f.name === x.file : f.name !== 'run.log' && !f.name.includes('/'));
                return el('tr', {}, el('td', { text: fmtTime(r.created) }), el('td', { class: 'wrap', text: what(x) }), el('td', { class: 'wrap mono', text: x.filter || '' }),
                    el('td', { class: 'wrap', text: extra }), el('td', { text: r.version || '(deleted version)' }), el('td', { text: r.user || '' }),
                    el('td', {}, el('span', { class: 'badge' + (open ? ' dirty' : ''), text: r.state }), r.error ? el('span', { class: 'muted', text: ' ' + r.error }) : null),
                    el('td', { class: 'wrap' }, files.map(f => { const dl = API + '/' + base + '/runs/' + r.jid + '/files/' + f.name.split('/').map(encodeURIComponent).join('/');
                        return el('span', { class: 'filelink' },
                            runFileViewable(f.name) ? el('a', { href: runFileLink(pid, r.jid, f.name), target: '_blank', rel: 'noopener', title: 'show the file in a new tab', text: f.name }) : el('a', { href: dl, text: f.name }),
                            el('span', { class: 'muted', text: ' ' + fmtSize(f.size) }), el('a', { class: 'filedl', href: dl, title: 'download ' + f.name, text: 'download' })); }),
                        r.state === 'failed' ? el('a', { href: runFileLink(pid, r.jid, 'run.log'), target: '_blank', rel: 'noopener', text: 'run.log' }) : null),
                    el('td', {}, el('button', { class: 'danger', type: 'button', text: open ? 'Cancel' : 'Delete', onclick: () => run(async () => {
                        if (!open && !(await ask('Delete this export with its file?'))) return;
                        await api('DELETE', base + '/runs/' + r.jid); await draw(); }) })));
            })));
        if (ex.some(r => ['waiting', 'queued', 'running'].includes(r.state))) timer = setTimeout(() => run(draw), 3000);
    }
    pick.addEventListener('change', () => run(draw));
    card.append(el('p', { class: 'muted', text: 'Files written by pan-os-php from a list of a version (exportToExcel, exportToHtml, security profile and URL category reports, …): started in the list with "Export as file", each in a folder of its own. Nothing changes the version.' }),
        el('div', { class: 'row' }, field('Version', pick), el('button', { type: 'button', text: 'Refresh', onclick: () => run(draw) })), list);
    await draw();
    return card;
}
