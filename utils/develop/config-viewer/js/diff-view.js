/*
 * pan-os-php config viewer - browser part, the differences of a diff run by object (a tab of its own, opened from the
 * list of runs or a matrix of a plug-in: #p=<project>&diff=<run>): where (shared, device group, template, …), what
 * (address, rules, …), which object, and the lines only file2 has (+) / only file1 has (-). The server reads run.log
 * of the run (DiffLog of pan-os-php). Part of app.js in a file of its own: declarations only - nothing runs when the
 * file is loaded.
 */
'use strict';

// the address that opens the diff view of a run
function diffViewLink(pid, jid) {
    return location.pathname + '#' + new URLSearchParams({ p: pid, diff: jid }).toString();
}

async function showDiffView(pid, jid) {
    const base = 'projects/' + encodeURIComponent(pid);
    const p = await api('GET', base);
    const d = await api('GET', base + '/runs/' + encodeURIComponent(jid) + '/diff-view');
    d.entries.forEach((e, i) => { e.index = i; });
    // the diff filter files of the project (to start a new one from) - a member without them: none
    const filters = ((await api('GET', base + '/files?kind=difffilter').catch(() => ({ files: [] }))).files || []).filter(f => f.kind === 'difffilter');
    const filterName = fid => (filters.find(f => f.fid === fid) || {}).name || fid;
    document.title = 'Diff view - ' + p.name;
    const main = document.getElementById('main');
    const file = name => el('a', { href: runFileLink(pid, d.run.jid, name), target: '_blank', rel: 'noopener', text: name });
    const added = d.entries.reduce((n, e) => n + (e.added && !e.removed ? 1 : 0), 0);
    const removed = d.entries.reduce((n, e) => n + (e.removed && !e.added ? 1 : 0), 0);
    const filter = el('input', { type: 'search', placeholder: 'filter: name, type, location, XPath or a line', 'aria-label': 'filter' });
    const out = el('div', {});
    // ---- accept changes: the ticked entries become a NEW diff filter file of the project (filter JSON of type=diff),
    // the diff can run again with it - what is left is what was not expected
    const picked = new Set();
    const aMode = el('select', {}, el('option', { value: 'expected', text: 'expected - added, removed, the new values (added / deleted)' }),
        el('option', { value: 'ignore', text: 'ignore - left out of both files (exclude)' }));
    const aAny = el('input', { type: 'checkbox', checked: true });
    const aName = el('input', { value: 'diff-filter.json', maxlength: 120 });
    const aBase = el('select', {}, el('option', { value: '', text: '(a new filter)' }), filters.map(f => el('option', { value: f.fid, text: f.name })));
    if (d.filter && filters.some(f => f.fid === d.filter)) aBase.value = d.filter;
    const aCount = el('span', { class: 'muted', text: 'nothing ticked' });
    const aResult = el('div', {});
    const counted = () => { aCount.textContent = picked.size ? picked.size + ' XPath(s) ticked' : 'nothing ticked'; };
    const setPick = (i, on) => { if (on) picked.add(i); else picked.delete(i); counted(); };
    let lastShown = d.entries;   // the entries the filter lets through (draw())
    const shownNow = () => lastShown;
    const rerun = fid => run(async () => {
        const body = { filter: fid };
        if (d.inputs.run1 && d.inputs.run2) { body.run1 = d.inputs.run1; body.run2 = d.inputs.run2; } else body.other = d.inputs.other;
        const args = d.run.args || [];
        body.setcommands = args.some(a => /^outputformatset=/.test(a));
        if (args.includes('noruleordercheck')) body.noruleordercheck = true;
        const r = await api('POST', base + '/configs/' + encodeURIComponent(d.run.cid) + '/diff/runs', body);
        aResult.append(el('p', {}, 'diff run ' + r.jid.slice(0, 8) + ' started - ', el('a', { href: diffViewLink(pid, r.jid), target: '_blank', rel: 'noopener', text: 'its diff view' }),
            el('span', { class: 'muted', text: ' (when it is finished)' })));
    });
    const save = () => run(async () => {
        if (!picked.size) throw new Error('tick the XPaths that are expected (or to ignore) first');
        const n = picked.size;
        const r = await api('POST', base + '/runs/' + encodeURIComponent(d.run.jid) + '/diff-filter', {
            items: [...picked].map(i => ({ entry: i, mode: aMode.value, anyname: aAny.checked })), base: aBase.value || null, name: aName.value });
        message('diff filter ' + r.name + ' saved (project file)');
        filters.unshift({ fid: r.fid, kind: 'difffilter', name: r.name });
        aBase.prepend(el('option', { value: r.fid, text: r.name })); aBase.value = r.fid;
        aResult.replaceChildren(el('p', {}, el('b', { text: r.name }), ' - ' + r.changed + ' of the ' + n + ' ticked XPath(s) brought a new rule (the others are covered by a rule there is: every name *, or the filter started from). ',
            el('button', { type: 'button', class: 'primary', text: 'Run the diff again with it', onclick: () => rerun(r.fid) })),
            el('pre', { class: 'filetext', text: JSON.stringify(r.filter, null, 2) }));
        picked.clear(); out.querySelectorAll('input[data-entry]').forEach(c => { c.checked = false; }); counted();
    });
    // two parts of one version ({{name}}): the XPaths are below the part itself - no diff filter from them
    const accept = d.entries.length === 0 || (d.inputs && d.inputs.name1) ? null : el('div', { class: 'card' }, el('h3', { text: 'Accept changes - a diff filter for type=diff' }),
        el('p', { class: 'muted', text: 'Tick the XPaths below that are expected. "Save as diff filter" makes a new project file (kind diff filter: '
            + 'the filter JSON of type=diff - include, exclude, added, deleted, …); the diff can run again with it, then only what is not expected is left. '
            + '"every name (*)": entry[@name=\'…\'] becomes entry[@name=\'*\'] - the same change in every device group / profile / template.' }),
        el('div', { class: 'row' }, field('As', aMode), field('every name (*)', aAny),
            el('button', { type: 'button', text: 'tick all shown', onclick: () => { shownNow().forEach(e => setPick(e.index, true)); out.querySelectorAll('input[data-entry]').forEach(c => { c.checked = true; }); } }),
            el('button', { type: 'button', text: 'none', onclick: () => { picked.clear(); out.querySelectorAll('input[data-entry]').forEach(c => { c.checked = false; }); counted(); } }), aCount),
        el('div', { class: 'row' }, field('Start from', aBase), field('File name', aName), el('button', { type: 'button', class: 'primary', text: 'Save as diff filter', onclick: save })),
        aResult);

    main.replaceChildren(el('div', { class: 'card' }, el('h2', { text: 'Diff view' }),
        el('p', { class: 'muted', text: 'Project ' + p.name + ' - diff run ' + d.run.jid.slice(0, 8) + ' of ' + fmtTime(d.run.finished || d.run.created) }),
        el('p', { class: 'wrap' }, el('b', { text: 'file1 (-): ' }), d.file1.label),
        el('p', { class: 'wrap' }, el('b', { text: 'file2 (+): ' }), d.file2.label),
        el('p', {}, el('span', { class: 'badge ' + (d.final === 'PASS' ? 'ok' : d.final === 'FAIL' ? 'warn' : ''), text: d.final ? 'FinalResult ' + d.final : 'no FinalResult (the run failed?)' }), ' ',
            el('span', { class: 'muted', text: d.count + ' XPath(s) differ - ' + added + ' with added lines only (+), ' + removed + ' with removed lines only (-), ' + (d.entries.length - added - removed) + ' with both'
                + (d.truncated ? ' - the first ' + d.entries.length + ' are shown' : '') })),
        d.filter ? el('p', { class: 'wrap' }, el('b', { text: 'diff filter: ' }), filterName(d.filter)) : null,
        el('p', { class: 'matrixfiles' }, file('run.log'), d.setcommands ? file('set-commands.txt') : null),
        el('div', { class: 'row' }, field('Filter', filter))), accept, out);

    // a line of the diff: + green, - red; the filter text marked
    const mark = (text, q) => {
        if (!q) return [text];
        const parts = [], low = text.toLowerCase();
        let i = 0, k;
        while ((k = low.indexOf(q, i)) >= 0) { parts.push(text.slice(i, k), el('mark', { text: text.slice(k, k + q.length) })); i = k + q.length; }
        parts.push(text.slice(i));
        return parts;
    };
    const lines = (e, q) => el('pre', { class: 'difflines' }, e.lines.map(l => el('span', { class: l[0] === '+' ? 'diffadd' : 'diffdel' }, ...mark(l, q), '\n')),
        e.lines_cut ? el('span', { class: 'muted', text: '… ' + e.lines_cut + ' more line(s) - run.log has all' }) : null);
    // + only: lines (an object, a setting) file2 has more; - only: file1 has more; both: a value changed
    const what = e => e.added && !e.removed ? el('span', { class: 'badge ok', text: 'added' }) : e.removed && !e.added ? el('span', { class: 'badge warn', text: 'removed' })
        : el('span', { class: 'badge dirty', text: 'changed' });
    // location -> kind -> entries; a group is drawn when it is opened (a large diff has thousands of entries)
    function draw() {
        const q = filter.value.trim().toLowerCase();
        const hit = e => !q || [e.location, e.kind, e.name, e.field || '', e.xpath].some(x => x.toLowerCase().includes(q)) || e.lines.some(l => l.toLowerCase().includes(q));
        const shown = d.entries.filter(hit);
        lastShown = shown;
        const byLoc = new Map();
        for (const e of shown) {
            if (!byLoc.has(e.location)) byLoc.set(e.location, new Map());
            const k = byLoc.get(e.location);
            if (!k.has(e.kind)) k.set(e.kind, []);
            k.get(e.kind).push(e);
        }
        if (shown.length === 0) { out.replaceChildren(el('div', { class: 'card' }, el('p', { class: 'muted', text: d.count ? 'nothing matches the filter' : 'no differences' }))); return; }
        out.replaceChildren(...[...byLoc].map(([loc, kinds]) => {
            const n = [...kinds.values()].reduce((a, x) => a + x.length, 0);
            const body = el('div', {});
            const fill = () => body.replaceChildren(...[...kinds].map(([kind, es]) => el('div', { class: 'diffkind' }, el('h3', { text: (kind || '(the location itself)') + ' (' + es.length + ')' }),
                es.map(e => el('details', { class: 'diffentry', open: q !== '' && es.length <= 20 },
                    el('summary', {}, (() => { const c = el('input', { type: 'checkbox', 'data-entry': e.index, title: 'accept this XPath (diff filter above)' });
                        c.checked = picked.has(e.index); c.addEventListener('click', ev => ev.stopPropagation()); c.addEventListener('change', () => setPick(e.index, c.checked)); return c; })(), ' ',
                        what(e), ' ', el('b', {}, ...mark(e.name || '(' + (kind ? kind.split('/').pop() : 'the location') + ')', q)),
                        e.field ? el('span', {}, ' · ', ...mark(e.field, q)) : null, ' ', el('span', { class: 'muted', text: '+' + e.added + ' / -' + e.removed })),
                    el('div', { class: 'muted wrap', text: e.xpath }), lines(e, q))))));
            const det = el('details', { class: 'card diffloc', open: byLoc.size === 1 || q !== '' },
                el('summary', {}, el('b', { text: loc }), ' ', el('span', { class: 'muted', text: n + ' object(s)' })), body);
            if (det.open) fill(); else det.addEventListener('toggle', () => { if (det.open && !body.firstChild) fill(); });
            return det;
        }));
    }
    let timer = null;
    filter.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(draw, 250); });
    draw();
}
