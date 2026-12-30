/*
 * pan-os-php config viewer - the review before saving: every unsaved change with what it did (before / after), a change
 * that is not ticked is taken back (undo) before the version is saved. Part of app.js in a file of its own: declarations
 * only, loaded before app.js.
 */
'use strict';
/** the lines of two texts as [' ' | '-' | '+', line]: the longest common part stays */
function lineDiff(a, b) {
    const x = a === null ? [] : a.replace(/\n$/, '').split('\n'), y = b === null ? [] : b.replace(/\n$/, '').split('\n');
    let s = 0, e = 0;
    while (s < x.length && s < y.length && x[s] === y[s]) s++;
    while (e < x.length - s && e < y.length - s && x[x.length - 1 - e] === y[y.length - 1 - e]) e++;
    const m = x.slice(s, x.length - e), n = y.slice(s, y.length - e), out = x.slice(0, s).map(l => [' ', l]);
    if (m.length * n.length > 1000000) out.push(...m.map(l => ['-', l]), ...n.map(l => ['+', l]));
    else {
        const t = Array.from({ length: m.length + 1 }, () => new Uint32Array(n.length + 1));
        for (let i = m.length - 1; i >= 0; i--) for (let j = n.length - 1; j >= 0; j--) t[i][j] = m[i] === n[j] ? t[i + 1][j + 1] + 1 : Math.max(t[i + 1][j], t[i][j + 1]);
        let i = 0, j = 0;
        while (i < m.length || j < n.length) {
            if (i < m.length && j < n.length && m[i] === n[j]) { out.push([' ', m[i]]); i++; j++; }
            else if (i < m.length && (j >= n.length || t[i + 1][j] >= t[i][j + 1])) out.push(['-', m[i++]]);
            else out.push(['+', n[j++]]);
        }
    }
    return [...out, ...x.slice(x.length - e).map(l => [' ', l])];
}
/** the lines that changed, with some lines around them; a gap is one line "…" */
function diffBox(before, after) {
    const lines = lineDiff(before, after), near = new Set();
    lines.forEach(([k], i) => { if (k !== ' ') for (let d = -2; d <= 2; d++) near.add(i + d); });
    const out = [];
    lines.forEach(([k, t], i) => {
        if (near.has(i)) out.push(el('div', { class: k === '-' ? 'dold' : k === '+' ? 'dnew' : '', text: (k === ' ' ? '  ' : k + ' ') + t }));
        else if (i === 0 || near.has(i - 1)) out.push(el('div', { class: 'muted', text: '  …' }));
    });
    return el('pre', { class: 'reviewdiff' }, out);
}
/**
 * o: { base(), status (changes of the version), whole (access to the whole configuration), undo(index), save(comment),
 * refresh(), playbook() }
 */
async function openReview(o) {
    const box = el('div', { class: 'objwin reviewwin', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'review your changes' });
    const overlay = el('div', { class: 'objoverlay' }, box);
    let busy = false, touched = false, saved = false;
    const onKey = ev => { if (ev.key === 'Escape' && !busy) close(); };
    function close() { document.removeEventListener('keydown', onKey); overlay.remove(); if (touched) run(async () => { await o.refresh(); if (saved) message('saved as a new version'); }); }
    const off = new Set();
    const comment = el('input', { maxlength: 300, placeholder: 'e.g. cleaned up services', 'aria-label': 'what this version is about' });
    let failed = null;
    async function draw() {
        const status = await api('GET', o.base() + '/status');
        const details = o.whole ? await api('GET', o.base() + '/review').catch(e => ({ changes: [], error: e.message })) : { changes: [] };
        const by = new Map(details.changes.map(c => [c.index, c]));
        const list = (status.changes || []).map((c, i) => [i, c]).filter(([, c]) => typeof c === 'object' && c.type !== 'undo' && !c.undone);
        const summary = el('p', { role: 'status' });
        const progress = el('p', { class: 'muted' });
        const saveBtn = el('button', { type: 'button', class: 'primary', text: 'Save as new version', onclick: () => run(go) });
        const cards = list.map(([i, c]) => {
            const d = by.get(i), can = !!c.commit;
            const single = /^\(name eq (.+)\)$/.exec(c.filter || '');
            const tick = el('input', { type: 'checkbox', checked: !off.has(i), disabled: !can, 'aria-label': 'keep change ' + (i + 1) });
            const hint = el('p', { class: 'reviewhint', hidden: true });
            const card = el('div', { class: 'reviewcard' + (off.has(i) ? ' off' : '') });
            tick.addEventListener('change', () => { if (tick.checked) off.delete(i); else off.add(i); count(); });
            const files = d ? d.files : [], order = files.filter(f => /\/_order$/.test(f.path)), objs = files.filter(f => !/\/_order$/.test(f.path));
            // (a rule with a UUID: its entry is named by it - its name is in the XML)
            const nameOf = f => {
                if (f.path === '_rest.xml') return 'rest of the configuration';
                const path = f.path.replace(/^devices\/localhost\.localdomain\//, '').replace(/\.xml$/, ''), m = /^\s*<entry [^>]*?name="([^"]*)"/.exec(f.after || f.before || '');
                return m && /\/[0-9a-f]{8}-[0-9a-f-]{27}$/.test(path) ? path.replace(/[^/]*$/, m[1]) : path;
            };
            const one = f => el('details', { class: 'reviewfile', open: objs.length <= 3 }, el('summary', {}, nameOf(f), f.status === 'A' ? ' (new)' : f.status === 'D' ? ' (removed)' : ''),
                f.long ? el('p', { class: 'muted', text: 'too long to show here' }) : diffBox(f.before, f.after));
            card.append(...[el('label', { class: 'reviewhead' }, tick, el('span', { class: 'ovmain' }, el('b', { text: (i + 1) + '. ' + (single ? single[1] : (c.filter ? 'all objects with ' + c.filter : 'all objects')) }),
                    el('span', { class: 'muted', text: '  ' + c.type + (c.ruletype ? ' (' + c.ruletype + ')' : '') + ' in ' + (c.template ? 'template ' + c.template : c.location || 'any') + ', ' + fmtTime(c.time) + (c.user ? ', ' + c.user : '') }))),
                el('p', {}, el('code', { text: c.actions || '' })), hint,
                failed && failed.index === i ? el('p', { class: 'error', text: 'could not be left out: ' + failed.text }) : null,
                can ? null : el('p', { class: 'muted', text: 'no history of this change - it can not be left out' }),
                ...objs.map(one), order.length ? el('p', { class: 'muted', text: 'The order of the list changed as well.' }) : null, d && d.more ? el('p', { class: 'muted', text: '+' + d.more + ' more entries changed' }) : null,
                d && d.paths.length === 0 && can ? el('p', { class: 'muted', text: 'changed nothing in the configuration' }) : null].filter(x => x));
            return { i, card, hint, paths: d ? d.paths.filter(p => !/\/_order$/.test(p)) : [] };
        });
        function count() {
            const kept = list.length - off.size;
            summary.textContent = kept === 0 ? 'No change is ticked - there is nothing to save.' : (kept === 1 ? '1 change' : kept + ' changes') + ' will be saved' + (off.size ? ', ' + off.size + ' left out' : '') + '. The version you opened stays as it is.';
            saveBtn.disabled = busy || kept === 0;
            for (const x of cards) {
                x.card.classList.toggle('off', off.has(x.i));
                // a later change of the same object: git may not be able to take only the earlier one back
                const later = off.has(x.i) ? cards.filter(y => y.i > x.i && !off.has(y.i) && y.paths.some(p => x.paths.includes(p))) : [];
                x.hint.hidden = later.length === 0;
                x.hint.textContent = later.length ? 'Change ' + later.map(y => y.i + 1).join(', ') + ' touched the same object later. If they are about the same lines, leave ' + (later.length === 1 ? 'it' : 'them') + ' out as well.' : '';
            }
        }
        async function go() {
            busy = true; failed = null; count(); comment.disabled = true;
            box.querySelectorAll('button, input[type=checkbox]').forEach(x => { x.disabled = true; });
            // the last change first: an earlier one can be taken back when nothing later touches its objects any more
            const out = [...off].sort((a, b) => b - a);
            try {
                for (const [n, i] of out.entries()) {
                    progress.textContent = 'leaving out ' + (n + 1) + ' of ' + out.length + ' …';
                    try { await o.undo(i); } catch (e) { failed = { index: i, text: e.message }; throw new Error('Nothing is saved yet: change ' + (i + 1) + ' could not be left out - ' + e.message); }
                    touched = true; off.delete(i);
                }
                progress.textContent = 'saving …';
                await o.save(comment.value.trim());
                busy = false; touched = saved = true; close();
            } catch (e) { busy = false; comment.disabled = false; await draw(); throw e; }
        }
        box.replaceChildren(el('div', { class: 'objhead' }, el('h3', { text: 'Review your changes' }), el('button', { type: 'button', class: 'objclose', text: '✕', 'aria-label': 'close', onclick: close })),
            el('div', { class: 'reviewcols' }, el('div', {},
                list.length ? el('p', { class: 'muted', text: 'Untick what you do not want in the new version.' }) : el('p', { class: 'muted', text: 'There are no unsaved changes.' }),
                details.error ? el('p', { class: 'error', text: details.error }) : null,
                o.whole ? null : el('p', { class: 'muted', text: 'Before and after are shown only with access to the whole configuration.' }), ...cards.map(x => x.card)),
                el('div', { class: 'reviewsave' }, el('h3', { text: 'New version' }), summary, field('What it is about (optional)', comment), el('div', { class: 'row' }, saveBtn), progress,
                    el('div', { class: 'row' }, o.whole ? el('button', { type: 'button', text: 'Export as playbook …', onclick: () => { close(); run(o.playbook); } }) : null,
                        el('button', { type: 'button', text: 'Back to the list', onclick: close })))));
        count();
    }
    await draw();
    document.addEventListener('keydown', onKey);
    document.body.append(overlay);
    comment.focus();
}
