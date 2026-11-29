/*
 * pan-os-php config viewer - browser part, a result file of a run shown in the page (a tab of its own, opened from
 * the list of runs: #p=<project>&run=<run>&file=<name>[&q=<search>]) instead of download + text editor - with a search
 * that marks what it finds, steps from match to match and can show only the matching lines (with context).
 * Part of app.js in a file of its own: declarations only - nothing runs when the file is loaded.
 */
'use strict';

// result files that are text: shown in the page. Everything else (HTML exports, archives, …) stays a download - an
// HTML file of a run is never opened as a page of the viewer.
const RUN_FILE_TEXT = /(^|\/)[^/.]+$|\.(log|txt|xml|json|csv|set|md|ya?ml|conf|cfg)$/i;
// more than this is not put into the page (the browser gets slow) - download it
const RUN_FILE_VIEW_MAX = 30 * 1048576;

function runFileIsText(name) { return RUN_FILE_TEXT.test(name); }

// the address that opens a result file in a tab of its own (q: a search to start with)
function runFileLink(pid, jid, name, q) {
    return location.pathname + '#' + new URLSearchParams(Object.assign({ p: pid, run: jid, file: name }, q ? { q: q } : {})).toString();
}

// searches of a log: what is looked for most (regular expressions)
const RUN_FILE_PRESETS = [
    ['Errors & warnings', 'ERROR|WARNING|Died on|Fatal|unsupported|FinalResult|exit code'],
    ['Playbook steps', '^\\[ pan-os-php '],
    ['XPath (diff)', '^XPATH: ']];
// marks put into the page at most (the count goes on) - the browser stays fast with a large file
const RUN_FILE_MARKS_MAX = 5000;
// lines shown at most with "only matching lines"
const RUN_FILE_LINES_MAX = 20000;

async function showRunFile(pid, jid, name, q0) {
    const base = 'projects/' + encodeURIComponent(pid);
    const p = await api('GET', base);
    const r = await api('GET', base + '/runs/' + encodeURIComponent(jid));
    const f = (r.files || []).find(x => x.name === name);
    if (!f) throw new Error('the run has no file "' + name + '" (any more)');
    const url = API + '/' + base + '/runs/' + r.jid + '/files/' + f.name.split('/').map(encodeURIComponent).join('/');
    document.title = f.name + ' - ' + p.name;
    const head = el('div', { class: 'card' },
        el('h2', { text: f.name }),
        el('p', { class: 'muted', text: 'Project ' + p.name + ' - run ' + r.type + (r.image ? ' (image ' + r.image + ')' : '') + ' of ' + fmtTime(r.created) + ' - ' + fmtSize(f.size) }));
    const main = document.getElementById('main');
    if (!runFileIsText(f.name) || f.size > RUN_FILE_VIEW_MAX) {
        head.append(el('p', { text: !runFileIsText(f.name) ? 'This kind of file is not shown in the page.' : 'The file is too large to show it in the page.' }),
            el('p', {}, el('a', { href: url, text: 'Download ' + f.name })));
        main.replaceChildren(head);
        return;
    }
    const res = await fetch(url, { credentials: 'same-origin' });
    if (!res.ok) throw new Error('the file could not be read (' + res.status + ')');
    const text = (await res.text()).replace(/\r\n?/g, '\n');
    const all = text.endsWith('\n') ? text.slice(0, -1).split('\n') : text.split('\n');
    const lines = text === '' ? 0 : all.length;
    // line numbers and text: two columns of one scrolling area (as text - nothing of the file becomes markup)
    const numbers = el('pre', { class: 'filenumbers', 'aria-hidden': 'true' });
    const body = el('pre', { class: 'filetext' });
    const view = el('div', { class: 'fileview' }, numbers, body);
    const wrap = el('input', { type: 'checkbox' });
    wrap.addEventListener('change', () => { view.classList.toggle('wrap', wrap.checked); numbers.hidden = wrap.checked; });

    // ---- search: text or regular expression, marked in the text; "only matching lines" with context lines
    const q = el('input', { type: 'search', placeholder: 'search', value: q0 || '', 'aria-label': 'search', style: 'min-width: 22em' });
    const isRe = el('input', { type: 'checkbox' }); isRe.checked = !!q0;
    const isCase = el('input', { type: 'checkbox' });
    const only = el('input', { type: 'checkbox' });
    const ctx = el('select', { title: 'lines before and after a matching line' }, [0, 2, 5, 20].map(n => el('option', { value: n, text: n + ' lines context' })));
    const info = el('span', { class: 'muted' });
    let marks = [], cur = -1;
    const go = step => {
        if (!marks.length) return;
        if (cur >= 0) marks[cur].classList.remove('current');
        cur = (cur + step + marks.length) % marks.length;
        marks[cur].classList.add('current');
        marks[cur].scrollIntoView({ block: 'center', inline: 'nearest' });
        info.textContent = info.dataset.base + ' - ' + (cur + 1) + ' of ' + marks.length + (marks.length >= RUN_FILE_MARKS_MAX ? '+' : '');
    };
    const regex = () => {
        if (q.value === '') return null;
        const src = isRe.checked ? q.value : q.value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        return new RegExp(src, 'gm' + (isCase.checked ? '' : 'i'));
    };
    // a piece of text with the matches marked (n: marks still allowed); returns [nodes, matches]
    const marked = (t, re, room) => {
        const out = []; let i = 0, m, count = 0;
        re.lastIndex = 0;
        while ((m = re.exec(t)) !== null) {
            if (m[0] === '') { re.lastIndex++; continue; }
            count++;
            if (count <= room) { out.push(t.slice(i, m.index), el('mark', { text: m[0] })); i = m.index + m[0].length; }
        }
        out.push(t.slice(i));
        return [out, count];
    };
    function draw() {
        let re;
        try { re = regex(); } catch (e) { info.textContent = 'not a regular expression: ' + e.message; return; }
        marks = []; cur = -1;
        if (!re) {
            numbers.textContent = Array.from({ length: lines }, (x, i) => i + 1).join('\n');
            body.textContent = text;
            info.dataset.base = info.textContent = lines + (lines === 1 ? ' line' : ' lines');
            return;
        }
        if (!only.checked) {
            // the whole file, the matches marked
            const [nodes, count] = marked(text, re, RUN_FILE_MARKS_MAX);
            numbers.textContent = Array.from({ length: lines }, (x, i) => i + 1).join('\n');
            body.replaceChildren(...nodes);
            info.dataset.base = count + (count === 1 ? ' match' : ' matches') + (count > RUN_FILE_MARKS_MAX ? ' (the first ' + RUN_FILE_MARKS_MAX + ' marked)' : '');
        } else {
            // only the matching lines (and their context), with the numbers of the file; "…" where lines are left out
            const one = new RegExp(re.source, re.flags.replace('g', ''));
            const n = +ctx.value, keep = new Uint8Array(lines);
            let hits = 0;
            for (let i = 0; i < lines; i++) if (one.test(all[i])) { hits++; for (let k = Math.max(0, i - n); k <= Math.min(lines - 1, i + n); k++) keep[k] = 1; }
            const nums = [], nodes = [];
            let shown = 0, room = RUN_FILE_MARKS_MAX, last = -2;
            for (let i = 0; i < lines && shown < RUN_FILE_LINES_MAX; i++) {
                if (!keep[i]) continue;
                if (last !== i - 1 && last !== -2) { nums.push('…'); nodes.push('…\n'); }
                const [ln, c] = marked(all[i], re, room);
                room -= Math.min(room, c);
                nums.push(String(i + 1)); nodes.push(...ln, '\n');
                last = i; shown++;
            }
            numbers.textContent = nums.join('\n');
            body.replaceChildren(...nodes);
            info.dataset.base = hits + (hits === 1 ? ' matching line' : ' matching lines') + ' of ' + lines + (shown >= RUN_FILE_LINES_MAX ? ' (the first ' + RUN_FILE_LINES_MAX + ' lines shown)' : '');
        }
        marks = [...body.querySelectorAll('mark')];
        info.textContent = info.dataset.base;
        if (marks.length) go(1);
    }
    let timer = null;
    const later = () => { clearTimeout(timer); timer = setTimeout(draw, 250); };
    q.addEventListener('input', later);
    q.addEventListener('keydown', ev => { if (ev.key === 'Enter') { ev.preventDefault(); clearTimeout(timer); if (marks.length) go(ev.shiftKey ? -1 : 1); else draw(); } });
    for (const x of [isRe, isCase, only, ctx]) x.addEventListener('change', draw);
    const presets = /\.log$/i.test(f.name) ? RUN_FILE_PRESETS.map(([label, src]) => el('button', { type: 'button', text: label, title: src,
        onclick: () => { q.value = src; isRe.checked = true; isCase.checked = false; draw(); } })) : [];
    head.append(el('div', { class: 'row' },
        el('span', { class: 'muted', text: lines + (lines === 1 ? ' line' : ' lines') }),
        el('label', { class: 'check', title: 'long lines are wrapped; the line numbers are hidden then' }, wrap, ' wrap long lines'),
        el('a', { href: url, text: 'Download' })),
        el('div', { class: 'row filesearch' }, q,
            el('button', { type: 'button', text: '↑', title: 'previous match (Shift+Enter)', onclick: () => go(-1) }),
            el('button', { type: 'button', text: '↓', title: 'next match (Enter)', onclick: () => go(1) }),
            el('label', { class: 'check' }, isRe, ' regex'), el('label', { class: 'check' }, isCase, ' match case'),
            el('label', { class: 'check', title: 'only the lines with a match - with their numbers in the file' }, only, ' only matching lines'), ctx, info),
        presets.length ? el('div', { class: 'row' }, el('span', { class: 'muted', text: 'Search for:' }), presets) : null);
    main.replaceChildren(head, view);
    draw();
}
