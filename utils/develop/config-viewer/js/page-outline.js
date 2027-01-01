/*
 * pan-os-php config viewer - browser part, the sections of a long page in the bar on the left (#navsub): a click jumps to
 * the section, the one that is read is marked. Used by the tabs of a project and the global pages of plug-ins; a page
 * needs nothing for it - the headings (h2 of a card, h3 below it) are the list.
 * Part of app.js in a file of its own: declarations only (functions, constants) - nothing runs when the file is
 * loaded. index.html loads the parts before app.js, which holds the helpers, the viewer / editor and the start.
 */
'use strict';

/**
 * the headings of a page that are shown: [{ node, level, text }] - not the ones in a folded or hidden part, a dialog, a cell.
 * The parts of a report are a level of their own; a report of one part has the heading of its block only
 */
function outlineOf(root) {
    const part = h => h.closest('.plugin-report-section');
    // the heading of a folded block is its summary: shown
    const folded = h => { const d = h.closest('details:not([open])'); return d && !(h.closest('summary') && h.closest('summary').parentElement === d && !d.parentElement.closest('details:not([open])')); };
    return [...root.querySelectorAll('h2, h3')].filter(h => h.textContent.trim() !== '' && h.getClientRects().length > 0 && !h.closest('dialog, td') && !folded(h)
        && (!part(h) || h.closest('.plugin-report').querySelectorAll('.plugin-report-section > h3').length > 1))
        .map(h => ({ node: h, level: h.tagName === 'H2' ? 2 : part(h) ? 4 : 3, text: h.textContent.trim() }));
}

/**
 * keeps the list of the sections of root in the bar on the left, as long as root is on the page: blocks are loaded and
 * drawn again later. Fewer than three sections: no list. Gives the function that reads the page again.
 */
function pageOutline(root) {
    const menu = el('nav', { class: 'vmenu outline', 'aria-label': 'sections of this page' });
    let items = [], jumped = null, timer = null, shown = false;
    const mark = () => {
        // the last heading above the upper part of the window; after a jump the chosen one, also when the end of the page
        // leaves it further down
        let cur = items[0];
        for (const i of items) if (i.node.getBoundingClientRect().top <= 140) cur = i;
        if (jumped && jumped.at === window.scrollY) cur = items.find(i => i.node === jumped.node) || cur; else jumped = null;
        for (const i of items) {
            const on = i === cur;
            if (on && !i.button.classList.contains('on')) {
                // only the bar scrolls, never the page
                const bar = document.getElementById('navsub'), b = i.button.getBoundingClientRect(), r = bar.getBoundingClientRect();
                if (b.top < r.top) bar.scrollTop -= r.top - b.top; else if (b.bottom > r.bottom) bar.scrollTop += b.bottom - r.bottom;
            }
            i.button.classList.toggle('on', on);
            if (on) i.button.setAttribute('aria-current', 'location'); else i.button.removeAttribute('aria-current');
        }
    };
    const jump = (i) => {
        const fold = i.node.closest('summary');
        if (fold) fold.parentElement.open = true;
        i.node.scrollIntoView({ block: 'start' });
        i.node.tabIndex = -1;
        i.node.focus({ preventScroll: true });
        jumped = { node: i.node, at: window.scrollY };
        mark();
    };
    const update = () => {
        timer = null;
        if (!root.isConnected) { if (shown) stop(); return; }
        shown = true;
        const now = outlineOf(root);
        if (now.length === items.length && now.every((n, k) => n.node === items[k].node && n.text === items[k].text)) { mark(); return; }
        items = now.length >= 3 ? now : [];
        for (const i of items) i.button = el('button', { type: 'button', class: 'ventry' + (i.level > 2 ? ' sub' : '') + (i.level > 3 ? ' sub2' : ''), text: i.text, title: i.text, onclick: () => jump(i) });
        menu.replaceChildren(...(items.length ? [el('div', { class: 'vsechead', text: 'On this page' })] : []), ...items.map(i => i.button));
        document.getElementById('navsub').replaceChildren(...(items.length ? [menu] : []));
        if (items.length) mark();
    };
    const later = () => { if (timer === null) timer = setTimeout(update, 60); };
    const scrolled = () => { if (!root.isConnected) { if (shown) stop(); } else if (items.length) mark(); };
    const watch = new MutationObserver(later);
    const stop = () => { watch.disconnect(); window.removeEventListener('scroll', scrolled); root.removeEventListener('toggle', later, true); };
    watch.observe(root, { childList: true, subtree: true, attributes: true, attributeFilter: ['hidden'] });
    root.addEventListener('toggle', later, true);
    window.addEventListener('scroll', scrolled, { passive: true });
    later();
    return later;
}
