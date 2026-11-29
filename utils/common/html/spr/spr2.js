/**
 * ISC License
 *
 * Copyright (c) 2024, Sven Waschkut - pan-os-php@waschkut.net
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

// type=securityprofile actions=exportSP2toHTML - the behaviour of the page (SprReport.php). The data is SP2:
// locations (figures and the components of the diagram per phase), pills (figures of a section), phases (words).
(function () {
    'use strict';

    let location = 0;
    let phase = 'visibility';
    // which components are drawn, per phase: name => true / false (at the start: what the BP JSON includes)
    const shown = {};

    const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    const components = () => (SP2.locations[location].phases[phase] || []);

    function defaults(p) {
        shown[p] = {};
        (SP2.locations[0].phases[p] || []).forEach(c => { shown[p][c.name] = c.included; });
    }
    Object.keys(SP2.phases).forEach(defaults);

    // ---- the diagram: createCoxcombChart of pan-os-php (utils/common/html/diagram/diagram_script.js)
    function drawChart() {
        const words = SP2.phases[phase];
        isLightMode = true;
        adoptedText = words.on;
        notAdoptedText = words.off;
        const groups = [];
        const categories = components().filter(c => shown[phase][c.name] && c.value !== null).map(c => {
            if (!groups.includes(c.group)) groups.push(c.group);
            return { name: c.name, shortName: c.name, value: c.value, group: c.group };
        }).sort((a, b) => groups.indexOf(a.group) - groups.indexOf(b.group));
        if (!categories.length) {
            d3.select('#chart').selectAll('*').remove();
            document.getElementById('chart').innerHTML = '<p class="sp2-note">no component selected</p>';
            return;
        }
        currentData = { title: words.tab, categories: categories };
        createCoxcombChart(categories);
        // the chart fades its parts in: a report shows them at once (also for printing and screenshots)
        d3.select('#chart').selectAll('*').interrupt().each(function () {
            if (this.style.opacity !== '' && this.style.opacity !== '1') {
                this.style.opacity = this.tagName === 'path' && this.parentNode.classList.contains('segment') ? '0.9' : '1';
            }
        });
        // the chart has a fixed size: it follows the width of its pane
        const svg = d3.select('#chart svg');
        if (!svg.empty()) {
            svg.attr('viewBox', '0 0 ' + svg.attr('width') + ' ' + svg.attr('height')).attr('preserveAspectRatio', 'xMidYMid meet');
        }
    }

    // ---- the list of components next to the diagram: switch, percentage, counter
    function drawSlices() {
        const list = document.getElementById('sp2-slices-list');
        document.getElementById('sp2-slices-title').textContent = SP2.phases[phase].tab.replace(/ \(Phase \d\)/, '') + ' slices';
        const byGroup = new Map();
        components().forEach(c => { if (!byGroup.has(c.group)) byGroup.set(c.group, []); byGroup.get(c.group).push(c); });
        let html = '';
        byGroup.forEach((items, group) => {
            const on = items.filter(c => shown[phase][c.name]).length;
            html += '<div class="sp2-group"><div class="sp2-group-head"><span>' + esc(group) + '</span><label><input type="checkbox" data-group="' + esc(group) + '"'
                + (on === items.length ? ' checked' : '') + (on > 0 && on < items.length ? ' data-partly="1"' : '') + '> all</label></div>';
            items.forEach((c, i) => {
                const on = !!shown[phase][c.name];
                const id = 'sp2-slice-' + esc(group).replace(/[^A-Za-z0-9]/g, '') + '-' + i;
                html += '<div class="sp2-slice' + (on ? '' : ' sp2-off') + '"><input type="checkbox" id="' + id + '" data-slice="' + esc(c.name) + '"' + (on ? ' checked' : '') + '>'
                    + '<label for="' + id + '">' + esc(c.name) + '</label><span class="sp2-pct">' + (c.value === null ? 'N/A' : c.value + '%') + '</span><span class="sp2-cnt">' + esc(c.calc) + '</span></div>';
            });
            html += '</div>';
        });
        list.innerHTML = html;
        // a group with some of its components shown: its switch shows that
        list.querySelectorAll('[data-partly]').forEach(box => { box.indeterminate = true; });
    }

    // ---- the figures of a section: percentage and counter of the selected location
    function drawChips() {
        const figures = SP2.locations[location].figures;
        document.querySelectorAll('[data-chips]').forEach(box => {
            const pills = SP2.pills[box.getAttribute('data-chips')] || {};
            const bp = box.getAttribute('data-chips-phase') === 'best-practice';
            let html = '';
            Object.keys(pills).forEach(label => {
                const figure = bp ? pills[label].replace('visibility', 'best-practice') : pills[label];
                const text = bp ? label.replace('visibility', 'best-practice') : label;
                if (figures[figure + ' calc'] === undefined) return;
                html += '<span class="sp2-chip">' + esc(text) + ' (%) <b>' + esc(figures[figure + ' percentage']) + '%</b></span>'
                    + '<span class="sp2-chip">' + esc(text) + ' (count) <b>' + esc(figures[figure + ' calc']) + '</b></span>';
            });
            box.innerHTML = html;
        });
    }

    // ---- the coverage tables (log forwarding, zone protection, logging): one row per location
    function drawCoverage() {
        document.querySelectorAll('[data-coverage]').forEach(box => {
            const cov = JSON.parse(box.getAttribute('data-coverage'));
            const parts = loc => String(loc.figures[cov.figure + ' calc'] || '0/0').split('/').map(n => parseInt(n, 10) || 0);
            const row = (name, p, cls) => '<tr' + (cls ? ' class="' + cls + '"' : '') + '><td class="sp2-strong">' + esc(name) + '</td><td class="sp2-num">' + p[1] + '</td><td class="sp2-num">' + p[0] + '</td><td class="sp2-num">' + (p[1] - p[0]) + '</td></tr>';
            const rows = SP2.locations.filter((loc, i) => !loc.full && (location === 0 || i === location));
            let html = '<div class="sp2-table-wrap"><table class="sp2-table"><thead><tr><th>Location</th><th class="sp2-num">' + esc(cov.total) + '</th><th class="sp2-num">' + esc(cov.pass) + '</th><th class="sp2-num">' + esc(cov.fail) + '</th></tr></thead><tbody>';
            rows.forEach(loc => { html += row(loc.label, parts(loc)); });
            html += '</tbody>';
            if (location === 0) html += '<tfoot>' + row('Subtotal', parts(SP2.locations[0])) + '</tfoot>';
            box.innerHTML = html + '</table></div>';
        });
    }

    function drawPhase() {
        document.querySelectorAll('.sp2-tab').forEach(t => t.classList.toggle('sp2-tab-active', t.getAttribute('data-phase') === phase));
        document.querySelectorAll('[data-phase-pane]').forEach(p => { p.hidden = p.getAttribute('data-phase-pane') !== phase; });
        document.getElementById('sp2-dashboard-title').textContent = 'Feature Adoption Dashboard - ' + SP2.phases[phase].tab;
        drawSlices();
        drawChart();
    }

    function toggleSection(section, open) {
        const collapsed = open === undefined ? !section.classList.contains('sp2-collapsed') : !open;
        section.classList.toggle('sp2-collapsed', collapsed);
        section.querySelector('.sp2-section-head').setAttribute('aria-expanded', collapsed ? 'false' : 'true');
    }

    document.addEventListener('DOMContentLoaded', () => {
        document.querySelectorAll('.sp2-tab').forEach(t => t.addEventListener('click', () => { phase = t.getAttribute('data-phase'); drawPhase(); }));
        document.getElementById('sp2-location').addEventListener('change', e => {
            location = parseInt(e.target.value, 10) || 0;
            drawSlices(); drawChart(); drawChips(); drawCoverage();
        });
        document.getElementById('sp2-slices-list').addEventListener('change', e => {
            const t = e.target;
            if (t.hasAttribute('data-slice')) shown[phase][t.getAttribute('data-slice')] = t.checked;
            else if (t.hasAttribute('data-group')) components().forEach(c => { if (c.group === t.getAttribute('data-group')) shown[phase][c.name] = t.checked; });
            drawSlices(); drawChart();
        });
        document.getElementById('sp2-slices-all').addEventListener('click', () => { components().forEach(c => { shown[phase][c.name] = true; }); drawSlices(); drawChart(); });
        document.getElementById('sp2-slices-reset').addEventListener('click', () => { defaults(phase); drawSlices(); drawChart(); });
        document.querySelectorAll('.sp2-section-head').forEach(head => {
            head.addEventListener('click', () => toggleSection(head.parentNode));
            head.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggleSection(head.parentNode); } });
        });
        const expand = document.getElementById('sp2-expand-all');
        expand.addEventListener('click', () => {
            const sections = Array.from(document.querySelectorAll('.sp2-section'));
            const open = sections.some(s => s.classList.contains('sp2-collapsed'));
            sections.forEach(s => toggleSection(s, open));
            expand.textContent = open ? 'Collapse all' : 'Expand all';
        });
        drawChips();
        drawCoverage();
        drawPhase();
    });
})();
