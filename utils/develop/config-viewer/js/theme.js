/*
 * pan-os-php config viewer - light / dark theme (style.css: data-theme of the page). Loaded in the head, before the
 * stylesheet, so that the page never shows the wrong one first. The choice is kept in this browser; without one: what the
 * system of the user prefers.
 */
'use strict';
const themeQuery = window.matchMedia('(prefers-color-scheme: dark)');
function themeChosen() { try { const t = localStorage.getItem('viewer-theme'); return t === 'light' || t === 'dark' ? t : null; } catch (e) { return null; } }
function themeApply(theme) {
    const t = theme || themeChosen() || (themeQuery.matches ? 'dark' : 'light');
    document.documentElement.dataset.theme = t;
    const b = document.getElementById('theme');
    if (b) { b.textContent = t === 'dark' ? 'Light view' : 'Dark view'; b.title = 'kept in this browser'; }
}
function themeToggle() {
    const t = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
    try { localStorage.setItem('viewer-theme', t); } catch (e) { /* this page only */ }
    themeApply(t);
}
themeQuery.addEventListener('change', () => themeApply());
themeApply();
