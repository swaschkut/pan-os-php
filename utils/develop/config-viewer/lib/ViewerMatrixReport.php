<?php
/**
 * ISC License
 *
 * Copyright (c) 2026, Sven Waschkut - pan-os-php@waschkut.net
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

/**
 * A matrix with an overview (plug-in pages, block kind matrix) as one HTML file to download and review: heading with date
 * and release, the counts, the table, one section per row to open, more tables of the plug-in. Works without the viewer and
 * without a network. Every section has a check box "reviewed" and a remark; a file can not change itself, so "Save reviewed
 * report" writes a copy of the file that holds the marks (and can be opened and continued).
 */
class ViewerMatrixReport
{
    const SIGN = array( 'ok' => '✓', 'warn' => '≠', 'fail' => '✗', 'running' => '…', 'old' => '↻', 'none' => '–' );
    /** lines of a detail that are seen at once; the others are folded */
    const LINES = 30;

    private static function h( $v ): string
    {
        return htmlspecialchars( (string)$v, ENT_QUOTES | ENT_SUBSTITUTE | ENT_HTML5, 'UTF-8' );
    }

    private static function chip( string $state, string $text, string $title = '' ): string
    {
        return '<span class="chip s-' . self::h( $state ) . '"' . ( $title !== '' ? ' title="' . self::h( $title ) . '"' : '' ) . '><b aria-hidden="true">' . ( self::SIGN[$state] ?? '–' ) . '</b>' . ( $text !== '' ? ' ' . self::h( $text ) : '' ) . '</span>';
    }

    /** a time: UTC in the file, the browser shows its own time */
    private static function time( ?int $ts ): string
    {
        return $ts === null ? '' : '<time data-ts="' . $ts . '">' . gmdate( 'Y-m-d H:i', $ts ) . ' UTC</time>';
    }

    /** the state of a row, as the page counts it (pluginMatrixOverview) */
    public static function rowState( array $row, int $result ): string
    {
        $states = array_column( $row['cells'], 'state' );
        foreach( array( 'fail', 'running' ) as $s )
            if( in_array( $s, $states, TRUE ) )
                return $s;
        return in_array( $states[$result] ?? 'none', array( 'ok', 'warn' ), TRUE ) ? $states[$result] : 'none';
    }

    private static function lines( array $lines, int $more ): string
    {
        $li = function( array $a ) { return implode( '', array_map( function( $l ) { return '<li>' . self::h( $l ) . '</li>'; }, $a ) ); };
        if( !count( $lines ) )
            return '';
        $rest = array_slice( $lines, self::LINES );
        return '<ul>' . $li( array_slice( $lines, 0, self::LINES ) ) . '</ul>'
            . ( count( $rest ) + $more > 0 ? '<details class="more"><summary>' . ( count( $rest ) + $more ) . ' more</summary><ul>' . $li( $rest ) . ( $more > 0 ? '<li class="muted">… ' . $more . ' more: only in the config viewer (diff view)</li>' : '' ) . '</ul></details>' : '' );
    }

    private static function box( string $what ): string
    {
        return '<label class="rev"><input type="checkbox" class="done" autocomplete="off" aria-label="reviewed: ' . self::h( $what ) . '"> reviewed</label>';
    }

    /**
     * @param array $b the matrix block as the page gets it (columns, rows, overview)
     * @param array $r title, release, facts ( label => text ), sections ( title, text, columns, rows ( state, cells ) )
     * @param array $about project, by (user), at (time), version (pan-os-php of the viewer)
     */
    public static function html( array $b, array $r, array $about ): string
    {
        $ri = (int)array_search( $b['overview']['result'], array_column( $b['columns'], 'key' ), TRUE );
        $labels = $b['overview']['labels'];
        $what = $b['overview']['rows'] !== '' ? $b['overview']['rows'] : 'row';
        $states = array();
        foreach( $b['rows'] as $i => $row )
            $states[$i] = self::rowState( $row, $ri );
        $count = array_count_values( $states );
        $title = $r['title'] . ( $r['release'] !== '' ? ' - ' . $r['release'] : '' );

        $o = '<header><h1>' . self::h( $title ) . '</h1><p class="sub">' . self::time( $about['at'] ) . ' · project ' . self::h( $about['project'] ) . ' · by ' . self::h( $about['by'] ) . '</p>';
        $o .= '<dl>';
        foreach( $r['facts'] as $f )
            $o .= '<dt>' . self::h( $f[0] ) . '</dt><dd>' . self::h( $f[1] ) . '</dd>';
        $o .= '</dl></header>';
        $open = ( $count['none'] ?? 0 ) + ( $count['running'] ?? 0 );
        if( $open )
            $o .= '<p class="note">Not complete: ' . $open . ' of ' . count( $states ) . ' have runs or compares that are still missing.</p>';

        // the review: who, remark, finished, save
        $o .= '<section class="review" id="review"><h2>Review</h2><p id="state" role="status"></p><div class="row"><label>Reviewed by <input type="text" id="by" maxlength="100" autocomplete="off"></label>'
            . '<label class="wide">Remark <input type="text" id="remark" maxlength="500" autocomplete="off"></label></div>'
            . '<div class="row"><label class="rev"><input type="checkbox" id="finished" autocomplete="off"> Review finished</label><button type="button" id="save">Save reviewed report</button>'
            . '<span class="muted">writes a copy of this file with the check marks and remarks</span></div></section>';

        $o .= '<h2>Result</h2><div class="row tiles" role="group" aria-label="show only"><button type="button" data-only="" aria-pressed="true"><b>' . count( $states ) . '</b> all</button>';
        foreach( array( 'fail', 'warn', 'running', 'none', 'ok' ) as $s )
            if( isset( $count[$s] ) )
                $o .= '<button type="button" class="s-' . $s . '" data-only="' . $s . '" aria-pressed="false"><b>' . $count[$s] . '</b> ' . self::h( $labels[$s] ) . '</button>';
        $o .= '<button type="button" id="todo" aria-pressed="false">only not reviewed</button><button type="button" id="all">open / close all</button></div>';

        $o .= '<div class="scroll"><table><thead><tr><th>' . self::h( $b['columns'][$ri]['label'] ) . '</th><th>' . self::h( $what ) . '</th>';
        foreach( $b['columns'] as $i => $c )
            if( $i !== $ri )
                $o .= '<th title="' . self::h( $c['title'] ) . '">' . self::h( $c['label'] ) . '</th>';
        $o .= '<th>reviewed</th></tr></thead><tbody>';
        foreach( $b['rows'] as $n => $row )
        {
            $o .= '<tr data-state="' . $states[$n] . '" data-of="r' . $n . '"><td>' . self::chip( $states[$n], $labels[$states[$n]] ) . '</td><th scope="row"><a href="#r' . $n . '">' . self::h( $row['label'] ) . '</a></th>';
            foreach( $row['cells'] as $i => $c )
                if( $i !== $ri )
                    $o .= '<td>' . self::chip( $c['state'], $c['short'] ?? ( $c['state'] === 'ok' ? '' : $c['text'] ), $c['text'] ) . '</td>';
            $o .= '<td class="tick"></td></tr>';
        }
        $o .= '</tbody></table></div><h2>Details</h2>';

        foreach( $b['rows'] as $n => $row )
        {
            $o .= '<section class="item" id="r' . $n . '" data-state="' . $states[$n] . '">' . self::box( $row['label'] ) . '<details><summary>' . self::chip( $states[$n], $labels[$states[$n]] ) . ' <strong>' . self::h( $row['label'] ) . '</strong>'
                . ( $row['sub'] !== '' ? ' <span class="muted">' . self::h( $row['sub'] ) . '</span>' : '' ) . '</summary><div class="body"><div class="cells">';
            foreach( $row['cells'] as $i => $c )
                if( $i !== $ri )
                    $o .= '<div><span class="muted">' . self::h( $b['columns'][$i]['label'] ) . '</span><br>' . self::chip( $c['state'], $c['text'] !== '' ? $c['text'] : ( $c['state'] === 'none' ? 'nothing yet' : $c['state'] ) ) . ' ' . self::time( $c['at'] ) . '</div>';
            $o .= '</div>';
            foreach( $row['details'] as $d )
                $o .= '<div class="change">' . self::chip( $d['state'], $d['title'] ) . ' <span>' . self::h( $d['text'] ) . '</span>' . self::lines( $d['lines'], $d['more'] ) . '</div>';
            if( !count( $row['details'] ) && $states[$n] === 'ok' )
                $o .= '<p class="muted">No difference.</p>';
            $o .= '<label class="wide">Remark <input type="text" class="remark" maxlength="500" autocomplete="off"></label></div></details></section>';
        }

        foreach( $r['sections'] as $s )
        {
            $o .= '<section class="item">' . self::box( $s['title'] ) . '<details><summary><strong>' . self::h( $s['title'] ) . '</strong> <span class="muted">' . count( $s['rows'] ) . '</span></summary><div class="body">'
                . ( $s['text'] !== '' ? '<p class="muted">' . self::h( $s['text'] ) . '</p>' : '' ) . '<div class="scroll"><table class="text"><thead><tr><th></th>';
            foreach( $s['columns'] as $c )
                $o .= '<th>' . self::h( $c ) . '</th>';
            $o .= '</tr></thead><tbody>';
            foreach( $s['rows'] as $x )
                $o .= '<tr><td>' . self::chip( $x['state'], '' ) . '</td><td>' . implode( '</td><td>', array_map( array( __CLASS__, 'h' ), $x['cells'] ) ) . '</td></tr>';
            $o .= '</tbody></table></div><label class="wide">Remark <input type="text" class="remark" maxlength="500" autocomplete="off"></label></div></details></section>';
        }
        $o .= '<footer class="muted">pan-os-php by waschkut.net · config viewer ' . self::h( $about['version'] ) . '</footer>';

        // the file holds names and values of configurations: it loads nothing and runs only its own script
        $hash = base64_encode( hash( 'sha256', self::SCRIPT, TRUE ) );
        return "<!DOCTYPE html>\n" . '<html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; script-src \'sha256-' . $hash . '\'">'
            . '<meta name="viewport" content="width=device-width, initial-scale=1"><title>' . self::h( $title . ' - ' . gmdate( 'Y-m-d', $about['at'] ) ) . '</title><style>' . self::STYLE . '</style></head><body data-file="' . self::h( $about['file'] ) . '"><main>' . $o . '</main><script>' . self::SCRIPT . "</script></body></html>\n";
    }

    private const STYLE = <<<'CSS'
:root{color-scheme:light dark;--fg:#16242e;--muted:#52636f;--line:#dae2e7;--bg:#f3f6f8;--panel:#fff;--accent:#0b6583;--ok:#1a6a47;--okb:#e2f3ea;--warn:#7a4a00;--warnb:#fdf1dc;--fail:#a9241c;--failb:#fbe8e6}
@media (prefers-color-scheme:dark){:root{--fg:#e6eef2;--muted:#a2b5c0;--line:#2a3e4b;--bg:#0d1820;--panel:#14232d;--accent:#62c8e2;--ok:#86ddb2;--okb:#17382b;--warn:#ffcf8a;--warnb:#3a2b14;--fail:#ffaaa2;--failb:#421f1d}}
*{box-sizing:border-box}[hidden]{display:none!important}
body{margin:0;font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;color:var(--fg);background:var(--bg)}
main{max-width:1400px;margin:0 auto;padding:24px}
h1{font-size:24px;margin:0}h2{font-size:18px;margin:26px 0 10px}.sub{margin:4px 0 12px;color:var(--muted)}.muted{color:var(--muted)}a{color:var(--accent)}
dl{display:grid;grid-template-columns:max-content 1fr;gap:3px 16px;margin:0}dt{color:var(--muted)}dd{margin:0;overflow-wrap:anywhere}
.note{background:var(--warnb);border-radius:8px;padding:8px 12px}
.review{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:4px 16px 14px;margin-top:18px}.review h2{margin-top:10px}.review.finished{background:var(--okb)}
.row{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin:8px 0}.wide{flex:1;display:flex;gap:8px;align-items:center;min-width:240px}.wide input{flex:1;min-width:0}
input[type=text]{font:inherit;color:inherit;background:var(--panel);border:1px solid var(--muted);border-radius:6px;padding:5px 8px}input[type=checkbox]{width:17px;height:17px;vertical-align:-3px;accent-color:var(--accent)}
button{font:inherit;color:inherit;background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:6px 13px;cursor:pointer}button[aria-pressed=true]{border-color:var(--accent);box-shadow:inset 0 0 0 1px var(--accent)}#save{border-color:var(--accent);font-weight:600}.tiles b{font-size:18px}
.scroll{overflow-x:auto;background:var(--panel);border:1px solid var(--line);border-radius:10px}
table{border-collapse:collapse}th,td{text-align:left;padding:5px 9px;border-bottom:1px solid var(--line);vertical-align:middle}thead th{font-size:12px;vertical-align:bottom}tbody tr:last-child>*{border-bottom:0}tbody th{font-weight:600}table.text td{vertical-align:top;overflow-wrap:anywhere;min-width:86px;max-width:460px}table.text td:first-child{min-width:0}.scroll+.wide{margin-top:10px}
.chip{display:inline-block;border-radius:6px;padding:1px 8px;background:var(--bg)}td .chip{white-space:nowrap}
.s-ok{background:var(--okb)}.s-ok b{color:var(--ok)}.s-warn{background:var(--warnb)}.s-warn b{color:var(--warn)}.s-fail{background:var(--failb)}.s-fail b{color:var(--fail)}
.item{display:flex;flex-direction:row-reverse;gap:12px;align-items:flex-start;background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:9px 14px;margin:8px 0}.item>details{flex:1;min-width:0}.item.done{border-color:var(--ok)}
.rev{white-space:nowrap}summary{cursor:pointer;overflow-wrap:anywhere}.body{padding:10px 0 4px}.cells{display:flex;flex-wrap:wrap;gap:10px 24px;margin-bottom:10px}.change{margin:10px 0}.change ul{margin:4px 0;padding-left:20px;font-size:13px;overflow-wrap:anywhere}
.tick{color:var(--ok);font-weight:700}footer{margin-top:26px;font-size:12px}
@media print{body{background:none}.tiles,#save,#save+.muted{display:none}.item{break-inside:auto}}
CSS;

    private const SCRIPT = <<<'JS'
(function () {
    'use strict';
    var all = function (q, n) { return Array.prototype.slice.call((n || document).querySelectorAll(q)); };
    var id = function (x) { return document.getElementById(x); };
    var two = function (n) { return (n < 10 ? '0' : '') + n; };
    var fmt = function (d) { return d.getFullYear() + '-' + two(d.getMonth() + 1) + '-' + two(d.getDate()) + ' ' + two(d.getHours()) + ':' + two(d.getMinutes()); };
    var body = document.body, only = '', todo = false, changed = false;
    all('time[data-ts]').forEach(function (t) { t.textContent = fmt(new Date(t.getAttribute('data-ts') * 1000)); });
    // the marks live in the attributes: the saved copy is the page as it is
    var draw = function () {
        var items = all('.item'), done = 0;
        items.forEach(function (s) {
            var on = s.querySelector('.done').checked, tr = s.id ? document.querySelector('tr[data-of="' + s.id + '"]') : null;
            if (on) done++;
            s.classList.toggle('done', on);
            var hide = (only !== '' && s.hasAttribute('data-state') && s.getAttribute('data-state') !== only) || (todo && on);
            s.hidden = hide;
            if (tr) { tr.hidden = hide; tr.querySelector('.tick').textContent = on ? '✓' : ''; }
        });
        var fin = id('finished').checked, at = body.getAttribute('data-saved');
        id('review').classList.toggle('finished', fin);
        id('state').textContent = done + ' of ' + items.length + ' reviewed' + (fin ? ' - review finished' : '') + (at ? ' - saved ' + at : ' - not saved yet') + (changed ? ', changes not saved' : '');
    };
    var mark = function () { changed = true; draw(); };
    all('input[type=checkbox]').forEach(function (c) { c.addEventListener('change', function () { c.toggleAttribute('checked', c.checked); mark(); }); });
    all('input[type=text]').forEach(function (t) { t.addEventListener('input', function () { t.setAttribute('value', t.value); mark(); }); });
    var tiles = all('[data-only]');
    tiles.forEach(function (b) { b.addEventListener('click', function () { only = b.getAttribute('data-only'); tiles.forEach(function (x) { x.setAttribute('aria-pressed', String(x === b)); }); draw(); }); });
    id('todo').addEventListener('click', function () { todo = !todo; id('todo').setAttribute('aria-pressed', String(todo)); draw(); });
    id('all').addEventListener('click', function () { var d = all('.item > details'), o = !d.some(function (x) { return x.open; }); d.forEach(function (x) { x.open = o; }); });
    // a name in the table opens its section
    var show = function () { var s = /^#r\d+$/.test(location.hash) ? id(location.hash.slice(1)) : null; if (s) { s.querySelector('details').open = true; s.scrollIntoView(); } };
    window.addEventListener('hashchange', show);
    all('tbody a[href^="#r"]').forEach(function (a) { a.addEventListener('click', function () { if (a.getAttribute('href') === location.hash) show(); }); });
    window.addEventListener('beforeprint', function () { all('details').forEach(function (d) { d.open = true; }); });
    window.addEventListener('beforeunload', function (e) { if (changed) { e.preventDefault(); e.returnValue = ''; } });
    id('save').addEventListener('click', function () {
        // the copy shows everything: no filter, no open section
        var now = fmt(new Date()), copy;
        body.setAttribute('data-saved', now);
        changed = false; draw();
        copy = document.documentElement.cloneNode(true);
        all('[hidden]', copy).forEach(function (x) { x.hidden = false; });
        all('details[open]', copy).forEach(function (x) { x.open = false; });
        all('[aria-pressed]', copy).forEach(function (x) { x.setAttribute('aria-pressed', String(x.getAttribute('data-only') === '')); });
        var a = document.createElement('a'), url = URL.createObjectURL(new Blob(['<!DOCTYPE html>\n' + copy.outerHTML + '\n'], { type: 'text/html' }));
        a.href = url; a.download = body.getAttribute('data-file') + '-reviewed-' + now.replace(/[ :]/g, '').replace(/^(.{10})/, '$1-') + '.html';
        document.body.appendChild(a); a.click(); a.remove();
        setTimeout(function () { URL.revokeObjectURL(url); }, 10000);
    });
    draw(); show();
})();
JS;
}
