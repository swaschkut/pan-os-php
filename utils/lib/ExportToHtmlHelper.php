<?php
/**
 * ISC License
 *
 * Copyright (c) 2014-2018, Palo Alto Networks Inc.
 * Copyright (c) 2019, Palo Alto Networks Inc.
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

/**
 * Shared helper for generating HTML export files.
 *
 * All actions=exportToExcel / actions=exportToHtml calls funnel through
 * here so that template loading, jQuery CDN+fallback injection, sticky
 * headers initialisation, and file writing are defined exactly once.
 *
 * jQuery strategy
 * ----------------
 * The local copy of jquery.min.js is embedded inline in every generated
 * HTML file so exports are fully self-contained and work in air-gapped
 * environments with no external dependencies.
 *
 * Note: the bundled copy is jQuery 3.6.0. jQuery 4.0 introduced breaking
 * changes that may affect the stickyTableHeaders plugin, so an upgrade
 * should be tested carefully before bumping the version.
 */
class ExportToHtmlHelper
{
    /** Absolute path to the html assets directory. */
    private static function htmlDir(): string
    {
        return dirname(__FILE__) . '/../common/html/';
    }

    /**
     * Build and return the HTML export content string without writing it.
     *
     * Use this when the calling code needs to post-process $content or
     * decides the output filename conditionally after building.
     *
     * @param string $headers  HTML <th> elements for the table header row
     * @param string $lines    HTML <tr> elements for the table body
     * @param string $extraJs  Optional JS appended after sticky-header init
     * @param array  $neverApply  neverApply(): the columns shadow-hidenotapplicablecolumns leaves out
     * @return string          Complete HTML document as a string
     */
    public static function buildHtmlExport(string $headers, string $lines, string $extraJs = '', array $neverApply = array()): string
    {
        list( $headers, $lines ) = self::withoutNotApplicable( $headers, $lines, $neverApply );

        // the same table as data for the JSON output (shadow-json: "export-table") - e.g. the config viewer shows
        // the additional fields of exportToExcel as columns of its list, from this one code path
        if( class_exists( 'PH', FALSE ) && PH::$shadow_json )
            PH::$JSON_OUT['export-table'] = self::tableData( $headers, $lines );

        $htmlDir = self::htmlDir();

        $content = file_get_contents($htmlDir . 'export-template.html');
        $content = str_replace('%TableHeaders%', $headers, $content);
        $content = str_replace('%lines%', self::textCells( $lines ), $content);

        // Embed jQuery inline — fully self-contained, no external requests
        $content = str_replace('%JQUERY_INLINE%', file_get_contents($htmlDir . 'jquery.min.js'), $content);

        $jscontent = '';
        //$jscontent  .= file_get_contents($htmlDir . 'jquery.stickytableheaders.min.js');
        //$jscontent .= "\n\$('table').stickyTableHeaders();\n";
        $jscontent .= $extraJs;
        $jscontent .= "\n" . file_get_contents($htmlDir . 'table-filter.js');

        $content = str_replace('%JSCONTENT%', $jscontent, $content);

        return $content;
    }

    /**
     * the columns that can hold nothing for any kind of row a report has - for writeHtmlExport() / buildHtmlExport()
     * @param array $perKind kind of row the report has => names of the columns this kind can never fill ( by its nature, not:
     *                       empty in this configuration )
     * @return string[] the columns none of the kinds can fill
     */
    public static function neverApply(array $perKind): array
    {
        if( count( $perKind ) === 0 )
            return array();
        return array_values( count( $perKind ) === 1 ? reset( $perKind ) : array_intersect( ...array_values( $perKind ) ) );
    }

    /**
     * shadow-hidenotapplicablecolumns: the table without the columns the report names as never applying to its rows. A column that is only
     * empty in this configuration stays; so does a named one that holds a value after all. Unchanged: without the
     * argument, without a row, and when a row does not have a cell for every column.
     * @return array array( headers, lines )
     */
    private static function withoutNotApplicable(string $headers, string $lines, array $neverApply): array
    {
        if( count( $neverApply ) === 0 || !class_exists( 'PH', FALSE ) || !PH::$shadow_hidenotapplicablecolumns )
            return array( $headers, $lines );
        $heads = self::cellsOf( $headers, 'th' );
        // the cells of all rows one after the other, and where a row starts
        $cells = self::cellsOf( $lines, 'td' );
        $columns = count( $heads );
        $rows = preg_match_all( '/<tr\b/i', $lines );
        if( $columns === 0 || count( $cells ) === 0 || count( $cells ) !== $rows * $columns )
            return array( $headers, $lines );
        // a row that is one cell short and one that has one too many: the number of all cells would not show it
        for( $i = 0; $i < count( $cells ); $i++ )
        {
            $before = $i === 0 ? 0 : $cells[$i - 1][1];
            if( ( stripos( substr( $lines, $before, $cells[$i][0] - $before ), '<tr' ) !== FALSE ) !== ( $i % $columns === 0 ) )
                return array( $headers, $lines );
        }

        $names = array();
        foreach( $heads as $head )
            $names[] = trim( html_entity_decode( strip_tags( substr( $headers, $head[0], $head[1] - $head[0] ) ), ENT_QUOTES | ENT_HTML5, 'UTF-8' ) );
        // a column stays: not named by the report, or a value in it
        $used = array_diff_key( array_fill( 0, $columns, TRUE ), array_intersect( $names, $neverApply ) );
        foreach( $cells as $i => $cell )
            if( !isset( $used[$i % $columns] ) )
            {
                $text = html_entity_decode( strip_tags( substr( $lines, $cell[0], $cell[1] - $cell[0] ) ), ENT_QUOTES | ENT_HTML5, 'UTF-8' );
                if( !in_array( trim( $text, " \t\n\r\0\x0B\u{A0}" ), array( '', '---' ), TRUE ) )
                    $used[$i % $columns] = TRUE;
            }
        if( count( $used ) === $columns )
            return array( $headers, $lines );

        $keep = function( string $html, array $list ) use ( $used, $columns ): string {
            $out = '';
            $last = 0;
            foreach( $list as $i => $cell )
                if( !isset( $used[$i % $columns] ) )
                {
                    $out .= substr( $html, $last, $cell[0] - $last );
                    $last = $cell[1];
                }
            return $out . substr( $html, $last );
        };
        $names = array_diff_key( $names, $used );
        PH::print_stdout( " - shadow-hidenotapplicablecolumns: " . count( $names ) . " column(s) left out, they never apply to these rows: " . implode( ", ", $names ) );
        return array( $keep( $headers, $heads ), $keep( $lines, $cells ) );
    }

    /** @return array list of array( start, end ): the position of every <$tag …>…</$tag> in $html */
    private static function cellsOf(string $html, string $tag): array
    {
        $cells = array();
        $pos = 0;
        while( ( $start = stripos( $html, '<' . $tag, $pos ) ) !== FALSE )
        {
            // <thead> is no <th>
            if( !in_array( $html[$start + strlen( $tag ) + 1] ?? '', array( '>', ' ', "\t", "\n", "\r" ), TRUE ) )
            {
                $pos = $start + 1;
                continue;
            }
            $end = stripos( $html, '</' . $tag . '>', $start );
            if( $end === FALSE )
                break;
            $pos = $end + strlen( $tag ) + 3;
            $cells[] = array( $start, $pos );
        }
        return $cells;
    }

    /**
     * The export file is opened with Excel as well ("exportToExcel"): a cell whose text starts with = + - or @ would be
     * read there as a formula (formula injection through an object name or a description of the configuration).
     * These cells are marked as text for Excel (mso-number-format "@") and for LibreOffice (sdnum "@"); in a browser
     * nothing changes.
     * The same for a cell with a line that is only a serial number (001122334455: the zeros were lost, a long one shown
     * as 1.1E+11) or a version (12.1.2: a date in Excel with German settings). "x:str" says the same to Excel once more:
     * the cell holds a text (the namespace x is declared by the template).
     */
    public static function textCells(string $lines): string
    {
        // the whole cell, possessive: a long cell does not run into the backtracking limit
        $out = preg_replace_callback( '/<td(?: style="([^"]*)")?>((?:[^<]++|<(?!\/td>))*+)/', function( $m ) {
            if( !preg_match( '/^\s*[=+\-@](?<!-)|^\s*-(?!-*\s*(?:$|<))/', $m[2] )
                && !preg_match( '/(?:^|<br\s*\/?>)\s*(?:<span[^>]*>)?(?:0\d+|\d{12,}|\d{1,2}\.\d{1,2}\.\d{1,4})\s*(?:<\/span>)?\s*(?:$|<br)/', $m[2] ) )
                return $m[0];
            $style = $m[1] !== '' ? rtrim( $m[1], '; ' ) . '; ' : '';
            return '<td x:str sdnum="1033;0;@" style="' . $style . 'mso-number-format:\'\@\'">' . $m[2];
        }, $lines );
        return $out === null ? $lines : $out;
    }

    /**
     * the table of an export as data: array( 'columns' => header texts, 'rows' => list of cells; a cell with several
     * lines (<br />) is a list of strings ) - from the HTML the export actions build
     */
    public static function tableData(string $headers, string $lines): array
    {
        $doc = new DOMDocument();
        $prev = libxml_use_internal_errors( TRUE );
        $doc->loadHTML( '<?xml encoding="UTF-8"?><html><body><table><thead><tr>' . $headers . '</tr></thead><tbody>' . $lines . '</tbody></table></body></html>',
            LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_PARSEHUGE );
        libxml_clear_errors();
        libxml_use_internal_errors( $prev );
        $columns = array();
        foreach( $doc->getElementsByTagName( 'th' ) as $th )
        {
            // two columns with the same heading (e.g. "visibility" per profile type): the second one "… (2)" - the
            // data is matched by column name (config viewer: extra columns), the second one was lost before
            $c = trim( $th->textContent );
            $base = $c;
            for( $i = 2; in_array( $c, $columns, TRUE ); $i++ )
                $c = $base . ' (' . $i . ')';
            $columns[] = $c;
        }
        $rows = array();
        foreach( $doc->getElementsByTagName( 'tbody' )->item( 0 )->childNodes ?? array() as $tr )
        {
            if( !$tr instanceof DOMElement || $tr->nodeName !== 'tr' )
                continue;
            $cells = array();
            foreach( $tr->childNodes as $td )
            {
                if( !$td instanceof DOMElement || ( $td->nodeName !== 'td' && $td->nodeName !== 'th' ) )
                    continue;
                // lines of a cell (<br />) as a list
                $parts = array( '' );
                foreach( $td->childNodes as $n )
                {
                    if( $n instanceof DOMElement && $n->nodeName === 'br' )
                        $parts[] = '';
                    else
                        $parts[count( $parts ) - 1] .= $n->textContent;
                }
                $parts = array_map( 'trim', $parts );
                $cells[] = count( $parts ) > 1 ? array_values( array_filter( $parts, 'strlen' ) ) : $parts[0];
            }
            if( $cells )
                $rows[] = $cells;
        }
        return array( 'columns' => $columns, 'rows' => $rows );
    }

    /**
     * Build the HTML export content and write it to $filename in one step.
     *
     * This is the convenience wrapper used by the vast majority of export
     * actions where the filename is known before the content is built.
     *
     * @param string $filename  Destination file path
     * @param string $headers   HTML <th> elements for the table header row
     * @param string $lines     HTML <tr> elements for the table body
     * @param string $extraJs   Optional JS appended after sticky-header init
     */
    public static function writeHtmlExport(string $filename, string $headers, string $lines, string $extraJs = '', array $neverApply = array()): void
    {
        $content = self::fileContent( $filename, $headers, $lines, $extraJs, $neverApply );

        require_once dirname(__FILE__) . '/FilePutContents.php';
        FilePutContents::putContents($filename, $content);
    }

    /** what writeHtmlExport() writes: the page; for a .xls name the page as a sheet; for a .xlsx name a real workbook */
    public static function fileContent(string $filename, string $headers, string $lines, string $extraJs = '', array $neverApply = array()): string
    {
        list( $headers, $lines ) = self::withoutNotApplicable( $headers, $lines, $neverApply );

        // Excel opens a .xls name as a sheet: with nowrap it shows only the first line of a cell and the row cannot be
        // resized (the lines stay in one cell: "br { mso-data-placement: same-cell; }" of the template)
        $xlsx = preg_match( '/\.xlsx$/i', $filename ) === 1;
        $xls = $xlsx || preg_match( '/\.xls$/i', $filename ) === 1;
        if( $xls )
        {
            $lines = str_replace( '<td style="white-space: nowrap">', '<td>', $lines );
            $whole = $lines;
            $lines = self::xlsCutLongCells( $lines, $headers, basename( $filename ) );
            if( $xlsx )
            {
                if( class_exists( 'PH', FALSE ) && PH::$shadow_json )
                    PH::$JSON_OUT['export-table'] = self::tableData( $headers, $whole );
                return self::xlsxFile( $headers, $lines, basename( $filename ) );
            }
            // the header cells carry Excel's filter
            $headers = str_replace( '<th>', '<th x:autofilter="all">', $headers );
        }

        $content = self::buildHtmlExport($headers, $lines, $extraJs);
        if( $xls )
        {
            // the JSON output (shadow-json: "export-table") keeps every cell whole: Excel's limit is not its limit
            if( $whole !== $lines && class_exists( 'PH', FALSE ) && PH::$shadow_json )
                PH::$JSON_OUT['export-table'] = self::tableData( $headers, $whole );
            // a .xls name: the sheet as type=html-merger "pretty" writes the workbook
            $content = self::xlsLikeWorkbook( $content, $headers, $lines, basename( $filename ) );
        }

        return $content;
    }

    /**
     * A .xls name: Excel keeps the first 32767 characters of a cell and drops the rest without a word. Such a cell is
     * cut at a line and ends with a line that says so, as type=html-merger does it in the workbook; each one is named
     * in the output. A cell whose first line with text is longer than the room keeps the first characters of that line.
     */
    private static function xlsCutLongCells( string $lines, string $headers, string $name ): string
    {
        $limit = 32767;
        $plain = function( string $part ): string {
            return html_entity_decode( preg_replace( '/<[^>]*>/', '', $part ) ?? $part, ENT_QUOTES | ENT_HTML5, 'UTF-8' );
        };
        $heads = array();
        if( preg_match_all( '#<th[^>]*>(.*?)</th>#s', $headers, $m ) )
            foreach( $m[1] as $h )
                $heads[] = trim( $plain( $h ) );

        $out = '';
        $last = 0;
        $rows = 0;
        $col = 0;
        $pos = 0;
        $tr = strpos( $lines, '<tr' );
        while( TRUE )
        {
            $td = strpos( $lines, '<td', $pos );
            if( $td === FALSE )
                break;
            if( $tr !== FALSE && $tr < $pos )
                $tr = strpos( $lines, '<tr', $pos );
            if( $tr !== FALSE && $tr < $td )
            {
                $rows++;
                $col = 0;
                $pos = $tr + 3;
                continue;
            }
            $start = strpos( $lines, '>', $td );
            $end = $start === FALSE ? FALSE : strpos( $lines, '</td>', $start );
            if( $start === FALSE || $end === FALSE )
                break;
            // a cell of fewer bytes cannot be over the limit
            if( $end - $start - 1 > $limit )
            {
                $parts = preg_split( '#<br\s*/?>#i', substr( $lines, $start + 1, $end - $start - 1 ) );
                $sizes = array();
                $total = count( $parts ) - 1;
                foreach( $parts as $part )
                {
                    // Excel counts UTF-16 units; a line break counts one
                    $size = (int)( strlen( mb_convert_encoding( $plain( $part ), 'UTF-16LE', 'UTF-8' ) ) / 2 );
                    $sizes[] = $size;
                    $total += $size;
                }
                if( $total > $limit )
                {
                    $mark = '[cut at the Excel limit of ' . $limit . ' characters, the whole cell has ' . $total . ': export to a .html name for all of it]';
                    $room = $limit - strlen( $mark ) - 1;
                    $kept = 0;
                    $used = 0;
                    $text = FALSE;
                    while( $kept < count( $parts ) && $used + $sizes[$kept] + ( $kept > 0 ? 1 : 0 ) <= $room )
                    {
                        $used += $sizes[$kept] + ( $kept > 0 ? 1 : 0 );
                        // a line of white space only is no text
                        if( !$text && $sizes[$kept] > 0 && preg_match( '/[^ \t\n\r\f\x0B\x{A0}]/u', $plain( $parts[$kept] ) ) === 1 )
                            $text = TRUE;
                        $kept++;
                    }
                    $head = implode( '<br />', array_slice( $parts, 0, $kept ) ) . ( $kept > 0 ? '<br />' : '' );
                    // no text in the lines that fit - the first line with text is longer than the room: its first
                    // characters are kept, as fit_cell() of HTMLExcelMerge.py keeps those of a cell of one long line
                    $left = $room - $used - ( $kept > 0 ? 1 : 0 );
                    if( !$text && $left > 0 )
                    {
                        $units = substr( mb_convert_encoding( $plain( $parts[$kept] ), 'UTF-16LE', 'UTF-8' ), 0, 2 * $left );
                        // not half of a character outside the BMP
                        if( $units !== '' && ( ord( $units[strlen( $units ) - 1] ) & 0xFC ) === 0xD8 )
                            $units = substr( $units, 0, -2 );
                        $head .= htmlspecialchars( mb_convert_encoding( $units, 'UTF-8', 'UTF-16LE' ), ENT_QUOTES | ENT_XML1, 'UTF-8' ) . '<br />';
                    }
                    $out .= substr( $lines, $last, $start + 1 - $last ) . $head . $mark;
                    $last = $end;
                    if( class_exists( 'PH', FALSE ) )
                        PH::print_stdout( "WARNING: cell cut at the Excel limit: " . $name . ", Excel row " . ( $rows + 1 )
                            . ", column '" . ( $heads[$col] ?? (string)( $col + 1 ) ) . "' (" . $total . " characters)" );
                }
            }
            $col++;
            $pos = $end + 5;
        }
        return $last === 0 ? $lines : $out . substr( $lines, $last );
    }

    /**
     * the width of the characters 32 to 126 in Tahoma 10, in hundredths of a pixel at 96 per inch - the table of
     * utils/common/html/HTMLExcelMerge.py (type=html-merger pretty)
     */
    private const TAHOMA_10 = array(
        417, 443, 535, 970, 728, 1302, 900, 300, 510, 510, 800, 970, 404, 500, 404, 510, 728, 728, 728,
        728, 728, 728, 728, 728, 728, 728, 500, 500, 970, 970, 970, 632, 1212, 800, 786, 801, 904, 748,
        700, 890, 900, 497, 555, 784, 663, 1027, 890, 943, 735, 943, 827, 800, 800, 874, 800, 1202, 800,
        768, 745, 510, 510, 510, 970, 728, 728, 700, 737, 615, 737, 702, 424, 737, 743, 305, 400, 664,
        305, 1120, 743, 724, 737, 737, 500, 600, 446, 743, 664, 1000, 660, 664, 600, 641, 600, 641, 970,
    );

    /**
     * the columns of a sheet: as wide as xlsLikeWorkbook() describes it
     * @return array array( header texts, pixels per column, number of rows )
     */
    private static function sheetColumns( string $headers, string $lines ): array
    {
        $widest = max( self::TAHOMA_10 );
        $pixels = function( string $text ) use ( $widest ): float {
            $sum = 0;
            $ascii = 0;
            foreach( count_chars( $text, 1 ) as $byte => $n )
            {
                if( $byte >= 128 )
                    continue;
                $ascii += $n;
                $sum += ( $byte >= 32 && $byte <= 126 ? self::TAHOMA_10[$byte - 32] : $widest ) * $n;
            }
            // any other character: as wide as the widest of the table
            $sum += $widest * ( mb_strlen( $text, 'UTF-8' ) - $ascii );
            return $sum / 100.0;
        };
        $plain = function( string $part ): string {
            return trim( html_entity_decode( preg_replace( '/<[^>]*>/', '', $part ) ?? $part, ENT_QUOTES | ENT_HTML5, 'UTF-8' ) );
        };

        $heads = array();
        if( preg_match_all( '#<th[^>]*>(.*?)</th>#s', $headers, $m ) )
            foreach( $m[1] as $h )
                $heads[] = $plain( $h );
        $columns = count( $heads );
        if( $columns === 0 )
            return array( array(), array(), 0 );

        // per column the widest line of each cell that is not empty
        $cells = array_fill( 0, $columns, array() );
        $rows = 0;
        $col = 0;
        $pos = 0;
        $tr = strpos( $lines, '<tr' );
        while( TRUE )
        {
            $td = strpos( $lines, '<td', $pos );
            if( $td === FALSE )
                break;
            if( $tr !== FALSE && $tr < $pos )
                $tr = strpos( $lines, '<tr', $pos );
            if( $tr !== FALSE && $tr < $td )
            {
                $rows++;
                $col = 0;
                $pos = $tr + 3;
                continue;
            }
            $start = strpos( $lines, '>', $td );
            $end = $start === FALSE ? FALSE : strpos( $lines, '</td>', $start );
            if( $start === FALSE || $end === FALSE )
                break;
            if( $col < $columns )
            {
                $best = 0.0;
                $some = FALSE;
                foreach( preg_split( '#<br\s*/?>#i', substr( $lines, $start + 1, $end - $start - 1 ) ) as $part )
                {
                    $text = $plain( $part );
                    // the closing line of a cut cell does not widen its column
                    if( $text === '' || strncmp( $text, '[cut at the Excel limit of ', 27 ) === 0 )
                        continue;
                    $some = TRUE;
                    $best = max( $best, $pixels( $text ) );
                }
                if( $some )
                    $cells[$col][] = $best;
            }
            $col++;
            $pos = $end + 5;
        }

        $widths = array();
        foreach( $heads as $j => $head )
        {
            // the header: bold (up to 1.22 times as wide), with 16 pixels for a filter button
            $width = $pixels( $head ) * 1.22 + 16;
            $n = count( $cells[$j] );
            if( $n > 0 )
            {
                sort( $cells[$j] );
                $longest = $cells[$j][$n - 1];
                $fitted = $cells[$j][max( 0, (int)round( 0.99 * $n, 0, PHP_ROUND_HALF_EVEN ) - 1 )];
                $fit = $longest;
                if( $longest > 350 && $fitted <= 0.75 * $longest )
                    $fit = max( $fitted, $longest / 2.0 );
                $width = min( max( $fit, $width ), 700 );
            }
            // Excel pads a cell by 7 pixels
            $widths[] = (int)round( $width + 7, 0, PHP_ROUND_HALF_EVEN );
        }
        return array( $heads, $widths, $rows );
    }

    /** a .xlsx name: the table as a workbook (XlsxTable) - columns, colours, filter as the sheet of a .xls name */
    private static function xlsxFile( string $headers, string $lines, string $name ): string
    {
        require_once dirname(__FILE__) . '/XlsxTable.php';
        list( $heads, $widths ) = self::sheetColumns( $headers, $lines );
        $plain = function( string $html ): string {
            $html = preg_replace( '#\s*<br\s*/?>\s*#i', "\n", $html ) ?? $html;
            return trim( html_entity_decode( preg_replace( '/<[^>]*>/', '', $html ) ?? $html, ENT_QUOTES | ENT_HTML5, 'UTF-8' ) );
        };
        // Excel's indent: 9 pixels per level, only the name of a tree has it
        $name_column = array_search( 'name', $heads, TRUE );
        if( $name_column !== FALSE && preg_match_all( '/<span style="padding-left: ([0-9.]+)em"/', $lines, $p ) )
            $widths[$name_column] += 9 * (int)round( (float)max( $p[1] ) / 1.5 );
        $rows = function() use ( $lines, $plain ) {
            $row = null;
            $pos = 0;
            while( preg_match( '/<(tr|td)\b[^>]*>/i', $lines, $m, PREG_OFFSET_CAPTURE, $pos ) )
            {
                $pos = $m[0][1] + strlen( $m[0][0] );
                if( strtolower( $m[1][0] ) === 'tr' )
                {
                    if( $row !== null )
                        yield $row;
                    $row = array();
                    continue;
                }
                $end = stripos( $lines, '</td>', $pos );
                if( $end === FALSE )
                    break;
                $html = substr( $lines, $pos, $end - $pos );
                // the name in a tree: 1.5em per level
                $indent = preg_match( '/^\s*<span style="padding-left: ([0-9.]+)em"/', $html, $p ) ? (int)round( (float)$p[1] / 1.5 ) : 0;
                $row[] = array( $plain( $html ), $indent );
                $pos = $end + 5;
            }
            if( $row !== null )
                yield $row;
        };
        return XlsxTable::build( preg_replace( '/\.xlsx$/i', '', $name ) ?? 'export', $heads, $widths, $rows() );
    }

    /**
     * A .xls export as Excel should show it - the sheet type=html-merger "pretty" writes into the workbook:
     *  - one <col> per column with the width of the same rule (HTMLExcelMerge.py, column_pixels): as wide as its
     *    widest line; a column with a line of over 350 pixels whose cells need three quarters of that or less in 99
     *    of 100 cases: only as wide as those need, at least half the widest line; never narrower than the header,
     *    never wider than 700 pixels
     *  - the data cells and the header in 10 points (the widths are those of Tahoma 10), the data cells aligned to
     *    the top, so that the lines of neighbouring cells stand side by side
     *  - every second row shaded #E8EDF3
     *  - the header row frozen, with Excel's filter (the header cells carry x:autofilter); the sheet named as the file
     *  - without the search-index box of the browser page: Excel showed its two texts as rows 1 and 2
     * @param string $content the document buildHtmlExport() made of $headers and $lines
     * @param string $name the file name, for the name of the sheet
     */
    private static function xlsLikeWorkbook( string $content, string $headers, string $lines, string $name ): string
    {
        list( $heads, $widths, $rows ) = self::sheetColumns( $headers, $lines );
        $columns = count( $heads );
        if( $columns === 0 )
            return $content;

        $colgroup = '<colgroup>';
        foreach( $widths as $px )
            $colgroup .= '<col width="' . $px . '" style="mso-width-source:userset;mso-width-alt:'
                . (int)round( $px / 7.0 * 256, 0, PHP_ROUND_HALF_EVEN ) . ';width:'
                . rtrim( rtrim( number_format( $px * 0.75, 2, '.', '' ), '0' ), '.' ) . 'pt">';
        $colgroup .= '</colgroup>';

        // Excel's own settings: the sheet name, the header row frozen, the range of the filter
        $sheet = mb_substr( preg_replace( "#[\\[\\]:*?/\\\\'&<>\"]#", '_', preg_replace( '/\.xls$/i', '', $name ) ?? $name ) ?? 'export', 0, 31, 'UTF-8' );
        if( $sheet === '' )
            $sheet = 'export';
        $letters = '';
        for( $c = $columns; $c > 0; $c = intdiv( $c - 1, 26 ) )
            $letters = chr( 65 + ( $c - 1 ) % 26 ) . $letters;
        $excel = '<!--[if gte mso 9]><xml><x:ExcelWorkbook><x:ExcelWorksheets><x:ExcelWorksheet><x:Name>' . $sheet . '</x:Name>'
            . '<x:WorksheetOptions><x:Selected/><x:FreezePanes/><x:FrozenNoSplit/><x:SplitHorizontal>1</x:SplitHorizontal>'
            . '<x:TopRowBottomPane>1</x:TopRowBottomPane><x:ActivePane>2</x:ActivePane><x:Panes><x:Pane><x:Number>3</x:Number>'
            . '</x:Pane><x:Pane><x:Number>2</x:Number></x:Pane></x:Panes></x:WorksheetOptions></x:ExcelWorksheet>'
            . '</x:ExcelWorksheets></x:ExcelWorkbook><x:ExcelName><x:Name>_FilterDatabase</x:Name><x:Hidden/>'
            . '<x:SheetIndex>1</x:SheetIndex><x:Formula>=\'' . $sheet . '\'!$A$1:$' . $letters . '$' . ( $rows + 1 )
            . '</x:Formula></x:ExcelName></xml><![endif]-->';

        // the search-index box of the browser page (the script of the page does without it)
        $a = strpos( $content, '<div id="panos-index-widget">' );
        $b = $a === FALSE ? FALSE : strpos( $content, '<table>', $a );
        if( $a !== FALSE && $b !== FALSE )
            $content = substr( $content, 0, $a ) . substr( $content, $b );

        $content = str_replace( '<tr bgcolor="#DDDDDD">', '<tr bgcolor="#E8EDF3">', $content );
        $content = preg_replace( '#<table>(\s*<thead>)#', '<table>' . $colgroup . '$1', $content, 1 ) ?? $content;
        $content = preg_replace( '#(table td \{[^}]*?)vertical-align: middle;([^}]*?)font-size: 12px;#',
            '$1vertical-align: top;$2font-size: 10pt;', $content, 1 ) ?? $content;
        $content = preg_replace( '#(table th \{[^}]*?)font-size: 12px;#', '$1font-size: 10pt;', $content, 1 ) ?? $content;
        $head = strpos( $content, '<head>' );
        if( $head !== FALSE )
            $content = substr( $content, 0, $head + 6 ) . $excel . substr( $content, $head + 6 );
        return $content;
    }
}
