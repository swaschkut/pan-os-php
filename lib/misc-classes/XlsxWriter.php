<?php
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

/**
 * A table as a real Excel workbook (.xlsx): header row fixed and with filters, text cells stay text (Excel turns
 * nothing into a date or number), numbers only where an int is given. Rows are written one after the other - nothing of
 * the table is kept in memory; a sheet that is full (EXCEL_ROWS) continues on the next one.
 */
class XlsxWriter
{
    /** rows of a sheet in Excel, the header included */
    const EXCEL_ROWS = 1048576;
    /** characters of a cell in Excel */
    const EXCEL_CELL = 32767;

    private $file;
    private $header;
    private $widths;
    private $title;
    private $maxRows;
    private $sheets = array();      // temporary files, one per sheet
    private $rowsOfSheet = array();
    private $fh = null;

    /** @param array $columns title => width (characters) */
    public function __construct( string $file, string $title, array $columns, int $maxRows = self::EXCEL_ROWS )
    {
        if( !class_exists( 'ZipArchive' ) )
            derr( "an .xlsx file needs the PHP extension 'zip'", null, FALSE );
        $this->file = $file;
        $this->title = substr( preg_replace( '#[\\\\/?*\[\]:\']#', ' ', $title ), 0, 25 );
        $this->header = array_keys( $columns );
        $this->widths = array_values( $columns );
        $this->maxRows = max( 2, $maxRows );
        $this->openSheet();
    }

    private static function column( int $i ): string
    {
        $s = '';
        for( $i++; $i > 0; $i = intdiv( $i - 1, 26 ) )
            $s = chr( 65 + ( $i - 1 ) % 26 ) . $s;
        return $s;
    }

    private static function xml( string $v ): string
    {
        // characters XML 1.0 does not allow; no valid UTF-8: replaced
        $v = (string)preg_replace( '/[^\x{9}\x{A}\x{D}\x{20}-\x{D7FF}\x{E000}-\x{FFFD}\x{10000}-\x{10FFFF}]/u', '', mb_convert_encoding( $v, 'UTF-8', 'UTF-8' ) );
        if( mb_strlen( $v, 'UTF-8' ) > self::EXCEL_CELL )
            $v = mb_substr( $v, 0, self::EXCEL_CELL - 1, 'UTF-8' ) . "\u{2026}";
        return htmlspecialchars( $v, ENT_QUOTES | ENT_XML1, 'UTF-8' );
    }

    private function openSheet(): void
    {
        $tmp = tempnam( sys_get_temp_dir(), 'xlsx' );
        $this->sheets[] = $tmp;
        $this->rowsOfSheet[] = 0;
        $this->fh = fopen( $tmp, 'w' );
        $cols = '';
        foreach( $this->widths as $i => $w )
            $cols .= '<col min="' . ( $i + 1 ) . '" max="' . ( $i + 1 ) . '" width="' . $w . '" customWidth="1"/>';
        fwrite( $this->fh, '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' . "\n"
            . '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetViews><sheetView workbookViewId="0"' . ( count( $this->sheets ) === 1 ? ' tabSelected="1"' : '' ) . '>'
            . '<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews><cols>' . $cols . '</cols><sheetData>' );
        $this->write( $this->header, 1 );
    }

    private function closeSheet(): void
    {
        $n = $this->rowsOfSheet[count( $this->rowsOfSheet ) - 1];
        fwrite( $this->fh, '</sheetData><autoFilter ref="A1:' . self::column( count( $this->header ) - 1 ) . $n . '"/></worksheet>' );
        fclose( $this->fh );
    }

    private function write( array $row, int $style ): void
    {
        $r = ++$this->rowsOfSheet[count( $this->rowsOfSheet ) - 1];
        $out = '<row r="' . $r . '">';
        foreach( array_values( $row ) as $i => $v )
        {
            if( $v === null || $v === '' )
                continue;
            $ref = self::column( $i ) . $r;
            $out .= is_int( $v ) ? '<c r="' . $ref . '" s="0"><v>' . $v . '</v></c>'
                : '<c r="' . $ref . '" s="' . ( $style === 1 ? 1 : 2 ) . '" t="inlineStr"><is><t xml:space="preserve">' . self::xml( (string)$v ) . '</t></is></c>';
        }
        fwrite( $this->fh, $out . '</row>' );
    }

    /** one value per column, in the order of the header; int: a number, everything else text */
    public function row( array $values ): void
    {
        if( $this->rowsOfSheet[count( $this->rowsOfSheet ) - 1] >= $this->maxRows )
        {
            $this->closeSheet();
            $this->openSheet();
        }
        $this->write( $values, 0 );
    }

    public function close(): void
    {
        $this->closeSheet();
        $head = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' . "\n";
        $main = 'http://schemas.openxmlformats.org/spreadsheetml/2006/main';
        $rel = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships';
        $types = $sheets = $rels = $names = '';
        foreach( $this->sheets as $i => $tmp )
        {
            $n = $i + 1;
            $name = $this->title . ( $n > 1 ? ' ' . $n : '' );
            $types .= '<Override PartName="/xl/worksheets/sheet' . $n . '.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>';
            $sheets .= '<sheet name="' . self::xml( $name ) . '" sheetId="' . $n . '" r:id="rId' . $n . '"/>';
            $rels .= '<Relationship Id="rId' . $n . '" Type="' . $rel . '/worksheet" Target="worksheets/sheet' . $n . '.xml"/>';
            $names .= '<definedName name="_xlnm._FilterDatabase" localSheetId="' . $i . '" hidden="1">\'' . self::xml( $name ) . '\'!$A$1:$' . self::column( count( $this->header ) - 1 ) . '$' . $this->rowsOfSheet[$i] . '</definedName>';
        }
        $zip = new ZipArchive();
        if( $zip->open( $this->file, ZipArchive::CREATE | ZipArchive::OVERWRITE ) !== TRUE )
            derr( "can not write '" . $this->file . "'", null, FALSE );
        $zip->addFromString( '[Content_Types].xml', $head . '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
            . '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>' . $types . '</Types>' );
        $zip->addFromString( '_rels/.rels', $head . '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="' . $rel . '/officeDocument" Target="xl/workbook.xml"/></Relationships>' );
        $zip->addFromString( 'xl/workbook.xml', $head . '<workbook xmlns="' . $main . '" xmlns:r="' . $rel . '"><sheets>' . $sheets . '</sheets><definedNames>' . $names . '</definedNames></workbook>' );
        $zip->addFromString( 'xl/_rels/workbook.xml.rels', $head . '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' . $rels
            . '<Relationship Id="rId' . ( count( $this->sheets ) + 1 ) . '" Type="' . $rel . '/styles" Target="styles.xml"/></Relationships>' );
        // styles: 0 number, 1 header (bold, grey), 2 text (numFmt 49 "@")
        $zip->addFromString( 'xl/styles.xml', $head . '<styleSheet xmlns="' . $main . '"><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts>'
            . '<fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FFD9D9D9"/></patternFill></fill></fills>'
            . '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
            . '<cellXfs count="3"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/><xf numFmtId="49" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/></cellXfs>'
            . '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>' );
        foreach( $this->sheets as $i => $tmp )
            $zip->addFile( $tmp, 'xl/worksheets/sheet' . ( $i + 1 ) . '.xml' );
        $ok = $zip->close();
        foreach( $this->sheets as $tmp )
            @unlink( $tmp );
        if( !$ok )
            derr( "can not write '" . $this->file . "'", null, FALSE );
    }
}
