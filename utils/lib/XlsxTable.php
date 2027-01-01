<?php
/**
 * Copyright (c) 2026, Sven Waschkut - pan-os-php@waschkut.net
 *
 * One table as a real Excel workbook (.xlsx), written with PHP only (extension zip) - for the exports with a .xlsx name.
 * In a .xls name the exports write HTML that Excel opens as a sheet; Google Sheets does not read its text marks (a serial
 * number loses its leading zeros). Here every cell says itself whether it is a text or a number.
 */
class XlsxTable
{
    const MAX_ROWS = 1048576;
    const MAX_COLUMNS = 16384;

    private $strings = array();
    private $stringCount = 0;
    /** @var array "<shaded>:<indent>" => index of the cell format; 0: default, 1: header */
    private $formats = array( '0:0' => 2, '1:0' => 3 );

    /**
     * @param string $sheet  name of the sheet
     * @param string[] $heads the header texts
     * @param int[] $pixels  width per column
     * @param iterable $rows list of rows; a cell: array( text, indent )
     * @return string the bytes of the file
     */
    public static function build( string $sheet, array $heads, array $pixels, iterable $rows ): string
    {
        if( !class_exists( 'ZipArchive' ) )
            throw new Exception( 'a .xlsx file needs the PHP extension zip' );
        $t = new self();
        $columns = min( count( $heads ), self::MAX_COLUMNS );
        $data = '<row r="1">';
        for( $j = 0; $j < $columns; $j++ )
            $data .= $t->cell( self::letters( $j ) . '1', (string)$heads[$j], 1, FALSE );
        $data .= '</row>';
        $n = 1;
        $left = 0;
        foreach( $rows as $row )
        {
            if( $n >= self::MAX_ROWS )
            {
                $left++;
                continue;
            }
            $n++;
            $data .= '<row r="' . $n . '">';
            foreach( array_slice( $row, 0, $columns ) as $j => $cell )
                $data .= $t->cell( self::letters( $j ) . $n, $cell[0], $t->format( $n % 2 === 1, $cell[1] ), TRUE );
            $data .= '</row>';
        }
        if( $left > 0 )
            mwarning( "Excel sheet '" . $sheet . "': " . $left . " row(s) over the limit of " . self::MAX_ROWS . " rows are not in the file", null, FALSE );

        $cols = '';
        for( $j = 0; $j < $columns; $j++ )
            // a column width is counted in digits of 7 pixels, after 5 pixels
            $cols .= '<col min="' . ( $j + 1 ) . '" max="' . ( $j + 1 ) . '" width="' . round( max( ( $pixels[$j] ?? 64 ) - 5, 1 ) / 7, 4 ) . '" customWidth="1"/>';
        $range = '$A$1:$' . self::letters( max( $columns, 1 ) - 1 ) . '$' . $n;
        $xml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' . "\n";
        $main = 'http://schemas.openxmlformats.org/spreadsheetml/2006/main';
        $rel = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships';
        $name = self::sheetName( $sheet );

        $files = array(
            '[Content_Types].xml' => $xml . '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                . '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
                . '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
                . '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
                . '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
                . '<Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/></Types>',
            '_rels/.rels' => $xml . '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                . '<Relationship Id="rId1" Type="' . $rel . '/officeDocument" Target="xl/workbook.xml"/></Relationships>',
            'xl/workbook.xml' => $xml . '<workbook xmlns="' . $main . '" xmlns:r="' . $rel . '"><sheets><sheet name="' . self::xml( $name ) . '" sheetId="1" r:id="rId1"/></sheets>'
                . '<definedNames><definedName name="_xlnm._FilterDatabase" localSheetId="0" hidden="1">' . self::xml( "'" . str_replace( "'", "''", $name ) . "'!" . $range ) . '</definedName></definedNames></workbook>',
            'xl/_rels/workbook.xml.rels' => $xml . '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                . '<Relationship Id="rId1" Type="' . $rel . '/worksheet" Target="worksheets/sheet1.xml"/>'
                . '<Relationship Id="rId2" Type="' . $rel . '/styles" Target="styles.xml"/>'
                . '<Relationship Id="rId3" Type="' . $rel . '/sharedStrings" Target="sharedStrings.xml"/></Relationships>',
            'xl/worksheets/sheet1.xml' => $xml . '<worksheet xmlns="' . $main . '"><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>'
                . '<sheetFormatPr defaultRowHeight="15"/><cols>' . $cols . '</cols><sheetData>' . $data . '</sheetData><autoFilter ref="' . str_replace( '$', '', $range ) . '"/></worksheet>',
            'xl/styles.xml' => $xml . $t->styles( $main ),
            'xl/sharedStrings.xml' => $xml . '<sst xmlns="' . $main . '" count="' . $t->stringCount . '" uniqueCount="' . count( $t->strings ) . '">' . $t->sharedStrings() . '</sst>',
        );

        $tmp = tempnam( sys_get_temp_dir(), 'xlsx' );
        try
        {
            $zip = new ZipArchive();
            if( $tmp === FALSE || $zip->open( $tmp, ZipArchive::OVERWRITE ) !== TRUE )
                throw new Exception( 'the .xlsx file can not be written' );
            foreach( $files as $path => $text )
                $zip->addFromString( $path, $text );
            if( !$zip->close() )
                throw new Exception( 'the .xlsx file can not be written' );
            return (string)file_get_contents( $tmp );
        }
        finally
        {
            if( $tmp !== FALSE && file_exists( $tmp ) )
                unlink( $tmp );
        }
    }

    /** a count is a number ( sorting, sums ); everything else is a text: a serial number, 0123, a version, =1+1 */
    private function cell( string $ref, string $text, int $format, bool $numbers ): string
    {
        if( $text === '' )
            return '<c r="' . $ref . '" s="' . $format . '"/>';
        if( $numbers && preg_match( '/^(?:0|[1-9]\d{0,7})$/D', $text ) )
            return '<c r="' . $ref . '" s="' . $format . '"><v>' . $text . '</v></c>';
        $this->stringCount++;
        // the key with a letter: PHP makes an int of '1234' as array key
        $i = $this->strings['s' . $text] ?? ( $this->strings['s' . $text] = count( $this->strings ) );
        return '<c r="' . $ref . '" s="' . $format . '" t="s"><v>' . $i . '</v></c>';
    }

    private function format( bool $shaded, int $indent ): int
    {
        $key = ( $shaded ? '1:' : '0:' ) . min( max( $indent, 0 ), 15 );
        return $this->formats[$key] ?? ( $this->formats[$key] = count( $this->formats ) + 2 );
    }

    private function sharedStrings(): string
    {
        $out = '';
        foreach( $this->strings as $key => $i )
            $out .= '<si><t xml:space="preserve">' . self::xml( substr( $key, 1 ) ) . '</t></si>';
        return $out;
    }

    /** the look of the HTML reports, as type=html-merger pretty */
    private function styles( string $main ): string
    {
        $border = function( string $color ): string {
            $out = '<border>';
            foreach( array( 'left', 'right', 'top', 'bottom' ) as $side )
                $out .= '<' . $side . ' style="thin"><color rgb="FF' . $color . '"/></' . $side . '>';
            return $out . '<diagonal/></border>';
        };
        $xfs = '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
            . '<xf numFmtId="49" fontId="1" fillId="2" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center"/></xf>';
        foreach( $this->formats as $key => $i )
        {
            list( $shaded, $indent ) = explode( ':', $key );
            $xfs .= '<xf numFmtId="0" fontId="0" fillId="' . ( $shaded ? 3 : 0 ) . '" borderId="2" xfId="0" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"'
                . ( $indent > 0 ? ' horizontal="left" indent="' . $indent . '"' : '' ) . '/></xf>';
        }
        $fill = function( string $color ): string { return '<fill><patternFill patternType="solid"><fgColor rgb="FF' . $color . '"/><bgColor indexed="64"/></patternFill></fill>'; };
        return '<styleSheet xmlns="' . $main . '"><fonts count="2"><font><sz val="10"/><color rgb="FF222222"/><name val="Tahoma"/></font>'
            . '<font><b/><sz val="10"/><color rgb="FFFFFFFF"/><name val="Tahoma"/></font></fonts>'
            . '<fills count="4"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill>' . $fill( '3A3A3A' ) . $fill( 'E8EDF3' ) . '</fills>'
            . '<borders count="3"><border><left/><right/><top/><bottom/><diagonal/></border>' . $border( '222222' ) . $border( 'BBBBBB' ) . '</borders>'
            . '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
            . '<cellXfs count="' . ( count( $this->formats ) + 2 ) . '">' . $xfs . '</cellXfs>'
            . '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>';
    }

    /** the letters of a column, 0 = A */
    private static function letters( int $column ): string
    {
        $letters = '';
        for( $c = $column + 1; $c > 0; $c = intdiv( $c - 1, 26 ) )
            $letters = chr( 65 + ( $c - 1 ) % 26 ) . $letters;
        return $letters;
    }

    private static function sheetName( string $name ): string
    {
        $name = trim( mb_substr( preg_replace( "#[\\[\\]:*?/\\\\\x00-\x1F]#", '_', mb_scrub( $name, 'UTF-8' ) ) ?? '', 0, 31, 'UTF-8' ), "' " );
        return $name === '' ? 'export' : $name;
    }

    /** text for the XML of the workbook: no character XML does not know; "_x0041_" in a name stays as it is */
    private static function xml( string $text ): string
    {
        $text = preg_replace( '/[^\x{9}\x{A}\x{D}\x{20}-\x{D7FF}\x{E000}-\x{FFFD}\x{10000}-\x{10FFFF}]/u', '', mb_scrub( $text, 'UTF-8' ) ) ?? '';
        $text = preg_replace( '/_(?=x[0-9A-Fa-f]{4}_)/', '_x005F_', $text ) ?? $text;
        return htmlspecialchars( $text, ENT_QUOTES | ENT_XML1, 'UTF-8' );
    }
}
