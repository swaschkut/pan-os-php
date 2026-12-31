<?php
// The PDF reader (lib/misc-classes/PdfText.php) with PDFs made here: php tests/test_pdf_text.php
// (no customer data, nothing of a real price list)
error_reporting( E_ALL );
set_error_handler( function( $no, $msg, $file, $line ) { if( error_reporting() & $no ) throw new ErrorException( $msg, 0, $no, $file, $line ); return FALSE; } );
require_once dirname( __DIR__ ) . '/lib/misc-classes/PdfText.php';

$checks = 0;
$failed = 0;
function eq( $got, $want, string $what ): void
{
    global $checks, $failed;
    $checks++;
    if( $got === $want )
        echo "ok   $what\n";
    else
    {
        $failed++;
        echo "FAIL $what\n  expected " . json_encode( $want, JSON_UNESCAPED_UNICODE ) . "\n  got      " . json_encode( $got, JSON_UNESCAPED_UNICODE ) . "\n";
    }
}

// a PDF: object number => its text; a stream as array( dictionary entries, bytes )
$pdf = function( array $objects, string $trailer = '/Root 1 0 R' ) {
    $s = "%PDF-1.5\n";
    foreach( $objects as $n => $o )
        $s .= $n . " 0 obj\n" . ( is_array( $o ) ? '<<' . $o[0] . '/Length ' . strlen( $o[1] ) . ">>\nstream\n" . $o[1] . "\nendstream" : $o ) . "\nendobj\n";
    return $s . 'trailer<<' . $trailer . ">>\n%%EOF\n";
};
// one page with this content and these fonts
$page = function( string $content, string $fonts = '/F1 5 0 R', array $more = array() ) use ( $pdf ) {
    return $pdf( array( 1 => '<</Type/Catalog/Pages 2 0 R>>', 2 => '<</Type/Pages/Kids[3 0 R]/Count 1/Resources<</Font<<' . $fonts . '>>/XObject<</X1 8 0 R>>>>>>', 3 => '<</Type/Page/Parent 2 0 R/Contents 4 0 R>>',
        4 => array( '', $content ), 5 => '<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>' ) + $more );
};
$fails = function( string $s ) { try { PdfText::text( $s ); } catch( RuntimeException $e ) { return $e->getMessage(); } return 'read'; };
$at = function( float $x, float $y, string $t ) { return "BT /F1 10 Tf $x $y Td ($t) Tj ET\n"; };

// ---- lines and columns (without widths a character is half the size wide: 5)
eq( PdfText::text( $page( $at( 10, 80, 'below' ) . $at( 10, 100, 'one' ) . $at( 100, 100, 'two' ) ) ), "one   two\nbelow\n\f", 'lines from top to bottom, columns apart' );
eq( PdfText::text( $page( $at( 10, 100, 'full cell' ) . $at( 60, 100, 'next' ) ) ), "full cell   next\n\f", 'a cell that fills its column is no word of the next one' );
eq( PdfText::text( $page( 'BT /F1 10 Tf 10 100 Td (a) Tj 5 0 Td (b) Tj 8 0 Td (c) Tj ET' ) ), "ab c\n\f", 'letters placed one by one: a word, a gap is a blank' );
eq( PdfText::text( $page( 'BT /F1 10 Tf 10 100 Td [(A)20(V)-250(w)-2000(x)] TJ ET' ) ), "AV w   x\n\f", 'TJ: kerning, a blank, a column' );
eq( PdfText::text( $page( 'BT /F1 10 Tf 12 TL 1 0 0 1 10 100 Tm (a\(\051\101\\\\) Tj T* (b) Tj (c) \' ET q 2 0 0 2 0 -200 cm BT /F1 10 Tf 10 120 Td <64 65> Tj ET Q' ) ), "a()A\\\nb\nc\nde\n\f", 'escapes, next line, hex text, a moved area' );
eq( PdfText::text( $page( "BI /W 1 /H 1 ID (((<< EI\n" . $at( 10, 100, 'behind' ) . 'BT /F1 10 Tf 0 1 -1 0 50 50 Tm (turned) Tj ET' ) ), "behind\n\f", 'a picture in the page is passed, turned text is left out' );
eq( PdfText::text( $page( $at( 10, 100, 'page' ) . '/X1 Do', '/F1 5 0 R', array( 8 => array( '/Type/XObject/Subtype/Form/Matrix[1 0 0 1 0 -20]', $at( 10, 100, 'form' ) . '/X1 Do' ) ) ) ),
    "page\n" . str_repeat( "form\n", 8 ) . "\f", 'a form; one that calls itself ends' );
// ---- fonts
$cmap = "2 beginbfchar <0001> <0041> <0002> <00E4> endbfchar 2 beginbfrange <0010> <0012> <0061> <0020> <0021> [<00660069> <D83DDE00>] endbfrange";
eq( PdfText::text( $page( 'BT /F2 10 Tf 10 100 Td <000100020010001200200021> Tj <0001> Tj ET', '/F2 6 0 R', array( 6 => '<</Type/Font/Subtype/Type0/Encoding/Identity-H/DescendantFonts[7 0 R]/ToUnicode 9 0 R>>',
    7 => '<</Type/Font/Subtype/CIDFontType2/DW 500/W[1[600 700] 16 18 400]>>', 9 => array( '', $cmap ) ) ) ), "Aäacfi😀A\n\f", 'a composite font: ToUnicode with single codes, ranges, a list, a ligature' );
eq( PdfText::text( $page( "BT /F1 10 Tf 10 100 Td (\x80 \xE4) Tj ET" ) ), "€ ä\n\f", 'no ToUnicode: WinAnsi' );
// ---- packed
$c = $at( 10, 100, 'packed' );
eq( PdfText::text( $page( '', '/F1 5 0 R', array() + array( 4 => null ) ) ), "\f", 'an empty page' );
$z = function( string $d, string $s ) use ( $pdf ) { return $pdf( array( 1 => '<</Type/Catalog/Pages 2 0 R>>', 2 => '<</Type/Pages/Kids[3 0 R]>>', 3 => '<</Type/Page/Contents[4 0 R]/Resources<</Font<</F1 5 0 R>>>>>>', 4 => array( $d, $s ), 5 => '<</Type/Font/Subtype/Type1>>' ) ); };
$a85 = function( string $s ) {
    $o = '';
    foreach( str_split( $s, 4 ) as $g )
    {
        $n = unpack( 'N', str_pad( $g, 4, "\0" ) )[1];
        $x = '';
        for( $i = 0; $i < 5; $i++, $n = intdiv( $n, 85 ) )
            $x = chr( 33 + $n % 85 ) . $x;
        $o .= substr( $x, 0, strlen( $g ) + 1 );
    }
    return $o . '~>';
};
eq( array( PdfText::text( $z( '/Filter/FlateDecode', gzcompress( $c ) ) ), PdfText::text( $z( '/Filter[/ASCIIHexDecode/FlateDecode]', bin2hex( gzcompress( $c ) ) . '>' ) ), PdfText::text( $z( '/Filter/ASCII85Decode', $a85( $c ) ) ) ),
    array( "packed\n\f", "packed\n\f", "packed\n\f" ), 'Flate, ASCIIHex, ASCII85' );
$rows = '';
$up = str_repeat( "\0", 16 );
foreach( str_split( str_pad( $c, 48 ), 16 ) as $i => $l )
{
    $t = array( 1, 2, 4 )[$i % 3];
    $rows .= chr( $t );
    for( $k = 0; $k < 16; $k++ )
    {
        $a = $k ? ord( $l[$k - 1] ) : 0;
        $b = ord( $up[$k] );
        $d = $k ? ord( $up[$k - 1] ) : 0;
        $p = $a + $b - $d;
        $add = $t === 1 ? $a : ( $t === 2 ? $b : ( abs( $p - $a ) <= abs( $p - $b ) && abs( $p - $a ) <= abs( $p - $d ) ? $a : ( abs( $p - $b ) <= abs( $p - $d ) ? $b : $d ) ) );
        $rows .= chr( ( ord( $l[$k] ) - $add ) & 255 );
    }
    $up = $l;
}
eq( PdfText::text( $z( '/Filter/FlateDecode/DecodeParms<</Predictor 15/Columns 16>>', gzcompress( $rows ) ) ), "packed\n\f", 'a PNG predictor' );
// objects in an object stream
$in = array( 1 => '<</Type/Catalog/Pages 2 0 R>>', 2 => '<</Type/Pages/Kids[3 0 R]>>', 3 => '<</Type/Page/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>', 5 => '<</Type/Font/Subtype/Type1>>' );
$head = $body = '';
foreach( $in as $n => $o )
{
    $head .= $n . ' ' . strlen( $body ) . ' ';
    $body .= $o . ' ';
}
$stm = $pdf( array( 4 => array( '', $c ), 9 => array( '/Type/ObjStm/N 4/First ' . strlen( $head ) . '/Filter/FlateDecode', gzcompress( $head . $body ) ) ) );
eq( PdfText::text( $stm ), "packed\n\f", 'objects in an object stream' );
eq( PdfText::text( $page( $at( 10, 100, 'old' ) ) . "4 0 obj\n<</Length " . strlen( $c ) . ">>\nstream\n" . $c . "\nendstream\nendobj\n" ), "packed\n\f", 'an object written again behind the file counts' );
// ---- what is refused, and what must end
eq( array( $fails( 'text' ), $fails( '%PDF-1.4 broken' ), $fails( $pdf( array( 1 => '<</Type/Catalog/Pages 2 0 R>>' ), '/Root 1 0 R/Encrypt 7 0 R' ) ), $fails( $z( '/Filter/LZWDecode', 'x' ) ), $fails( $z( '/Filter/FlateDecode', 'xx' ) ) ),
    array( 'PDF: not a PDF', 'PDF: no pages found (the file is damaged)', 'PDF: the file is encrypted', 'PDF: a stream packed with "LZWDecode" can not be read', 'PDF: a stream is damaged' ), 'refused with the reason' );
eq( $fails( $z( '/Filter/FlateDecode', gzcompress( str_repeat( ' ', PdfText::STREAM_MAX + 1 ), 9 ) ) ), 'PDF: a stream is too large unpacked', 'a small stream that becomes huge ends at the limit' );
eq( $fails( $pdf( array( 1 => '<</Type/Catalog/Pages 2 0 R>>', 2 => '<</Type/Pages/Kids[2 0 R 2 0 R]>>', 3 => '4 0 R', 4 => '3 0 R' ) ) ), 'PDF: no pages found (the file is damaged)', 'a page tree that holds itself ends' );
eq( $fails( $page( str_repeat( '[', 100000 ) . str_repeat( '<<', 100000 ) ) ), 'read', 'brackets in brackets end' );
// damaged files: read or refused, no PHP warning, no endless run
$bad = array();
mt_srand( 5 );
$all = array( $page( $at( 10, 100, 'full cell' ) . $at( 60, 100, 'next' ) . 'BT /F1 10 Tf [(A)20(V)] TJ ET /X1 Do' ), $stm, $z( '/Filter/FlateDecode/DecodeParms<</Predictor 15/Columns 16>>', gzcompress( $rows ) ) );
$t = microtime( TRUE );
for( $i = 0; $i < 3000; $i++ )
{
    $s = $all[$i % 3];
    for( $k = mt_rand( 1, 6 ); $k > 0; $k-- )
    {
        $p = mt_rand( 9, strlen( $s ) - 1 );
        $s = mt_rand( 0, 3 ) ? substr_replace( $s, array( chr( mt_rand( 0, 255 ) ), '<<', '[', '0', '9999999', ' 1 0 R ', '' )[mt_rand( 0, 6 )], $p, mt_rand( 0, 2 ) ) : substr( $s, 0, max( 20, $p ) ) . substr( $s, min( strlen( $s ), $p + mt_rand( 1, 40 ) ) );
    }
    try { PdfText::text( $s ); }
    catch( RuntimeException $e ) {}
    catch( Throwable $e ) { $bad[get_class( $e ) . ' ' . $e->getMessage() . ' line ' . $e->getLine()] = base64_encode( $s ); }
}
eq( array_keys( $bad ), array(), '3000 damaged files: read or refused, no PHP error' );
eq( microtime( TRUE ) - $t < 60, TRUE, 'damaged files end soon' );
echo "$checks checks, $failed failed\n";
exit( $failed ? 1 : 0 );
