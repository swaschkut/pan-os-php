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
 * The text of a PDF, line by line; what stands in different columns of a line is apart by three blanks. Made for tables a
 * browser or an office program wrote (the price list of type=panw-data) - PHP only, no program and no library.
 *
 * Read: PDF 1.x with objects in the file or in object streams, Flate (with PNG predictor) / ASCIIHex / ASCII85 streams,
 * simple and composite fonts with their ToUnicode table (without one: WinAnsi). Not read: encrypted files, pictures.
 * The file comes from another site: every size and depth has a limit, nothing of the file is run or loaded.
 */
class PdfText
{
    const FILE_MAX = 67108864;          // bytes of the file
    const STREAM_MAX = 67108864;        // bytes of one unpacked stream
    const TOTAL_MAX = 536870912;        // bytes unpacked in all
    const PAGES_MAX = 5000;
    const DEPTH_MAX = 40;               // objects in objects, page tree
    const FORM_MAX = 8;                 // form in a form
    const OPS_MAX = 50000000;           // tokens of all pages
    const CHARS_MAX = 50000000;         // characters of all pages

    /** @var string */
    private $pdf;
    /** @var array object number => array( position in the file ) or array( stream object, position ) */
    private $at = array();
    /** @var array object number => value */
    private $cache = array();
    /** @var array object number of an object stream => its data */
    private $objStm = array();
    /** @var array fonts by object number */
    private $fonts = array();
    private $total = 0;
    private $ops = 0;
    private $chars = 0;
    /** @var int number of the text object (BT ... ET) */
    private $block = 0;
    /** @var array the text pieces of the page: array( x start, x end, baseline, size, text, text object ) */
    private $runs = array();

    private function __construct( string $pdf )
    {
        $this->pdf = $pdf;
    }

    /** the text of the file, a form feed after every page */
    public static function text( string $pdf ): string
    {
        if( strlen( $pdf ) > self::FILE_MAX )
            throw new RuntimeException( 'PDF: larger than ' . intdiv( self::FILE_MAX, 1048576 ) . ' MB' );
        if( strpos( substr( $pdf, 0, 1024 ), '%PDF-' ) === FALSE )
            throw new RuntimeException( 'PDF: not a PDF' );
        $r = new self( $pdf );
        $r->index();
        $out = '';
        foreach( $r->pages() as $p )
            $out .= $r->pageText( $p ) . "\f";
        return $out;
    }

    // ---- objects. A value: int / float, string (a text), array( 'n' => name ), array( 'r' => number ), array( 'a' => list ),
    // array( 'd' => name => value [, 's' => start of the stream ] ), TRUE / FALSE / null, array( 'o' => operator )

    /** where every object is: the last one with a number counts (an update is written behind the old file) */
    private function index(): void
    {
        $streams = array();
        $encrypted = FALSE;
        $pos = 0;
        while( preg_match( '/(?<![0-9])(\d{1,8})[ \t\r\n]+\d{1,5}[ \t\r\n]+obj\b|\btrailer\b/', $this->pdf, $m, PREG_OFFSET_CAPTURE, $pos ) === 1 )
        {
            $start = $m[0][1] + strlen( $m[0][0] );
            $pos = $start;
            $q = $start;
            try { $v = $this->value( $this->pdf, $q, 0 ); }
            catch( UnexpectedValueException $e ) { continue; }
            $d = is_array( $v ) ? ( $v['d'] ?? array() ) : array();
            // the dictionary of the file: the trailer, or the one of a cross reference stream
            if( isset( $d['Encrypt'] ) && ( !isset( $m[1] ) || $m[1][1] < 0 || self::name( $d['Type'] ?? null ) === 'XRef' ) )
                $encrypted = TRUE;
            if( !isset( $m[1] ) || $m[1][1] < 0 )
                continue;
            $n = (int)$m[1][0];
            $this->at[$n] = array( $start );
            unset( $streams[$n] );
            $pos = $q;
            if( isset( $v['s'] ) )
            {
                if( self::name( $d['Type'] ?? null ) === 'ObjStm' )
                    $streams[$n] = $v;
                // go on behind the stream: its bytes may look like an object
                $len = $d['Length'] ?? null;
                $end = is_int( $len ) && $len >= 0 && preg_match( '/\G\s*endstream/', $this->pdf, $x, 0, min( strlen( $this->pdf ), $v['s'] + $len ) ) === 1 ? $v['s'] + $len : strpos( $this->pdf, 'endstream', $v['s'] );
                $pos = $end === FALSE ? strlen( $this->pdf ) : $end;
            }
        }
        if( $encrypted )
            throw new RuntimeException( 'PDF: the file is encrypted' );
        foreach( $streams as $n => $v )
        {
            $data = $this->stream( $v );
            $first = $this->int( $v['d']['First'] ?? null );
            $head = preg_split( '/\s+/', trim( substr( $data, 0, max( 0, $first ) ) ) );
            for( $i = 0; $i + 1 < count( $head ); $i += 2 )
                if( ctype_digit( $head[$i] ) && ctype_digit( $head[$i + 1] ) && !isset( $this->at[(int)$head[$i]] ) )
                    $this->at[(int)$head[$i]] = array( $first + (int)$head[$i + 1], $n );
            $this->objStm[$n] = $data;
        }
    }

    /** the value itself: a reference is followed */
    private function get( $v, int $depth = 0 )
    {
        while( is_array( $v ) && isset( $v['r'] ) )
        {
            if( ++$depth > self::DEPTH_MAX )
                return null;
            $n = $v['r'];
            if( !array_key_exists( $n, $this->cache ) )
            {
                $this->cache[$n] = null;
                if( isset( $this->at[$n] ) )
                {
                    $pos = $this->at[$n][0];
                    try
                    {
                        if( isset( $this->at[$n][1] ) )
                            $this->cache[$n] = $this->value( $this->objStm[$this->at[$n][1]], $pos, 0 );
                        else
                            $this->cache[$n] = $this->value( $this->pdf, $pos, 0 );
                    }
                    catch( UnexpectedValueException $e ) {}
                }
            }
            $v = $this->cache[$n];
        }
        return $v;
    }

    private static function name( $v ): string
    {
        return is_array( $v ) && isset( $v['n'] ) ? $v['n'] : '';
    }

    private function int( $v ): int
    {
        $v = $this->get( $v );
        return is_int( $v ) || is_float( $v ) ? (int)$v : 0;
    }

    /** the entries of a dictionary */
    private function dict( $v ): array
    {
        $v = $this->get( $v );
        return is_array( $v ) && isset( $v['d'] ) ? $v['d'] : array();
    }

    private function items( $v ): array
    {
        $v = $this->get( $v );
        return is_array( $v ) && isset( $v['a'] ) ? $v['a'] : array();
    }

    /** one value at $pos (moved behind it); throws UnexpectedValueException when there is none */
    private function value( string $s, int &$pos, int $depth )
    {
        if( $depth > self::DEPTH_MAX )
            throw new UnexpectedValueException( 'too deep' );
        if( preg_match( '/\G(?:[\x00\t\n\f\r ]++|%[^\r\n]*+)*+/', $s, $m, 0, $pos ) === 1 )
            $pos += strlen( $m[0] );
        if( $pos >= strlen( $s ) )
            throw new UnexpectedValueException( 'end' );
        $c = $s[$pos];
        if( preg_match( '/\G[+-]?(?:\d+\.?\d*|\.\d+)/', $s, $m, 0, $pos ) === 1 )
        {
            $pos += strlen( $m[0] );
            if( ctype_digit( $m[0] ) && strlen( $m[0] ) < 9 && preg_match( '/\G[ \t\r\n]+\d{1,5}[ \t\r\n]+R\b/', $s, $x, 0, $pos ) === 1 )
            {
                $pos += strlen( $x[0] );
                return array( 'r' => (int)$m[0] );
            }
            return strpos( $m[0], '.' ) === FALSE && strlen( $m[0] ) < 16 ? (int)$m[0] : (float)$m[0];
        }
        if( $c === '/' )
        {
            preg_match( '/\G\/([^\x00\t\n\f\r ()<>\[\]{}\/%]*)/', $s, $m, 0, $pos );
            $pos += strlen( $m[0] );
            return array( 'n' => preg_replace_callback( '/#([0-9A-Fa-f]{2})/', function( $x ) { return chr( hexdec( $x[1] ) ); }, $m[1] ) );
        }
        if( $c === '(' )
            return $this->literal( $s, $pos );
        if( $c === '[' )
        {
            $pos++;
            $a = array();
            while( TRUE )
            {
                $v = $this->value( $s, $pos, $depth + 1 );
                if( is_array( $v ) && ( $v['o'] ?? '' ) === ']' )
                    return array( 'a' => $a );
                $a[] = $v;
            }
        }
        if( substr( $s, $pos, 2 ) === '<<' )
        {
            $pos += 2;
            $d = array();
            while( TRUE )
            {
                $k = $this->value( $s, $pos, $depth + 1 );
                if( is_array( $k ) && ( $k['o'] ?? '' ) === '>>' )
                    break;
                if( !is_array( $k ) || !isset( $k['n'] ) )
                    throw new UnexpectedValueException( 'a name expected' );
                $d[$k['n']] = $this->value( $s, $pos, $depth + 1 );
            }
            if( $depth === 0 && preg_match( '/\G\s*stream(?:\r\n|\n|\r)/', $s, $m, 0, $pos ) === 1 )
            {
                $pos += strlen( $m[0] );
                return array( 'd' => $d, 's' => $pos );
            }
            return array( 'd' => $d );
        }
        if( $c === '<' )
        {
            $end = strpos( $s, '>', $pos );
            if( $end === FALSE )
                throw new UnexpectedValueException( 'text without an end' );
            $h = preg_replace( '/[^0-9A-Fa-f]/', '', substr( $s, $pos + 1, $end - $pos - 1 ) );
            $pos = $end + 1;
            return (string)hex2bin( strlen( $h ) % 2 ? $h . '0' : $h );
        }
        if( substr( $s, $pos, 2 ) === '>>' )
        {
            $pos += 2;
            return array( 'o' => '>>' );
        }
        if( preg_match( '/\G[^\x00\t\n\f\r ()<>\[\]{}\/%]+/', $s, $m, 0, $pos ) === 1 )
        {
            $pos += strlen( $m[0] );
            return $m[0] === 'true' ? TRUE : ( $m[0] === 'false' ? FALSE : ( $m[0] === 'null' ? null : array( 'o' => $m[0] ) ) );
        }
        $pos++;
        return array( 'o' => $c );
    }

    /** a text in brackets */
    private function literal( string $s, int &$pos ): string
    {
        $pos++;
        $out = '';
        $open = 1;
        $n = strlen( $s );
        while( $pos < $n )
        {
            $len = strcspn( $s, '\\()', $pos );
            $out .= substr( $s, $pos, $len );
            $pos += $len;
            if( $pos >= $n )
                break;
            $c = $s[$pos++];
            if( $c === '(' )
            {
                $open++;
                $out .= $c;
            }
            elseif( $c === ')' )
            {
                if( --$open === 0 )
                    return $out;
                $out .= $c;
            }
            elseif( preg_match( '/\G(?:([0-7]{1,3})|(\r\n|\r|\n)|(.))/s', $s, $m, 0, $pos ) === 1 )
            {
                $pos += strlen( $m[0] );
                if( $m[1] !== '' )
                    $out .= chr( octdec( $m[1] ) & 255 );
                elseif( isset( $m[3] ) )
                    $out .= array( 'n' => "\n", 'r' => "\r", 't' => "\t", 'b' => "\x08", 'f' => "\f" )[$m[3]] ?? $m[3];
            }
        }
        throw new UnexpectedValueException( 'text without an end' );
    }

    /** the unpacked bytes of a stream */
    private function stream( array $v ): string
    {
        $d = $v['d'];
        $len = $this->int( $d['Length'] ?? null );
        if( $len <= 0 || preg_match( '/\G\s*endstream/', $this->pdf, $m, 0, min( strlen( $this->pdf ), $v['s'] + $len ) ) !== 1 )
        {
            $end = strpos( $this->pdf, 'endstream', $v['s'] );
            $len = ( $end === FALSE ? strlen( $this->pdf ) : $end ) - $v['s'];
        }
        $s = substr( $this->pdf, $v['s'], $len );
        $f = $this->get( $d['Filter'] ?? null );
        $filters = isset( $f['n'] ) ? array( $f ) : ( $f['a'] ?? array() );
        $p = $this->get( $d['DecodeParms'] ?? null );
        $parms = isset( $p['d'] ) ? array( $p ) : ( $p['a'] ?? array() );
        foreach( $filters as $i => $x )
        {
            $name = self::name( $this->get( $x ) );
            if( $name === 'FlateDecode' || $name === 'Fl' )
                $s = $this->predictor( $this->inflate( $s ), $this->dict( $parms[$i] ?? null ) );
            elseif( $name === 'ASCIIHexDecode' || $name === 'AHx' )
            {
                $h = preg_replace( '/[^0-9A-Fa-f]/', '', explode( '>', $s, 2 )[0] );
                $s = (string)hex2bin( strlen( $h ) % 2 ? $h . '0' : $h );
            }
            elseif( $name === 'ASCII85Decode' || $name === 'A85' )
                $s = self::ascii85( $s );
            else
                throw new RuntimeException( 'PDF: a stream packed with "' . substr( preg_replace( '/[^A-Za-z0-9]/', '', $name ), 0, 30 ) . '" can not be read' );
        }
        $this->total += strlen( $s );
        if( $this->total > self::TOTAL_MAX )
            throw new RuntimeException( 'PDF: too large unpacked' );
        return $s;
    }

    /** unpacked piece by piece: a small stream that becomes huge ends at the limit */
    private function inflate( string $s ): string
    {
        $z = inflate_init( ZLIB_ENCODING_DEFLATE );
        $out = '';
        foreach( str_split( $s, 16384 ) as $part )
        {
            $x = @inflate_add( $z, $part, ZLIB_SYNC_FLUSH );
            if( $x === FALSE )
            {
                if( $out === '' )
                    throw new RuntimeException( 'PDF: a stream is damaged' );
                break;
            }
            $out .= $x;
            if( strlen( $out ) > self::STREAM_MAX )
                throw new RuntimeException( 'PDF: a stream is too large unpacked' );
            if( inflate_get_status( $z ) === ZLIB_STREAM_END )
                break;
        }
        return $out;
    }

    private function predictor( string $s, array $parms ): string
    {
        $p = $this->int( $parms['Predictor'] ?? 1 );
        if( $p < 2 )
            return $s;
        if( $p < 10 )
            throw new RuntimeException( 'PDF: predictor ' . $p . ' can not be read' );
        $bytes = max( 1, intdiv( max( 1, $this->int( $parms['Colors'] ?? 1 ) ) * max( 1, $this->int( $parms['BitsPerComponent'] ?? 8 ) ) + 7, 8 ) );
        $row = min( 1048576, max( 1, intdiv( max( 1, $this->int( $parms['Colors'] ?? 1 ) ) * max( 1, $this->int( $parms['BitsPerComponent'] ?? 8 ) ) * max( 1, $this->int( $parms['Columns'] ?? 1 ) ) + 7, 8 ) ) );
        $out = '';
        $up = array_fill( 0, $row, 0 );
        for( $o = 0; $o + 1 < strlen( $s ); $o += $row + 1 )
        {
            $type = ord( $s[$o] );
            $cur = array_values( unpack( 'C*', str_pad( substr( $s, $o + 1, $row ), $row, "\0" ) ) );
            for( $i = 0; $i < $row; $i++ )
            {
                $a = $i >= $bytes ? $cur[$i - $bytes] : 0;
                $b = $up[$i];
                if( $type === 1 )
                    $add = $a;
                elseif( $type === 2 )
                    $add = $b;
                elseif( $type === 3 )
                    $add = intdiv( $a + $b, 2 );
                elseif( $type === 4 )
                {
                    $c = $i >= $bytes ? $up[$i - $bytes] : 0;
                    $e = $a + $b - $c;
                    $pa = abs( $e - $a );
                    $pb = abs( $e - $b );
                    $pc = abs( $e - $c );
                    $add = $pa <= $pb && $pa <= $pc ? $a : ( $pb <= $pc ? $b : $c );
                }
                else
                    $add = 0;
                $cur[$i] = ( $cur[$i] + $add ) & 255;
            }
            $out .= pack( 'C*', ...$cur );
            $up = $cur;
        }
        return $out;
    }

    private static function ascii85( string $s ): string
    {
        $s = preg_replace( '/\s+/', '', explode( '~>', $s, 2 )[0] );
        $s = str_replace( 'z', '!!!!!', $s );
        $out = '';
        foreach( $s === '' ? array() : str_split( $s, 5 ) as $g )
        {
            $n = 0;
            foreach( str_split( str_pad( $g, 5, 'u' ) ) as $c )
                $n = $n * 85 + ord( $c ) - 33;
            $out .= substr( pack( 'N', $n & 0xFFFFFFFF ), 0, strlen( $g ) - 1 );
        }
        return $out;
    }

    // ---- pages

    /** @return array the pages in their order: array( contents, resources ) */
    private function pages(): array
    {
        $root = null;
        foreach( array_keys( $this->at ) as $n )
        {
            $d = $this->dict( array( 'r' => $n ) );
            if( self::name( $this->get( $d['Type'] ?? null ) ) === 'Catalog' && isset( $d['Pages'] ) )
                $root = $d['Pages'];
        }
        $out = array();
        $seen = array();
        $this->tree( $root, null, 0, $out, $seen );
        if( count( $out ) === 0 )
            throw new RuntimeException( 'PDF: no pages found (the file is damaged)' );
        return $out;
    }

    private function tree( $node, $resources, int $depth, array &$out, array &$seen ): void
    {
        if( $depth > self::DEPTH_MAX || ( isset( $node['r'] ) && isset( $seen[$node['r']] ) ) )
            return;
        if( isset( $node['r'] ) )
            $seen[$node['r']] = TRUE;
        $d = $this->dict( $node );
        $resources = $d['Resources'] ?? $resources;
        if( isset( $d['Kids'] ) )
            foreach( $this->items( $d['Kids'] ) as $k )
                $this->tree( $k, $resources, $depth + 1, $out, $seen );
        elseif( count( $d ) )
        {
            if( count( $out ) >= self::PAGES_MAX )
                throw new RuntimeException( 'PDF: more than ' . self::PAGES_MAX . ' pages' );
            $out[] = array( $d['Contents'] ?? null, $resources );
        }
    }

    private function pageText( array $page ): string
    {
        $c = $this->get( $page[0] );
        $data = '';
        foreach( isset( $c['a'] ) ? $c['a'] : array( $c ) as $x )
        {
            $x = $this->get( $x );
            if( isset( $x['s'] ) )
                $data .= $this->stream( $x ) . "\n";
        }
        $this->runs = array();
        $this->content( $data, $this->dict( $page[1] ), array( 1, 0, 0, 1, 0, 0 ), 0 );
        return self::lines( $this->runs );
    }

    /** $a, then $b */
    private static function mul( array $a, array $b ): array
    {
        return array( $a[0] * $b[0] + $a[1] * $b[2], $a[0] * $b[1] + $a[1] * $b[3], $a[2] * $b[0] + $a[3] * $b[2], $a[2] * $b[1] + $a[3] * $b[3],
            $a[4] * $b[0] + $a[5] * $b[2] + $b[4], $a[4] * $b[1] + $a[5] * $b[3] + $b[5] );
    }

    /** the operators of a page or a form: only what places text */
    private function content( string $s, array $res, array $ctm, int $depth ): void
    {
        $g = array( 'ctm' => $ctm, 'font' => null, 'size' => 0, 'c' => 0, 'w' => 0, 'z' => 1, 'l' => 0, 'rise' => 0 );
        $stack = array();
        $tm = $lm = array( 1, 0, 0, 1, 0, 0 );
        $a = array();
        $pos = 0;
        while( TRUE )
        {
            try { $v = $this->value( $s, $pos, 1 ); }
            catch( UnexpectedValueException $e ) { return; }
            if( ++$this->ops > self::OPS_MAX )
                throw new RuntimeException( 'PDF: too many operators' );
            if( !is_array( $v ) || !isset( $v['o'] ) )
            {
                $a[] = $v;
                if( count( $a ) > 100 )
                    array_shift( $a );
                continue;
            }
            $n = array_map( function( $x ) { return is_int( $x ) || is_float( $x ) ? $x : 0; }, $a );
            $last = count( $a ) ? $a[count( $a ) - 1] : null;
            $num = count( $n ) ? $n[count( $n ) - 1] : 0;
            switch( $v['o'] )
            {
                case 'q':
                    if( count( $stack ) < 1000 )
                        $stack[] = $g;
                    break;
                case 'Q':
                    if( count( $stack ) )
                        $g = array_pop( $stack );
                    break;
                case 'cm':
                    if( count( $n ) >= 6 )
                        $g['ctm'] = self::mul( array_slice( $n, -6 ), $g['ctm'] );
                    break;
                case 'BT':
                    $this->block++;
                    $tm = $lm = array( 1, 0, 0, 1, 0, 0 );
                    break;
                case 'Tf':
                    if( count( $a ) >= 2 )
                    {
                        $g['font'] = $this->font( $this->dict( $res['Font'] ?? null )[self::name( $a[count( $a ) - 2] )] ?? null );
                        $g['size'] = $num;
                    }
                    break;
                case 'Tc': $g['c'] = $num; break;
                case 'Tw': $g['w'] = $num; break;
                case 'Tz': $g['z'] = $num / 100; break;
                case 'TL': $g['l'] = $num; break;
                case 'Ts': $g['rise'] = $num; break;
                case 'Td':
                case 'TD':
                    if( count( $n ) >= 2 )
                    {
                        $y = $n[count( $n ) - 1];
                        if( $v['o'] === 'TD' )
                            $g['l'] = -$y;
                        $tm = $lm = self::mul( array( 1, 0, 0, 1, $n[count( $n ) - 2], $y ), $lm );
                    }
                    break;
                case 'Tm':
                    if( count( $n ) >= 6 )
                        $tm = $lm = array_slice( $n, -6 );
                    break;
                case 'T*':
                    $tm = $lm = self::mul( array( 1, 0, 0, 1, 0, -$g['l'] ), $lm );
                    break;
                case '"':
                    if( count( $n ) >= 3 )
                    {
                        $g['w'] = $n[count( $n ) - 3];
                        $g['c'] = $n[count( $n ) - 2];
                    }
                    // no break: the next line and the text
                case "'":
                    $tm = $lm = self::mul( array( 1, 0, 0, 1, 0, -$g['l'] ), $lm );
                    // no break
                case 'Tj':
                    if( is_string( $last ) )
                        $this->show( array( $last ), $g, $tm );
                    break;
                case 'TJ':
                    if( is_array( $last ) && isset( $last['a'] ) )
                        $this->show( $last['a'], $g, $tm );
                    break;
                case 'Do':
                    $x = $this->get( $this->dict( $res['XObject'] ?? null )[self::name( $last )] ?? null );
                    if( isset( $x['s'] ) && self::name( $this->get( $x['d']['Subtype'] ?? null ) ) === 'Form' && $depth < self::FORM_MAX )
                    {
                        $m = array_map( function( $y ) { $y = $this->get( $y ); return is_int( $y ) || is_float( $y ) ? $y : 0; }, $this->items( $x['d']['Matrix'] ?? null ) );
                        $this->content( $this->stream( $x ), isset( $x['d']['Resources'] ) ? $this->dict( $x['d']['Resources'] ) : $res, count( $m ) === 6 ? self::mul( $m, $g['ctm'] ) : $g['ctm'], $depth + 1 );
                    }
                    break;
                case 'ID':
                    // a picture in the page: go on behind it
                    if( preg_match( '/\sEI(?=\s|$)/', $s, $m, PREG_OFFSET_CAPTURE, $pos ) !== 1 )
                        return;
                    $pos = $m[0][1] + 3;
                    break;
            }
            $a = array();
        }
    }

    /** a text (with the moves of TJ) at $tm, moved behind it */
    private function show( array $parts, array $g, array &$tm ): void
    {
        $f = $g['font'];
        if( $f === null )
            return;
        $text = '';
        $from = null;
        $to = null;
        $put = function() use ( &$text, &$from, &$to, $g ) {
            if( trim( $text ) !== '' )
            {
                $m = self::mul( $from, $g['ctm'] );
                $e = self::mul( $to, $g['ctm'] );
                $size = abs( $g['size'] ) * sqrt( $m[2] * $m[2] + $m[3] * $m[3] );
                // text that is turned is no part of a line
                if( $size > 0 && abs( $m[1] ) <= 0.01 * abs( $m[0] ) )
                    $this->runs[] = array( min( $m[4], $e[4] ), max( $m[4], $e[4] ), $m[5], $size, $text, $this->block );
            }
            $text = '';
            $from = null;
        };
        foreach( $parts as $p )
        {
            if( is_int( $p ) || is_float( $p ) )
            {
                // a move of more than half the size: another piece
                if( -$p > 500 || $p > 1000 )
                    $put();
                elseif( -$p > 180 && $text !== '' && substr( $text, -1 ) !== ' ' )
                    $text .= ' ';
                $tm = self::mul( array( 1, 0, 0, 1, -$p / 1000 * $g['size'] * $g['z'], 0 ), $tm );
                continue;
            }
            if( !is_string( $p ) )
                continue;
            $n = strlen( $p );
            if( ( $this->chars += $n ) > self::CHARS_MAX )
                throw new RuntimeException( 'PDF: too much text' );
            for( $i = 0; $i < $n; $i += $f['bytes'] )
            {
                $code = $f['bytes'] === 2 ? ( ord( $p[$i] ) << 8 ) + ( $i + 1 < $n ? ord( $p[$i + 1] ) : 0 ) : ord( $p[$i] );
                if( $from === null )
                    $from = self::mul( array( 1, 0, 0, 1, 0, $g['rise'] ), $tm );
                $text .= $f['map'][$code] ?? ( $f['bytes'] === 2 ? '' : self::ansi( $code ) );
                $w = ( $f['widths'][$code] ?? $f['default'] ) * $f['unit'] * $g['size'] + $g['c'] + ( $f['bytes'] === 1 && $code === 32 ? $g['w'] : 0 );
                $tm = self::mul( array( 1, 0, 0, 1, $w * $g['z'], 0 ), $tm );
                $to = $tm;
            }
        }
        $put();
    }

    private static function ansi( int $code ): string
    {
        return $code < 32 ? ( $code === 9 || $code === 10 || $code === 13 ? ' ' : '' ) : (string)@iconv( 'WINDOWS-1252', 'UTF-8//IGNORE', chr( $code ) );
    }

    /** @return array bytes per character, map (code => text), widths (code => width), default width, unit */
    private function font( $ref ): ?array
    {
        $id = isset( $ref['r'] ) ? $ref['r'] : null;
        if( $id !== null && isset( $this->fonts[$id] ) )
            return $this->fonts[$id];
        $d = $this->dict( $ref );
        if( count( $d ) === 0 )
            return null;
        $type = self::name( $this->get( $d['Subtype'] ?? null ) );
        $f = array( 'bytes' => $type === 'Type0' ? 2 : 1, 'map' => array(), 'widths' => array(), 'default' => 500, 'unit' => 0.001 );
        $u = $this->get( $d['ToUnicode'] ?? null );
        if( isset( $u['s'] ) )
            $f['map'] = $this->cmap( $this->stream( $u ) );
        if( $type === 'Type0' )
        {
            $c = $this->dict( $this->items( $d['DescendantFonts'] ?? null )[0] ?? null );
            $f['default'] = isset( $c['DW'] ) ? $this->int( $c['DW'] ) : 1000;
            $w = array_map( function( $x ) { return $this->get( $x ); }, $this->items( $c['W'] ?? null ) );
            for( $i = 0; $i + 1 < count( $w ); )
            {
                $first = (int)( is_array( $w[$i] ) ? 0 : $w[$i] );
                if( is_array( $w[$i + 1] ) )
                {
                    foreach( $w[$i + 1]['a'] ?? array() as $k => $x )
                        $f['widths'][$first + $k] = (float)( is_int( $x ) || is_float( $x ) ? $x : 0 );
                    $i += 2;
                }
                else
                {
                    $x = $w[$i + 2] ?? 0;
                    for( $k = $first; $k <= min( 65535, (int)$w[$i + 1] ); $k++ )
                        $f['widths'][$k] = (float)( is_array( $x ) ? 0 : $x );
                    $i += 3;
                }
            }
        }
        else
        {
            $first = $this->int( $d['FirstChar'] ?? 0 );
            foreach( $this->items( $d['Widths'] ?? null ) as $k => $x )
            {
                $x = $this->get( $x );
                $f['widths'][$first + $k] = (float)( is_int( $x ) || is_float( $x ) ? $x : 0 );
            }
            if( $type === 'Type3' )
            {
                $m = $this->get( $this->items( $d['FontMatrix'] ?? null )[0] ?? null );
                $f['unit'] = is_int( $m ) || is_float( $m ) ? abs( $m ) : 0.001;
            }
        }
        if( $id !== null )
            $this->fonts[$id] = $f;
        return $f;
    }

    /** a ToUnicode table: code => text */
    private function cmap( string $s ): array
    {
        $map = array();
        $utf = function( string $hex, int $add = 0 ) {
            $b = (string)hex2bin( strlen( $hex ) % 2 ? '0' . $hex : $hex );
            if( strlen( $b ) === 1 )
                $b = "\0" . $b;
            if( $add > 0 && strlen( $b ) >= 2 )
                $b = substr( $b, 0, -2 ) . pack( 'n', ( unpack( 'n', substr( $b, -2 ) )[1] + $add ) & 65535 );
            return str_replace( "\0", '', (string)@iconv( 'UTF-16BE', 'UTF-8//IGNORE', $b ) );
        };
        preg_match_all( '/beginbf(char|range)(.*?)endbf/s', $s, $blocks, PREG_SET_ORDER );
        foreach( $blocks as $b )
            if( $b[1] === 'char' )
            {
                preg_match_all( '/<([0-9A-Fa-f]{1,8})>\s*<([0-9A-Fa-f]*)>/', $b[2], $m, PREG_SET_ORDER );
                foreach( $m as $x )
                    $map[hexdec( $x[1] )] = $utf( $x[2] );
            }
            else
            {
                preg_match_all( '/<([0-9A-Fa-f]{1,4})>\s*<([0-9A-Fa-f]{1,4})>\s*(?:<([0-9A-Fa-f]*)>|\[([^\]]*)\])/', $b[2], $m, PREG_SET_ORDER );
                foreach( $m as $x )
                {
                    $list = isset( $x[4] ) && preg_match_all( '/<([0-9A-Fa-f]*)>/', $x[4], $l ) ? $l[1] : null;
                    for( $c = hexdec( $x[1] ), $k = 0; $c <= hexdec( $x[2] ); $c++, $k++ )
                        $map[$c] = $list !== null ? $utf( $list[$k] ?? '' ) : $utf( $x[3], $k );
                }
            }
        return $map;
    }

    // ---- lines

    /**
     * the pieces of a page as lines from top to bottom: pieces on one baseline are a line. Between two pieces: nothing (they
     * touch), a blank, or three blanks - a gap wider than a letter, or a small gap when the second piece is another text object:
     * one that is wider than a blank, or it starts at a place at which pieces of other lines start too (a cell that fills its column)
     */
    private static function lines( array $runs ): string
    {
        usort( $runs, function( $a, $b ) { return $b[2] <=> $a[2]; } );
        $lines = array();
        foreach( $runs as $r )
        {
            $l = count( $lines ) - 1;
            if( $l >= 0 && abs( $lines[$l][0][2] - $r[2] ) <= 0.25 * min( $r[3], $lines[$l][0][3] ) )
                $lines[$l][] = $r;
            else
                $lines[] = array( $r );
        }
        $starts = array();
        foreach( $lines as $l )
            foreach( array_unique( array_map( function( $r ) { return (int)round( $r[0] ); }, $l ) ) as $x )
                $starts[$x] = ( $starts[$x] ?? 0 ) + 1;
        $out = '';
        foreach( $lines as $l )
        {
            usort( $l, function( $a, $b ) { return $a[0] <=> $b[0]; } );
            $text = '';
            $end = null;
            $block = null;
            foreach( $l as $r )
            {
                if( $end !== null )
                {
                    $gap = ( $r[0] - $end ) / $r[3];
                    $x = (int)round( $r[0] );
                    if( $gap > 1 || ( $block !== $r[5] && ( $gap > 0.45 || ( $gap > 0.1 && max( $starts[$x] ?? 0, $starts[$x - 1] ?? 0, $starts[$x + 1] ?? 0 ) >= 3 ) ) ) )
                        $text = rtrim( $text ) . '   ';
                    elseif( $gap > 0.12 && substr( $text, -1 ) !== ' ' )
                        $text .= ' ';
                }
                $text .= $r[4];
                $block = $r[5];
                $end = max( $end ?? $r[1], $r[1] );
            }
            $out .= rtrim( $text ) . "\n";
        }
        return $out;
    }
}
