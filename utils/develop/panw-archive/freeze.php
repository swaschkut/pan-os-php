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
 * Freezes PANW data into the archive (the same as the button of the page): every firewall of the product comparison
 * with its values, the data ports of the hardware references, the copy of 2021 - values entered from other documents stay.
 *
 *   php utils/develop/panw-archive/freeze.php data=<PANW data folder> [archive=<file>]
 *
 * The PANW data folder: an export of the viewer (PANW data → Export), unpacked with
 *   pan-os-php type=panw-data import=panw-data-export-<date>Z.zip dir=<folder>
 */
if( PHP_SAPI !== 'cli' )
    exit( 1 );
$repo = dirname( __DIR__, 3 );
require_once $repo . '/lib/misc-classes/PanwDataArchive.php';
$data = '';
$file = PanwDataArchive::path();
foreach( array_slice( $argv, 1 ) as $a )
{
    if( strpos( $a, 'data=' ) === 0 )
        $data = rtrim( substr( $a, 5 ), '/' );
    elseif( strpos( $a, 'archive=' ) === 0 )
        $file = substr( $a, 8 );
    else
    {
        fwrite( STDERR, "usage: php freeze.php data=<PANW data folder> [archive=<file>]\n" );
        exit( 1 );
    }
}
if( $data === '' || ( PanwData::meta( $data, 'product-comparison' ) === null && PanwData::meta( $data, 'hardware' ) === null ) )
{
    fwrite( STDERR, "data=: a PANW data folder with product-comparison and / or hardware (pan-os-php type=panw-data import=<export.zip> dir=<folder>)\n" );
    exit( 1 );
}
try
{
    list( $frozen, $c ) = PanwDataArchive::freeze( PanwDataArchive::load( $file ), $data, $repo );
    PanwDataArchive::save( $frozen, $file );
}
catch( RuntimeException $e )
{
    fwrite( STDERR, $e->getMessage() . "\n" );
    exit( 1 );
}
print "frozen into " . $file . ": " . $c['models'] . " models (" . $c['new'] . " new), " . $c['values'] . " values of the product comparison, " . $c['ports']
    . " with data ports, " . $c['copy'] . " values of the copy of 2021 - " . count( $frozen['models'] ) . " models in the archive\n";
