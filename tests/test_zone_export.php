<?php
/**
 * ISC License - see LICENSE
 *
 * type=zone actions=exportToExcel / exportToHtml with every additional field: ResolveIP lists the addresses of the interfaces
 * of the zone (before: the run stopped, a zone has no getIP4Mapping()).
 *
 *   php tests/test_zone_export.php
 */
$checks = 0; $failed = 0;
function eq( $got, $want, string $what ): void
{
    global $checks, $failed;
    $checks++;
    if( $got === $want )
        return;
    $failed++;
    echo "FAILED: $what\n  expected " . json_encode( $want ) . "\n  got      " . json_encode( $got ) . "\n";
}
$w = sys_get_temp_dir() . '/zone-export-test-' . getmypid();
mkdir( $w, 0700 );
$members = function( array $l ) { return $l === array() ? '' : '<member>' . implode( '</member><member>', $l ) . '</member>'; };
$zone = function( string $n, string $t, array $l ) use ( $members ) { return "<entry name=\"$n\"><network><$t>" . $members( $l ) . "</$t></network></entry>"; };
file_put_contents( "$w/fw.xml", '<?xml version="1.0"?><config version="11.1.0"><mgt-config/><shared/><devices><entry name="localhost.localdomain">'
    . '<network><interface><ethernet>'
    . '<entry name="ethernet1/1"><layer3><ip><entry name="192.0.2.1/24"/><entry name="198.51.100.1/25"/></ip></layer3></entry>'
    . '<entry name="ethernet1/2"><virtual-wire/></entry><entry name="ethernet1/3"><layer3/></entry></ethernet>'
    . '<loopback><units><entry name="loopback.1"><ip><entry name="203.0.113.9"/></ip></entry></units></loopback>'
    . '<tunnel><units><entry name="tunnel.5"><ip><entry name="10.99.0.1/30"/></ip></entry></units></tunnel></interface></network>'
    . '<vsys><entry name="vsys1"><import><network><interface>' . $members( array( 'ethernet1/1', 'ethernet1/2', 'ethernet1/3', 'loopback.1', 'tunnel.5' ) ) . '</interface></network></import><zone>'
    . $zone( 'trust', 'layer3', array( 'ethernet1/1', 'loopback.1', 'tunnel.5' ) ) . $zone( 'wire', 'virtual-wire', array( 'ethernet1/2' ) ) . $zone( 'noip', 'layer3', array( 'ethernet1/3' ) ) . $zone( 'empty', 'layer3', array() )
    . '</zone></entry></vsys></entry></devices></config>' );
$run = function( string $action, string $fields ) use ( $w ) {
    $p = proc_open( array( PHP_BINARY, dirname( __DIR__ ) . '/utils/pan-os-php.php', 'type=zone', "in=$w/fw.xml", 'location=any', "actions=$action:out.html" . $fields ),
        array( 1 => array( 'pipe', 'w' ), 2 => array( 'redirect', 1 ) ), $pipes, $w );
    $out = stream_get_contents( $pipes[1] );
    $code = proc_close( $p );
    $rows = array();
    $d = new DOMDocument();
    if( is_file( "$w/out.html" ) && @$d->loadHTML( (string)file_get_contents( "$w/out.html" ) ) )
        foreach( $d->getElementsByTagName( 'tr' ) as $tr )
        {
            $cells = array();
            foreach( $tr->childNodes as $td )
                if( $td instanceof DOMElement )
                    $cells[] = $td;
            $text = array();
            foreach( $cells as $c )
            {
                $h = '';
                foreach( $c->childNodes as $n )
                    $h .= $d->saveHTML( $n );
                $text[] = trim( strip_tags( (string)preg_replace( '#<br ?/?>#', '|', $h ) ), " \n|" );
            }
            $rows[] = $text;
        }
    @unlink( "$w/out.html" );
    return array( $code, $rows, $out );
};
foreach( array( 'exportToExcel', 'exportToHtml' ) as $action )
{
    $r = $run( $action, ',WhereUsed|UsedInLocation|ResolveIP' );
    $head = $r[1][0] ?? array();
    $col = array_search( 'ip resolution', $head, TRUE );
    $name = array_search( 'name', $head, TRUE );
    $got = array();
    foreach( array_slice( $r[1], 1 ) as $row )
        $got[$row[$name] ?? '?'] = preg_replace( '/\s+/', '', (string)( $row[$col] ?? '?' ) );
    ksort( $got );
    eq( array( $r[0], $col !== FALSE, $got ), array( 0, TRUE, array( 'empty' => '---', 'noip' => '---', 'trust' => 'ethernet1/1:192.0.2.1/24|ethernet1/1:198.51.100.1/25|loopback.1:203.0.113.9|tunnel.5:10.99.0.1/30', 'wire' => '---' ) ),
        "$action with every field: the addresses of the interfaces" );
    eq( array_values( array_unique( array_map( 'count', $r[1] ) ) ), array( count( $head ) ), "$action: as many cells as columns" );
}
$r = $run( 'exportToHtml', '' );
eq( array( $r[0], in_array( 'ip resolution', $r[1][0] ?? array(), TRUE ), count( $r[1] ) ), array( 0, FALSE, 5 ), 'no field: the columns as before' );
array_map( 'unlink', glob( "$w/*" ) );
exec( 'rm -r ' . escapeshellarg( $w ) );
echo "$checks checks, $failed failed\n";
exit( $failed ? 1 : 0 );
