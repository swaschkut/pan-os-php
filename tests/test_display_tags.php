<?php
/**
 * type=address / type=service actions=display: 'tag' of the JSON output holds the names of the tags, without the label
 * of the console text. Synthetic configuration.
 *
 *   php tests/test_display_tags.php
 */
$root = dirname( __DIR__ );
$checks = 0;
$failed = 0;
function eq( $got, $want, $what )
{
    global $checks, $failed;
    $checks++;
    echo ( $got === $want ? "ok   " : "FAIL " ) . $what . "\n";
    if( $got !== $want )
    {
        $failed++;
        echo "      expected " . json_encode( $want ) . "\n      got      " . json_encode( $got ) . "\n";
    }
}
$tag = '<tag><member>red</member><member>blue team</member></tag>';
$xml = '<?xml version="1.0"?><config version="11.1.0" urldb="paloaltonetworks"><mgt-config><users/></mgt-config><shared/><devices><entry name="localhost.localdomain"><vsys><entry name="vsys1">'
    . '<tag><entry name="red"/><entry name="blue team"/></tag>'
    . '<address><entry name="a-tag"><ip-netmask>192.0.2.1/32</ip-netmask>' . $tag . '</entry><entry name="a-none"><ip-netmask>192.0.2.2/32</ip-netmask></entry></address>'
    . '<address-group><entry name="g-static"><static><member>a-tag</member></static>' . $tag . '</entry><entry name="g-dynamic"><dynamic><filter>\'red\'</filter></dynamic><tag><member>red</member></tag></entry></address-group>'
    . '<service><entry name="s-tag"><protocol><tcp><port>443</port></tcp></protocol>' . $tag . '</entry><entry name="s-none"><protocol><tcp><port>80</port></tcp></protocol></entry></service>'
    . '<service-group><entry name="sg-tag"><members><member>s-tag</member></members><tag><member>red</member></tag></entry></service-group>'
    . '</entry></vsys></entry></devices></config>';
$file = tempnam( sys_get_temp_dir(), 'tags' ) . '.xml';
file_put_contents( $file, $xml );
$run = function( string $type, string $more ) use ( $root, $file )
{
    return (string)shell_exec( 'cd ' . escapeshellarg( $root ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' utils/pan-os-php.php type=' . $type . ' in=' . escapeshellarg( $file )
        . ' location=vsys1 actions=display ' . $more . ' 2>&1' );
};
/** object name => tag, null: the key is missing */
$tags = function( string $out )
{
    $json = json_decode( substr( $out, (int)strpos( $out, '{' ) ), TRUE );
    $found = array();
    $walk = function( $n ) use ( &$walk, &$found )
    {
        if( !is_array( $n ) )
            return;
        foreach( $n as $k => $v )
            if( $k === 'object' && is_array( $v ) )
                foreach( $v as $name => $o )
                    $found[$name] = is_array( $o ) ? ( $o['tag'] ?? null ) : null;
            else
                $walk( $v );
    };
    $walk( $json );
    ksort( $found );
    return $found;
};
eq( $tags( $run( 'address', 'shadow-json' ) ), array( 'a-none' => '', 'a-tag' => 'red, blue team', 'g-dynamic' => 'red', 'g-static' => 'red, blue team' ), 'address, static and dynamic group: names only, no tag: empty' );
eq( $tags( $run( 'service', 'shadow-json' ) ), array( 's-none' => '', 's-tag' => 'red, blue team', 'sg-tag' => 'red' ), 'service and service group: the tags are there' );
eq( strpos( $run( 'address', '' ), "tag: 'red, blue team'" ) !== FALSE, TRUE, 'the text of the console keeps the label' );
unlink( $file );
echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed ? 1 : 0 );
