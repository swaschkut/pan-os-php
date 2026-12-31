<?php
/**
 * ISC License - see LICENSE
 *
 * READMEdependencies.md: the tables are the ones of the code, every extension and module is explained, the docker image has it.
 *
 *   php tests/test_dependencies.php        complete only with all extensions (docker image); else the ones this PHP has
 */
require_once dirname( __DIR__ ) . '/utils/develop/dependencies/dependencies.php';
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
$root = dirname( __DIR__ );
if( !is_file( $root . '/READMEdependencies.md' ) || !is_dir( $root . '/docker' ) )
{
    echo "skipped: the documentation and docker/ are not part of the docker image - run it in a clone\n";
    exit( 0 );
}
$doc = (string)file_get_contents( $root . '/READMEdependencies.md' );
$missing = PanosphpDependencies::missing();
if( $missing === array() )
    eq( PanosphpDependencies::replaced( $doc, PanosphpDependencies::markdown( $root ) ) === $doc, TRUE, 'the tables are up to date (else: php utils/develop/dependencies/dependencies.php write)' );
else
    echo 'skip the comparison of the tables, not loaded: ' . implode( ', ', $missing ) . "\n";
$byHand = substr( $doc, 0, (int)strpos( $doc, PanosphpDependencies::BEGIN ) );
$php = array_diff( array_keys( PanosphpDependencies::php( $root ) ), array( 'tokenizer' ) );
eq( array_values( array_filter( $php, function( $e ) use ( $byHand ) { return strpos( $byHand, '`' . $e . '`' ) === FALSE; } ) ), array(), 'every PHP extension the code uses is explained' );
$py = array_keys( PanosphpDependencies::python( $root ) );
eq( $py, array( 'lxml', 'pypdf', 'xlsxwriter', 'yaml' ), 'the Python modules the code imports - a new one: into READMEdependencies.md and the Dockerfile' );

// ---- the images: only what is needed
$need = array( 'dom', 'curl', 'mbstring', 'bcmath', 'zip', 'ldap', 'gd', 'sqlite3' );
$d = (string)file_get_contents( $root . '/docker/Dockerfile' );
preg_match_all( '/^\s+php\$php_var-([a-z0-9]+) \\\\$/m', $d, $m );
$have = array_values( array_diff( $m[1], array( 'cli' ) ) );
sort( $have ); sort( $need );
eq( $have, $need, 'docker/Dockerfile: the PHP packages of the table' );
foreach( glob( $root . '/docker/Dockerfile*' ) as $f )
{
    $s = (string)file_get_contents( $f );
    if( strpos( $s, 'python3' ) === FALSE )
        continue;
    preg_match_all( '/^\s+(python3-[a-z0-9]+)/m', $s, $m );
    eq( array( $m[1], strpos( $s, '--no-install-recommends' ) !== FALSE, preg_match( '/^\s+php\$php_var \\\\$/m', $s ) ), array( basename( $f ) === 'Dockerfile' ? array( 'python3-lxml', 'python3-pypdf', 'python3-xlsxwriter' ) : array( 'python3-lxml', 'python3-xlsxwriter' ), TRUE, 0 ),
        basename( $f ) . ': only the Python packages the code imports, nothing recommended, no web server (php instead of php-cli)' );
}
$c = json_decode( (string)file_get_contents( $root . '/composer.json' ), TRUE );
$ext = array_map( function( $e ) { return substr( $e, 4 ); }, array_values( preg_grep( '/^ext-/', array_keys( $c['require'] ) ) ) );
eq( array_values( array_filter( $ext, function( $e ) use ( $php ) { return extension_loaded( $e ) && $e !== 'json' && !in_array( $e, $php, TRUE ); } ) ), array(), 'composer.json asks for no extension the code does not use' );
echo "$checks checks, $failed failed\n";
exit( $failed ? 1 : 0 );
