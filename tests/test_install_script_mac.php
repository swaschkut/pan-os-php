<?php
/**
 * ISC License - see LICENSE
 *
 * utils/develop/install_script_mac_ventura.sh against a stand-in for Homebrew, git and composer: nothing is downloaded or
 * installed. Not as root (Homebrew refuses that): as root the test runs the script as the user "nobody".
 *
 *   php tests/test_install_script_mac.php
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
$root = dirname( __DIR__ );
$w = sys_get_temp_dir() . '/mac-install-test-' . getmypid();
foreach( array( 'bin', 'home', 'pre/bin', 'pre/opt/php@8.5/bin' ) as $d )
    mkdir( "$w/$d", 0755, TRUE );
$put = function( string $f, string $c ) use ( $w ) { file_put_contents( "$w/$f", $c ); chmod( "$w/$f", 0755 ); };
$put( 'install.sh', (string)file_get_contents( $root . '/utils/develop/install_script_mac_ventura.sh' ) );
$put( 'bin/brew', "#!/bin/sh\nif [ \"\$1\" = --prefix ]; then echo $w/pre; else echo \"brew \$*\" >> $w/log; fi\n" );
// "git clone <url> <folder>": the folders of this repository as links
$put( 'bin/git', "#!/bin/sh\necho \"git \$*\" >> $w/log\nmkdir -p \"\$3/.git\"\nfor d in lib utils vendor; do ln -s $root/\$d \"\$3/\$d\"; done\n" );
$put( 'pre/bin/composer', "<?php file_put_contents( '$w/log', 'composer ' . implode( ' ', array_slice( \$argv, 1 ) ) . \"\\n\", FILE_APPEND );\n" );
$put( 'pre/opt/php@8.5/bin/php', "#!/bin/sh\nexec " . PHP_BINARY . " \"\$@\"\n" );
$as = array();
if( posix_geteuid() === 0 )
{
    exec( 'chown -R nobody ' . escapeshellarg( $w ) );
    $as = array( 'setpriv', '--reuid', 'nobody', '--clear-groups' );
}
$run = function( array $cmd, ?array $as2 = null ) use ( $w, $as ) {
    $p = proc_open( array_merge( $as2 ?? $as, $cmd ), array( 1 => array( 'pipe', 'w' ), 2 => array( 'redirect', 1 ) ), $pipes, "$w/home", array( 'HOME' => "$w/home", 'PATH' => "$w/bin:/usr/bin:/bin" ) );
    $o = stream_get_contents( $pipes[1] );
    return array( proc_close( $p ), $o );
};
$r = $run( array( 'bash', "$w/install.sh" ) );
$zsh = (string)@file_get_contents( "$w/home/.zshrc" );
eq( array( $r[0], strpos( $r[1], 'done - open' ) !== FALSE, file( "$w/log", FILE_IGNORE_NEW_LINES ) ), array( 0, TRUE, array( 'brew install php@8.5 git jq composer',
    "git clone https://github.com/swaschkut/pan-os-php.git $w/home/pan-os-php", "composer install --no-dev --no-interaction --working-dir=$w/home/pan-os-php" ) ), 'installs PHP 8.5, clones, composer' );
eq( trim( (string)@file_get_contents( "$w/pre/etc/php/8.5/conf.d/pan-os-php.ini" ) ), "include_path = \".:$w/home/pan-os-php\"", 'include_path in a file of its own' );
$r = $run( array( 'bash', '-c', 'source ~/.bash_profile; cd /; pan-os-php version; type pan-os-php' ) );
eq( array( $r[0], strpos( $r[1], 'PAN-OS-PHP version' ) !== FALSE || strpos( $r[1], 'version' ) !== FALSE ), array( 0, TRUE ), 'the command works from every folder' );
$r = $run( array( 'bash', "$w/install.sh" ) );
eq( array( $r[0], count( preg_grep( '/^git /', file( "$w/log" ) ) ), (string)@file_get_contents( "$w/home/.zshrc" ) === $zsh ), array( 0, 1, TRUE ), 'a second run: no second clone, nothing twice in the profile' );
$r = $run( array( 'bash', "$w/install.sh", '/tmp/a"b' ) );
eq( array( $r[0] !== 0, strpos( $r[1], 'folder: only' ) !== FALSE ), array( TRUE, TRUE ), 'a folder that does not fit into the files: refused' );
if( posix_geteuid() === 0 )
    eq( $run( array( 'bash', "$w/install.sh" ), array() )[0], 1, 'not as root' );
$src = (string)file_get_contents( $root . '/utils/develop/install_script_mac_ventura.sh' );
eq( array( strpos( $src, 'SSL_NO_VERIFY' ), strpos( $src, 'sslVerify=false' ), strpos( $src, '777' ) ), array( FALSE, FALSE, FALSE ), 'certificate checked, no folder for everybody' );
exec( 'rm -r ' . escapeshellarg( $w ) );
echo "$checks checks, $failed failed\n";
exit( $failed ? 1 : 0 );
