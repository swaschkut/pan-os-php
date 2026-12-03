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
 * config-viewer: install-viewer.sh - which system, which parts of Docker are missing, and how they are installed
 * (Linux: the repository of Docker; macOS: Homebrew + Colima; Windows: WSL). Nothing is installed here: stand-ins for
 * uname, id, ps, dpkg, sg, brew, colima, sysctl, docker and for sudo (PANOSPHP_SUDO) record the calls and play the
 * result (a docker command after the installation, an engine after the start, the group docker after usermod).
 * Checks the calls and the flow, NOT that the real package managers accept them.
 *   php tests/test_config_viewer_install.php
 */
$viewer = realpath( dirname( __FILE__ ) . '/../utils/develop/config-viewer' );
$failed = array(); $checks = 0;
function eq( $actual, $expected, $msg )
{
    global $failed, $checks;
    $checks++;
    if( $actual !== $expected )
        $failed[] = $msg . "\n      expected " . json_encode( $expected ) . "\n      got      " . json_encode( $actual );
}
$tmp = sys_get_temp_dir() . '/viewer-install-test-' . getmypid();
$sys = $tmp . '/sys';      // the commands of this computer without the ones the test plays
$fake = $tmp . '/fake';    // the stand-ins
mkdir( $sys, 0700, TRUE );
mkdir( $fake, 0700, TRUE );
register_shutdown_function( function() use ( $tmp ) { exec( 'rm -rf ' . escapeshellarg( $tmp ) ); } );
$played = array( 'docker', 'uname', 'id', 'ps', 'dpkg', 'sg', 'sudo', 'brew', 'colima', 'sysctl', 'sw_vers', 'podman', 'open' );
foreach( array( '/usr/local/bin', '/usr/bin', '/bin' ) as $d )
    foreach( glob( $d . '/*' ) ?: array() as $f )
        if( !in_array( basename( $f ), $played, TRUE ) && !file_exists( $sys . '/' . basename( $f ) ) && is_executable( $f ) )
            symlink( $f, $sys . '/' . basename( $f ) );

$php = '#!' . PHP_BINARY . "\n<?php\n";
// state of the played computer: files in $FAKE_STATE (docker = the command is there, running, compose, group, …)
$common = <<<'C'
$st = getenv( 'FAKE_STATE' );
function has( $k ) { return is_file( getenv( 'FAKE_STATE' ) . '/' . $k ); }
function set( $k ) { touch( getenv( 'FAKE_STATE' ) . '/' . $k ); }
function rec( $who, $a ) { file_put_contents( getenv( 'FAKE_STATE' ) . '/calls.log', $who . ' ' . implode( ' ', $a ) . "\n", FILE_APPEND ); }
$a = array_slice( $argv, 1 );
C;
$tools = array(
    'uname' => 'echo in_array( "-m", $a ) ? "x86_64\n" : getenv( "FAKE_UNAME" ) . "\n";',
    'id' => 'if( in_array( "-u", $a ) ) echo getenv( "FAKE_UID" ), "\n"; elseif( in_array( "-un", $a ) ) echo getenv( "FAKE_USER" ), "\n";'
        . 'elseif( in_array( "-nG", $a ) ) echo getenv( "FAKE_USER" ), has( "group" ) ? " docker" : "", "\n"; else echo "uid=", getenv( "FAKE_UID" ), "\n";',
    'ps' => 'echo getenv( "FAKE_INIT" ) ?: "systemd", "\n";',
    'dpkg' => 'echo "amd64\n";',
    'sysctl' => 'echo end( $a ) === "hw.ncpu" ? "8\n" : "17179869184\n";',
    'sw_vers' => 'echo "15.1\n";',
    'open' => 'rec( "open", $a ); set( "running" );',
    // sg docker -c "<command>": the command with the group docker (when the user is in it)
    'sg' => 'rec( "sg", $a ); if( !has( "group" ) ) { echo "sg: failed\n"; exit( 1 ); } putenv( "FAKE_SG=1" ); passthru( "bash -c " . escapeshellarg( $a[2] ), $rc ); exit( $rc );',
    // sudo: records the command; tee: what it writes; the result of an installation / a start
    'sudo' => 'rec( "sudo", $a ); $cmd = implode( " ", $a );'
        . 'if( $a[0] === "tee" ) rec( "tee-in", array( trim( stream_get_contents( STDIN ) ) ) );'
        . 'if( preg_match( "/^(apt-get install -y|dnf -y install) docker-ce /", $cmd ) ) { copy( getenv( "FAKE_DIR" ) . "/docker.in", getenv( "FAKE_DIR" ) . "/docker" ); chmod( getenv( "FAKE_DIR" ) . "/docker", 0755 ); set( "compose" ); }'
        . 'if( preg_match( "/docker-compose-plugin$/", $cmd ) ) set( "compose" );'
        . 'if( preg_match( "/^(systemctl enable --now docker|service docker start)$/", $cmd ) ) set( "running" );'
        . 'if( preg_match( "/^usermod -aG docker /", $cmd ) ) set( "group" );'
        . 'if( getenv( "FAKE_SUDO_FAIL" ) && strpos( $cmd, getenv( "FAKE_SUDO_FAIL" ) ) === 0 ) exit( 100 );',
    'brew' => 'rec( "brew", $a ); if( $a[0] === "--prefix" ) { echo getenv( "FAKE_STATE" ), "/brew\n"; exit( 0 ); }'
        . 'if( $a[0] === "install" ) { foreach( array( "docker" => "docker.in", "colima" => "colima.in" ) as $n => $src ) if( in_array( $n, $a ) ) { copy( getenv( "FAKE_DIR" ) . "/" . $src, getenv( "FAKE_DIR" ) . "/" . $n ); chmod( getenv( "FAKE_DIR" ) . "/" . $n, 0755 ); } if( in_array( "docker-compose", $a ) ) set( "compose" ); }',
    // the engine: running / not; podman; the group (only through sg, or in the group at the login already)
    'docker.in' => 'if( $a[0] === "--version" ) { echo has( "podman" ) ? "podman version 5.2.0\n" : "Docker version 27.3.1\n"; exit( 0 ); }'
        . 'if( $a[0] === "compose" && ( $a[1] ?? "" ) === "version" ) { if( !has( "compose" ) ) { echo "docker: unknown command: docker compose\n"; exit( 1 ); } echo "2.30.0\n"; exit( 0 ); }'
        . 'if( $a[0] === "version" || $a[0] === "info" ) {'
        . '  if( !has( "running" ) ) { fwrite( STDERR, "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?\n" ); exit( 1 ); }'
        . '  if( getenv( "FAKE_UNAME" ) === "Linux" && getenv( "FAKE_UID" ) !== "0" && !getenv( "FAKE_SG" ) && !has( "group-at-login" ) ) { fwrite( STDERR, "permission denied while trying to connect to the Docker daemon socket\n" ); exit( 1 ); }'
        . '  echo "27.3.1\n"; exit( 0 ); }'
        . 'rec( "docker", $a ); if( $a[0] === "image" ) exit( 1 );',
    'colima.in' => 'rec( "colima", $a ); if( $a[0] === "start" ) set( "running" );',
);
foreach( $tools as $n => $code )
{
    file_put_contents( $fake . '/' . $n, $php . $common . $code . "\n" );
    chmod( $fake . '/' . $n, 0755 );
}

$n = 0;
/**
 * one run of install-viewer.sh on a played computer
 * @param array $state files of the state at the start (docker, running, compose, group-at-login, podman, colima, …)
 */
function inst( string $uname, ?string $osRelease, array $state, array $env = array() ): array
{
    global $tmp, $sys, $fake, $viewer, $n;
    $n++;
    $st = $tmp . '/state' . $n;
    $site = $tmp . '/site' . $n;
    mkdir( $st ); mkdir( $site ); mkdir( $site . '/home' );
    foreach( array( 'docker', 'colima' ) as $c )
        @unlink( $fake . '/' . $c );
    foreach( $state as $k )
    {
        if( $k === 'docker' || $k === 'colima' )
        {
            copy( $fake . '/' . $k . '.in', $fake . '/' . $k );
            chmod( $fake . '/' . $k, 0755 );
        }
        else
            touch( $st . '/' . $k );
    }
    $osr = $st . '/os-release';
    if( $osRelease !== null )
        file_put_contents( $osr, $osRelease );
    $p = proc_open( array( '/bin/bash', $viewer . '/install-viewer.sh' ), array( 0 => array( 'file', '/dev/null', 'r' ), 1 => array( 'pipe', 'w' ), 2 => array( 'redirect', 1 ) ), $pipes, $site,
        $env + array( 'PATH' => $fake . ':' . $sys, 'HOME' => $site . '/home', 'FAKE_STATE' => $st, 'FAKE_DIR' => $fake, 'FAKE_UNAME' => $uname, 'FAKE_UID' => '1000', 'FAKE_USER' => 'sven',
            'PANOSPHP_SUDO' => $fake . '/sudo', 'PANOSPHP_OS_RELEASE' => $osr, 'PANOSPHP_VIEWER_BASE_URL' => 'file://' . $viewer, 'PANOSPHP_DOCKER_REPO' => 'https://mirror.example' ) );
    $out = stream_get_contents( $pipes[1] );
    $code = proc_close( $p );
    $calls = is_file( $st . '/calls.log' ) ? file( $st . '/calls.log', FILE_IGNORE_NEW_LINES ) : array();
    return array( $code, $out, $calls, $site );
}
$ubuntu = "PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nID=ubuntu\nID_LIKE=debian\nVERSION_CODENAME=noble\nUBUNTU_CODENAME=noble\n";
$sudo = function( array $calls ) { return array_values( array_map( function( $l ) { return substr( $l, 5 ); }, preg_grep( '/^sudo /', $calls ) ) ); };

// ---- Linux (Ubuntu) without Docker: Docker Engine, CLI and Compose from the repository, started, user in the group
list( $code, $out, $calls, $site ) = inst( 'Linux', $ubuntu, array(), array( 'PANOSPHP_INSTALL_DOCKER' => 'yes' ) );
eq( $sudo( $calls ), array( 'apt-get update', 'apt-get install -y ca-certificates curl', 'install -m 0755 -d /etc/apt/keyrings',
        'curl -fsSL https://mirror.example/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc', 'chmod a+r /etc/apt/keyrings/docker.asc', 'tee /etc/apt/sources.list.d/docker.list',
        'apt-get update', 'apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin', 'systemctl enable --now docker', 'usermod -aG docker sven' ),
    'Ubuntu without Docker: the steps of the help page Installation (repository of Docker - here a mirror, PANOSPHP_DOCKER_REPO), start with the system, user in the group docker' );
eq( array_values( preg_grep( '/^tee-in /', $calls ) ), array( 'tee-in deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://mirror.example/linux/ubuntu noble stable' ), 'Ubuntu: the apt source of its release' );
eq( array( $code, strpos( $out, 'computer: Linux (Ubuntu 24.04.1 LTS, x86_64)' ) !== FALSE, strpos( $out, 'uses "sg docker"' ) !== FALSE,
        count( preg_grep( '/^sg docker -c \.\/panosphp-viewer start$/', $calls ) ), in_array( 'docker compose -f docker-compose.yml up -d', $calls, TRUE ), is_file( $site . '/panosphp-viewer/.env' ) ),
    array( 0, TRUE, TRUE, 1, TRUE, TRUE ), 'Ubuntu: the system named; the viewer started with "sg docker" (the group counts from the next login)' );

// ---- no question possible and not allowed: nothing installed
list( $code, $out, $calls ) = inst( 'Linux', $ubuntu, array() );
eq( array( $code !== 0, $sudo( $calls ), strpos( $out, 'Docker is not installed' ) !== FALSE, strpos( $out, 'PANOSPHP_INSTALL_DOCKER=yes' ) !== FALSE ),
    array( TRUE, array(), TRUE, TRUE ), 'no terminal, no PANOSPHP_INSTALL_DOCKER: nothing installed, what is missing and how' );
list( $code, , $calls ) = inst( 'Linux', $ubuntu, array(), array( 'PANOSPHP_INSTALL_DOCKER' => 'no' ) );
eq( array( $code !== 0, $sudo( $calls ) ), array( TRUE, array() ), 'PANOSPHP_INSTALL_DOCKER=no: never installed' );

// ---- the questions: one per step, only "yes" allows it; a no: the viewer is not installed
$answers = function( string $a ) { global $tmp, $n; $f = $tmp . '/answers' . ( $n + 1 ); file_put_contents( $f, $a ); return array( 'PANOSPHP_INSTALL_INPUT' => $f ); };
foreach( array( 'y (not enough)' => "y\n", 'Enter' => "\n", 'no' => "no\n" ) as $what => $a )
{
    list( $code, $out, $calls, $site ) = inst( 'Linux', $ubuntu, array(), $answers( $a ) );
    eq( array( $code !== 0, $sudo( $calls ), strpos( $out, 'NOT INSTALLED: the config viewer needs Docker' ) !== FALSE, strpos( $out, 'nothing was installed or changed' ) !== FALSE,
            strpos( $out, 'step: install Docker Engine, CLI and Compose plugin from https://mirror.example' ) !== FALSE, is_dir( $site . '/panosphp-viewer' ) ),
        array( TRUE, array(), TRUE, TRUE, TRUE, FALSE ), 'Ubuntu without Docker, answer ' . $what . ': nothing installed, the viewer not installed (no folder), what would have been done' );
}
list( $code, $out, $calls, $site ) = inst( 'Linux', $ubuntu, array(), $answers( "yes\nno\n" ) );
eq( array( $code !== 0, end( $calls ) !== FALSE && count( preg_grep( '/docker-ce docker-ce-cli/', $sudo( $calls ) ) ) === 1, in_array( 'systemctl enable --now docker', $sudo( $calls ), TRUE ),
        strpos( $out, 'step: start the Docker engine now and with every start of the system' ) !== FALSE, strpos( $out, 'done before (after your yes):' ) !== FALSE, is_dir( $site . '/panosphp-viewer' ) ),
    array( TRUE, TRUE, FALSE, TRUE, TRUE, FALSE ), 'Ubuntu: yes to the packages, no to the start - packages only, the viewer not installed, what was done is named' );
list( $code, $out, $calls, $site ) = inst( 'Linux', $ubuntu, array(), $answers( "yes\nYes\nja\n" ) );
eq( array( $code, count( $sudo( $calls ) ), substr_count( $out, 'may this be done now?' ), strpos( $out, 'root rights on this computer' ) !== FALSE, is_file( $site . '/panosphp-viewer/.env' ) ),
    array( 0, 10, 3, TRUE, TRUE ), 'Ubuntu: three questions (packages, start, group docker with its meaning), each answered yes: installed, then the viewer' );
list( $code, $out, $calls ) = inst( 'Darwin', null, array(), $answers( "\n" ) );
eq( array( $code !== 0, array_values( preg_grep( '/^(brew install|colima)/', $calls ) ), strpos( $out, 'brew install docker docker-compose' ) !== FALSE ),
    array( TRUE, array(), TRUE ), 'macOS without Docker, Enter: nothing installed with Homebrew - the commands named' );
list( $code, $out, $calls ) = inst( 'Darwin', null, array(), $answers( "yes\nno\n" ) );
eq( array( $code !== 0, array_values( preg_grep( '/^(brew install|colima)/', $calls ) ), strpos( $out, 'install Colima with Homebrew and start it' ) !== FALSE ),
    array( TRUE, array( 'brew install docker docker-compose' ), TRUE ), 'macOS: yes to the command line, no to Colima (a VM) - Colima neither installed nor started' );

// ---- derivatives and other distributions
list( , , $calls ) = inst( 'Linux', "PRETTY_NAME=\"Linux Mint 21.3\"\nID=linuxmint\nID_LIKE=\"ubuntu debian\"\nVERSION_CODENAME=virginia\nUBUNTU_CODENAME=jammy\n", array(), array( 'PANOSPHP_INSTALL_DOCKER' => 'yes' ) );
eq( array_values( preg_grep( '/^tee-in /', $calls ) ), array( 'tee-in deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://mirror.example/linux/ubuntu jammy stable' ), 'Linux Mint: the repository of the Ubuntu it is built on' );
list( , , $calls ) = inst( 'Linux', "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_CODENAME=bookworm\n", array(), array( 'PANOSPHP_INSTALL_DOCKER' => 'yes' ) );
eq( array_values( preg_grep( '/^tee-in |gpg/', $calls ) ), array( 'sudo curl -fsSL https://mirror.example/linux/debian/gpg -o /etc/apt/keyrings/docker.asc',
    'tee-in deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://mirror.example/linux/debian bookworm stable' ), 'Debian: its repository and release' );
list( , , $calls ) = inst( 'Linux', "PRETTY_NAME=\"LMDE 6 (faye)\"\nID=linuxmint\nID_LIKE=debian\nVERSION_CODENAME=faye\nDEBIAN_CODENAME=bookworm\n", array(), array( 'PANOSPHP_INSTALL_DOCKER' => 'yes' ) );
eq( array_values( preg_grep( '/^tee-in /', $calls ) ), array( 'tee-in deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://mirror.example/linux/debian bookworm stable' ), 'LMDE: the Debian release it is built on' );
list( $code, , $calls ) = inst( 'Linux', "PRETTY_NAME=\"Rocky Linux 9.4\"\nID=rocky\nID_LIKE=\"rhel centos fedora\"\n", array(), array( 'PANOSPHP_INSTALL_DOCKER' => 'yes', 'FAKE_SUDO_FAIL' => 'dnf config-manager addrepo' ) );
eq( array( $code, $sudo( $calls ) ), array( 0, array( 'dnf -y install dnf-plugins-core', 'dnf config-manager addrepo --overwrite --from-repofile=https://mirror.example/linux/centos/docker-ce.repo',
        'dnf config-manager --add-repo https://mirror.example/linux/centos/docker-ce.repo', 'dnf -y install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin',
        'systemctl enable --now docker', 'usermod -aG docker sven' ) ), 'Rocky Linux: the CentOS repository of Docker (dnf 4: --add-repo)' );
list( , , $calls ) = inst( 'Linux', "PRETTY_NAME=\"Fedora Linux 41\"\nID=fedora\n", array(), array( 'PANOSPHP_INSTALL_DOCKER' => 'yes' ) );
eq( array_slice( $sudo( $calls ), 1, 2 ), array( 'dnf config-manager addrepo --overwrite --from-repofile=https://mirror.example/linux/fedora/docker-ce.repo', 'dnf -y install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin' ),
    'Fedora: its repository (dnf 5: addrepo)' );
list( , , $calls ) = inst( 'Linux', "PRETTY_NAME=\"Red Hat Enterprise Linux 9.4\"\nID=rhel\nID_LIKE=fedora\n", array(), array( 'PANOSPHP_INSTALL_DOCKER' => 'yes' ) );
eq( $sudo( $calls )[1] ?? null, 'dnf config-manager addrepo --overwrite --from-repofile=https://mirror.example/linux/rhel/docker-ce.repo', 'RHEL: the RHEL repository of Docker' );
foreach( array( 'Arch Linux' => "PRETTY_NAME=\"Arch Linux\"\nID=arch\n", 'Amazon Linux' => "PRETTY_NAME=\"Amazon Linux 2023\"\nID=amzn\nID_LIKE=\"fedora\"\n" ) as $name => $osr )
{
    list( $code, $out, $calls ) = inst( 'Linux', $osr, array(), array( 'PANOSPHP_INSTALL_DOCKER' => 'yes' ) );
    eq( array( $code !== 0, $sudo( $calls ), strpos( $out, 'can not be installed automatically' ) !== FALSE && strpos( $out, 'docs.docker.com/engine/install' ) !== FALSE ),
        array( TRUE, array(), TRUE ), $name . ': not installed automatically - the way to do it' );
}

// ---- Docker is there, a part is missing
list( $code, $out, $calls ) = inst( 'Linux', $ubuntu, array( 'docker', 'running', 'group-at-login' ), array( 'PANOSPHP_INSTALL_DOCKER' => 'yes' ) );
$sc = $sudo( $calls );
eq( array( $code, end( $sc ) ?: null, strpos( $out, '"docker compose" (Compose plugin) is missing' ) !== FALSE ), array( 0, 'apt-get install -y docker-compose-plugin', TRUE ),
    'Docker without Compose: only the Compose plugin' );
list( $code, $out, $calls ) = inst( 'Linux', $ubuntu, array( 'docker', 'compose', 'group-at-login' ), array( 'PANOSPHP_INSTALL_DOCKER' => 'yes' ) );
eq( array( $code, $sudo( $calls ), strpos( $out, 'not running' ) !== FALSE ), array( 0, array( 'systemctl enable --now docker' ), TRUE ), 'the engine does not run: started (and with the system)' );
list( $code, $out, $calls ) = inst( "Linux", $ubuntu, array( "docker", "compose" ), array( "PANOSPHP_INSTALL_DOCKER" => "yes", "FAKE_INIT" => "init" ) );
eq( array( $code, $sudo( $calls ), strpos( $out, 'may not use Docker' ) !== FALSE ), array( 0, array( 'service docker start', 'usermod -aG docker sven' ), TRUE ), 'without systemd (WSL without systemd): the service script; then the next missing part (the group docker) with the same answer' );
list( $code, $out, $calls ) = inst( 'Linux', $ubuntu, array( 'docker', 'compose', 'running' ), array( 'PANOSPHP_INSTALL_DOCKER' => 'yes' ) );
eq( array( $code, $sudo( $calls ), strpos( $out, 'may not use Docker' ) !== FALSE ), array( 0, array( 'usermod -aG docker sven' ), TRUE ), 'the user may not use Docker: into the group docker' );
list( $code, , $calls ) = inst( 'Linux', $ubuntu, array( 'docker', 'compose', 'running', 'group' ) );
eq( array( $code, $sudo( $calls ), count( preg_grep( '/^sg docker/', $calls ) ) > 0 ), array( 0, array(), TRUE ), 'in the group docker, but not in this login yet: no question, the commands with "sg docker"' );
list( $code, $out, $calls ) = inst( 'Linux', $ubuntu, array( 'docker', 'compose', 'running', 'group-at-login' ) );
eq( array( $code, $sudo( $calls ), count( preg_grep( '/^sg /', $calls ) ), strpos( $out, 'computer: Linux' ) !== FALSE ), array( 0, array(), 0, TRUE ), 'Docker works: nothing installed, nothing asked' );
list( $code, $out, $calls ) = inst( 'Linux', $ubuntu, array( 'docker', 'compose', 'running', 'podman' ), array( 'PANOSPHP_INSTALL_DOCKER' => 'yes' ) );
eq( array( $code !== 0, $sudo( $calls ), strpos( $out, 'Podman' ) !== FALSE ), array( TRUE, array(), TRUE ), 'docker is Podman: refused with the reason' );
list( $code, , $calls ) = inst( 'Linux', $ubuntu, array( 'docker', 'compose', 'running' ), array( 'PANOSPHP_INSTALL_DOCKER' => 'yes', 'FAKE_UID' => '0', 'FAKE_USER' => 'root' ) );
eq( array( $code, $sudo( $calls ) ), array( 0, array() ), 'root: may use Docker, no sudo' );

// ---- macOS: Homebrew, Docker CLI, Compose, Colima with half of the Mac
list( $code, $out, $calls ) = inst( 'Darwin', null, array(), array( 'PANOSPHP_INSTALL_DOCKER' => 'yes' ) );
eq( array( $code, array_values( preg_grep( "/^(brew install|colima|sudo)/", $calls ) ), is_link( $site = inst_site() ) ),
    array( 0, array( 'brew install docker docker-compose', 'brew install colima', 'colima start --cpu 4 --memory 8 --disk 60' ), TRUE ),
    'macOS without Docker (yes in advance): Docker CLI and Compose, then Colima with Homebrew, Colima with half of the Mac (8 CPUs, 16 GB), no sudo; "docker compose" finds the plugin' );
eq( array( strpos( $out, 'computer: macOS 15.1 (x86_64)' ) !== FALSE, strpos( $out, 'brew services start colima' ) !== FALSE ), array( TRUE, TRUE ), 'macOS: the system named; Colima after a restart of the Mac' );
list( $code, , $calls ) = inst( 'Darwin', null, array( 'docker', 'compose', 'colima', 'group-at-login' ), array( 'PANOSPHP_INSTALL_DOCKER' => 'yes', 'VIEWER_COLIMA_CPUS' => '6', 'VIEWER_COLIMA_MEMORY' => '12' ) );
eq( array( $code, array_values( preg_grep( '/^(brew install|colima)/', $calls ) ) ), array( 0, array( 'colima start --cpu 6 --memory 12 --disk 60' ) ), 'macOS, Colima stopped: started with VIEWER_COLIMA_CPUS / _MEMORY' );
mkdir( $fake . '-nobrew' );
foreach( array( 'uname', 'id', 'sw_vers', 'sysctl' ) as $t )
    symlink( $fake . '/' . $t, $fake . '-nobrew/' . $t );
list( $code, $out ) = inst( 'Darwin', null, array(), array( 'PANOSPHP_INSTALL_DOCKER' => 'yes', 'PATH' => $fake . '-nobrew:' . $sys ) );
eq( array( $code !== 0, strpos( $out, 'Homebrew is missing' ) !== FALSE ), array( TRUE, TRUE ), 'macOS without Homebrew: says so' );

// ---- Windows (Git Bash): WSL
list( $code, $out, $calls ) = inst( 'MINGW64_NT-10.0-22631', null, array(), array( 'PANOSPHP_INSTALL_DOCKER' => 'yes' ) );
eq( array( $code !== 0, $sudo( $calls ), strpos( $out, 'wsl --install -d Ubuntu' ) !== FALSE ), array( TRUE, array(), TRUE ), 'Windows (Git Bash): nothing installed - WSL 2 with Ubuntu, then there' );

function inst_site(): string
{
    global $tmp, $n;
    return $tmp . '/site' . $n . '/home/.docker/cli-plugins/docker-compose';
}

print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $m )
    print " - " . $m . "\n";
exit( count( $failed ) ? 1 : 0 );
