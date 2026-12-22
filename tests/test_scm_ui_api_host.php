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
 * SCM: the host of the internal UI API from the instances of the Subscription Service
 * (PanSCMAPIConnector::uiApiHostOfInstances / uiApiHost). Synthetic answers.
 *
 *   php tests/test_scm_ui_api_host.php
 */
require_once dirname( __DIR__ ) . '/lib/pan_php_framework.php';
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
$i = function( string $app, $ra ) { return array( 'app_id' => $app, 'runtime_attributes' => $ra ); };
$of = function( array $a ) { return PanSCMAPIConnector::uiApiHostOfInstances( $a ); };
$h = 'paas-9.prod.xx.panorama.paloaltonetworks.com';
eq( $of( array( $i( 'strata_cloud_manager', array( 'paas_api_url' => 'https://paas-8.prod.xx.panorama.paloaltonetworks.com' ) ), $i( 'prisma_access', array( 'paas_api_url' => 'https://' . $h . '/' ) ) ) ), $h, 'the host of prisma_access first' );
eq( array( $of( array( 'items' => array( $i( 'strata_cloud_manager', array( 'paas_api_url' => $h ) ) ) ) ), $of( array( 'data' => array( $i( 'prisma_access', json_encode( array( 'paas_api_url' => 'https://' . $h ) ) ) ) ) ) ),
    array( $h, $h ), 'the forms of the answer: list in items / data, attributes as text, a host without https://' );
eq( array( $of( array() ), $of( array( $i( 'prisma_access', null ), $i( 'dlp', array( 'x' => 'y' ) ) ) ), $of( array( $i( 'prisma_access', array( 'paas_api_url' => 'https://paloaltonetworks.com.example.com/' ) ) ) ),
    $of( array( $i( 'prisma_access', array( 'paas_api_url' => 'https://evilpaloaltonetworks.com/' ) ) ) ) ), array( null, null, null, null ), 'none named, or a host outside paloaltonetworks.com (the token is sent there): none' );

class StandInUiHost extends PanSCMAPIConnector
{
    public $n = 0;
    public $answer;
    public $probe = array();
    public $asked = array();
    public function __construct( $answer, array $probe = array() ) { $this->answer = $answer; $this->probe = $probe; }
    protected function uiApiHostProbe( array $hosts ): array { $this->asked = $hosts; return $this->probe; }
    public function sendSCMAPIRequest( $requestMethod, $url, $body = false, $exitOnError = TRUE, array $extraHeaders = array() )
    {
        $this->n++;
        return $this->answer;
    }
}
$c = new StandInUiHost( array( 'http_code' => 200, 'errors' => null, 'json' => array( $i( 'prisma_access', array( 'paas_api_url' => 'https://' . $h ) ) ) ) );
eq( array( $c->uiApiHost(), $c->uiApiHost(), $c->uiApiHostSource, $c->n ), array( $h, $h, 'tenant', 1 ), 'asked once per run' );
eq( $c->asked, array(), 'the Subscription Service names it: no other host is asked' );
$c = new StandInUiHost( array( 'http_code' => 403, 'errors' => array( array( 'code' => 'HTTP 403' ) ), 'json' => null ) );
eq( array( $c->uiApiHost(), $c->uiApiHostSource, strpos( $c->uiApiHostText(), 'refused' ) !== FALSE ), array( PanSCMAPIConnector::UI_API_HOST_DEFAULT, 'default', TRUE ), 'refused, no known host answers: the default host, the log says refused' );
// the Subscription Service names none: the known host that has the configuration of the tenant
$five = 'paas-5.prod.eu.panorama.paloaltonetworks.com';
$wrong = array( 'http_code' => 500, 'json' => array( 'errorCode' => 'API_I00002' ) );
$empty = array( 'http_code' => 200, 'json' => array( '@status' => 'success', 'result' => array( '@total-count' => '0' ) ) );
$right = array( 'http_code' => 200, 'json' => array( '@status' => 'success', 'result' => array( 'entry' => array( array( '@name' => 'best-practice' ) ) ) ) );
$c = new StandInUiHost( array( 'http_code' => 200, 'errors' => null, 'json' => array( $i( 'dlp', null ) ) ),
    array( PanSCMAPIConnector::UI_API_HOST_DEFAULT => $wrong, 'paas-1.prod.eu.panorama.paloaltonetworks.com' => array( 'http_code' => 0, 'json' => null ), 'paas-2.prod.eu.panorama.paloaltonetworks.com' => $empty, $five => $right ) );
eq( array( $c->uiApiHost(), $c->uiApiHost(), $c->uiApiHostSource, $c->n, strpos( $c->uiApiHostText(), 'names none' ) !== FALSE ), array( $five, $five, 'found', 1, TRUE ), 'none named: the host that has entries, not one with an error or an empty list' );
$outside = array_filter( $c->asked, function( $x ) { return !preg_match( '/^paas-[0-9]+\.prod(\.[a-z]+)?\.panorama\.paloaltonetworks\.com$/', $x ); } );
eq( array( in_array( $five, $c->asked, TRUE ), $c->asked[0], count( $c->asked ) === count( array_unique( $c->asked ) ), $outside ), array( TRUE, PanSCMAPIConnector::UI_API_HOST_DEFAULT, TRUE, array() ), 'only the fixed list is asked, each host once, the default first' );
PH::$shadow_scm_ui_api_host = 'paas-7.prod.xx.panorama.paloaltonetworks.com';
$c = new StandInUiHost( null );
eq( array( $c->uiApiHost(), $c->uiApiHostSource, $c->n ), array( 'paas-7.prod.xx.panorama.paloaltonetworks.com', 'given', 0 ), 'a given host wins, nothing is asked' );
echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed ? 1 : 0 );
