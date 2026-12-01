<?php
/**
 * a stand-in of sso.paloaltonetworks.com (Okta Identity Engine) and threatvault.paloaltonetworks.com for the tests:
 * function( method, url, headers, body ): array( status, header lines, body ). $GLOBALS['ssoMock'] holds its state.
 */
function ssoMock(): callable
{
    $GLOBALS['ssoMock'] = $GLOBALS['ssoMock'] ?? array( 'password' => 'Secret-pw-1', 'code' => '123456', 'okta' => array(), 'tv' => array(), 'log' => array(), 'searches' => array() );
    return function( string $method, string $url, array $headers, ?string $body ): array {
        // the viewer (several requests): the state in a file
        $file = getenv( 'PANOSPHP_PANW_SSO_MOCK_STATE' );
        if( is_string( $file ) && $file !== '' && is_file( $file ) )
            $GLOBALS['ssoMock'] = json_decode( (string)file_get_contents( $file ), TRUE );
        $res = ssoMockAnswer( $method, $url, $headers, $body );
        if( is_string( $file ) && $file !== '' )
            file_put_contents( $file, json_encode( $GLOBALS['ssoMock'] ) );
        return $res;
    };
}

function ssoMockAnswer( string $method, string $url, array $headers, ?string $body ): array
{
    {
        $M =& $GLOBALS['ssoMock'];
        $u = parse_url( $url );
        $host = $u['host'];
        $path = $u['path'] ?? '/';
        $cookies = array();
        foreach( $headers as $h )
            if( stripos( $h, 'cookie:' ) === 0 )
                foreach( explode( ';', substr( $h, 7 ) ) as $p )
                {
                    $kv = explode( '=', trim( $p ), 2 );
                    if( count( $kv ) === 2 )
                        $cookies[$kv[0]] = $kv[1];
                }
        $M['log'][] = $method . ' ' . $host . $path;
        $json = function( int $status, array $j, array $more = array() ) { return array( $status, array_merge( array( 'Content-Type: application/json' ), $more ), json_encode( $j ) ); };
        $rem = function( string $name, array $value = array(), array $extra = array() ) {
            return array( 'name' => $name, 'href' => 'https://sso.paloaltonetworks.com/idp/idx/' . ( $extra['path'] ?? $name ), 'method' => 'POST', 'value' => $value );
        };
        $authOpts = function( bool $withPw ) {
            $o = array();
            if( $withPw )
                $o[] = array( 'label' => 'Password', 'relatesTo' => array( 'type' => 'password' ), 'value' => array( 'form' => array( 'value' => array( array( 'name' => 'id', 'value' => 'aut-pw' ), array( 'name' => 'methodType', 'value' => 'password' ) ) ) ) );
            $o[] = array( 'label' => 'Email', 'relatesTo' => array( 'type' => 'email' ), 'value' => array( 'form' => array( 'value' => array( array( 'name' => 'id', 'value' => 'aut-em' ), array( 'name' => 'methodType', 'value' => 'email' ) ) ) ) );
            $o[] = array( 'label' => 'Okta Verify', 'relatesTo' => array( 'type' => 'app' ), 'value' => array( 'form' => array( 'value' => array( array( 'name' => 'id', 'value' => 'aut-ov' ),
                array( 'name' => 'methodType', 'options' => array( array( 'label' => 'Push', 'value' => 'push' ), array( 'label' => 'Code', 'value' => 'totp' ) ) ) ) ) ) );
            $o[] = array( 'label' => 'Push only', 'relatesTo' => array( 'type' => 'app' ), 'value' => array( 'form' => array( 'value' => array( array( 'name' => 'id', 'value' => 'aut-push' ), array( 'name' => 'methodType', 'value' => 'push' ) ) ) ) );
            return array( 'name' => 'authenticator', 'options' => $o );
        };
        if( $host === 'threatvault.paloaltonetworks.com' )
        {
            $sess = $cookies['sessionid'] ?? '';
            if( $path === '/saml/acs' && $method === 'POST' )
            {
                parse_str( (string)$body, $f );
                if( ( $f['SAMLResponse'] ?? '' ) !== 'SAML-OK' )
                    return array( 403, array(), 'bad' );
                $M['n'] = ( $M['n'] ?? 0 ) + 1;
                $sid = 'tv' . $M['n'];
                $M['tv'][$sid] = TRUE;
                return array( 302, array( 'Location: /', 'Set-Cookie: sessionid=' . $sid . '; Path=/; Secure; HttpOnly', 'Set-Cookie: csrftoken=csrf-' . $sid . '; Path=/' ), '' );
            }
            if( !isset( $M['tv'][$sess] ) )
                return array( 302, array( 'Location: https://sso.paloaltonetworks.com/app/panw/exk1/sso/saml?SAMLRequest=abc' ), '' );
            if( $path === '/' && $method === 'GET' )
                return array( 200, array(), '<html><form><input type="hidden" name="csrfmiddlewaretoken" value="form-' . $sess . '"></form></html>' );
            if( $path === '/search' && $method === 'POST' )
            {
                $ok = FALSE;
                foreach( $headers as $h )
                    if( $h === 'X-CSRFToken: form-' . $sess )
                        $ok = TRUE;
                if( !$ok || ( $cookies['csrftoken'] ?? '' ) !== 'csrf-' . $sess )
                    return $json( 403, array( 'success' => FALSE, 'message' => 'CSRF' ) );
                parse_str( (string)$body, $f );
                $M['searches'][] = $f;
                return $json( 200, array( 'success' => TRUE, 'count' => 3, 'message' => 'Successful', 'data' => $M['answer'] ?? array() ) );
            }
            return array( 404, array(), '' );
        }
        if( $host !== 'sso.paloaltonetworks.com' )
            return array( 404, array(), '' );
        if( preg_match( '#^/app/panw/exk1/sso/saml$#', $path ) )
        {
            if( isset( $M['okta'][$cookies['sid'] ?? ''] ) )
                return array( 200, array(), '<html><body onload="document.forms[0].submit()"><form method="post" action="https://threatvault.paloaltonetworks.com/saml/acs">'
                    . '<input type="hidden" name="SAMLResponse" value="SAML-OK"/><input type="hidden" name="RelayState" value="/"/></form></body></html>' );
            return array( 200, array( 'Set-Cookie: DT=dev1; Path=/; Secure' ), '<html><script>var stateToken = \'01\\x2Dabc\';</script><div id="okta-sign-in"></div></html>' );
        }
        $in = json_decode( (string)$body, TRUE ) ?: array();
        if( $path === '/idp/idx/introspect' )
            return ( $in['stateToken'] ?? '' ) === '01-abc' ? $json( 200, array( 'stateHandle' => 'sh1', 'remediation' => array( 'value' => array( $rem( 'identify', array( array( 'name' => 'identifier' ) ) ) ) ) ) )
                : $json( 401, array( 'messages' => array( 'value' => array( array( 'class' => 'ERROR', 'message' => 'bad state' ) ) ) ) );
        if( ( $in['stateHandle'] ?? '' ) !== 'sh1' )
            return $json( 401, array( 'messages' => array( 'value' => array( array( 'class' => 'ERROR', 'message' => 'The session has expired.' ) ) ) ) );
        if( $path === '/idp/idx/identify' )
        {
            $M['user'] = $in['identifier'] ?? '';
            return $json( 200, array( 'stateHandle' => 'sh1', 'remediation' => array( 'value' => array( $rem( 'select-authenticator-authenticate', array( $authOpts( TRUE ) ), array( 'path' => 'challenge' ) ) ) ) ) );
        }
        if( $path === '/idp/idx/challenge' )
        {
            $id = $in['authenticator']['id'] ?? '';
            $M['factor'] = $in['authenticator'];
            $type = array( 'aut-pw' => 'password', 'aut-em' => 'email', 'aut-ov' => 'app' )[$id] ?? null;
            if( $type === null )
                return $json( 400, array( 'messages' => array( 'value' => array( array( 'class' => 'ERROR', 'message' => 'unknown authenticator' ) ) ) ) );
            if( $type === 'email' )
                $M['mail_sent'] = TRUE;
            return $json( 200, array( 'stateHandle' => 'sh1', 'currentAuthenticatorEnrollment' => array( 'value' => array( 'type' => $type, 'displayName' => ucfirst( $type ),
                'profile' => $type === 'email' ? array( 'email' => 's***@example.com' ) : array() ) ),
                'remediation' => array( 'value' => array( $rem( 'challenge-authenticator', array( array( 'name' => 'credentials' ) ), array( 'path' => 'challenge/answer' ) ) ) ) ) );
        }
        if( $path === '/idp/idx/challenge/answer' )
        {
            $pass = $in['credentials']['passcode'] ?? '';
            if( ( $M['factor']['id'] ?? '' ) === 'aut-pw' )
            {
                if( $pass !== $M['password'] )
                    return $json( 400, array( 'messages' => array( 'value' => array( array( 'class' => 'ERROR', 'message' => 'Password is incorrect' ) ) ) ) );
                return $json( 200, array( 'stateHandle' => 'sh1', 'remediation' => array( 'value' => array( $rem( 'select-authenticator-authenticate', array( $authOpts( FALSE ) ), array( 'path' => 'challenge' ) ) ) ) ) );
            }
            if( $pass !== $M['code'] )
                return $json( 400, array( 'stateHandle' => 'sh1', 'remediation' => array( 'value' => array( $rem( 'challenge-authenticator', array( array( 'name' => 'credentials', 'form' => array( 'value' => array(
                    array( 'name' => 'passcode', 'messages' => array( 'value' => array( array( 'class' => 'ERROR', 'message' => 'Invalid code. Try again.' ) ) ) ) ) ) ) ), array( 'path' => 'challenge/answer' ) ) ) ) ) );
            $M['n'] = ( $M['n'] ?? 0 ) + 1;
            $sid = 'okta' . $M['n'];
            $M['okta'][$sid] = TRUE;
            return $json( 200, array( 'stateHandle' => 'sh1', 'success' => array( 'name' => 'success-redirect', 'href' => 'https://sso.paloaltonetworks.com/login/token/redirect?stateToken=done' ) ),
                array( 'Set-Cookie: sid=' . $sid . '; Path=/; Secure; HttpOnly' ) );
        }
        if( $path === '/login/token/redirect' )
            return array( 302, array( 'Location: https://sso.paloaltonetworks.com/app/panw/exk1/sso/saml?SAMLRequest=abc' ), '' );
        return array( 404, array(), '' );
    }
}

// PANOSPHP_PANW_SSO_TEST=<this file>: the client for the viewer
if( getenv( 'PANOSPHP_PANW_SSO_TEST' ) === __FILE__ )
{
    if( !isset( $GLOBALS['ssoMock'] ) )
        $GLOBALS['ssoMock'] = array( 'password' => 'Secret-pw-1', 'code' => '123456', 'okta' => array(), 'tv' => array(), 'log' => array(), 'searches' => array() );
    return ssoMock();
}
