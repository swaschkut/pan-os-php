<?php

/**
 * ISC License
 *
 * Copyright (c) 2014-2018, Palo Alto Networks Inc.
 * Copyright (c) 2019, Palo Alto Networks Inc.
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

class PH
{
    function __construct($argv, $argc)
    {
        //print "FIRST\n";
        //print_r( $argv );

        PH::$argv = $argv;

        foreach( PH::$argv as $argIndex => $arg )
        {
            $argAsGiven = $arg;     // a file name keeps its spelling
            $arg = strtolower($arg);
            if( $arg == 'shadow-disableoutputformatting' )
            {
                PH::disableOutputFormatting();
                unset(PH::$argv[$argIndex]);
                if( !isset( $_SERVER['REQUEST_METHOD'] ) )
                    $argc--;
                continue;
            }
            elseif( $arg == 'shadow-enablexmlduplicatesdeletion' )
            {
                PH::$enableXmlDuplicatesDeletion = TRUE;
                unset(PH::$argv[$argIndex]);
                if( !isset( $_SERVER['REQUEST_METHOD'] ) )
                    $argc--;
                continue;
            }
            elseif( $arg == 'shadow-ignoreinvalidaddressobjects' )
            {
                PH::$ignoreInvalidAddressObjects = TRUE;
                unset(PH::$argv[$argIndex]);
                if( !isset( $_SERVER['REQUEST_METHOD'] ) )
                    $argc--;
                continue;
            }
            elseif( $arg == 'shadow-apikeynohidden' )
            {
                PH::$sendAPIkeyviaHeader = FALSE;
                unset(PH::$argv[$argIndex]);
                if( !isset( $_SERVER['REQUEST_METHOD'] ) )
                    $argc--;
                continue;
            }
            elseif( $arg == 'shadow-apikeyhidden' )
            {
                PH::$sendAPIkeyviaHeader = TRUE;
                unset(PH::$argv[$argIndex]);
                if( !isset( $_SERVER['REQUEST_METHOD'] ) )
                    $argc--;
                continue;
            }
            elseif( $arg == 'shadow-apikeynosave' )
            {
                PH::$saveAPIkey = FALSE;
                unset(PH::$argv[$argIndex]);
                if( !isset( $_SERVER['REQUEST_METHOD'] ) )
                    $argc--;
                continue;
            }
            elseif( $arg == 'shadow-displaycurlrequest' )
            {
                PH::$displayCurlRequest = TRUE;
                unset(PH::$argv[$argIndex]);
                if( !isset( $_SERVER['REQUEST_METHOD'] ) )
                    $argc--;
                continue;
            }
            elseif( $arg == 'shadow-reducexml' )
            {
                PH::$shadow_reducexml = TRUE;
                unset(PH::$argv[$argIndex]);
                if( !isset( $_SERVER['REQUEST_METHOD'] ) )
                    $argc--;
                continue;
            }
            elseif( str_contains($arg, 'shadow-json') )
            {
                //Todo: check if shadow-json=file
                if( str_contains($arg, '=') )
                {
                    $arg_array = explode( "=", $argAsGiven, 2 );
                    PH::$shadow_json_filename = $arg_array[1];
                }

                PH::disableOutputFormatting();
                PH::$shadow_json = TRUE;
                PH::$PANC_WARN = FALSE;
                unset(PH::$argv[$argIndex]);
                if( !isset( $_SERVER['REQUEST_METHOD'] ) )
                    $argc--;
                continue;
            }
            elseif( $arg == 'shadow-nojson' )
            {
                PH::disableOutputFormatting();
                PH::$shadow_json = FALSE;
                PH::$PANC_WARN = FALSE;
                unset(PH::$argv[$argIndex]);
                if( !isset( $_SERVER['REQUEST_METHOD'] ) )
                    $argc--;
                continue;
            }
            elseif( $arg == 'shadow-displayxmlnode' )
            {
                PH::$shadow_displayxmlnode = TRUE;
                unset(PH::$argv[$argIndex]);
                if( !isset( $_SERVER['REQUEST_METHOD'] ) )
                    $argc--;
                continue;
            }
            elseif( $arg == 'shadow-saseapiqa' )
            {
                PH::$saseQAapi = TRUE;
                unset(PH::$argv[$argIndex]);
                if( !isset( $_SERVER['REQUEST_METHOD'] ) )
                    $argc--;
                continue;
            }
            elseif( $arg == 'shadow-loadreduce' )
            {
                PH::$shadow_loadreduce = TRUE;
                unset(PH::$argv[$argIndex]);
                if( !isset( $_SERVER['REQUEST_METHOD'] ) )
                    $argc--;
                continue;
            }
            elseif( $arg == 'shadow-hidenotapplicablecolumns' )
            {
                PH::$shadow_hidenotapplicablecolumns = TRUE;
                unset(PH::$argv[$argIndex]);
                if( !isset( $_SERVER['REQUEST_METHOD'] ) )
                    $argc--;
                continue;
            }
            elseif( $arg == 'shadow-loaddghierarchy' )
            {
                PH::$shadow_loaddghierarchy = TRUE;
                unset(PH::$argv[$argIndex]);
                if( !isset( $_SERVER['REQUEST_METHOD'] ) )
                    $argc--;
                continue;
            }
            elseif( strpos( $arg, 'shadow-bpjsonfile' ) !== FALSE )
            {
                #$projectFolder = "";
                #if( isset(PH::$args['projectfolder']) )
                #    $projectFolder = PH::$args['projectfolder']."/";

                $arg_array = explode( "=", $argAsGiven, 2 );

                #PH::$shadow_bp_jsonfilename = $projectFolder.$arg_array[1];
                PH::$shadow_bp_jsonfilename = $arg_array[1];

                // if $$bp-setting$$/ - replace with full bp settings folder
                if( strpos( PH::$shadow_bp_jsonfilename, '$$bp-setting$$/') !== FALSE )
                {
                    $bpSetting_pathString = dirname(__FILE__)."/../../utils/api/v1/bp";
                    PH::$shadow_bp_jsonfilename = str_replace( '$$bp-setting$$', $bpSetting_pathString, PH::$shadow_bp_jsonfilename );
                }
                $JSONarray = file_get_contents( PH::$shadow_bp_jsonfilename );

                if( $JSONarray === false )
                    derr("cannot open file '".PH::$shadow_bp_jsonfilename."'");

                PH::$shadow_bp_jsonfile = json_decode($JSONarray, true);

                if( PH::$shadow_bp_jsonfile === null )
                    derr( "invalid JSON file provided", null, FALSE );

                unset(PH::$argv[$argIndex]);
                if( !isset( $_SERVER['REQUEST_METHOD'] ) )
                    $argc--;
                continue;
            }
            elseif( strpos( $arg, 'shadow-scmuiapihost=' ) === 0 )
            {
                //SCM: host of the internal UI API (region specific), e.g. paas-3.prod.eu.panorama.paloaltonetworks.com
                $arg_array = explode( "=", $arg, 2 );
                PH::$shadow_scm_ui_api_host = preg_replace( '#^https?://#', '', rtrim( $arg_array[1], "/" ) );
                unset(PH::$argv[$argIndex]);
                if( !isset( $_SERVER['REQUEST_METHOD'] ) )
                    $argc--;
                continue;
            }
            elseif( $arg == 'shadow-noscminternalapi' )
            {
                //SCM: do not use the internal UI API (security profiles only from the public API)
                PH::$shadow_scm_no_internal_api = TRUE;
                unset(PH::$argv[$argIndex]);
                if( !isset( $_SERVER['REQUEST_METHOD'] ) )
                    $argc--;
                continue;
            }
            elseif( $arg == 'shadow-multivsys' )
            {
                PH::$shadow_multivsys = TRUE;
                unset(PH::$argv[$argIndex]);
                if( !isset( $_SERVER['REQUEST_METHOD'] ) )
                    $argc--;
                continue;
            }
        }
        unset($argIndex);
        unset($arg);
    }

    public static $UseDomXML = TRUE;

    /** cache for the location filters: resolved argument chains, per root config object */
    private static $locationFilterCache = array();
    private static $locationFilterTemplateHintShown = FALSE;

    /**
     * @var null|mixed[]
     */
    public static $args = array();

    public static $argv = array();

    public static $ignoreDestructors = FALSE;

    /**
     * TRUE while an object that is being destroyed takes itself off the objects it used (ObjRuleContainer::__destruct):
     * a reference that is gone already is then not a warning. PHP destroys the objects of a released configuration
     * later, during a next load - by then PH::dropPredefinedReferences() / cleanupMemory() have removed the
     * references in one go.
     */
    public static $quietUnreference = FALSE;

    public static $useExceptions = FALSE;
    public static $doNotDisableExceptions = FALSE;

    public static $outputFormattingEnabled = TRUE;

    public static $enableXmlDuplicatesDeletion = FALSE;

    /** @var bool set to true if you want to ignore invalid address objects but print a warning instead */
    public static $ignoreInvalidAddressObjects = FALSE;

    /** @var bool set to true if you want to send API key via HEADER - possible starting with PAN-OS 9.0 */
    public static $sendAPIkeyviaHeader = TRUE;

    public static $saveAPIkey = TRUE;

    public static $displayCurlRequest = FALSE;

    public static $saseQAapi = FALSE;

    /** SCM internal UI API host (shadow-scmuiapihost=), null = default of PanSCMAPIConnector */
    public static $shadow_scm_ui_api_host = null;
    /** SCM: do not use the internal UI API (shadow-noscminternalapi) */
    public static $shadow_scm_no_internal_api = FALSE;

    public static $shadow_reducexml = FALSE;

    public static $shadow_json = FALSE;
    public static $shadow_json_filename = FALSE;

    public static $shadow_bp_jsonfilename = FALSE;
    public static $shadow_bp_jsonfile = FALSE;

    public static $shadow_displayxmlnode = FALSE;

    public static $shadow_loadreduce = FALSE;
    /** shadow-hidenotapplicablecolumns: an export leaves out the columns that can hold nothing for the kind of rows it has ( ExportToHtmlHelper::neverApply() ) */
    public static $shadow_hidenotapplicablecolumns = FALSE;
    public static $shadow_loaddghierarchy = FALSE;
    public static $shadow_multivsys = FALSE;

    public static $JSON_OUT = array();
    public static $JSON_TMP = array();
    public static $JSON_OUTlog = "";

    public static $PANC_WARN = TRUE;

    public static $basedir;

    private static $library_version_major = 2;
    private static $library_version_sub = 1;

    /**
     * The version of each branch: the SAME table in every branch - a merge (alpha -> beta, beta -> alpha, ...) changes
     * nothing here and never conflicts. A new release state is entered once, in any branch. Which branch a copy of
     * pan-os-php is, comes from outside (frameworkRelease()): never from a file of the repository.
     * branch => array( version, release label )
     */
    public static $releaseVersions = array(
        'main'  => array( '2.1.62', '' ),
        'dev'   => array( '2.1.62', 'dev' ),
        'beta'  => array( '2.1.63', 'beta' ),
        'alpha' => array( '2.1.64', 'alpha' ),
    );

    /** set from $releaseVersions by frameworkRelease() */
    private static $library_version_bugfix = null;
    private static $library_version_release = null;
    private static $frameworkRelease = null;




    //BASIC AUTH PAN-OS 7.1
    public static $softwareupdate_key = "658d787f293e631196dac9fb29490f1cc1bb3827";
    public static $softwareupdate_user_encrypt = "NmPyrGw7WYXdu5cdgm2x7HEkDf4LTHob7M/JNNhS+3CIfV5DkV7Tne8xersHIRafbXV3vzgIRECsG06Hs+O80g==";
    public static $softwareupdate_pw_encrypt = "wbCEjb8jaYH36HHvB2PmLMNyaz27MvHgM+Bn64wnofCjrV/4G+25AkoqG+q41Cvigc9uUxBTbOUtW2EhQOPYjA==";

    //DIGEST AUTH
    public static $update_key_digest = "0e05fc22c2a11cdc50196ae8aa09cb38f7c0b5fe";
    public static $update_user_encrypt_digest = "MTJcbc7pFOrFs+rZ9uCISFxtT4dPA2dPy1HfRl7AE+yxsCc8n3Z/jvJNIVzXxZRQGGOtYxc0FarqLkPAd/O7q+JXHrcTr7L1kuubmJSRqQs=";
    public static $update_pw_encrypt_digest = "Ih+mfx64Mt4m7JX7xnMsCBE8lqfQynTKtiySA9nRD4ndViEOKFOIDemoT0LpTLfaAQWjEpPCU248KApeIUtmDvS3c7KVRyKC0qWXRNQ1Vmc=";

    public static $license_key_digest = "0b38638ba85f97482953570bec1f7e41fff7c533";
    public static $license_user_encrypt_digest = "6gtYixyTgBf/lBfxPzor8hqI8cmrvtn06UskXAb5EWBhQHuJm7/0J9WfZbH8lk3AAWnUhpaG/NWlGdDevT5PMKPSQUawo4V2Tl8IbNB2Nnw=";
    public static $license_pw_encrypt__digest = "hdRb8p8a8vKDpuhdfDnDkDWaZRUthNCE0EDqZSBx2mNy+gqakPa74GJJAINJfC+HCZqtYs0ut/uxs1nOAcEXQlRqppEXuy+s1MNoMULt4DM=";

    public static $loadStartTime;
    public static $loadStartMem;

    public static $loadArrayMem = array( "0", "b");

    /** debugloadtime: currently open section and the values measured when it was opened */
    public static $loadDebugSection = null;
    public static $loadDebugSectionTime = null;
    public static $loadDebugSectionMem = null;
    public static $loadDebugSectionRss = null;
    public static $loadDebugSectionXml = null;
    public static $loadDebugStartTime = null;
    public static $loadDebugStartXml = null;
    /** FFI handle to measure XML/C memory (see debugLoadtimeFFI), FALSE if not available */
    public static $loadDebugMallinfo = null;
    public static $loadDebugMemInfoReason = null;
    public static $loadDebugStartMem = null;
    public static $loadDebugStartRss = null;

    static public function decrypt($ciphertext, $key)
    {
        $c = base64_decode($ciphertext);
        $ivlen = openssl_cipher_iv_length($cipher = "AES-128-CBC");
        $iv = substr($c, 0, $ivlen);
        $hmac = substr($c, $ivlen, $sha2len = 32);
        $ciphertext_raw = substr($c, $ivlen + $sha2len);
        $ciphertext_2 = openssl_decrypt($ciphertext_raw, $cipher, $key, $options = OPENSSL_RAW_DATA, $iv);
        $calcmac = hash_hmac('sha256', $ciphertext_raw, $key, $as_binary = TRUE);

        return array($ciphertext_2, $calcmac);
    }

    /**
     * iron-skillet PAN-OS versions (https://github.com/PaloAltoNetworks/iron-skillet) - the ONLY place to change when
     * iron-skillet adds a version (e.g. 12.2): add it here and the version differences in the ironSkilletXml() concerned
     */
    const IRONSKILLET_VERSIONS = array( '8.1', '9.1', '10.0', '10.1', '10.2', '11.0', '11.1', '11.2', '12.1', '12.2' );

    /**
     * iron-skillet snippets: name => array( oldest version, newest version (null = newest of IRONSKILLET_VERSIONS) );
     * the name is used in the messages and by the ironSkilletXml() of the class
     */
    const IRONSKILLET_SNIPPETS = array(
        'antivirus profiles' => array( '8.1', null ),
        'anti-spyware profiles' => array( '8.1', null ),
        'URL filtering profiles' => array( '8.1', null ),
        'vulnerability protection profiles' => array( '10.0', null ),
        'file blocking profiles' => array( '10.0', null ),
        'WildFire analysis profiles' => array( '10.0', null ),
        'log forwarding profiles' => array( '10.0', null ),
        'zone protection profiles' => array( '10.0', null ),
        // SCM (one version only)
        'SCM anti-spyware profiles' => array( '11.1', '11.1' ),
        'DNS security profiles' => array( '11.1', '11.1' ),
        'antivirus and WildFire profiles' => array( '11.1', '11.1' ),
    );

    /** iron-skillet fallbacks already reported: "what|version" => TRUE (one message per snippet and version) */
    private static $ironSkilletFallbackReported = array();

    /**
     * PAN-OS version whose iron-skillet snippet $what (key of IRONSKILLET_SNIPPETS) is used for $version.
     * - $version has its own snippet: $version
     * - newer than the newest snippet (e.g. 12.2 before iron-skillet has 12.2) or between two snippets (e.g. 9.0):
     *   the newest snippet version below $version - a newer PAN-OS supports the configuration of an older one,
     *   so the result is valid, only the features added after that snippet version are missing
     * - older than the oldest snippet: derr() - the snippet may contain elements the older PAN-OS does not know
     *
     * @param string $version PAN-OS version "major.minor", e.g. "12.2"
     * @param string $what snippet name, key of IRONSKILLET_SNIPPETS, e.g. "log forwarding profiles"
     * @return string|null
     */
    static public function ironSkilletVersion( $version, $what )
    {
        if( !isset( self::IRONSKILLET_SNIPPETS[$what] ) )
            derr( "unknown iron-skillet snippet '" . $what . "'", null, false );

        // "11.1" is lower than "11.1.0" for version_compare(): compare major.minor only
        $mm = function( $v ) { $p = explode( '.', (string)$v ); return ( isset($p[0]) ? (int)$p[0] : 0 ) . '.' . ( isset($p[1]) ? (int)$p[1] : 0 ); };
        list( $oldest, $newest ) = self::IRONSKILLET_SNIPPETS[$what];
        $available = array();
        foreach( self::IRONSKILLET_VERSIONS as $v )
            if( version_compare( $mm($v), $mm($oldest), '>=' ) && ( $newest === null || version_compare( $mm($v), $mm($newest), '<=' ) ) )
                $available[] = $v;

        if( in_array( $version, $available, TRUE ) )
            return $version;

        $want = $mm( $version );
        $use = null;
        foreach( $available as $v )
            if( version_compare( $mm($v), $want, '<=' ) && ( $use === null || version_compare( $mm($v), $mm($use), '>' ) ) )
                $use = $v;

        if( $use === null )
        {
            derr( "iron-skillet " . $what . " are not available for PAN-OS version '" . $version . "' (oldest iron-skillet version: " . $oldest . ")", null, false );
            return null;
        }

        if( $use !== $want && !isset( self::$ironSkilletFallbackReported[$what . '|' . $version] ) )
        {
            self::$ironSkilletFallbackReported[$what . '|' . $version] = TRUE;
            PH::print_stdout( "   * iron-skillet " . $what . ": no snippet for PAN-OS " . $version . " - using the snippet of PAN-OS " . $use );
        }
        return $use;
    }

    /**
     * The branch of this copy of pan-os-php (a key of $releaseVersions) and where it was found:
     *   1. PANOSPHP_RELEASE (environment) - e.g. set for a test
     *   2. lib/RELEASE - written when the Docker image is built (docker/Dockerfile: the branch of the build), not in git
     *   3. .git/HEAD of the repository (also of a git worktree) - the branch that is checked out
     *   4. the name of the folder of a GitHub ZIP download (pan-os-php-<branch>)
     * A branch name like 'beta-fix' counts as 'beta'. Not found: the newest version of the table, release label
     * 'unknown'. Read once per process.
     * @return array( branch or null, source )
     */
    static public function frameworkRelease(): array
    {
        if( self::$frameworkRelease !== null )
            return self::$frameworkRelease;
        $root = dirname( __FILE__, 3 );
        $known = function( $name ) {
            $name = strtolower( trim( (string)$name ) );
            if( isset( self::$releaseVersions[$name] ) )
                return $name;
            $prefix = preg_split( '#[-_/.]#', $name )[0];
            return isset( self::$releaseVersions[$prefix] ) ? $prefix : null;
        };
        $branch = null;
        $source = 'unknown';
        $env = getenv( 'PANOSPHP_RELEASE' );
        if( $env !== FALSE && $env !== '' && ( $branch = $known( $env ) ) !== null )
            $source = 'PANOSPHP_RELEASE';
        elseif( is_file( $root . '/lib/RELEASE' ) && ( $branch = $known( @file_get_contents( $root . '/lib/RELEASE' ) ) ) !== null )
            $source = 'lib/RELEASE';
        else
        {
            $head = null;
            $git = $root . '/.git';
            if( is_dir( $git ) )
                $head = @file_get_contents( $git . '/HEAD' );
            elseif( is_file( $git ) && preg_match( '/^gitdir:\s*(.+)$/m', (string)@file_get_contents( $git ), $m ) )
            {
                // a git worktree: .git is a file that names the git folder of the worktree
                $dir = trim( $m[1] );
                if( $dir !== '' && $dir[0] !== '/' )
                    $dir = $root . '/' . $dir;
                $head = @file_get_contents( $dir . '/HEAD' );
            }
            if( is_string( $head ) && preg_match( '#^ref:\s*refs/heads/(\S+)#', $head, $m ) && ( $branch = $known( $m[1] ) ) !== null )
                $source = '.git/HEAD';
            elseif( preg_match( '/^pan-os-php-(.+)$/', basename( $root ), $m ) && ( $branch = $known( $m[1] ) ) !== null )
                $source = 'folder name';
        }
        if( $branch !== null )
            list( $version, $label ) = self::$releaseVersions[$branch];
        else
        {
            // the newest version of the table
            $versions = array_column( self::$releaseVersions, 0 );
            usort( $versions, 'version_compare' );
            $version = end( $versions );
            $label = 'unknown';
        }
        self::$library_version_bugfix = intval( explode( '.', $version )[2] ?? 0 );
        self::$library_version_release = $label;
        return self::$frameworkRelease = array( $branch, $source );
    }

    static public function frameworkVersion( $format = "all")
    {
        self::frameworkRelease();
        if( $format == "all" )
            return self::$library_version_major . '.' . self::$library_version_sub . '.' . self::$library_version_bugfix. '.' . self::$library_version_release;
        else
            return self::$library_version_major . '.' . self::$library_version_sub . '.' . self::$library_version_bugfix;
    }

    static public function frameworkInstalledOS()
    {
        $system = 'UNIX';
        if( strtoupper(substr(PHP_OS, 0, 3)) === 'WIN' )
            $system = 'WIN';
        return $system;
    }

    /**
     * @param string $versionString ie: '1.2.3' or '1.5'
     * @return bool
     */
    static public function frameworkVersion_isGreaterThan($versionString)
    {
        $numbers = explode('.', $versionString);

        if( count($numbers) < 2 || count($numbers) > 3 )
            derr("'{$versionString}' is not a valid version syntax ( 'X.Y' or 'X.Y.Z' is accepted)");

        if( !is_numeric($numbers[0]) )
            derr("'{$numbers[0]}' is not a valid integer");

        if( !is_numeric($numbers[1]) )
            derr("'{$numbers[1]}' is not a valid integer");

        if( count($numbers) == 3 && !is_numeric($numbers[2]) )
            derr("'{$numbers[2]}' is not a valid integer");


        if( self::$library_version_major > intval($numbers[0]) )
            return TRUE;

        $frameWorkValue = self::$library_version_major * 1000 * 1000;
        $localValue = intval($numbers[0]) * 1000 * 1000;

        $frameWorkValue += self::$library_version_sub * 1000;
        $localValue += intval($numbers[1]) * 1000;

        self::frameworkRelease();
        $frameWorkValue += self::$library_version_bugfix;

        if( count($numbers) == 3 )
        {
            $localValue += intval($numbers[2]);
        }

        return $frameWorkValue > $localValue;
    }

    /**
     * @param string $versionString ie: '1.2.3' or '1.5'
     * @return bool
     */
    static public function frameworkVersion_isGreaterOrEqualThan($versionString)
    {
        $numbers = explode('.', $versionString);

        if( count($numbers) < 2 || count($numbers) > 3 )
            derr("'{$versionString}' is not a valid version syntax ( 'X.Y' or 'X.Y.Z' is accepted)");

        if( !is_numeric($numbers[0]) )
            derr("'{$numbers[0]}' is not a valid integer");

        if( !is_numeric($numbers[1]) )
            derr("'{$numbers[1]}' is not a valid integer");

        if( count($numbers) == 3 && !is_numeric($numbers[2]) )
            derr("'{$numbers[2]}' is not a valid integer");


        if( self::$library_version_major > intval($numbers[0]) )
            return TRUE;

        $frameWorkValue = self::$library_version_major * 1000 * 1000;
        $localValue = intval($numbers[0]) * 1000 * 1000;

        $frameWorkValue += self::$library_version_sub * 1000;
        $localValue += intval($numbers[1]) * 1000;

        self::frameworkRelease();
        $frameWorkValue += self::$library_version_bugfix;

        if( count($numbers) == 3 )
        {
            $localValue += intval($numbers[2]);
        }

        return $frameWorkValue >= $localValue;
    }

    /**
     * Files and folders this run makes are for the user who runs it only (0600 / 0700, before 0644 / 0755): configurations,
     * exports and logs have keys, hashes and the rule base in them. A file that exists keeps its mode.
     *
     * PANOSPHP_UMASK=022: as before (others on this computer read the result), any other umask likewise. In a container the umask stays as
     * the container has it - its user is often another one than the owner of the mounted folder, who could not read the
     * result; PANOSPHP_UMASK=077 there too, if wanted.
     */
    public static function privateFiles(): void
    {
        $wanted = (string)getenv( 'PANOSPHP_UMASK' );
        if( preg_match( '/^0?[0-7]{3}$/', $wanted ) )
            umask( octdec( $wanted ) );
        elseif( DIRECTORY_SEPARATOR === '/' && !is_file( '/.dockerenv' ) && !is_file( '/run/.containerenv' ) && getenv( 'KUBERNETES_SERVICE_HOST' ) === FALSE )
            umask( umask() | 0077 );
    }

    /**
     * Types that keep files in the installation itself (App-ID, GeoIP, licences, software images): stops with an
     * explanation when it can not be written. In the docker image the code belongs to root and the user "ubuntu" can not
     * change it.
     * @param string $path file or folder that is going to be written; it need not exist
     */
    static public function needWritableInstallation( $path )
    {
        $p = $path;
        while( !file_exists( $p ) && dirname( $p ) !== $p )
            $p = dirname( $p );
        if( is_writable( $p ) )
            return;
        derr( "'" . $path . "' can not be written: the installation of PAN-OS-PHP is read-only for this user. In a container: start it "
            . "with 'docker run --user root ...' - what is written there is gone with the container, unless the folder is mounted (-v)", null, FALSE );
    }

    /**
     * a folder for temporary files of this user: <temp>/<name>-<user id>, mode 0700. A folder of this name that belongs to somebody
     * else (or is a link) is not used: whoever made it could read the configuration or put another file in its place
     */
    public static function privateTempDir( string $name = 'pan-os-php' ): string
    {
        $uid = function_exists( 'posix_geteuid' ) ? posix_geteuid() : null;
        $dir = rtrim( sys_get_temp_dir(), '/' ) . '/' . $name . '-' . ( $uid !== null ? $uid : preg_replace( '/[^A-Za-z0-9_-]/', '_', get_current_user() ) );
        if( !is_dir( $dir ) )
            @mkdir( $dir, 0700, TRUE );
        clearstatcache( TRUE, $dir );
        if( !is_dir( $dir ) || is_link( $dir ) || ( $uid !== null && @fileowner( $dir ) !== $uid ) )
            derr( "folder for temporary files can not be used: " . $dir . " - it does not belong to this user (another one: TMPDIR=<folder>)", null, FALSE );
        if( DIRECTORY_SEPARATOR === '/' && ( fileperms( $dir ) & 0077 ) !== 0 )
            chmod( $dir, 0700 );
        return $dir;
    }

    /** a secret for the debug output: only its length */
    public static function hiddenSecret( $secret ): string
    {
        return '*** (' . strlen( (string)$secret ) . ' characters)';
    }

    /**
     * a request, URL or header without its secrets (client secret, tokens, API key, password) - for everything that debugapi,
     * shadow-displaycurlrequest and error messages print: it ends up in logs and support files
     */
    public static function redactSecrets( string $text ): string
    {
        return (string)preg_replace( array(
            '/((?:^|[?&\s\'"])(?:client_secret|access_token|refresh_token|password|passwd|key|apikey|api_key)=)[^&\s\'"]+/i',
            '/("(?:client_secret|access_token|refresh_token|id_token|password|apikey|api_key)"\s*:\s*")(?:[^"\\\\]|\\\\.)*/i',
            '/((?:Proxy-)?Authorization:\s*(?:(?:Bearer|Basic)\s+)?)[^\s\'"]+/i',
            '/((?:X-PAN-KEY|Cookie):\s*)[^\r\n]+/i' ), '$1***', $text );
    }

    /** @var resource[] traces of curlTrace(), by handle */
    private static $curlTraces = array();

    /** shadow-displaycurlrequest: curl writes its trace (it has the headers of the request) into a file for curlExec() */
    public static function curlTrace( $curl ): void
    {
        $file = tmpfile();
        if( $file === FALSE )
            return;
        self::$curlTraces[(int)( is_object( $curl ) ? spl_object_id( $curl ) : $curl )] = $file;
        curl_setopt( $curl, CURLOPT_STDERR, $file );
        curl_setopt( $curl, CURLOPT_VERBOSE, TRUE );
    }

    /** curl_exec(); the trace of curlTrace() goes to STDERR as before, but without the secrets */
    public static function curlExec( $curl )
    {
        $answer = curl_exec( $curl );
        $file = self::$curlTraces[(int)( is_object( $curl ) ? spl_object_id( $curl ) : $curl )] ?? null;
        if( is_resource( $file ) )
        {
            fseek( $file, 0 );
            $trace = (string)stream_get_contents( $file );
            ftruncate( $file, 0 );
            fseek( $file, 0 );
            if( $trace !== '' )
                file_put_contents( 'php://stderr', self::redactSecrets( $trace ) );
        }
        return $answer;
    }


    /**
     * will throw Exceptions instead of print errors (useful for web embeded or scrips that want
     * to support errors handling without quiting.
     */
    static public function enableExceptionSupport()
    {
        PH::$doNotDisableExceptions = FALSE;
        if( PH::$useExceptions )
            PH::$doNotDisableExceptions = TRUE;

        PH::$useExceptions = TRUE;
    }

    static public function disableExceptionSupport()
    {
        if( !PH::$doNotDisableExceptions )
            PH::$useExceptions = FALSE;
    }


    static public function enableOutputFormatting()
    {
        PH::$outputFormattingEnabled = TRUE;
    }

    static public function disableOutputFormatting()
    {
        PH::$outputFormattingEnabled = FALSE;
    }

    public static function processCliArgs()
    {
        #print "SECOND\n";
        #print_r( PH::$argv );

        $first = TRUE;

        foreach( PH::$argv as &$arg )
        {
            if( $first )
            {
                $first = FALSE;
                continue;
            }
            $nameExplode = explode('=', $arg, 2);
            if( count($nameExplode) != 2 )
                $value = TRUE;
            else
                $value = $nameExplode[1];

            $nameExplode[0] = strtolower($nameExplode[0]);
            $nameExplode[0] = preg_replace('#^-#m', '', $nameExplode[0]);

            if( isset(PH::$args[$nameExplode[0]]) )
                derr("argument '" . $nameExplode[0] . "' was input twice in command line", null, false);

            PH::$args[$nameExplode[0]] = $value;
        }

        //print "THIRD\n";
        //print_r(PH::$args);
    }

    public static function resetCliArgs( $arguments )
    {
        $argv = $arguments;
        PH::$args = array();
        PH::$argv = array();
        // of one run only: the steps of a playbook run one after the other in one process
        PH::$shadow_hidenotapplicablecolumns = FALSE;

        PH::$argv = $argv;

        //print_r( $argv );
    }

    /** @var DOMDocument|null small sections of lib/object-classes/predefined.xml, shared by all predefined stores */
    private static $predefinedXmlDoc = null;

    /**
     * Top-level sections of predefined.xml that are large (application ~13 MB, threats ~15 MB of XML, together
     * ~240 MB as DOM). They are parsed on request only, not cached; the stores build their objects from them and then
     * drop their node pointers, so the DOM is freed again.
     */
    private static $predefinedLargeSections = array('application', 'threats');

    /** @var int how often predefined.xml was read from its start in this process (each time ~0.25 s) - see tests/test_predefined_load.php */
    public static $predefinedFilePasses = 0;

    /**
     * sections of predefined.xml read by pan-os-php besides the large ones (together ~0.5 MB): read in ONE pass over
     * the file and shared by every store - each pass over the 31 MB costs ~0.25 s, whatever is read from it
     */
    private static $predefinedSmallSections = array('profiles', 'pan-url-categories', 'log-settings', 'region',
        'application-container', 'application-version', 'ip-block-list-v2', 'url-predefined');

    /**
     * Returns predefined.xml as DOM, limited to the top-level $sections (e.g. array('threats')). Paths stay the same
     * ('/predefined/threats/...'). The file is streamed with XMLReader, so the complete document (31 MB, ~280 MB as
     * DOM) is never built:
     *  - only small sections requested: one shared document holding all small sections, parsed once per process
     *  - a large section requested: a new document with just the requested sections, not cached
     * $sections === null or another $filename: the whole file, parsed on every call, as before.
     * The returned document is read-only for the callers.
     */
    /**
     * predefined.xml (App-ID, threats, regions, …): lib/object-classes/predefined.xml, or the file named by the
     * environment variable PANOSPHP_PREDEFINED_XML (e.g. a newer App-ID database kept outside the installation - the
     * config viewer sets it for its runs). type=download-predefined writes it there too.
     */
    public static function predefinedXmlPath(): string
    {
        $env = getenv('PANOSPHP_PREDEFINED_XML');
        if( is_string($env) && $env !== '' )
            return $env;
        return dirname(__FILE__) . '/../object-classes/predefined.xml';
    }

    /**
     * folder of the MaxMind GeoLite2 data (data/RegionCCipv4.json, data/RegionCCipv6.json): lib/resources/geoip, or the
     * folder named by PANOSPHP_GEOIP_DIR. type=maxmind-update writes it there too.
     */
    public static function geoipPath(): string
    {
        $env = getenv('PANOSPHP_GEOIP_DIR');
        if( is_string($env) && $env !== '' )
            return rtrim($env, '/');
        return dirname(__FILE__) . '/../resources/geoip';
    }

    public static function getPredefinedXmlDoc( $filename = null, $sections = null ): DOMDocument
    {
        $default = self::predefinedXmlPath();
        if( $filename === null )
            $filename = $default;

        $isDefault = realpath($filename) !== FALSE && realpath($filename) === realpath($default);

        if( !$isDefault || $sections === null )
        {
            self::$predefinedFilePasses++;
            $xmlDoc = new DOMDocument();
            if( $xmlDoc->load($filename, XML_PARSE_BIG_LINES) !== TRUE )
                derr( "cannot load predefined file '".$filename."'", null, FALSE );
            return $xmlDoc;
        }

        if( count(array_intersect($sections, self::$predefinedLargeSections)) == 0 )
        {
            if( self::$predefinedXmlDoc === null )
                self::$predefinedXmlDoc = self::readPredefinedSections( $filename, self::$predefinedSmallSections );
            return self::$predefinedXmlDoc;
        }

        return self::readPredefinedSections( $filename, $sections );
    }

    /**
     * Streams the default predefined.xml and calls $callback( $name, DOMElement|null $entry ) for every <entry> below
     * $path (e.g. array('threats', 'vulnerability')). With $expand each entry is copied into its own small document,
     * so at most one entry is held as DOM at a time; without $expand only the name attribute is read.
     * @return bool FALSE if the path does not exist
     */
    public static function eachPredefinedEntry( array $path, callable $callback, $expand = TRUE, $filename = null ): bool
    {
        if( $filename === null )
            $filename = self::predefinedXmlPath();

        // the cache file of the section (application, threats, or the small sections together)
        $cached = count( $path ) ? self::predefinedCacheFileFor( $filename, array( $path[0] ) ) : null;
        if( $cached !== null )
            $filename = $cached;
        else
            self::$predefinedFilePasses++;
        $reader = new XMLReader();
        if( !$reader->open($filename, null, LIBXML_PARSEHUGE | XML_PARSE_BIG_LINES) )
            derr( "cannot load predefined file '".$filename."'", null, FALSE );

        // <predefined>
        while( $reader->read() && $reader->nodeType != XMLReader::ELEMENT );

        // descend along $path
        foreach( $path as $name )
        {
            if( !self::xmlReaderChildElement($reader, $name) )
            {
                $reader->close();
                return FALSE;
            }
        }

        if( !$reader->isEmptyElement )
        {
            $entryDepth = $reader->depth + 1;
            $reader->read();
            while( $reader->depth >= $entryDepth )
            {
                if( $reader->nodeType == XMLReader::ELEMENT && $reader->depth == $entryDepth && $reader->name == 'entry' )
                {
                    $node = null;
                    if( $expand )
                    {
                        $tmpDoc = new DOMDocument();
                        $node = $reader->expand($tmpDoc);
                        if( $node === FALSE )
                            derr( "cannot read predefined entry '".$reader->getAttribute('name')."'", null, FALSE );
                    }
                    $callback( $reader->getAttribute('name'), $node );
                    if( !$reader->next() )
                        break;
                    continue;
                }
                if( !$reader->read() )
                    break;
            }
        }

        $reader->close();
        return TRUE;
    }

    /**
     * moves $reader from an element to its child element named $name
     */
    private static function xmlReaderChildElement( XMLReader $reader, $name ): bool
    {
        if( $reader->nodeType != XMLReader::ELEMENT || $reader->isEmptyElement )
            return FALSE;

        $parentDepth = $reader->depth;
        if( !$reader->read() )
            return FALSE;

        while( $reader->depth > $parentDepth )
        {
            if( $reader->nodeType == XMLReader::ELEMENT && $reader->depth == $parentDepth + 1 && $reader->name == $name )
                return TRUE;
            if( !$reader->next() )
                return FALSE;
        }
        return FALSE;
    }

    /** version of the format of the cache files of predefined.xml - a change makes new files */
    const PREDEFINED_CACHE_FORMAT = 1;

    /** @var int how often a cache file of predefined.xml was read in this process (instead of the file itself) */
    public static $predefinedCacheReads = 0;

    /** @var string|false|null the checked cache folder (null: no cache), FALSE: not checked yet */
    private static $predefinedCacheDir = FALSE;

    /**
     * Cache of predefined.xml (31 MB): every call of pan-os-php reads it 3 times - for the apps, their details and the
     * small sections (~0.6 s of a call). The cache holds its top-level sections in files of their own, made once per
     * predefined.xml: application (~13 MB), threats (~15 MB), the small sections together (~0.5 MB). A call reads only
     * what it needs - the same XML, read the same way, so the objects are the same.
     *
     * Folder: PANOSPHP_CACHE_DIR, else <temp>/pan-os-php-cache-<user id>; PANOSPHP_PREDEFINED_CACHE=off: no cache.
     * Used only when the folder belongs to this user and others can not write to it (a cache file is read as the data
     * of pan-os-php); plain XML, nothing is unserialised. No cache (folder not usable, file not writable, broken
     * cache): the file itself, as before.
     * @return string|null the folder, null: no cache
     */
    public static function predefinedCacheDir(): ?string
    {
        if( self::$predefinedCacheDir !== FALSE )
            return self::$predefinedCacheDir;
        self::$predefinedCacheDir = null;
        if( strtolower( (string)getenv('PANOSPHP_PREDEFINED_CACHE') ) === 'off' )
            return null;
        $uid = function_exists('posix_geteuid') ? posix_geteuid() : null;
        $dir = (string)getenv('PANOSPHP_CACHE_DIR');
        if( $dir === '' )
            $dir = rtrim( sys_get_temp_dir(), '/' ) . '/pan-os-php-cache-' . ( $uid !== null ? $uid : preg_replace( '/[^A-Za-z0-9_-]/', '_', get_current_user() ) );
        $dir = rtrim( $dir, '/' );
        if( !is_dir( $dir ) )
        {
            $old = umask( 0077 );
            @mkdir( $dir, 0700, TRUE );
            umask( $old );
        }
        clearstatcache( TRUE, $dir );
        if( !is_dir( $dir ) || is_link( $dir ) || !is_writable( $dir ) )
            return null;
        // only a folder of this user that nobody else can write to
        if( $uid !== null && @fileowner( $dir ) !== $uid )
            return null;
        if( ( @fileperms( $dir ) & 0022 ) !== 0 )
            return null;
        return self::$predefinedCacheDir = $dir;
    }

    /**
     * The cache file holding the top-level $sections of predefined.xml $filename (the default file, or the file of
     * PANOSPHP_PREDEFINED_XML): one file per large section (application, threats), one for all small sections. Made
     * on first use (one pass over the file); named by the path, size and time of predefined.xml, the version of
     * pan-os-php and of the cache format - another or a changed predefined.xml gets files of its own.
     * @return string|null the cache file, null: no cache (another file, sections of several files, no cache folder)
     */
    private static function predefinedCacheFileFor( $filename, array $sections ): ?string
    {
        $default = self::predefinedXmlPath();
        $real = realpath( (string)$filename );
        if( $real === FALSE || $real !== realpath( $default ) || !count( $sections ) )
            return null;
        // which cache file: a large section alone, or the small sections together
        if( count( $sections ) === 1 && in_array( $sections[0], self::$predefinedLargeSections, TRUE ) )
        {
            $part = $sections[0];
            $holds = $sections;
        }
        elseif( count( array_diff( $sections, self::$predefinedSmallSections ) ) === 0 )
        {
            $part = 'small';
            $holds = self::$predefinedSmallSections;
        }
        else
            return null;
        $dir = self::predefinedCacheDir();
        if( $dir === null )
            return null;
        $st = @stat( $real );
        if( $st === FALSE )
            return null;
        $key = substr( sha1( $real . '|' . $st['size'] . '|' . $st['mtime'] . '|' . self::frameworkVersion() . '|' . self::PREDEFINED_CACHE_FORMAT ), 0, 20 );
        $file = $dir . '/predefined-' . $key . '-' . $part . '.xml';
        if( is_file( $file ) && !is_link( $file ) )
        {
            // complete (ends as written) - else written again
            if( self::predefinedCacheComplete( $file ) )
            {
                self::$predefinedCacheReads++;
                return $file;
            }
            @unlink( $file );
        }
        return self::predefinedCacheWrite( $real, $file, $holds ) ? $file : null;
    }

    /**
     * the cache file of data derived from the default predefined.xml (stage B: e.g. the predefined apps as plain data):
     * the same folder, key and checks as the XML cache files (predefinedCacheFileFor()); null: no cache (switched off,
     * another predefined.xml, no folder that may be used). The file may not exist yet.
     */
    public static function predefinedCacheDataFile( string $part, ?string $filename = null ): ?string
    {
        if( !preg_match( '/^[a-z0-9-]{1,30}$/', $part ) )
            return null;
        $default = self::predefinedXmlPath();
        $real = realpath( (string)( $filename ?? $default ) );
        if( $real === FALSE || $real !== realpath( $default ) )
            return null;
        $dir = self::predefinedCacheDir();
        if( $dir === null )
            return null;
        $st = @stat( $real );
        if( $st === FALSE )
            return null;
        $key = substr( sha1( $real . '|' . $st['size'] . '|' . $st['mtime'] . '|' . self::frameworkVersion() . '|' . self::PREDEFINED_CACHE_FORMAT ), 0, 20 );
        return $dir . '/predefined-' . $key . '-' . $part . '.json';
    }

    /** the content of a data cache file, null: none / not a regular file (a link is never read) */
    public static function predefinedCacheDataRead( ?string $file ): ?string
    {
        if( $file === null || !is_file( $file ) || is_link( $file ) )
            return null;
        $s = @file_get_contents( $file );
        if( $s === FALSE )
            return null;
        self::$predefinedCacheReads++;
        return $s;
    }

    /** writes a data cache file under another name and renames it - a call never reads a half written file */
    public static function predefinedCacheDataWrite( ?string $file, string $content ): bool
    {
        if( $file === null )
            return FALSE;
        $tmp = $file . '.' . getmypid() . '.tmp';
        $fh = @fopen( $tmp, 'x' );
        if( $fh === FALSE )
            return FALSE;
        $ok = fwrite( $fh, $content ) === strlen( $content );
        $ok = fclose( $fh ) && $ok;
        if( !$ok || !@rename( $tmp, $file ) )
        {
            @unlink( $tmp );
            return FALSE;
        }
        return TRUE;
    }

    /** a cache file ends with the end of <predefined> as written - a cut off file does not */
    private static function predefinedCacheComplete( string $file ): bool
    {
        $fh = @fopen( $file, 'r' );
        if( $fh === FALSE )
            return FALSE;
        $ok = fseek( $fh, -14, SEEK_END ) === 0 && fread( $fh, 14 ) === "</predefined>\n" && fseek( $fh, 0 ) === 0
            && substr( (string)fread( $fh, 40 ), 0, 34 ) === "<?xml version=\"1.0\"?>\n<predefined>";
        fclose( $fh );
        return $ok;
    }

    /**
     * Writes the cache file $file: <predefined> with the top-level $sections of $source, copied as they are (one pass
     * over $source). Written under another name and renamed - a call never reads a half written file.
     */
    private static function predefinedCacheWrite( string $source, string $file, array $sections ): bool
    {
        $wanted = array_flip( $sections );
        $tmp = $file . '.' . getmypid() . '.tmp';
        $out = @fopen( $tmp, 'x' );
        if( $out === FALSE )
            return FALSE;
        self::$predefinedFilePasses++;
        $reader = new XMLReader();
        $ok = $reader->open( $source, null, LIBXML_PARSEHUGE | XML_PARSE_BIG_LINES );
        if( $ok )
        {
            $ok = fwrite( $out, "<?xml version=\"1.0\"?>\n<predefined>" ) !== FALSE;
            // move to <predefined>, then its sections
            while( $reader->read() && $reader->nodeType != XMLReader::ELEMENT );
            if( $reader->read() )
            {
                while( TRUE )
                {
                    if( $reader->nodeType == XMLReader::ELEMENT && $reader->depth == 1 )
                    {
                        if( isset( $wanted[$reader->name] ) )
                        {
                            $xml = $reader->readOuterXml();
                            if( $xml === '' )
                            {
                                $ok = FALSE;
                                break;
                            }
                            if( fwrite( $out, $xml ) !== strlen( $xml ) )
                            {
                                $ok = FALSE;
                                break;
                            }
                        }
                        if( !$reader->next() )
                            break;
                        continue;
                    }
                    if( !$reader->read() )
                        break;
                }
            }
            $ok = $ok && fwrite( $out, "</predefined>\n" ) !== FALSE;
            $reader->close();
        }
        $ok = fclose( $out ) && $ok;
        if( !$ok || !@rename( $tmp, $file ) )
        {
            @unlink( $tmp );
            return FALSE;
        }
        return TRUE;
    }

    /**
     * Streams $filename and returns a document <predefined> with only the given top-level sections.
     */
    private static function readPredefinedSections( $filename, array $sections ): DOMDocument
    {
        // the default predefined.xml: the cache file holding these sections (built once) - it holds only them, so
        // the pass below reads a fraction of the 31 MB
        $cached = self::predefinedCacheFileFor( $filename, $sections );
        if( $cached !== null )
            $filename = $cached;
        $wanted = array_flip($sections);

        $xmlDoc = new DOMDocument();
        $root = $xmlDoc->appendChild( $xmlDoc->createElement('predefined') );

        if( $cached === null )
            self::$predefinedFilePasses++;
        $reader = new XMLReader();
        if( !$reader->open($filename, null, LIBXML_PARSEHUGE | XML_PARSE_BIG_LINES) )
            derr( "cannot load predefined file '".$filename."'", null, FALSE );

        // move to <predefined>
        while( $reader->read() && $reader->nodeType != XMLReader::ELEMENT );

        $found = 0;
        if( $reader->read() )
        {
            while( TRUE )
            {
                if( $reader->nodeType == XMLReader::ELEMENT && $reader->depth == 1 )
                {
                    if( isset($wanted[$reader->name]) )
                    {
                        $node = $reader->expand($xmlDoc);
                        if( $node === FALSE )
                            derr( "cannot read section '".$reader->name."' of predefined file '".$filename."'", null, FALSE );
                        $root->appendChild($node);
                        $found++;
                    }
                    if( !$reader->next() )
                        break;
                    continue;
                }
                if( !$reader->read() )
                    break;
            }
        }
        $reader->close();

        return $xmlDoc;
    }

    /**
     * Returns memory freed by PHP / libxml2 to the operating system (glibc malloc_trim via FFI).
     * Without this, the process keeps the peak RSS of the largest config load although the memory is free and reused.
     * Does nothing if FFI is not available or the C library has no malloc_trim (e.g. musl).
     */
    public static function releaseMemoryToOS(): bool
    {
        static $libc = FALSE;

        if( $libc === FALSE )
        {
            $libc = null;
            if( extension_loaded('ffi') && PHP_OS_FAMILY === 'Linux' )
            {
                try
                {
                    $libc = FFI::cdef("int malloc_trim(size_t pad);", "libc.so.6");
                }
                catch( Throwable $e )
                {
                    $libc = null;
                }
            }
        }

        if( $libc === null )
            return FALSE;

        $libc->malloc_trim(0);
        return TRUE;
    }

    /**
     * Drops the process-wide predefined stores (apps, threats, log profiles, security profiles).
     * The next config load creates them again, so no object keeps references from a previously loaded config.
     * Configs already loaded keep their own store objects.
     */
    public static function resetPredefinedStores(): void
    {
        SecurityProfileStore::$predefinedURLStore = null;
        SecurityProfileStore::$predefinedVirusStore = null;
        SecurityProfileStore::$predefinedSpywareStore = null;
        SecurityProfileStore::$predefinedVulnerabilityStore = null;
        SecurityProfileStore::$predefinedFileblockingStore = null;
        SecurityProfileStore::$predefinedWildfireStore = null;
        SecurityProfileStore::$predefinedUrlFitleringStore = null;
        SecurityProfileStore::$predefinedDataFilteringStore = null;
        SecurityProfileStore::$predefinedVirusAndWildfireStore = null;

        AppStore::$predefinedStore = null;
        ThreatStore::$predefinedStore = null;
        LogProfileStore::$predefinedLogProfStore = null;

        self::$predefinedXmlDoc = null;
    }

    /**
     * Drops the references that configurations loaded earlier in this process added to the predefined objects.
     *
     * The predefined stores are static, one set per PHP process, so every configuration loaded in the process adds its
     * references to the same objects: a predefined profile's 'where used' would list each referrer once for every
     * earlier configuration ('total use' and 'count disabled Rules' multiplied with it), and those configurations would
     * stay reachable through them, so their memory could not be freed.
     *
     * The stores stay (no reload of the predefined content), and so do the references between predefined objects (an
     * application container's applications, the predefined URL-filtering profile's categories): a reference is dropped
     * only when no predefined store owns its referrer, directly or further up. It is dropped as
     * ReferenceableObject::removeReference() does it, in the object's own scope, not through the class's
     * removeReference(): 2.1.60's URLProfile overrides it with a call to super_removeReference(), an alias 2.1.60 does
     * not declare.
     *
     * Call it only when no configuration that should keep its references is still loaded in the process: it drops the
     * references of every configuration, not only of the one that was released.
     */
    public static function dropPredefinedReferences(): void
    {
        $dropReference = function( $serial )
        {
            unset( $this->refrules[$serial] );
            $this->refcomphash = null;
        };

        $predefinedStores = array();
        foreach( array( 'SecurityProfileStore', 'ThreatStore', 'AppStore', 'LogProfileStore' ) as $storeClass )
        {
            foreach( (new ReflectionClass( $storeClass ))->getStaticProperties() as $property => $store )
            {
                if( strpos( $property, 'predefined' ) === 0 && is_object( $store ) )
                    $predefinedStores[spl_object_id( $store )] = $store;
            }
        }

        foreach( $predefinedStores as $store )
        {
            foreach( $store->o as $object )
            {
                if( !is_object( $object ) || !property_exists( $object, 'refrules' ) )
                    continue;
                $drop = Closure::bind( $dropReference, $object, get_class( $object ) );
                foreach( $object->getReferences() as $serial => $ref )
                {
                    $owner = $ref;
                    for( $depth = 0; is_object( $owner ) && $depth < 20; $depth++ )
                    {
                        if( isset( $predefinedStores[spl_object_id( $owner )] ) )
                            continue 2;
                        $owner = isset( $owner->owner ) ? $owner->owner : null;
                    }
                    $drop( $serial );
                }
            }
        }
    }

    /**
     * Clears static variables and forces garbage collection to free memory.
     * This is particularly useful in playbook scenarios where multiple utilities
     * are executed sequentially and memory accumulates between steps.
     *
     * @param bool $clearJsonOutput Whether to clear JSON output arrays (default: true)
     * @param bool $verbose Whether to print memory usage info (default: false)
     */
    public static function clearGlobalMemory( $clearJsonOutput = true, $verbose = false )
    {
        $memBefore = memory_get_usage(true);

        // Clear JSON output accumulators
        if( $clearJsonOutput )
        {
            PH::$JSON_OUT = array();
            PH::$JSON_TMP = array();
            PH::$JSON_OUTlog = "";
        }

        // Clear CLI args
        PH::$args = array();
        PH::$argv = array();

        // Predefined stores are process-wide singletons (static). They stay loaded for the next configuration;
        // only the references the released configurations added to their objects are dropped.
        PH::dropPredefinedReferences();

        // Clear load time tracking
        PH::$loadStartTime = null;
        PH::$loadStartMem = null;
        PH::$loadArrayMem = array( "0", "b");
        PH::print_DEBUG_loadtime_reset();

        // Force garbage collection multiple times to handle circular references. The released configurations'
        // rule containers are destroyed here; their references to the predefined objects were dropped above, so their
        // destructors (ObjRuleContainer: removeReference) would only warn 'tried to unreference an object that is not
        // referenced' - skipped for these, the configuration is gone anyway
        $ignoreDestructors = PH::$ignoreDestructors;
        PH::$ignoreDestructors = TRUE;
        gc_collect_cycles();
        gc_collect_cycles();
        gc_collect_cycles();
        PH::$ignoreDestructors = $ignoreDestructors;

        // Release cached memory back to system (PHP 7.0+)
        if( function_exists('gc_mem_caches') )
        {
            gc_mem_caches();
        }

        // memory freed by libxml2 (DOM) / PHP stays mapped in the process until malloc_trim
        PH::releaseMemoryToOS();

        $memAfter = memory_get_usage(true);
        $memFreed = $memBefore - $memAfter;

        if( $verbose )
        {
            $memFreedFormatted = number_format($memFreed / 1024 / 1024, 2);
            $memAfterFormatted = number_format($memAfter / 1024 / 1024, 2);
            PH::print_stdout(" - Memory cleanup: freed {$memFreedFormatted} MB, current usage: {$memAfterFormatted} MB");
        }

        return $memFreed;
    }

    public static function generate_arguments($in = "", $out = "", $location = "", $actions = "", $filter = "", $subquery = "", $additional = "")
    {
        $i = 0;
        $argv_array = array();
        $argv_array[0] = "-";

        if( $in != "" )
        {
            $i++;
            $argv_array[$i] = "in=" . $in;
        }
        if( $out != "" )
        {
            $i++;
            $argv_array[$i] = "out=" . $out;
        }
        if( $location != "" )
        {
            $i++;
            $argv_array[$i] = "location=" . $location;
        }
        if( $actions != "" )
        {
            $i++;
            $argv_array[$i] = "actions=" . $actions;
        }
        if( $filter != "" )
        {
            $i++;
            $argv_array[$i] = "filter=" . $filter;
        }
        if( $subquery != "" )
        {
            $i++;
            $argv_array[$i] = "subquery=" . $subquery;
        }
        if( $additional != "" )
        {
            $tmp_args = explode(",", $additional);
            foreach( $tmp_args as $tmp_arg )
            {
                $i++;
                $argv_array[$i] = $tmp_arg;
            }

        }


        return $argv_array;
    }


    /**
     * @param $str
     * @param bool $checkFileExists
     * @return string[]
     */
    public static function &processIOMethod($str, $checkFileExists)
    {
        $ret = array('status' => 'fail');
        $ret['filename'] = null;

        // offline SCM configuration: folder written by scm_pa_export.php
        if( strpos($str, 'scm-export://') === 0 )
        {
            $dir = substr($str, strlen('scm-export://'));
            $ret['status'] = 'ok';
            $ret['type'] = 'scm-export';
            $ret['connector'] = new PanSCMExportConnector($dir);
            return $ret;
        }

        $pos_sase = strpos($str, 'sase-api://');
        $pos_scm = strpos($str, 'scm-api://');
        $pos = strpos($str, 'api://');
        if( $pos !== FALSE )
        {
            if( $pos_scm !== FALSE )
            {
                PanAPIConnector::loadConnectorsFromUserHome();
                $host = substr($str, strlen('scm-api://'));
                $ret['status'] = 'ok';
                $ret['type'] = 'scm-api';

                $connector = new PanSCMAPIConnector($host);
                $connector->findOrCreateConnectorFromHost($host);
                $ret['connector'] = $connector;
            }
            elseif( $pos_sase !== FALSE )
            {
                PanAPIConnector::loadConnectorsFromUserHome();
                $host = substr($str, strlen('sase-api://'));
                $ret['status'] = 'ok';
                $ret['type'] = 'sase-api';

                $connector = new PanSaseAPIConnector($host);
                $connector->findOrCreateConnectorFromHost($host);
                $ret['connector'] = $connector;
            }
            else
            {
                PanAPIConnector::loadConnectorsFromUserHome();
                $host = substr($str, strlen('api://'));
                $hostExplode = explode('@', $host);
                if( count($hostExplode) == 1 )
                {
                    $fileExplode = explode('/', $host);
                    if( count($fileExplode) == 2 )
                    {
                        $ret['filename'] = $fileExplode[1];
                        $host = $fileExplode[0];
                    }
                    $connector = PanAPIConnector::findOrCreateConnectorFromHost($host);
                    #swaschkut: not working 20230807
                    #$connector->setType($connector->info_deviceType);
                }
                else
                {
                    $fileExplode = explode('/', $hostExplode[1]);
                    if( count($fileExplode) == 2 )
                    {
                        $ret['filename'] = $fileExplode[1];
                        $hostExplode[1] = $fileExplode[0];
                    }

                    $connector = PanAPIConnector::findOrCreateConnectorFromHost($hostExplode[1]);
                    $connector->setType('panos-via-panorama', $hostExplode[0]);
                }


                $ret['status'] = 'ok';
                $ret['type'] = 'api';
                $ret['connector'] = $connector;
            }
        }
        else
        {
            //assuming it's a file
            // ( '<name>://' that is none of the kinds above is no file name: file_exists() ends with a PHP warning there )
            if( preg_match('#^([a-zA-Z][a-zA-Z0-9+.-]*)://#', $str, $unknownKind) )
            {
                $ret['msg'] = "'" . $unknownKind[1] . "://' is no known kind of input / output: \"" . $str . '"';
                return $ret;
            }
            if( is_dir($str) )
            {
                $ret['msg'] = '"' . $str . '" is a folder, not a file';
                return $ret;
            }
            if( $checkFileExists && !file_exists($str) )
            {
                $ret['msg'] = 'file "' . $str . '" does not exist';
                return $ret;
            }
            $ret['status'] = 'ok';
            $ret['type'] = 'file';
            $ret['filename'] = $str;
        }

        return $ret;

    }

    /**
     * @param string $text
     * @return int
     */
    static public function versionFromString($text)
    {
        if( $text === null )
            derr('null is not supported');

        if( !is_string($text) )
            derr('only string is supported as input');


        $explode = explode('.', $text);
        if( count($explode) != 3 )
            derr('unsupported versioning: ' . $text);

        $ret = $explode[0] * 10 + $explode[1];

        return $ret;
    }

    /**
     * @param string|ReferenceableObject[] $array
     * @return string
     */
    static public function list_to_string(&$array, $separator = ', ')
    {
        $ret = '';
        $first = TRUE;

        foreach( $array as &$el )
        {
            if( $first )
            {
                $first = FALSE;
                if( is_string($el) )
                    $ret .= $el;
                else
                    $ret .= $el->name();
            }
            else
            {
                if( is_string($el) )
                    $ret .= $separator . $el;
                else
                    $ret .= $separator . $el->name();
            }

        }

        return $ret;

    }

    static public function print_stdout( $text = "", $printArray = false, $arrayKey = null  )
    {
        if( is_array( $text ) )
        {
            if( PH::$shadow_json )
            {
                /*
                reset($text);
                $first_key = key($text);

                PH::$JSON_OUT[ $first_key ] = $text[ $first_key ];
                */

                if( $arrayKey != null )
                {
                    PH::$JSON_OUT[$arrayKey][] = $text;
                }
                else
                {
                    //FAWKES???
                    //at least rule-stats
                    PH::$JSON_OUT[] = $text;
                }
            }

            if( $printArray )
            {
                // until now only for pa_rule-stats
                #$stdoutarray = reset($text);
                $stdoutarray = $text;

                if( isset( $stdoutarray['header'] ) )
                    $string =  $stdoutarray['header']."\n";
                else
                    $string = "";

                if( !PH::$shadow_json )
                {
                    print $string;
                }
                else
                {
                    #PH::$JSON_OUTlog .= $string;
                }

                unset( $stdoutarray['header'] );
                foreach( $stdoutarray as $key => $entry )
                {
                    if( is_array( $entry ) )
                    {
                        $tmp_entry2 = "";
                        $tmp_key2 = "";
                        $i = 0;
                        foreach( $entry as $key2 => $entry2 )
                        {
                            if( $i == 0 )
                            {
                                if( !is_array($entry2) )
                                {
                                    $tmp_entry2 = $entry2;
                                    $tmp_key2 = $key2;
                                }
                            }
                            else
                            {
                                if( !is_array($entry2) )
                                {
                                    $tmp_entry2 .= "/".$entry2;
                                    $tmp_key2 .= "/".$key2;
                                }

                            }
                            $i++;
                        }
                        $string =  " - ".$tmp_entry2." ".$tmp_key2." - ".$key."\n";
                        if( !PH::$shadow_json )
                        {
                            print $string;
                        }
                        else
                        {
                            #PH::$JSON_OUTlog .= $string;
                        }
                    }
                    else
                    {
                        $string =  " - " . $entry . " ". $key . "\n";
                        if( !PH::$shadow_json )
                        {
                            print $string;
                        }
                        else
                        {
                            #PH::$JSON_OUTlog .= $string;
                        }
                    }
                }
                $string =  "\n";
                if( !PH::$shadow_json )
                {
                    print $string;
                }
                else
                {
                    #PH::$JSON_OUTlog .= $string;
                }
            }
        }
        else
        {
            $string = $text."\n";
            if( !PH::$shadow_json )
                print $string;
            else
                PH::$JSON_OUTlog .= $string;

        }

    }

    /**
     * debugloadtime: called at the START of a load section.
     * Closes the previously opened section and prints what THIS section cost (time / memory delta),
     * followed by the totals since load start. The last section is closed by print_DEBUG_loadtime_end().
     *
     *   memory = memory_get_usage() (exact PHP memory, not the 2 MB chunks of memory_get_usage(TRUE))
     *   XML    = libxml2 / DOMDocument memory (C allocator, via FFI - Linux, macOS, Windows), NOT part of memory_get_usage()
     *   process memory (includes the XML memory, does not drop when memory is freed):
     *            Linux "RSS" (resident), macOS "Footprint" (like Activity Monitor, includes compressed memory),
     *            Windows "Private" (private bytes / commit)
     *   details: see debugLoadtimeFFI()
     *   all values in MB = 1024*1024 bytes, negative values = memory released
     */
    static public function print_DEBUG_loadtime( $type )
    {
        $now = microtime(TRUE);
        $mem = memory_get_usage();
        $rss = PH::debugLoadtimeRss();
        $xml = PH::debugLoadtimeXml();

        if( PH::$loadDebugStartTime === null )
        {
            // load_from_domxml() called without UTIL::loadStart()
            PH::$loadDebugStartTime = $now;
            PH::$loadDebugStartMem = $mem;
            PH::$loadDebugStartRss = $rss;
            PH::$loadDebugStartXml = $xml;
            PH::debugLoadtimePrintStart();
        }

        if( PH::$loadDebugSection !== null )
            PH::debugLoadtimePrintSection(PH::$loadDebugSection, $now, $mem, $rss, $xml);
        elseif( PH::$loadDebugStartTime < $now )
            PH::debugLoadtimePrintSection("(before first section)", $now, $mem, $rss, $xml, PH::$loadDebugStartTime, PH::$loadDebugStartMem, PH::$loadDebugStartRss, PH::$loadDebugStartXml);

        // prefix the section with the object (DeviceGroup / Container / ...) it belongs to
        $owner = null;
        $trace = debug_backtrace(DEBUG_BACKTRACE_PROVIDE_OBJECT, 2);
        if( isset($trace[1]['object']) )
        {
            $obj = $trace[1]['object'];
            if( !($obj instanceof PanoramaConf) && !($obj instanceof PANConf) && method_exists($obj, 'name') )
                $owner = get_class($obj) . " '" . $obj->name() . "'";
        }

        PH::$loadDebugSection = ($owner !== null) ? $owner . " / " . $type : $type;
        // measure again: the print above must not be counted in the next section
        PH::$loadDebugSectionTime = microtime(TRUE);
        PH::$loadDebugSectionMem = memory_get_usage();
        PH::$loadDebugSectionRss = PH::debugLoadtimeRss();
        PH::$loadDebugSectionXml = PH::debugLoadtimeXml();
    }

    /**
     * debugloadtime: closes the last open section and prints the sum of all sections
     */
    static public function print_DEBUG_loadtime_end()
    {
        if( PH::$loadDebugStartTime === null )
            return;

        $now = microtime(TRUE);
        $mem = memory_get_usage();
        $rss = PH::debugLoadtimeRss();
        $xml = PH::debugLoadtimeXml();

        if( PH::$loadDebugSection !== null )
            PH::debugLoadtimePrintSection(PH::$loadDebugSection, $now, $mem, $rss, $xml);

        PH::debugLoadtimePrintSection("TOTAL load", $now, $mem, $rss, $xml, PH::$loadDebugStartTime, PH::$loadDebugStartMem, PH::$loadDebugStartRss, PH::$loadDebugStartXml);
        PH::print_stdout( "debugLoadTime - end of load: PHP " . PH::debugLoadtimeMB($mem) . " MB (peak " . PH::debugLoadtimeMB(memory_get_peak_usage()) . " MB)"
            . ($xml !== null ? ", XML " . PH::debugLoadtimeMB($xml) . " MB" : PH::debugLoadtimeNotAvailable())
            . PH::debugLoadtimeProcText($rss) );

        PH::print_DEBUG_loadtime_reset();
    }

    /** debugloadtime: reference point = load start (called by UTIL::loadStart) */
    static public function print_DEBUG_loadtime_start()
    {
        PH::print_DEBUG_loadtime_reset();
        PH::$loadDebugStartTime = microtime(TRUE);
        PH::$loadDebugStartMem = memory_get_usage();
        PH::$loadDebugStartRss = PH::debugLoadtimeRss();
        PH::$loadDebugStartXml = PH::debugLoadtimeXml();
        PH::debugLoadtimePrintStart();
    }

    /** absolute values before the load: config DOM (and predefined.xml) is already parsed at this point */
    static private function debugLoadtimePrintStart()
    {
        PH::print_stdout( "debugLoadTime - start of load: PHP " . PH::debugLoadtimeMB(PH::$loadDebugStartMem) . " MB"
            . (PH::$loadDebugStartXml !== null ? ", XML " . PH::debugLoadtimeMB(PH::$loadDebugStartXml) . " MB" : PH::debugLoadtimeNotAvailable())
            . PH::debugLoadtimeProcText(PH::$loadDebugStartRss) );
    }

    static public function print_DEBUG_loadtime_reset()
    {
        PH::$loadDebugSection = null;
        PH::$loadDebugSectionTime = null;
        PH::$loadDebugSectionMem = null;
        PH::$loadDebugSectionRss = null;
        PH::$loadDebugSectionXml = null;
        PH::$loadDebugStartXml = null;
        PH::$loadDebugStartTime = null;
        PH::$loadDebugStartMem = null;
        PH::$loadDebugStartRss = null;
    }

    static private function debugLoadtimePrintSection( $name, $now, $mem, $rss, $xml, $fromTime = null, $fromMem = null, $fromRss = null, $fromXml = null )
    {
        if( $fromTime === null )
        {
            $fromTime = PH::$loadDebugSectionTime;
            $fromMem = PH::$loadDebugSectionMem;
            $fromRss = PH::$loadDebugSectionRss;
            $fromXml = PH::$loadDebugSectionXml;
        }

        $line = "debugLoadTime - " . str_pad($name, 60)
            . " " . str_pad(PH::debugLoadtimeDelta($now - $fromTime, 3) . " s", 11, " ", STR_PAD_LEFT)
            . " " . str_pad(PH::debugLoadtimeDelta(($mem - $fromMem) / 1048576, 2) . " MB", 12, " ", STR_PAD_LEFT);
        if( $xml !== null && $fromXml !== null )
            $line .= "  XML " . str_pad(PH::debugLoadtimeDelta(($xml - $fromXml) / 1048576, 2) . " MB", 12, " ", STR_PAD_LEFT);
        if( $rss !== null && $fromRss !== null )
            $line .= "  " . PH::debugLoadtimeProcLabel() . " " . str_pad(PH::debugLoadtimeDelta(($rss - $fromRss) / 1048576, 2) . " MB", 12, " ", STR_PAD_LEFT);

        $line .= "   | total " . sprintf("%.3f s", $now - PH::$loadDebugStartTime)
            . ", " . PH::debugLoadtimeMB($mem - PH::$loadDebugStartMem) . " MB";
        if( $xml !== null && PH::$loadDebugStartXml !== null )
            $line .= ", XML " . PH::debugLoadtimeMB($xml - PH::$loadDebugStartXml) . " MB";
        if( $rss !== null )
            $line .= ", " . PH::debugLoadtimeProcLabel() . " " . PH::debugLoadtimeMB($rss) . " MB";

        PH::print_stdout( $line );
    }

    /** signed value, without "-0.00" for tiny negative values */
    static private function debugLoadtimeDelta( $value, $decimals )
    {
        $value = round($value, $decimals);
        if( $value == 0 )
            $value = 0.0;
        return sprintf("%+." . $decimals . "f", $value);
    }

    static private function debugLoadtimeMB( $bytes )
    {
        return number_format($bytes / 1048576, 2, '.', '');
    }

    /**
     * debugloadtime - memory outside of PHP's own memory manager, measured through FFI:
     *
     *   XML = memory allocated through the C allocator = libxml2 / DOMDocument
     *         (+ small C allocations of other extensions like pcre/curl/openssl)
     *         PHP's own memory (Zend MM) is allocated with mmap()/VirtualAlloc() and is NOT included,
     *         so XML and memory_get_usage() do not overlap.
     *         Linux (glibc):  mallinfo2()            (glibc >= 2.33, fallback mallinfo())
     *         macOS:          mstats()               (all malloc zones)
     *         Windows:        HeapSummary()          (process heap, used by the UCRT malloc)
     *   process memory:
     *         Linux:   RSS        /proc/self/status VmRSS
     *         macOS:   Footprint  proc_pid_rusage() ri_phys_footprint - resident size is NOT used, macOS compresses
     *                             memory, so resident can be far below the memory the process really uses
     *         Windows: Private    K32GetProcessMemoryInfo() PrivateUsage - the working set can be trimmed by Windows
     *
     * requirements: extension "ffi" loaded (Windows: extension=ffi in php.ini), ffi.enable = "preload" (default, CLI allowed) or "1"
     */
    static private function debugLoadtimeFFI()
    {
        if( PH::$loadDebugMallinfo !== null )
            return PH::$loadDebugMallinfo;

        PH::$loadDebugMallinfo = FALSE;
        PH::$loadDebugMemInfoReason = null;

        if( !extension_loaded('ffi') )
        {
            PH::$loadDebugMemInfoReason = "PHP extension ffi not loaded" . (PHP_OS_FAMILY === 'Windows' ? " (php.ini: extension=ffi)" : "");
            return FALSE;
        }

        try
        {
            if( PHP_OS_FAMILY === 'Linux' )
            {
                $cdef = "struct mallinfo2 { size_t arena; size_t ordblks; size_t smblks; size_t hblks; size_t hblkhd;
                           size_t usmblks; size_t fsmblks; size_t uordblks; size_t fordblks; size_t keepcost; };
                         struct mallinfo2 mallinfo2(void);";
                try
                {
                    $ffi = FFI::cdef($cdef, "libc.so.6");
                    $ffi->mallinfo2();
                    PH::$loadDebugMallinfo = array('os' => 'linux', 'ffi' => $ffi, 'fn' => 'mallinfo2');
                }
                catch( Throwable $e )
                {
                    // glibc < 2.33: mallinfo() with int fields (wraps above 2 GB)
                    $ffi = FFI::cdef("struct mallinfo { int arena; int ordblks; int smblks; int hblks; int hblkhd;
                                       int usmblks; int fsmblks; int uordblks; int fordblks; int keepcost; };
                                     struct mallinfo mallinfo(void);", "libc.so.6");
                    $ffi->mallinfo();
                    PH::$loadDebugMallinfo = array('os' => 'linux', 'ffi' => $ffi, 'fn' => 'mallinfo');
                }
            }
            elseif( PHP_OS_FAMILY === 'Darwin' )
            {
                $ffi = FFI::cdef("struct mstats { size_t bytes_total; size_t chunks_used; size_t bytes_used; size_t chunks_free; size_t bytes_free; };
                                 struct mstats mstats(void);
                                 struct rusage_info_v0 { uint8_t ri_uuid[16]; uint64_t ri_user_time; uint64_t ri_system_time;
                                     uint64_t ri_pkg_idle_wkups; uint64_t ri_interrupt_wkups; uint64_t ri_pageins; uint64_t ri_wired_size;
                                     uint64_t ri_resident_size; uint64_t ri_phys_footprint; uint64_t ri_proc_start_abstime; uint64_t ri_proc_exit_abstime; };
                                 int proc_pid_rusage(int pid, int flavor, void *buffer);",
                                 "/usr/lib/libSystem.B.dylib");
                $ffi->mstats();
                PH::$loadDebugMallinfo = array('os' => 'darwin', 'ffi' => $ffi);
            }
            elseif( PHP_OS_FAMILY === 'Windows' )
            {
                $ffi = FFI::cdef("typedef struct { uint32_t cb; size_t cbAllocated; size_t cbCommitted; size_t cbReserved; size_t cbMaxReserve; } HEAP_SUMMARY;
                                 typedef struct { uint32_t cb; uint32_t PageFaultCount; size_t PeakWorkingSetSize; size_t WorkingSetSize;
                                     size_t QuotaPeakPagedPoolUsage; size_t QuotaPagedPoolUsage; size_t QuotaPeakNonPagedPoolUsage;
                                     size_t QuotaNonPagedPoolUsage; size_t PagefileUsage; size_t PeakPagefileUsage; size_t PrivateUsage; } PROCESS_MEMORY_COUNTERS_EX;
                                 void *GetProcessHeap(void);
                                 void *GetCurrentProcess(void);
                                 int HeapSummary(void *hHeap, uint32_t dwFlags, HEAP_SUMMARY *lpSummary);
                                 int K32GetProcessMemoryInfo(void *Process, PROCESS_MEMORY_COUNTERS_EX *ppsmemCounters, uint32_t cb);",
                                 "kernel32.dll");
                PH::$loadDebugMallinfo = array('os' => 'windows', 'ffi' => $ffi);
            }
            else
                PH::$loadDebugMemInfoReason = "not supported on " . PHP_OS_FAMILY;
        }
        catch( Throwable $e )
        {
            PH::$loadDebugMallinfo = FALSE;
            PH::$loadDebugMemInfoReason = "FFI: " . $e->getMessage();
        }

        return PH::$loadDebugMallinfo;
    }

    /** XML / C allocator memory in bytes, null if not available */
    static private function debugLoadtimeXml()
    {
        $f = PH::debugLoadtimeFFI();
        if( $f === FALSE )
            return null;

        try
        {
            if( $f['os'] === 'linux' )
            {
                $fn = $f['fn'];
                $info = $f['ffi']->$fn();
                // uordblks = in use in the heap, hblkhd = in use in large blocks malloc() allocated with mmap()
                if( $fn === 'mallinfo' )
                    return ($info->uordblks & 0xFFFFFFFF) + ($info->hblkhd & 0xFFFFFFFF);
                return $info->uordblks + $info->hblkhd;
            }
            if( $f['os'] === 'darwin' )
                return $f['ffi']->mstats()->bytes_used;

            if( $f['os'] === 'windows' )
            {
                $summary = $f['ffi']->new("HEAP_SUMMARY");
                $summary->cb = FFI::sizeof($summary);
                if( !$f['ffi']->HeapSummary($f['ffi']->GetProcessHeap(), 0, FFI::addr($summary)) )
                    return null;
                return $summary->cbAllocated;
            }
        }
        catch( Throwable $e )
        {
            PH::$loadDebugMemInfoReason = "FFI: " . $e->getMessage();
        }
        return null;
    }

    /**
     * process memory in bytes, null if not available
     * $resident = FALSE: Linux RSS / macOS footprint / Windows private bytes (see debugLoadtimeFFI)
     * $resident = TRUE:  resident size (macOS) / working set (Windows), only for information
     */
    static private function debugLoadtimeRss( $resident = FALSE )
    {
        if( PHP_OS_FAMILY === 'Linux' )
        {
            $status = @file_get_contents('/proc/self/status');
            if( $status !== FALSE && preg_match('/^VmRSS:\s+(\d+)\s+kB/m', $status, $m) )
                return (int)$m[1] * 1024;
            return null;
        }

        $f = PH::debugLoadtimeFFI();
        if( $f === FALSE )
            return null;

        try
        {
            if( $f['os'] === 'darwin' )
            {
                $info = $f['ffi']->new("struct rusage_info_v0");
                // flavor 0 = RUSAGE_INFO_V0
                if( $f['ffi']->proc_pid_rusage(getmypid(), 0, FFI::addr($info)) !== 0 )
                    return null;
                return $resident ? $info->ri_resident_size : $info->ri_phys_footprint;
            }
            if( $f['os'] === 'windows' )
            {
                $pmc = $f['ffi']->new("PROCESS_MEMORY_COUNTERS_EX");
                $pmc->cb = FFI::sizeof($pmc);
                if( !$f['ffi']->K32GetProcessMemoryInfo($f['ffi']->GetCurrentProcess(), FFI::addr($pmc), $pmc->cb) )
                    return null;
                return $resident ? $pmc->WorkingSetSize : $pmc->PrivateUsage;
            }
        }
        catch( Throwable $e )
        {
            PH::$loadDebugMemInfoReason = "FFI: " . $e->getMessage();
        }
        return null;
    }

    static private function debugLoadtimeProcLabel()
    {
        if( PHP_OS_FAMILY === 'Darwin' )
            return "Footprint";
        if( PHP_OS_FAMILY === 'Windows' )
            return "Private";
        return "RSS";
    }

    /** ", Footprint x MB (resident y MB)" for start / end of load */
    static private function debugLoadtimeProcText( $value )
    {
        if( $value === null )
            return "";
        $text = ", " . PH::debugLoadtimeProcLabel() . " " . PH::debugLoadtimeMB($value) . " MB";
        if( PHP_OS_FAMILY === 'Darwin' || PHP_OS_FAMILY === 'Windows' )
        {
            $resident = PH::debugLoadtimeRss(TRUE);
            if( $resident !== null )
                $text .= " (" . (PHP_OS_FAMILY === 'Darwin' ? "resident" : "working set") . " " . PH::debugLoadtimeMB($resident) . " MB)";
        }
        return $text;
    }

    static private function debugLoadtimeNotAvailable()
    {
        return ", XML n/a (" . (PH::$loadDebugMemInfoReason !== null ? PH::$loadDebugMemInfoReason : "not available") . ")";
    }

    static public function ACTIONstatus( $context, $status, $string )
    {
        PH::print_stdout( $context->padding . " *** ".$status." : ".$string );
        PH::$JSON_TMP['sub']['object'][$context->object->name()]['status']['type'] = $status;
        PH::$JSON_TMP['sub']['object'][$context->object->name()]['status']['message'] = $string;
    }

    static public function ACTIONlog( $context, $string )
    {
        PH::print_stdout( $context->padding . " * ". $string );
        if( $context->object !== null )
            PH::$JSON_TMP['sub']['object'][$context->object->name()]['log'][] = $string;
    }

    static public function &boldText($msg)
    {
        $term = getenv('TERM');

        if( $term === FALSE || strpos($term, 'xterm') === FALSE || !PH::$outputFormattingEnabled )
        {
            //if (strtoupper(substr(PHP_OS, 0, 3)) === 'WIN')
            //    $msg = "\027[1;37m".$msg."\027[37m";
        }
        else
            $msg = "\033[1m" . $msg . "\033[0m";

        return $msg;
    }

    static public function &underlineText($msg)
    {
        $term = getenv('TERM');

        if( $term === FALSE || strpos($term, 'xterm') === FALSE || !PH::$outputFormattingEnabled )
        {
            //if (strtoupper(substr(PHP_OS, 0, 3)) === 'WIN')
            //    $msg = "\027[1;37m".$msg."\027[37m";
        }
        else
            $msg = "\033[4m" . $msg . "\033[0m";

        return $msg;
    }

    static public function &italicText($msg)
    {
        $term = getenv('TERM');

        if( $term === FALSE || strpos($term, 'xterm') === FALSE || !PH::$outputFormattingEnabled )
        {
            //if (strtoupper(substr(PHP_OS, 0, 3)) === 'WIN')
            //    $msg = "\027[1;37m".$msg."\027[37m";
        }
        else
            $msg = "\033[3m" . $msg . "\033[0m";

        return $msg;
    }

    static public function &strikethroughText($msg)
    {
        $term = getenv('TERM');

        if( $term === FALSE || strpos($term, 'xterm') === FALSE || !PH::$outputFormattingEnabled )
        {
            //if (strtoupper(substr(PHP_OS, 0, 3)) === 'WIN')
            //    $msg = "\027[1;37m".$msg."\027[37m";
        }
        else
            $msg = "\033[9m" . $msg . "\033[0m";

        return $msg;
    }

    static public function &coloredText($msg, $foreground_color = 'red', $background_color = 'grey')
    {
        $term = getenv('TERM');

        $color_array = array("black" => "\033[30m",
            "red" => "\033[31m",
            "green" => "\033[32m",
            "yellow" => "\033[33m",
            "blue" => "\033[34m",
            "magenta" => "\033[35m",
            "cyan" => "\033[36m",
            "white" => "\033[37m",
            "grey" => "\033[47m"
        );

        if( $term === FALSE || strpos($term, 'xterm') === FALSE || !PH::$outputFormattingEnabled )
        {
            //if (strtoupper(substr(PHP_OS, 0, 3)) === 'WIN')
            //    $msg = "\027[1;37m".$msg."\027[37m";
        }
        else
            $msg = $color_array[$foreground_color] . $color_array[$background_color] . $msg . "\033[0m";

        return $msg;
    }


    /**
     * @param $panConfObject
     * @return PANConf|PanoramaConf|BuckbeakConf|FawkesConf
     * @throws Exception
     */
    /**
     * the configuration a store of predefined objects belongs to (ServiceStore / EDLStore / AddressStore regions): the
     * configuration itself, or the one of a location of it; null: no object given, or no configuration above it
     * @param object|null $owner
     * @return PANConf|PanoramaConf|FawkesConf|BuckbeakConf|null
     */
    public static function predefinedStoreRoot( $owner )
    {
        // the first configuration up the owners (as findRootObjectOrDie(), without stopping the script: null when none)
        for( $o = $owner, $i = 0; is_object( $o ) && $i < 50; $o = $o->owner ?? null, $i++ )
            if( in_array( get_class( $o ), array( 'PANConf', 'PanoramaConf', 'FawkesConf', 'BuckbeakConf' ), TRUE ) )
                return $o;
        return null;
    }

    public static function findRootObjectOrDie($panConfObject)
    {
        while( TRUE )
        {
            $class = get_class($panConfObject);
            if( $class == 'PANConf' || $class == 'PanoramaConf' || $class == "FawkesConf" || $class == "BuckbeakConf" )
                return $panConfObject;

            if( isset($panConfObject->owner) && is_object($panConfObject->owner) )
                $panConfObject = $panConfObject->owner;
            else
                break;

        }

        derr("cannot find PanoramaConf or PANConf | Fawkesconf or BuckbeackConf object");
        return null;
    }

    /**
     * action "move" on SCM / Prisma Access: a snippet is attached to folders and its objects are seen in every one of
     * them - moving an object out of a snippet or into one changes what other folders see, which the checks of move
     * (references of the target location and below) do not cover. Until move knows snippets, it skips them.
     * @param object $object the object / rule to move
     * @param string $targetLocation the argument location
     * @return string|null the reason to skip, null: move may go on
     */
    public static function moveSnippetSkipReason( $object, $targetLocation )
    {
        $source = $object;
        while( is_object( $source ) && !( $source instanceof Snippet ) && !( $source instanceof Container ) && !( $source instanceof DeviceCloud )
            && !( $source instanceof DeviceOnPrem ) && isset( $source->owner ) && is_object( $source->owner ) )
            $source = $source->owner;
        if( $source instanceof Snippet )
            return "the object is in snippet '" . $source->name() . "' - moving out of a snippet is not supported (a snippet is attached to folders, its objects are seen in all of them)";

        $root = is_object( $source ) && isset( $source->owner ) ? $source->owner : null;
        if( is_object( $root ) && method_exists( $root, 'findSnippet' ) && $root->findSnippet( (string)$targetLocation ) !== null
            && ( !method_exists( $root, 'findContainer' ) || $root->findContainer( (string)$targetLocation ) === null ) )
            return "target '" . $targetLocation . "' is a snippet - moving into a snippet is not supported (a snippet is attached to folders, its objects are seen in all of them)";

        return null;
    }

    /**
     * @param $panConfObject
     * @return PANConf|PanoramaConf|DeviceGroup|VirtualSystem|FawkesConf|BuckbeakConf|Container
     * @throws Exception
     */
    public static function findLocationObjectOrDie($panConfObject)
    {
        while( TRUE )
        {
            $class = get_class($panConfObject);
            if( $class == 'PANConf' || $class == 'PanoramaConf' || $class == 'DeviceGroup' || $class == 'VirtualSystem' )
                return $panConfObject;

            if( isset($panConfObject->owner) && is_object($panConfObject->owner) )
                $panConfObject = $panConfObject->owner;
            else
                break;

        }

        derr("cannot find PanoramaConf or PANConf object");
        return null;
    }

    /**
     * Location chain of an object for the location filters (is.child.of / is.parent.of):
     * its own location first, then every ancestor up to 'shared'.
     *  Panorama:  object in DG 'dg-child'  -> array('dg-child', 'dg-mid', 'shared')
     *             object in Shared         -> array('shared')
     *  Firewall:  object in 'vsys1'        -> array('vsys1', 'shared')
     *             object in shared         -> array('shared')
     *  SCM:       object in container / cloud or on-prem device 'X' -> array('X', parent container, ..., 'All')
     *             object in snippet 'S'                              -> array('S')  (snippets are attached, not nested)
     * Returns null when the hierarchy does not apply: objects inside a Template / TemplateStack, or no location found.
     *
     * @return array|null  array( 'root' => PanoramaConf|PANConf, 'chain' => string[] )
     */
    public static function locationChain($object)
    {
        $scm = self::scmLocationChain($object);
        if( $scm !== null )
            return $scm;

        $location = self::findLocationObject($object);
        if( $location === null )
            return null;

        $class = get_class($location);

        if( $class == 'PanoramaConf' )
            return array('root' => $location, 'chain' => array('shared'));

        if( $class == 'DeviceGroup' )
        {
            $chain = array();
            for( $dg = $location; $dg !== null; $dg = $dg->parentDeviceGroup )
                $chain[] = $dg->name();
            $chain[] = 'shared';
            return array('root' => $location->owner, 'chain' => $chain);
        }

        if( $class == 'PANConf' || $class == 'VirtualSystem' )
        {
            $root = ($class == 'PANConf') ? $location : self::findRootObjectOrDie($location);

            // PANConf inside a Template / TemplateStack: not part of the device-group hierarchy
            if( isset($root->owner) && is_object($root->owner) )
            {
                if( !self::$locationFilterTemplateHintShown )
                {
                    self::$locationFilterTemplateHintShown = TRUE;
                    PH::print_stdout( "   * location filters is.child.of / is.parent.of do not apply to objects inside a template / template-stack: these objects are not listed" );
                }
                return null;
            }

            if( $class == 'PANConf' )
                return array('root' => $root, 'chain' => array('shared'));
            return array('root' => $root, 'chain' => array($location->name(), 'shared'));
        }

        return null;
    }

    /**
     * SCM (Fawkes / Buckbeak) part of locationChain(): location = Container, DeviceCloud, DeviceOnPrem or Snippet.
     * Containers and devices follow parentContainer up to the top container ('All'); a snippet stands alone.
     * Returns null when the object is not in an SCM configuration.
     */
    private static function scmLocationChain($object)
    {
        $scmClasses = array('Container', 'DeviceCloud', 'DeviceOnPrem', 'Snippet');

        $location = null;
        $cur = $object;
        for( $i = 0; $i < 25 && is_object($cur); $i++ )
        {
            $class = get_class($cur);
            if( in_array($class, $scmClasses, TRUE) )
            {
                $location = $cur;
                break;
            }
            if( $class == 'PanoramaConf' || $class == 'PANConf' || $class == 'FawkesConf' || $class == 'BuckbeakConf' )
                return null;
            $cur = isset($cur->owner) ? $cur->owner : null;
        }
        if( $location === null )
            return null;

        $chain = array( $location->name() );
        if( get_class($location) != 'Snippet' )
        {
            $parent = isset($location->parentContainer) ? $location->parentContainer : null;
            for( $i = 0; $i < 25 && is_object($parent); $i++ )
            {
                $chain[] = $parent->name();
                $parent = isset($parent->parentContainer) ? $parent->parentContainer : null;
            }
        }

        return array('root' => self::findRootObjectOrDie($location), 'chain' => $chain);
    }

    /**
     * Chain (see locationChain) of the location NAMED in a filter argument, resolved once per root
     * config and cached. An unknown name stops with the list of available locations.
     */
    private static function locationChainByName($root, $name)
    {
        $key = spl_object_id($root) . '|' . $name;
        if( isset(self::$locationFilterCache[$key]) )
            return self::$locationFilterCache[$key];

        $rootClass = get_class($root);
        if( strtolower($name) == 'shared' && ($rootClass == 'PanoramaConf' || $rootClass == 'PANConf') )
            return self::$locationFilterCache[$key] = array('shared');

        $available = array('shared');
        $found = null;
        if( $rootClass == 'PanoramaConf' )
        {
            $found = $root->findDeviceGroup($name);
            foreach( $root->getDeviceGroups() as $dg )
                $available[] = $dg->name();
        }
        elseif( $rootClass == 'PANConf' )
        {
            $found = $root->findVirtualSystem($name);
            foreach( $root->getVirtualSystems() as $vsys )
                $available[] = $vsys->name();
        }
        elseif( $rootClass == 'FawkesConf' || $rootClass == 'BuckbeakConf' )
        {
            $available = array();
            foreach( array('Container', 'DeviceCloud', 'DeviceOnPrem', 'Snippet') as $kind )
            {
                $findMethod = 'find' . $kind;
                $listMethod = 'get' . $kind . 's';
                if( $found === null && method_exists($root, $findMethod) )
                    $found = $root->$findMethod($name);
                if( method_exists($root, $listMethod) )
                    foreach( $root->$listMethod() as $loc )
                        $available[] = $loc->name();
            }
        }

        if( $found === null )
            derr( "location '" . $name . "' was not found. Available locations: " . implode(', ', $available), null, FALSE );

        return self::$locationFilterCache[$key] = self::locationChain($found)['chain'];
    }

    /**
     * Filter 'location is.child.of X': TRUE when the object's location is X or a descendant of X.
     * X = shared: TRUE for every object. NULL when the hierarchy does not apply (see locationChain).
     */
    public static function locationIsChildOf($object, $name): ?bool
    {
        $info = self::locationChain($object);
        if( $info === null )
            return null;

        $argChain = self::locationChainByName($info['root'], $name);
        return in_array($argChain[0], $info['chain'], TRUE);
    }

    /**
     * Filter 'location is.parent.of X': TRUE when the object's location is X or an ancestor of X.
     * X = shared: TRUE only for objects in shared. NULL when the hierarchy does not apply (see locationChain).
     */
    public static function locationIsParentOf($object, $name): ?bool
    {
        $info = self::locationChain($object);
        if( $info === null )
            return null;

        $argChain = self::locationChainByName($info['root'], $name);
        return in_array($info['chain'][0], $argChain, TRUE);
    }

    /**
     * Locations whose stores are searched, lowest first, when the firewalls of $location resolve a name:
     *  DeviceGroup -> the device group, its parent device groups, Shared
     *  PanoramaConf -> Shared;  VirtualSystem -> the vsys, the firewall's shared;  PANConf -> shared
     */
    /**
     * SCM: is the location part of Prisma Access - a Prisma Access folder (DeviceCloud: Mobile Users, Remote Networks,
     * Service Connections, …), or the folder "Prisma Access" / "Mobile Users Container" or a folder below them.
     * Prisma Access has no zone protection profile (statistics 'zone protection': N/A there).
     * A snippet: when every folder / device it is attached to is part of Prisma Access (attached nowhere: no).
     */
    public static function scmInPrismaAccess( $location ): bool
    {
        if( !is_object( $location ) )
            return FALSE;
        if( get_class( $location ) == 'DeviceCloud' )
            return TRUE;
        if( get_class( $location ) == 'Snippet' )
        {
            $root = $location->owner ?? null;
            if( !is_object( $root ) || !method_exists( $root, 'getContainers' ) )
                return FALSE;
            $attached = 0;
            foreach( array_merge( $root->getContainers(), $root->getDeviceClouds(), $root->getDeviceOnPrems() ) as $place )
            {
                if( !method_exists( $place, 'getAttachedSnippets' ) || !in_array( $location, $place->getAttachedSnippets(), TRUE ) )
                    continue;
                if( !self::scmInPrismaAccess( $place ) )
                    return FALSE;
                $attached++;
            }
            return $attached > 0;
        }
        for( $c = $location, $i = 0; is_object( $c ) && $i < 50; $c = $c->parentContainer ?? null, $i++ )
        {
            if( !in_array( get_class( $c ), array( 'Container', 'DeviceCloud', 'DeviceOnPrem' ), TRUE ) )
                break;
            if( get_class( $c ) == 'DeviceCloud' || in_array( strtolower( (string)$c->name() ), array( 'prisma access', 'mobile users container' ), TRUE ) )
                return TRUE;
        }
        return FALSE;
    }

    public static function firewallResolutionLevels($location): array
    {
        $class = get_class($location);
        if( $class == 'DeviceGroup' )
        {
            $levels = array();
            for( $dg = $location; $dg !== null; $dg = $dg->parentDeviceGroup )
                $levels[] = $dg;
            $levels[] = $location->owner;
            return $levels;
        }
        if( $class == 'VirtualSystem' )
            return array( $location, self::findRootObjectOrDie($location) );

        if( $class == 'Container' || $class == 'DeviceCloud' || $class == 'DeviceOnPrem' )
            return self::scmResolutionLevels( $location );

        return array( $location );
    }

    /**
     * SCM (Fawkes / Buckbeak): the folder (or device) itself wins, then the snippets attached to it, then the parent
     * folder and its snippets, ... up to 'All' and its snippets; 'predefined-snippet' last.
     * (Assumption agreed for the mergers: an object in 'All' wins over the same name in a snippet attached to 'All',
     * an object in a lower folder wins over the parent folders.)
     */
    public static function scmResolutionLevels( $location ): array
    {
        $levels = array();
        $predefined = null;
        $seen = array();
        for( $cur = $location; $cur !== null; $cur = ( isset($cur->parentContainer) ? $cur->parentContainer : null ) )
        {
            if( isset($seen[spl_object_id($cur)]) )
                break;
            $seen[spl_object_id($cur)] = TRUE;
            $levels[] = $cur;

            if( method_exists($cur, 'getAttachedSnippets') )
                foreach( $cur->getAttachedSnippets() as $snippet )
                {
                    if( $snippet->name() == 'predefined-snippet' )
                    {
                        $predefined = $snippet;
                        continue;
                    }
                    if( !isset($seen[spl_object_id($snippet)]) )
                    {
                        $seen[spl_object_id($snippet)] = TRUE;
                        $levels[] = $snippet;
                    }
                }
        }
        if( $predefined !== null )
            $levels[] = $predefined;

        return $levels;
    }

    /**
     * Panorama template scope: the Template / TemplateStack $location belongs to, or null.
     * $location: a VirtualSystem or the PANConf (deviceConfiguration) of a template / template stack, or the
     * Template / TemplateStack itself (shared level).
     */
    public static function templateScopeOwner( $location )
    {
        if( $location instanceof Template || $location instanceof TemplateStack )
            return $location;
        if( $location instanceof VirtualSystem )
            $location = isset($location->owner) ? $location->owner : null;
        if( $location instanceof PANConf && isset($location->owner) && ( $location->owner instanceof Template || $location->owner instanceof TemplateStack ) )
            return $location->owner;
        return null;
    }

    /** a template stack: the stack, then its templates in the stack's order (highest priority first); a template: itself */
    private static function templateScopeSequence( $owner ): array
    {
        $sequence = array( $owner );
        if( $owner instanceof TemplateStack )
            foreach( $owner->templates as $template )
                if( is_object($template) )
                    $sequence[] = $template;
        return $sequence;
    }

    /**
     * Panorama template scope: the levels a name used by an object in $location is looked up in, highest priority
     * first (as PAN-OS merges them for the firewall):
     *   template stack, vsys X:  stack vsys X, stack shared, template 1 vsys X, template 1 shared, template 2 ...
     *   template stack, shared:  stack shared, template 1 shared, template 2 shared ...
     *   template:                its own vsys X (for a vsys object), its own shared - never the stack
     * A level is a VirtualSystem (vsys stores) or the Template / TemplateStack (shared stores).
     * Empty array: $location is not in a template scope.
     */
    public static function templateScopeLevels( $location ): array
    {
        $owner = self::templateScopeOwner( $location );
        if( $owner === null )
            return array();

        $vsysName = ( $location instanceof VirtualSystem ) ? $location->name() : null;
        $levels = array();
        foreach( self::templateScopeSequence( $owner ) as $level )
        {
            if( $vsysName !== null && isset($level->deviceConfiguration) && $level->deviceConfiguration !== null )
            {
                $vsys = $level->deviceConfiguration->findVirtualSystem( $vsysName );
                if( $vsys !== null )
                    $levels[] = $vsys;
            }
            $levels[] = $level;
        }
        return $levels;
    }

    /**
     * Panorama template scope: the network configurations (interfaces, profiles, IKE / IPsec, ...) a name used by an
     * object in $location is looked up in: a template stack's own one, then those of its templates in the stack's
     * order; a template: its own one. Empty array: $location is not in a template scope.
     * @return NetworkPropertiesContainer[]
     */
    public static function templateScopeNetworks( $location ): array
    {
        $owner = self::templateScopeOwner( $location );
        if( $owner === null )
            return array();

        $networks = array();
        foreach( self::templateScopeSequence( $owner ) as $level )
            if( isset($level->deviceConfiguration->network) && $level->deviceConfiguration->network !== null )
                $networks[] = $level->deviceConfiguration->network;
        return $networks;
    }

    /**
     * Panorama template scope: first object named $name in the network store $storeProperty (property of
     * NetworkPropertiesContainer, e.g. 'zoneProtectionProfileStore'), in the order of templateScopeNetworks().
     * $findMethod: find method of that store (default find).
     */
    public static function findInTemplateScopeNetworks( $location, string $storeProperty, $name, string $findMethod = 'find' )
    {
        if( $name === null || $name === '' )
            return null;
        foreach( self::templateScopeNetworks( $location ) as $network )
        {
            if( !isset($network->$storeProperty) || $network->$storeProperty === null )
                continue;
            $found = $network->$storeProperty->$findMethod( $name );
            if( is_object($found) )
                return $found;
        }
        return null;
    }

    /**
     * the network configurations a name used by a network object of $location (the owner of its store: PANConf,
     * SCM folder / snippet / device) is looked up in, highest priority first: its own; a Panorama template / template
     * stack: then as templateScopeNetworks(); SCM: then the levels of scmObjectLevels() (parent folders, attached
     * snippets, All).
     * @return NetworkPropertiesContainer[]
     */
    public static function networkScope( $location ): array
    {
        $networks = array();
        $add = function( $n ) use ( &$networks ) {
            if( is_object( $n ) && !in_array( $n, $networks, TRUE ) )
                $networks[] = $n;
        };
        if( isset($location->network) )
            $add( $location->network );
        foreach( self::templateScopeNetworks( $location ) as $n )
            $add( $n );
        if( $location instanceof Container || $location instanceof Snippet || $location instanceof DeviceCloud || $location instanceof DeviceOnPrem )
            foreach( self::scmObjectLevels( $location ) as $level )
                if( isset($level->network) )
                    $add( $level->network );
        return $networks;
    }

    /**
     * first object named $name in the network store $storeProperty (e.g. 'ikeCryptoProfileStore') of networkScope():
     * $findMethod of that store; $storeProperty null: $findMethod of the network configuration (e.g. findInterface)
     */
    public static function findInNetworkScope( $location, ?string $storeProperty, $name, string $findMethod = 'find' )
    {
        if( $name === null || $name === '' || $name === FALSE )
            return null;
        foreach( self::networkScope( $location ) as $network )
        {
            $store = $storeProperty === null ? $network : ( $network->$storeProperty ?? null );
            if( !is_object( $store ) || !method_exists( $store, $findMethod ) )
                continue;
            $found = $store->$findMethod( $name );
            if( is_object( $found ) )
                return $found;
        }
        return null;
    }

    /**
     * The object $name of the store $property (e.g. 'securityProfileGroupStore', 'LogProfileStore') a rule or zone of
     * $location can use: the lookup of the location's own store, and for an SCM snippet also the objects of 'All' and
     * of the snippets attached to 'All' (scmObjectLevels) - the store of a snippet does not look there by itself.
     * @return object|null
     */
    public static function findForLocation( $location, string $property, $name )
    {
        if( $name === null || $name === '' || $name === FALSE || !is_object( $location ) )
            return null;
        $found = isset( $location->$property ) && is_object( $location->$property ) ? $location->$property->find( $name ) : null;
        if( is_object( $found ) || !( $location instanceof Snippet ) )
            return is_object( $found ) ? $found : null;
        foreach( self::scmObjectLevels( $location ) as $level )
        {
            if( $level === $location || !isset( $level->$property ) || !is_object( $level->$property ) || !method_exists( $level->$property, 'find' ) )
                continue;
            $found = $level->$property->find( $name, null, FALSE );
            if( is_object( $found ) )
                return $found;
        }
        return null;
    }

    /**
     * SCM: locations a name used by an object stored in $location is looked up in.
     * Folder / device: as scmResolutionLevels(). Snippet: the snippet itself, then 'All', then the snippets attached to
     * 'All' (global snippets; predefined-snippet last) - not the folder it is attached to, not the other snippets there
     * (a folder can only override an object that exists on one of these levels: Snippet::effectiveObject).
     */
    public static function scmObjectLevels( $location ): array
    {
        if( !( $location instanceof Snippet ) )
            return self::scmResolutionLevels( $location );

        $levels = array( $location );
        $all = ( isset($location->owner) && method_exists($location->owner, 'findContainer') ) ? $location->owner->findContainer( 'All' ) : null;
        if( $all !== null )
            foreach( self::scmResolutionLevels( $all ) as $level )
                if( $level !== $location )
                    $levels[] = $level;

        return $levels;
    }

    /**
     * The object the firewalls of $location receive for $name (store e.g. 'addressStore', 'serviceStore').
     * Panorama: of all same-name copies from the device group up to Shared, the LOWEST one wins, or the
     * HIGHEST one with 'ancestor-objects-take-precedence yes'. Firewall: vsys before shared.
     * Names outside the hierarchy (predefined objects, ...) fall back to the normal lookup.
     */
    /**
     * The level of a device in the hierarchy, counted as the level of objects (effective view): the number of levels
     * a firewall there gets objects from (firewallResolutionLevels) - Panorama: shared = 1, a top device group = 2, its
     * child = 3, …; SCM: the folder chain with the snippets of each folder.
     *   device group / SCM folder, cloud / on-prem device: array( its name => level )
     *   firewall (managed device): its device group(s)       -> array( device group => level, … )
     *   template stack: the device groups of its firewalls   -> array( device group => level, … )
     *   template: the device groups of the firewalls of every stack that holds it (and of firewalls with this template)
     * @return array name => level (empty: not connected to a device group / folder)
     */
    public static function deviceLevels( $object ): array
    {
        $out = array();
        $class = get_class( $object );
        if( $class === 'DeviceGroup' || $class === 'Container' || $class === 'DeviceCloud' || $class === 'DeviceOnPrem' )
            return array( $object->name() => count( self::firewallResolutionLevels( $object ) ) );
        if( $class === 'ManagedDevice' )
        {
            $root = isset($object->owner->owner) && is_object($object->owner->owner) ? $object->owner->owner : null;
            foreach( $object->getDeviceGroup() as $dgName )
            {
                $dg = $root !== null && method_exists( $root, 'findDeviceGroup' ) && is_string($dgName) && $dgName !== '' ? $root->findDeviceGroup( $dgName ) : null;
                if( $dg !== null )
                    $out[$dg->name()] = count( self::firewallResolutionLevels( $dg ) );
            }
            // SCM: the on-prem device of the firewall
            if( $root !== null && method_exists( $root, 'findDeviceOnPrem' ) )
            {
                $d = $root->findDeviceOnPrem( $object->name() );
                if( $d !== null )
                    $out[$d->name()] = count( self::firewallResolutionLevels( $d ) );
            }
            return $out;
        }
        if( $class === 'TemplateStack' )
        {
            foreach( $object->FirewallsSerials as $fw )
                if( is_object( $fw ) )
                    $out = $out + self::deviceLevels( $fw );
            return $out;
        }
        if( $class === 'Template' )
        {
            $root = $object->owner;
            if( is_object( $root ) && method_exists( $root, 'getTemplatesStacks' ) )
                foreach( $root->getTemplatesStacks() as $stack )
                    if( in_array( $object, $stack->templates, TRUE ) )
                        $out = $out + self::deviceLevels( $stack );
            if( is_object( $root ) && isset( $root->managedFirewallsStore ) )
                foreach( $root->managedFirewallsStore->getAll() as $fw )
                    if( isset( $fw->template ) && $fw->template === $object->name() )
                        $out = $out + self::deviceLevels( $fw );
            return $out;
        }
        return $out;
    }

    /**
     * the device groups of a Panorama as a tree: 'shared', then a device group followed by the ones below it, the ones of the
     * same parent by name ( SCM: SCMCommon::folderTree() )
     * @return array spl_object_id => array( 'depth' => 0 for shared, 'path' => names from shared to this one ), in the order of
     *               the tree; the level of deviceLevels() is the length of the path
     */
    public static function deviceGroupTree( PanoramaConf $panorama ): array
    {
        $children = array();
        foreach( $panorama->getDeviceGroups() as $dg )
            $children[$dg->parentDeviceGroup !== null ? spl_object_id( $dg->parentDeviceGroup ) : 0][] = $dg;
        $tree = array( spl_object_id( $panorama ) => array( 'depth' => 0, 'path' => array( 'shared' ) ) );
        $add = function( int $parent, array $path ) use ( &$add, &$tree, $children ) {
            $below = $children[$parent] ?? array();
            usort( $below, function( $a, $b ) { return strnatcasecmp( $a->name(), $b->name() ) ?: strcmp( $a->name(), $b->name() ); } );
            foreach( $below as $dg )
            {
                $id = spl_object_id( $dg );
                if( isset( $tree[$id] ) )
                    continue;
                $here = array_merge( $path, array( $dg->name() ) );
                $tree[$id] = array( 'depth' => count( $path ), 'path' => $here );
                $add( $id, $here );
            }
        };
        $add( 0, array( 'shared' ) );
        return $tree;
    }

    /** filter (level >,<,=,! n): one of the levels of the device (deviceLevels) */
    public static function deviceLevelMatch( $object, string $op, $value ): bool
    {
        $value = (int)$value;
        foreach( self::deviceLevels( $object ) as $l )
            if( ( $op === '>' && $l > $value ) || ( $op === '<' && $l < $value ) || ( $op === '==' && $l == $value ) || ( $op === '!=' && $l != $value )
                || ( $op === '>=' && $l >= $value ) || ( $op === '<=' && $l <= $value ) )
                return TRUE;
        return FALSE;
    }

    /**
     * Same name as the firewalls of one location see it (filters is.overriden.for / is.overriding.for X): the location
     * X (device group, vsys, SCM folder / device; 'shared' = Panorama / firewall shared) and every level above it
     * (firewallResolutionLevels). Which copy of the object's name a firewall of X gets: resolveNameForFirewalls (the
     * lookup of the store - an EDL before region / address group / address; ancestor-objects-take-precedence).
     *
     * @return array|null  null: the object is not on a level of X (or X / the store is not found); else
     *         array( 'winner' => the object X gets, 'copies' => objects of that name on the levels of X, nearest first )
     */
    public static function sameNameForLocation( $object, string $locationName ): ?array
    {
        if( !isset($object->owner) || !is_object($object->owner) || !isset($object->owner->owner) || !is_object($object->owner->owner) || !method_exists($object, 'name') )
            return null;
        $store = $object->owner;
        $own = $store->owner;
        $root = self::findRootObjectOrDie( $own );

        $location = null;
        if( $locationName === 'shared' )
            $location = $root;
        else
            foreach( array( 'findDeviceGroup', 'findVirtualSystem', 'findContainer', 'findDeviceCloud', 'findDeviceOnPrem' ) as $f )
                if( $location === null && method_exists($root, $f) )
                    $location = $root->$f( $locationName );
        if( $location === null )
            return null;

        // the store property of the object's location (addressStore, serviceStore, tagStore, ...); an EDL is found by
        // the address lookup (EDL before address / group / region)
        $prop = null;
        if( get_class($object) === 'EDL' )
            $prop = 'addressStore';
        else
            foreach( get_object_vars($own) as $k => $v )
                if( $v === $store )
                {
                    $prop = $k;
                    break;
                }
        if( $prop === null )
            return null;

        $levels = self::firewallResolutionLevels( $location );
        $onLevel = FALSE;
        foreach( $levels as $l )
            if( $l === $own )
                $onLevel = TRUE;
        if( !$onLevel )
            return null;

        $copies = array();
        foreach( $levels as $l )
        {
            if( !isset($l->$prop) || !is_object($l->$prop) )
                continue;
            $f = $l->$prop->find( $object->name(), null, FALSE );
            if( $f !== null && !in_array( $f, $copies, TRUE ) )
                $copies[] = $f;
            // an object hidden on its own level (an EDL / region of the same name there)
            if( $l === $own && $f !== $object )
                $copies[] = $object;
        }
        $winner = self::resolveNameForFirewalls( $prop, $object->name(), $location );
        return array( 'winner' => $winner, 'copies' => $copies );
    }

    public static function resolveNameForFirewalls( string $storeProperty, string $name, $location )
    {
        // SCM snippet: its own objects, 'All' and the global snippets, as the folders it is attached to override them
        if( $location instanceof Snippet )
        {
            $found = $location->effectiveObject( $storeProperty, $name );
            if( $found !== null )
                return $found;
        }

        $levels = self::firewallResolutionLevels($location);

        $copies = array();
        $placeholders = array();
        $seen = array();
        foreach( $levels as $level )
        {
            if( !isset($level->$storeProperty) || $level->$storeProperty === null )
                continue;
            $store = $level->$storeProperty;
            if( isset($seen[spl_object_id($store)]) )
                continue;
            $seen[spl_object_id($store)] = TRUE;

            $found = $store->find($name, null, FALSE);
            if( $found === null )
                continue;
            if( self::isPlaceholder($found) )
                $placeholders[] = $found;
            else
                $copies[] = $found;
        }
        // a placeholder (a rule / group of that place names an object it does not have) is no copy: it does not hide
        // the object of another level
        if( count($copies) == 0 )
            $copies = $placeholders;

        if( count($copies) == 0 )
        {
            $first = $levels[0];
            if( isset($first->$storeProperty) && $first->$storeProperty !== null )
                return $first->$storeProperty->find($name);
            return null;
        }

        $root = end($levels);
        $ancestorPrecedence = ( $root instanceof PanoramaConf ) && $root->ancestorObjectsTakePrecedence();

        return $ancestorPrecedence ? end($copies) : $copies[0];
    }

    /** the placeholder of a name without object (address / service / application … of type tmp) */
    public static function isPlaceholder( $object ): bool
    {
        foreach( array( 'isTmpAddr', 'isTmpSrv', 'isTmp' ) as $m )
            if( is_object($object) && method_exists($object, $m) )
                return (bool)$object->$m();
        return FALSE;
    }

    /**
     * Leaf objects of $object as the firewalls of $location see them: every group member is resolved
     * again by name with resolveNameForFirewalls(). Dynamic address groups use their own expansion.
     */
    public static function expandForFirewalls( string $storeProperty, $object, $location, array &$visited = array() ): array
    {
        if( $object === null )
            return array();
        if( !method_exists($object, 'isGroup') || !$object->isGroup() )
            return array( $object );

        if( isset($visited[spl_object_id($object)]) )
            return array();
        $visited[spl_object_id($object)] = TRUE;

        if( method_exists($object, 'isDynamic') && $object->isDynamic() )
        {
            $tmp = array();
            return $object->expand(FALSE, $tmp, $location);
        }

        $leaves = array();
        foreach( $object->members() as $member )
        {
            $resolved = self::resolveNameForFirewalls($storeProperty, $member->name(), $location);
            if( $resolved === null )
                $resolved = $member;
            foreach( self::expandForFirewalls($storeProperty, $resolved, $location, $visited) as $leaf )
                $leaves[] = $leaf;
        }
        return $leaves;
    }

    /**
     * Template or TemplateStack that holds an object (zone, zone protection profile, ...),
     * or null when the object is not inside a template / template-stack.
     * @return Template|TemplateStack|null
     */
    /** the names a vsys imports (import/network/<tag>/member): interface, virtual-router, logical-router, virtual-wire */
    public static function vsysImportedNames( $vsys, string $tag ): array
    {
        $out = array();
        if( !is_object( $vsys ) || !isset( $vsys->xmlroot ) || !( $vsys->xmlroot instanceof DOMElement ) )
            return $out;
        $import = DH::findFirstElement( 'import', $vsys->xmlroot );
        $network = $import !== FALSE ? DH::findFirstElement( 'network', $import ) : FALSE;
        $node = $network !== FALSE ? DH::findFirstElement( $tag, $network ) : FALSE;
        if( $node !== FALSE )
            foreach( $node->childNodes as $m )
                if( $m->nodeType == XML_ELEMENT_NODE )
                    $out[] = trim( $m->textContent );
        return $out;
    }

    /**
     * a network object of a firewall / template (PANConf): the vsys / shared gateways that import it - interface (also DHCP of the
     * interface), virtual / logical router (also its static routes), virtual wire. The object itself stays at the
     * PANConf; empty: not imported / not such an object.
     */
    public static function importingVsys( $object ): array
    {
        if( !is_object( $object ) || !method_exists( $object, 'name' ) )
            return array();
        $name = $object->name();
        if( $object instanceof StaticRoute )
        {
            $router = isset( $object->owner ) ? $object->owner : null;
            return ( $router instanceof VirtualRouter || $router instanceof LogicalRouter ) ? self::importingVsys( $router ) : array();
        }
        if( $object instanceof VirtualRouter )
            $tag = 'virtual-router';
        elseif( $object instanceof LogicalRouter )
            $tag = 'logical-router';
        elseif( $object instanceof VirtualWire )
            $tag = 'virtual-wire';
        elseif( $object instanceof DHCP )
            $tag = 'interface';
        elseif( $object instanceof EthernetInterface || $object instanceof LoopbackInterface || $object instanceof TunnelInterface
            || $object instanceof VlanInterface || $object instanceof IPsecTunnel || $object instanceof GreTunnel || $object instanceof GPGatewayTunnel )
            $tag = null;    // an interface: checked below (the object of that name in the PANConf)
        else
            return array();

        // the PANConf of the object (firewall or template / template stack)
        $conf = isset( $object->owner ) ? $object->owner : null;
        for( $i = 0; $i < 25 && is_object( $conf ) && !( $conf instanceof PANConf ); $i++ )
            $conf = isset( $conf->owner ) ? $conf->owner : null;
        if( !( $conf instanceof PANConf ) )
            return array();

        // an interface: the object of that name in the interface stores of the PANConf
        if( $tag === null )
        {
            if( !isset( $conf->network ) || !is_object( $conf->network ) || !is_string( $name ) || $conf->network->findInterface( $name ) !== $object )
                return array();
            $tag = 'interface';
        }

        $out = array();
        foreach( array_merge( $conf->getVirtualSystems(), $conf->getSharedGateways() ) as $vsys )
            if( in_array( $name, self::vsysImportedNames( $vsys, $tag ), TRUE ) )
                $out[] = $vsys->name();
        return $out;
    }

    public static function findTemplateOwner($object)
    {
        $cur = isset($object->owner) ? $object->owner : null;
        for( $i = 0; $i < 25 && is_object($cur); $i++ )
        {
            if( $cur instanceof Template || $cur instanceof TemplateStack )
                return $cur;
            $cur = isset($cur->owner) ? $cur->owner : null;
        }
        return null;
    }

    /**
     * @param $panConfObject
     * @return PANConf|PanoramaConf|DeviceGroup|VirtualSystem|FawkesConf|BuckbeakConf|Container
     * @throws Exception
     */
    public static function findLocationObject($panConfObject)
    {
        while( TRUE )
        {
            $class = get_class($panConfObject);
            if( $class == 'PANConf' || $class == 'PanoramaConf' || $class == 'DeviceGroup' || $class == 'VirtualSystem' )
                return $panConfObject;

            if( isset($panConfObject->owner) && is_object($panConfObject->owner) )
                $panConfObject = $panConfObject->owner;
            else
                return null;

        }
    }

    /**
     * @param PathableName $panConfObject
     * @return string
     * @throws Exception
     */
    /**
     * the key of an object in the JSON output (shadow-json: ['sub']['object'][<key>]): its name - but a DNS rule /
     * threat rule (DNSPolicy, ThreatPolicy*) is one entry of one security profile (the same name in several profiles,
     * e.g. default-paloalto-dns): "<profile>/<name>", so each has its own entry (before they overwrote each other)
     */
    /** after display() of a DNS / threat rule: its values (display() writes them under the profile, as in the display
     * of the profile) into its own entry of the JSON output (jsonObjectKey) */
    public static function ruleJsonMove( $threat ): void
    {
        $owner = $threat->owner->name();
        $key = self::jsonObjectKey( $threat );
        if( $key === $owner || !isset( self::$JSON_TMP['sub']['object'][$owner]['rule'][$threat->name()] ) )
            return;
        foreach( self::$JSON_TMP['sub']['object'][$owner]['rule'][$threat->name()] as $k => $v )
            self::$JSON_TMP['sub']['object'][$key][$k] = $v;
        unset( self::$JSON_TMP['sub']['object'][$owner]['rule'][$threat->name()] );
        if( empty( self::$JSON_TMP['sub']['object'][$owner]['rule'] ) )
            unset( self::$JSON_TMP['sub']['object'][$owner]['rule'] );
        if( empty( self::$JSON_TMP['sub']['object'][$owner] ) )
            unset( self::$JSON_TMP['sub']['object'][$owner] );
    }

    /**
     * Is an object predefined (comes with PAN-OS / SCM, not part of the configuration)? The one answer for the filter
     * (object is.predefined) and the config viewer (read only, CallContext::readOnlyReason):
     *  - the class knows it (isPredefined(): service-http / -https, App-ID applications, predefined regions, SCM snippet)
     *  - it lives in a predefined store (security profiles / URL categories, log forwarding profiles, applications)
     *  - a threat of the threat database (ThreatStore)
     *  - SCM: an object of the predefined snippet
     *  - a threat rule / DNS rule of a predefined security profile
     */
    public static function isPredefinedObject( $object ): bool
    {
        if( !is_object( $object ) )
            return FALSE;
        if( method_exists( $object, 'isPredefined' ) && $object->isPredefined() )
            return TRUE;
        if( $object instanceof ThreatPolicy || $object instanceof DNSPolicy )
            return is_object( $object->owner ?? null ) && self::isPredefinedObject( $object->owner );
        $store = $object->owner ?? null;
        if( !is_object( $store ) )
            return FALSE;
        // a store of predefined.xml by its type - not only the current static one: a predefined store is made again for
        // another configuration (SecurityProfileStore::getURLPredefinedStore()), the one before stays predefined
        if( $store instanceof SecurityProfileStore && ( strpos( (string)$store->type, 'Predefined' ) === 0 || in_array( $store, SecurityProfileStore::predefinedStores(), TRUE ) ) )
            return TRUE;
        if( $store instanceof LogProfileStore && ( !empty( $store->isPredefinedStore ) || $store === LogProfileStore::$predefinedLogProfStore ) )
            return TRUE;
        if( $store instanceof AppStore && $store === AppStore::$predefinedStore )
            return TRUE;
        if( $store instanceof ThreatStore )
            return TRUE;
        // the predefined lists of Palo Alto Networks ( panw-… )
        if( $store instanceof EDLStore && $store->isPredefinedStore() )
            return TRUE;
        // SCM: the location of the store is the predefined snippet
        $location = $store->owner ?? null;
        if( $location instanceof Snippet && $location->isPredefined() )
            return TRUE;
        return FALSE;
    }

    public static function jsonObjectKey( $object ): string
    {
        $name = (string)$object->name();
        if( ( $object instanceof DNSPolicy || $object instanceof ThreatPolicy ) && is_object( $object->owner ?? null ) && method_exists( $object->owner, 'name' ) )
            return $object->owner->name() . '/' . $name;
        return $name;
    }

    /**
     * "location used" of a report: the locations of everything that uses the object, each once - not the location of the
     * object itself. A use in a Panorama template / template stack: the template first ("TMPL-A/vsys1"; its shared part:
     * "TMPL-A"). A use without a location names none.
     * @return array location => location
     */
    public static function locationsOfUse( $object ): array
    {
        $locations = array();
        foreach( $object->getReferences() as $ref )
        {
            $name = self::getLocationString( $ref );
            if( $name === FALSE )
                continue;
            for( $cur = $ref; is_object( $cur ); $cur = $cur->owner ?? null )
            {
                $template = self::templateScopeOwner( $cur );
                if( $template === null )
                    continue;
                $name = $name === 'shared' || $cur === $template ? $template->name() : $template->name() . '/' . $name;
                break;
            }
            $locations[$name] = $name;
        }
        return $locations;
    }

    public static function getLocationString($panConfObject)
    {
        /** @var PANConf|PanoramaConf|DeviceGroup|VirtualSystem|FawkesConf|BuckbeakConf|Container $panConfObject */
        while( TRUE )
        {
            $class = get_class($panConfObject);
            if( $class == 'PANConf' || $class == 'PanoramaConf' )
                return 'shared';
            if( $class == 'DeviceGroup' || $class == 'VirtualSystem' )
                return $panConfObject->name();
            if( $class == 'Container' || $class == 'DeviceOnPrem' || $class == 'DeviceCloud' || $class == 'Snippet' )
                return $panConfObject->name();

            if( isset($panConfObject->owner) && is_object($panConfObject->owner) )
                $panConfObject = $panConfObject->owner;
            else
                #return "---";
                return FALSE;

        }
    }

    /**
     * @param string $filename
     * @return PANConf|PanoramaConf
     */
    public static function getPanObjectFromConf($filename)
    {
        if( !file_exists($filename) )
            derr("cannot find file '{$filename}'");

        $doc = new DOMDocument();

        if( $doc->load($filename, XML_PARSE_BIG_LINES) !== TRUE )
            derr('Invalid XML file found');

        $xpathResults = DH::findXPath('/config/panorama', $doc);

        $panObject = null;

        if( $xpathResults->length > 0 )
            $panObject = new PanoramaConf();
        else
            $panObject = new PANConf();

        $panObject->load_from_domxml($doc);

        return $panObject;
    }

    public static function getFilesInFolder( $folder )
    {
        $files = scandir($folder);
        foreach( $files as $key => $file )
        {
            $path = realpath($folder . DIRECTORY_SEPARATOR . $file);
            if( is_dir($path) || strpos($file, ".") === 0 )
            {
                unset( $files[$key] );
            }
        }
        PH::print_stdout( "'".$folder."' with files: ".(count($files)) );

        return $files;
    }

    public static function UTILdeprecated( $type, $argv, $argc, $PHP_FILE)
    {
        $TESTargv = $argv;
        unset( $TESTargv[0] );
        $argString = " type=".$type." '".implode( "' '", $TESTargv)."'";

        mwarning( 'this script '.basename($PHP_FILE).' is deprecated, please use: pan-os-php.php', null, FALSE );
        PH::print_stdout( PH::boldText("pan-os-php".$argString) );

        PH::print_stdout( PH::boldText("sleeping now 600 seconds") );
        #sleep(600);

        $util = PH::callPANOSPHP( $type, $argv, $argc, $PHP_FILE );
        unset($util);
        gc_collect_cycles();
    }

    public static $supportedUTILTypes = array(
        "stats",
        "address", "service", "tag", "schedule", "variable", "application", "threat", "edl", "region", "threat-rule", "dns-rule",
        "rule",
        "device", "securityprofile", "securityprofilegroup", "profile",
        "zone",  "interface", "virtualwire", "routing", "dhcp", "certificate", "static-route", "ssl-tls-service-profile", "certificate-profile",
        "gp-gateway", "gp-portal",
        "ike-profile", "ike-gateway", 'ipsec-profile', 'ipsec-tunnel',
        "zone-protection-profile","log-profile", "interface-management-profile",
        "gre-tunnel", "gpgateway-tunnel",
        "key-manager",
        "address-merger", "addressgroup-merger",
        "service-merger", "servicegroup-merger",
        "tag-merger",
        "rule-merger",
        "override-finder",
        "diff",
        "scm-changes",
        "scm-apply",
        "scm-export-xml",
        "scm-export", "scm-egress-ip", "scm-local-config-probe", "scm-device-probe", "scm-ngfw-psk-list", "scm-xml-to-change", "scm-change", "scm-panorama-to-change", "scm-compare", "scm-sync", "scm-report", "panorama-move",
        "scm-import",
        "upload",
        "xml-issue",
        "appid-enabler",
        "config-size",
        "download-predefined",
        "register-ip-mgr",
        "userid-mgr",
        "xml-op-json",
        "bpa-generator",
        "playbook",
        "playbook-validation",
        "maxmind-update",
        "panw-data",
        "ldap-query",
        "config-split",
        "util_get-action-filter",
        "software-remove",
        "traffic-log",
        "threat-log",
        "system-log",
        "session-browser",
        "gratuitous-arp",
        "software-download",
        "software-preparation",
        "license",
        "config-download-all",
        "spiffy",
        "config-commit",
        "chainguard",
        "protocoll-number-download",
        "html-merger",
        "tsf",
        "xpath",
        "ssh-connector",
        "custom-report",
        "gcp",
        "vendor-migration",
        "appid-toolbox",
        "rule-compare",
        "custom-url-category-merger",
        "securityprofile-merger",
        "securityprofilegroup-merger",
        "object-merger",
        "merger-possible-report",
        "device-config-bundle",
        "idmz-onboarding",
        "config-section",
        "config-validation",
        "master-key",
        "config-anonymize",
        "support-file",
        "support-file-read",
        "url-check",
        "scm-tenants"
        );


    public static $in_exclude = array(
        "idmz-onboarding",
        "maxmind-update",
        "panw-data",
        "ldap-query",
        "config-split",
        "util_get-action-filter",
        "protocoll-number-download",
        "gcp"
    );

    public static $out_exclude = array(
        "idmz-onboarding",
        'stats',
        'download-predefined',
        'config-size',
        "xml-op-json",
        "bpa-generator",
        "maxmind-update",
        "panw-data",
        "ldap-query",
        "config-split",
        "util_get-action-filter",
        "software-remove",
        "software-download",
        "software-preparation",
        "license",
        "config-download-all",
        "spiffy",
        'config-commit',
        'chainguard',
        "protocoll-number-download",
        "html-merger",
        "tsf",
        "xpath",
        "gcp",
        "device-config-bundle",
        "config-section",
        "config-validation",
        "master-key",
        "config-anonymize",
        "support-file",
        "support-file-read",
        "url-check",
        "scm-tenants"
    );

    /**
     * SCM tool scripts (utils/develop/sase/scm/) started with pan-os-php type=...: run as their own PHP process with
     * the remaining arguments (they are standalone scripts with their own argument handling, exit codes and the
     * confirmation prompt of execute)
     */
    const SCM_SCRIPT_TYPES = array(
        'scm-export' => 'scm_pa_export.php',
        'scm-xml-to-change' => 'scm_pa_xml_to_change.php',
        'scm-change' => 'scm_pa_change.php',
        'scm-panorama-to-change' => 'scm_pa_panorama_to_change.php',
        'scm-compare' => 'scm_pa_compare.php',
        'scm-sync' => 'scm_pa_sync.php',
        'scm-report' => 'scm_pa_report.php',
        'scm-egress-ip' => 'scm_egress_ip.php',
        'scm-local-config-probe' => 'scm_local_config_probe.php',
        'scm-device-probe' => 'scm_device_probe.php',
        'scm-ngfw-psk-list' => 'scm_ngfw_psk_list.php',
        // path relative to utils/develop/ when it contains a '/'
        'panorama-move' => 'panorama_move/panorama_to_panorama_move.php',
    );

    /** types of the SCM migration (plug-in scm-migration): not in every installation */
    const SCM_MIGRATION_TYPES = array( 'scm-import', 'scm-panorama-to-change', 'scm-sync' );
    const SCM_MIGRATION_HINT = " - it belongs to the plug-in scm-migration (PANOSPHP_SCM_MIGRATION=<folder of the plug-in>)";

    /**
     * a file of the plug-in scm-migration: PANOSPHP_SCM_MIGRATION=<folder of the plug-in> (a folder, or ppp://scmmigration
     * of the encrypted package) - set by the config viewer for its runs, or by hand on the command line
     * @return string|null the path, null: not there
     */
    /** the root folder of pan-os-php (lib/, utils/, …) - for plug-ins that use its files */
    public static function rootDir(): string
    {
        return realpath( dirname(__FILE__) . "/../.." );
    }

    /**
     * type=vendor-migration: the parser roots of the installed migration plug-ins. A parser root is a folder with
     * vendors.php (vendor => file, class, title) and the parsers it names; the root of a complete plug-in also holds
     * the migration base (lib/CONVERTER.php, lib/PARSER.php, lib/SHAREDNEW.php).
     *   PANOSPHP_MIGRATION_PARSERS=<folder>[,<folder>…]   folders, or ppp://<name>/parser of a mounted package
     *   not set: the folder parser/ of every mounted plug-in package that holds parser/vendors.php
     *            (PANOSPHP_PLUGIN_PACKAGES + PANOSPHP_LICENSE, PluginPackage::bootFromEnv)
     * @return string[]
     */
    public static function migrationRoots(): array
    {
        $roots = array();
        $env = getenv( 'PANOSPHP_MIGRATION_PARSERS' );
        if( is_string( $env ) && trim( $env ) !== '' )
        {
            foreach( explode( ',', $env ) as $root )
            {
                $root = rtrim( trim( $root ), '/' );
                // ppp://<name> without a mounted package (no licence / PANOSPHP_PLUGIN_PACKAGES): not there
                if( $root === '' || ( preg_match( '#^([A-Za-z][A-Za-z0-9+.-]*)://#', $root, $m ) && !in_array( $m[1], stream_get_wrappers(), TRUE ) ) )
                    continue;
                $roots[] = $root;
            }
        }
        else
        {
            foreach( PluginPackage::$files as $name => $files )
                if( isset( $files['parser/vendors.php'] ) )
                    $roots[] = 'ppp://' . $name . '/parser';
        }
        return array_values( array_unique( $roots ) );
    }

    /** a file of the migration plug-ins: the first parser root that holds it, null: not there */
    public static function migrationFile( string $relative ): ?string
    {
        foreach( self::migrationRoots() as $root )
            if( is_file( $root . '/' . $relative ) )
                return $root . '/' . $relative;
        return null;
    }

    /**
     * the vendors of the installed migration plug-ins
     * @return array vendor => array( 'file' => relative to the root, 'class', 'title', 'root' )
     */
    public static function migrationVendors(): array
    {
        $out = array();
        foreach( self::migrationRoots() as $root )
        {
            $file = $root . '/vendors.php';
            if( !is_file( $file ) )
                continue;
            $list = ( static function() use ( $file ) { return require $file; } )();
            foreach( is_array( $list ) ? $list : array() as $vendor => $v )
            {
                if( !is_string( $vendor ) || isset( $out[$vendor] ) || !is_array( $v ) || !is_string( $v['file'] ?? null ) || !is_string( $v['class'] ?? null )
                    || strpos( $v['file'], '..' ) !== FALSE || !is_file( $root . '/' . $v['file'] ) )
                    continue;
                $out[$vendor] = array( 'file' => $v['file'], 'class' => $v['class'], 'title' => is_string( $v['title'] ?? null ) ? $v['title'] : $vendor, 'root' => $root );
            }
        }
        return $out;
    }

    /**
     * loads the migration base (classes CONVERTER, PARSER, SHAREDNEW) - from the plug-in that brings $vendor, else from
     * the first parser root that holds it
     * @return string|null null: loaded; else why not
     */
    public static function migrationLoad( ?string $vendor = null ): ?string
    {
        if( class_exists( 'CONVERTER', FALSE ) )
            return null;
        $roots = self::migrationRoots();
        $vendors = self::migrationVendors();
        if( $vendor !== null && isset( $vendors[$vendor] ) )
            $roots = array_values( array_unique( array_merge( array( $vendors[$vendor]['root'] ), $roots ) ) );
        foreach( $roots as $root )
        {
            if( !is_file( $root . '/lib/CONVERTER.php' ) || !is_file( $root . '/lib/PARSER.php' ) || !is_file( $root . '/lib/SHAREDNEW.php' ) )
                continue;
            PH::print_stdout( " - migration plug-in: " . $root );
            require_once $root . '/lib/CONVERTER.php';
            require_once $root . '/lib/PARSER.php';
            require_once $root . '/lib/SHAREDNEW.php';
            return null;
        }
        return "type=vendor-migration needs a migration plug-in - the 3rd party parsers are not part of pan-os-php. "
            . "Licensed package: PANOSPHP_PLUGIN_PACKAGES=<file>.ppp[:<file>.ppp] and PANOSPHP_LICENSE=<licence text>; "
            . "or a folder: PANOSPHP_MIGRATION_PARSERS=<parser folder of the plug-in>[,<folder>]"
            . ( count( $roots ) ? " (no migration base in: " . implode( ', ', $roots ) . ")" : "" );
    }

    /**
     * type=appid-toolbox: loads the class APPIDTOOLBOX from the plug-in appid
     *   PANOSPHP_APPID=<folder of the plug-in>   not set: the mounted plug-in package appid
     *                                            (PANOSPHP_PLUGIN_PACKAGES + PANOSPHP_LICENSE)
     * @return string|null null: loaded; else why not
     */
    public static function appidToolboxLoad(): ?string
    {
        if( class_exists( 'APPIDTOOLBOX', FALSE ) )
            return null;
        $root = rtrim( trim( (string)getenv( 'PANOSPHP_APPID' ) ), '/' );
        if( $root === '' && isset( PluginPackage::$files['appid'] ) )
            $root = 'ppp://appid';
        // ppp://<name> without a mounted package (no licence / PANOSPHP_PLUGIN_PACKAGES): not there
        $scheme = preg_match( '#^([A-Za-z][A-Za-z0-9+.-]*)://#', $root, $m ) ? $m[1] : null;
        if( $root === '' || ( $scheme !== null && !in_array( $scheme, stream_get_wrappers(), TRUE ) ) || !is_file( $root . '/lib/APPIDTOOLBOX.php' ) )
            return "type=appid-toolbox needs the plug-in appid - it is not part of pan-os-php any more. "
                . "Licensed package: PANOSPHP_PLUGIN_PACKAGES=<file>.ppp[:<file>.ppp] and PANOSPHP_LICENSE=<licence text>; "
                . "or a folder: PANOSPHP_APPID=<folder of the plug-in>";
        require_once $root . '/lib/APPIDTOOLBOX.php';
        return null;
    }

    public static function scmMigrationFile( string $relative ): ?string
    {
        $dir = getenv( 'PANOSPHP_SCM_MIGRATION' );
        if( !is_string( $dir ) || $dir === '' )
            return null;
        // ppp://<name> without a mounted package (no licence / PANOSPHP_PLUGIN_PACKAGES): not there
        if( preg_match( '#^([A-Za-z][A-Za-z0-9+.-]*)://#', $dir, $m ) && !in_array( $m[1], stream_get_wrappers(), TRUE ) )
            return null;
        $file = rtrim( $dir, '/' ) . '/' . $relative;
        return is_file( $file ) ? $file : null;
    }

    public static function runSCMScript( $type, $argv )
    {
        $root = self::rootDir();
        $file = self::SCM_SCRIPT_TYPES[$type];
        $script = $root . ( strpos($file, '/') !== FALSE ? "/utils/develop/" : "/utils/develop/sase/scm/" ) . $file;
        // the scripts of the SCM migration: from the plug-in (folder scm/), if it is there
        if( in_array($type, self::SCM_MIGRATION_TYPES, TRUE) && ($pluginScript = self::scmMigrationFile( 'scm/' . $file )) !== null )
            $script = $pluginScript;
        if( !is_file($script) )
            derr( "type=" . $type . " is not part of this installation" . ( in_array($type, self::SCM_MIGRATION_TYPES, TRUE) ? self::SCM_MIGRATION_HINT : "" ), null, FALSE );
        // the repository root on the include path: some scripts require "lib/pan_php_framework.php" relative to it
        $cmd = escapeshellarg(PHP_BINARY) . " -d " . escapeshellarg("include_path=" . $root . PATH_SEPARATOR . get_include_path()) . " ";
        // a script of an encrypted plug-in package (ppp://…): the new process mounts the package first
        if( strpos($script, 'ppp://') === 0 )
            $cmd .= escapeshellarg($root . "/utils/lib/plugin_script.php") . " ";
        $cmd .= escapeshellarg($script);
        foreach( array_slice($argv, 1) as $a )
            $cmd .= " " . escapeshellarg($a);
        passthru( $cmd, $rc );
        exit( $rc );
    }

    public static function callPANOSPHP( $type, $argv, $argc, $PHP_FILE, $_supportedArguments = array(), $_usageMsg = "", $projectfolder = "" )
    {
        if( isset(self::SCM_SCRIPT_TYPES[$type]) )
            self::runSCMScript( $type, $argv );

        if( $type == "rule" )
            $util = new RULEUTIL($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "stats" )
            $util = new STATSUTIL( $type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "device-config-bundle" )
            $util = new DEVICE_CONFIG_BUNDLE( $type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "securityprofile" )
            $util = new SECURITYPROFILEUTIL($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "profile" )
            $util = new PROFILEUTIL($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "zone"
            || $type == "interface"
            || $type == "routing"
            || $type == "virtualwire"
            || $type == "dhcp"
            || $type == "certificate"
            || $type == "static-route"
            || $type == "gp-gateway"
            || $type == "gp-portal"
            || $type == "ike-profile"
            || $type == "ike-gateway"
            || $type == "ipsec-profile"
            || $type == "ipsec-tunnel"
            || $type == "gre-tunnel"
            || $type == "gpgateway-tunnel"
            || $type == "zone-protection-profile"
            || $type == "interface-management-profile"
            || $type == "ssl-tls-service-profile"
            || $type == "certificate-profile"
        )
            $util = new NETWORKUTIL($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "device" )
            $util = new DEVICEUTIL($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "key-manager" )
            $util = new KEYMANGER($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "address-merger"
            || $type == "addressgroup-merger"
            || $type == "service-merger"
            || $type == "servicegroup-merger"
            || $type == "tag-merger"
            || $type == "custom-url-category-merger"
            || $type == "securityprofile-merger"
            || $type == "securityprofilegroup-merger"
            || $type == "object-merger"
        )
            $util = new MERGER($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "merger-possible-report" )
            $util = new MERGERPOSSIBLEREPORT($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "rule-merger" )
            $util = new RULEMERGER($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "override-finder" )
            $util = new OVERRIDEFINDER($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);
        elseif( $type == "diff" )
            $util = new DIFF($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);
        elseif( $type == "scm-changes" )
            $util = new SCMCHANGES($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);
        elseif( $type == "scm-export-xml" )
            $util = new SCMEXPORTXML($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);
        elseif( $type == "scm-apply" )
            $util = new SCMAPPLY($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);
        elseif( $type == "scm-import" && !class_exists('SCMIMPORT', FALSE) )
            derr( "type=scm-import is not part of this installation" . self::SCM_MIGRATION_HINT, null, FALSE );
        elseif( $type == "scm-import" )
            $util = new SCMIMPORT($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);
        elseif( $type == "upload" )
            $util = new UPLOAD($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);
        elseif( $type == "xml-issue" )
            $util = new XMLISSUE($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "appid-enabler" )
            $util = new APPIDENABLER($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);
        elseif( $type == "config-size" )
            $util = new CONFIGSIZE($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "download-predefined" )
            $util = new PREDEFINED($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "register-ip-mgr" )
            $util = new REGISTERIP($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "userid-mgr" )
            $util = new USERIDMGR($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "xml-op-json" )
            $util = new XMLOPJSON($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "bpa-generator" )
            $util = new BPAGENERATOR($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "playbook" )
            $util = new PLAYBOOK__( $argv, $argc );

        elseif( $type == "playbook-validation" )
            $util = new PLAYBOOK_VALIDATION__( $argv, $argc );

        elseif( $type == "util_get-action-filter" )
            $util = new UTIL_GET_ACTION_FILTER( $argv, $argc );


        elseif( $type == "maxmind-update" )
        {
            // its arguments (maxmind-licensekey=, maxmind-zip=): pan-os-php.php has emptied PH::$args before
            PH::resetCliArgs( $argv );
            PH::processCliArgs();
            $util = new MAXMIND__( );
        }

        elseif( $type == "panw-data" )
        {
            // public PANW data as a local cache (release notes, ...): pan-os-php.php has emptied PH::$args before
            PH::resetCliArgs( $argv );
            PH::processCliArgs();
            $util = new PANWDATA__( );
        }
        elseif( $type == "ldap-query" )
        {
            // the LDAP tools of utils/develop/ldap without questions; its arguments: pan-os-php.php has emptied PH::$args
            PH::resetCliArgs( $argv );
            PH::processCliArgs();
            $util = new LDAPQUERY__( );
        }
        elseif( $type == "config-split" )
        {
            // one entry per object (git on object level); in= / out= are a file or a folder: pan-os-php.php has emptied PH::$args
            PH::resetCliArgs( $argv );
            PH::processCliArgs();
            $util = new CONFIGSPLIT__( );
        }
        elseif( $type == "protocoll-number-download" )
            $util = new PROTOCOLL_NUMBERS__( );

        elseif( $type == "software-remove" )
            $util = new SOFTWAREREMOVE($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "traffic-log" )
            $util = new TRAFFICLOG($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "threat-log" )
            $util = new THREATLOG($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "system-log" )
            $util = new SYSTEMLOG($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "session-browser" )
            $util = new SESSIONBROWSER($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "custom-report" )
            $util = new CUSTOMREPORT($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "gratuitous-arp" )
            $util = new GARPSEND($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "software-download" )
            $util = new SOFTWARE_DOWNLOAD($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "software-preparation" )
            #$util = new SOFTWARE_PREPARATION__($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);
            $util = new SOFTWARE_PREPARATION__( $argv, $argc );

        elseif( $type == "idmz-onboarding" )
            $util = new IDMZ_ONBOARDING__( $argv, $argc );

        elseif( $type == "license" )
            #$util = new SOFTWARE_PREPARATION__($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);
            $util = new LICENSE__( $argv, $argc );

        elseif( $type == "config-download-all" )
            $util = new CONFIG_DOWNLOAD_ALL__($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "spiffy" )
            $util = new SPIFFY__( $argv, $argc );

        elseif( $type == "config-commit" )
            $util = new CONFIG_COMMIT__( $type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "chainguard" )
            $util = new CHAINGUARD__( $type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "html-merger" )
            $util = new HTMLmerger__( $argv, $argc);

        elseif( $type == "tsf" )
            $util = new TSF__( $argv, $argc);

        elseif( $type == "xpath" )
            $util = new XPATH($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "config-section" )
            $util = new CONFIG_SECTION__($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "config-validation" )
            $util = new CONFIG_VALIDATION__($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "master-key" )
            $util = new MASTER_KEY__($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "url-check" )
            $util = new URL_CHECK__($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "scm-tenants" )
            $util = new SCM_TENANTS__($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "config-anonymize" )
            $util = new CONFIG_ANONYMIZE__($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "support-file" || $type == "support-file-read" )
            $util = new SUPPORTFILE__($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "ssh-connector" )
            $util = new SSH_CONNECTOR__( $type, $argv, $argc, $PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "gcp" )
            $util = new GCP($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == 'address'
            || $type == 'service'
            || $type == 'tag'
            || $type == 'schedule'
            || $type == 'variable'
            || $type == 'edl'
            || $type == 'region'
            || $type == 'securityprofilegroup'
            || $type == 'application'
            || $type == 'threat'
            || $type == 'threat-rule'
            || $type == 'dns-rule'
            || $type == 'log-profile'
        )
            $util = new UTIL($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        elseif( $type == "vendor-migration" )
        {
            // the 3rd party parsers come from a migration plug-in (a folder, or a licensed package)
            $vendor = null;
            foreach( $argv as $a )
                if( is_string( $a ) && stripos( $a, 'vendor=' ) === 0 )
                    $vendor = strtolower( substr( $a, 7 ) );
            $why = self::migrationLoad( $vendor );
            if( $why !== null )
                derr( $why, null, FALSE );
            $util = new CONVERTER($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);
        }

        elseif( $type == "appid-toolbox" )
        {
            $why = self::appidToolboxLoad();
            if( $why !== null )
                derr( $why, null, FALSE );
            $util = new AppIDToolbox($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);
        }

        elseif( $type == "rule-compare" )
            $util = new RULE_COMPARE($type, $argv, $argc,$PHP_FILE." type=".$type, $_supportedArguments, $_usageMsg, $projectfolder);

        $util->endOfScript();

        return $util;
    }

    /**
     * the aliases of an action argument for characters that can not be written in it
     * ("," separates the arguments, ":" the action from them, "/" the actions):
     * $$comma$$ $$forwardslash$$ $$colon$$ $$pipe$$ $$newline$$ $$space$$
     */
    public static function textAliases( string $text ): string
    {
        return str_replace(
            array( '$$comma$$', '$$forwardslash$$', '$$colon$$', '$$pipe$$', '$$newline$$', '$$space$$' ),
            array( ',', '/', ':', '|', "\n", ' ' ), $text );
    }

    public static function find_string_between($line, $needle1, $needle2 = "--END--")
    {
        $needle_length = strlen($needle1);
        $pos1 = strpos($line, $needle1);

        if( $needle2 !== "--END--" )
            $pos2 = strpos($line, $needle2);
        else
            $pos2 = strlen($line);

        $finding = substr($line, $pos1 + $needle_length, $pos2 - ($pos1 + $needle_length));

        return $finding;
    }

    /**
     * the name of the timezone of the system, e.g. Europe/Berlin: environment TZ, else the link /etc/localtime ( Linux,
     * macOS ), else /etc/timezone. Null: none of them says it ( Windows, TZ as a rule like CET-1CEST )
     */
    public static function systemTimezoneName(): ?string
    {
        $names = array( ltrim( (string)getenv( 'TZ' ), ':' ) );
        if( $names[0] === '' && DIRECTORY_SEPARATOR === '/' )
        {
            $link = is_link( '/etc/localtime' ) ? (string)readlink( '/etc/localtime' ) : '';
            if( preg_match( '#/zoneinfo[^/]*/(?:posix/|right/)?(.+)$#', $link, $m ) )
                $names[] = $m[1];
            if( is_file( '/etc/timezone' ) && is_readable( '/etc/timezone' ) )
                $names[] = trim( (string)file_get_contents( '/etc/timezone' ) );
        }
        foreach( $names as $name )
            // an abbreviation ( IST, CST ) is not a name: more than one timezone can have it
            if( $name === 'UTC' || $name === 'Etc/UTC' )
                return 'UTC';
            elseif( strpos( $name, '/' ) !== FALSE && in_array( $name, timezone_identifiers_list( DateTimeZone::ALL_WITH_BC ), TRUE ) )
                return $name;
        return null;
    }

    /**
     * the timezone of the system for every date of a run ( pan_php_framework.php starts with UTC ); the timezone of a
     * loaded configuration replaces it later. The name of the timezone, else a guess from its abbreviation, else GMT
     */
    public static function setSystemTimezone(): void
    {
        $name = self::systemTimezoneName();
        if( $name !== null )
        {
            date_default_timezone_set( $name );
            return;
        }

        if( strtoupper( substr( PHP_OS, 0, 3 ) ) === 'WIN' )
        {
            $system_timezone = '';
            foreach( explode( ' ', (string)exec( 'tzutil /g' ) ) as $t )
                $system_timezone .= substr( $t, 0, 1 );
            $system_timezone = strtoupper( $system_timezone );
        }
        else
            $system_timezone = (string)exec( 'date +%Z' );

        $timezone_name = timezone_name_from_abbr( $system_timezone );
        if( !$timezone_name )
            $timezone_name = "GMT";
        self::enableExceptionSupport();
        try
        {
            date_default_timezone_set( $timezone_name );
        }
        catch( Exception $e )
        {
            $timezone_backward = self::timezone_backward_migration( $timezone_name );
            if( $timezone_backward !== null )
                date_default_timezone_set( $timezone_backward );
        }
        self::disableExceptionSupport();
    }

    public static function timezone_backward_migration( $timezoneID )
    {
        $timezone_backward = array();
        $filename = dirname(__FILE__) . '/timezone/timezone_backward.json';

        $json = file_get_contents($filename);

        $timezone_backward = json_decode($json,true);
        #print_r( $timezone_backward );

        if( isset( $timezone_backward[$timezoneID] ) )
            return $timezone_backward[$timezoneID];

        return null;
    }

    public static function getBPjsonFile( )
    {
        if( PH::$shadow_bp_jsonfile == null )
        {
            $filename = PH::$shadow_bp_jsonfilename;

            $JSONarray = file_get_contents( $filename);

            if( $JSONarray === false )
                derr("cannot open file '{$filename}");

            $details = json_decode($JSONarray, true);

            if( $details === null )
                derr( "invalid JSON file provided", null, FALSE );

            PH::$shadow_bp_jsonfile = $details;
        }
        else
            $details = PH::$shadow_bp_jsonfile;

        return $details;
    }

    /**
     * Combine BP / visibility results: one FALSE fails; null (not listed in the BP JSON, not checked) is no statement.
     * @param array $results bool|null each
     * @return bool|null FALSE: one failed; TRUE: none failed, at least one checked; null: nothing checked (N/A)
     */
    public static function bpCombine( array $results ): ?bool
    {
        $ret = null;
        foreach( $results as $result )
        {
            if( $result === FALSE )
                return FALSE;
            if( $result !== null )
                $ret = TRUE;
        }
        return $ret;
    }

    /**
     * Removes the components of the BPA diagram ( $stdoutarray['percentage'][adoption|visibility|best-practice] ) that
     * the BP JSON does not include: 'included-in-bpa' false, or not named there at all.
     */
    public static function validateIncludedInBPA( &$stdoutarray )
    {
        PH::getBPjsonFile();
        $tmp_array_bpa = array( 'adoption', 'visibility', 'best-practice' );
        foreach( $tmp_array_bpa as $bpa_key )
        {
            foreach( array_keys($stdoutarray['percentage'][$bpa_key]) as $value_key )
            {
                $tmp_key = str_replace( "/", "_", $value_key );
                if( isset( PH::$shadow_bp_jsonfile['included-in-bpa'][$bpa_key][$tmp_key] ) )
                {
                    if( PH::$shadow_bp_jsonfile['included-in-bpa'][$bpa_key][$tmp_key] === false )
                        unset( $stdoutarray['percentage'][$bpa_key][$value_key] );
                }
                else
                    unset( $stdoutarray['percentage'][$bpa_key][$value_key] );

            }
        }
    }


    /*
    public static function stats_remove_zero_arrays(array &$data): void
    {
        // Iterate through the array. We use a reference ($data) to allow modification (unsetting).
        foreach ($data as $key => $value)
        {

            // 1. Check if the current value is a nested array (e.g., a rule type or object type).
            if (is_array($value))
            {
                $sum = 0;

                // 2. Iterate through the nested array to sum up all numeric counts.
                // Since the counts are non-negative, if the total sum is 0, every count must be 0.
                foreach ($value as $sub_value)
                {
                    if (is_numeric($sub_value))
                    {
                        // Use intval() to ensure only the integer part is summed, though typecasting
                        // is not strictly necessary for simple integers.
                        $sum += (int)$sub_value;
                    }
                }

                // 3. If the total sum is 0, all child key values were 0. Remove the main key.
                if ($sum === 0) {
                    unset($data[$key]);
                }
            }
        }
    }
    */

    public static function stats_remove_zero_arrays(array &$data): void
    {
        // Iterate through the array. We use a reference ($data) to allow modification (unsetting).
        foreach ($data as $key => $value) {

            // 1. Check if the current value is a nested array (e.g., rule type with DG/shared counts, or objects with multiple counts).
            if (is_array($value)) {
                $sum = 0;

                // Iterate through the nested array to sum up all numeric counts.
                foreach ($value as $sub_value) {
                    if (is_numeric($sub_value)) {
                        // Use intval() to ensure only the integer part is summed.
                        $sum += (int)$sub_value;
                    }
                }

                // If the total sum is 0, all child key values were 0. Remove the main key.
                if ($sum === 0) {
                    unset($data[$key]);
                }
            }
            // 2. Check if the current value is a direct numeric counter that is 0 (e.g., 'qos rules' => 0).
            elseif (is_numeric($value) && (int)$value === 0) {
                // If the value is numeric and is 0, remove the main key.
                unset($data[$key]);
            }
            // Values that are non-numeric strings or non-zero numbers are automatically kept.
        }

        if( count( array_keys($data) ) == 3)
            $data = array();
    }

    public static function panosphp_htmlspecialchars( $string )
    {
        // ( null or a value that is no text: an empty text - htmlspecialchars( null ) is deprecated )
        if( !is_scalar($string) )
            return '';
        return htmlspecialchars( (string)$string, ENT_QUOTES|ENT_XML1, 'UTF-8' );
    }
}
