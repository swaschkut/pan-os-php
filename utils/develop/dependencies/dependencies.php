<?php
/**
 * ISC License - see LICENSE
 *
 * Which PHP extension, which Python module is used by which file of pan-os-php - for READMEdependencies.md (the part between
 * the two marks) and tests/test_dependencies.php.
 *
 *   php utils/develop/dependencies/dependencies.php            prints the tables
 *   php utils/develop/dependencies/dependencies.php write      writes them into READMEdependencies.md
 *   php utils/develop/dependencies/dependencies.php <folder>   the tables of another folder, e.g. a plug-in repository
 *
 * PHP: the functions and classes a file calls (tokens, no comments), looked up in the extensions loaded now. An extension that
 * is not loaded is not seen: run it in the docker image. Not listed: what every PHP has (core, standard, pcre, json, date,
 * spl, hash, ctype, filter, random, reflection).
 */
class PanosphpDependencies
{
    const BEGIN = '<!-- made by utils/develop/dependencies/dependencies.php write: do not edit from here -->';
    const END = '<!-- to here -->';
    /** always in PHP */
    const ALWAYS = array( 'core', 'standard', 'pcre', 'json', 'date', 'spl', 'hash', 'ctype', 'filter', 'random', 'reflection', 'lexbor', 'uri', 'zend opcache', 'phar' );
    /** the extensions the tables need loaded (the docker image has them) */
    const WANTED = array( 'bcmath', 'curl', 'dom', 'ffi', 'gd', 'iconv', 'ldap', 'libxml', 'mbstring', 'openssl', 'pcntl', 'pdo', 'pdo_sqlite', 'posix', 'session', 'simplexml', 'sodium', 'xmlreader', 'zip', 'zlib' );
    /** Python modules that come with Python */
    const PYTHON_OWN = array( 'os', 're', 'sys', 'io', 'json', 'logging', 'time', 'base64', 'gzip', 'hashlib', 'subprocess', 'datetime', 'collections', 'pathlib', 'argparse', 'csv', 'math' );

    /** @return string[] wanted extensions this PHP does not have */
    public static function missing(): array
    {
        return array_values( array_filter( self::WANTED, function( $e ) { return !extension_loaded( $e ); } ) );
    }

    /** @return string[] files of the folder (relative), without vendor/, .git/ and tests/ */
    private static function files( string $root, string $suffix ): array
    {
        $out = array();
        foreach( new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $root, FilesystemIterator::SKIP_DOTS ) ) as $f )
        {
            $p = str_replace( '\\', '/', substr( (string)$f, strlen( $root ) + 1 ) );
            if( substr( $p, -strlen( $suffix ) ) === $suffix && !preg_match( '#(^|/)(vendor|\.git|tests|git-php)/#', $p ) )
                $out[] = $p;
        }
        sort( $out, SORT_STRING );
        return $out;
    }

    /** @return array extension => files that call it */
    public static function php( string $root ): array
    {
        $functions = array();
        $classes = array();
        foreach( get_loaded_extensions() as $e )
        {
            if( in_array( strtolower( $e ), self::ALWAYS, TRUE ) )
                continue;
            $r = new ReflectionExtension( $e );
            foreach( $r->getFunctions() as $n => $f )
                $functions[strtolower( $n )] = strtolower( $e );
            foreach( $r->getClassNames() as $c )
                $classes[strtolower( $c )] = strtolower( $e );
        }
        $out = array();
        foreach( self::files( $root, '.php' ) as $p )
        {
            $code = (string)file_get_contents( $root . '/' . $p );
            $t = array();
            foreach( token_get_all( $code ) as $x )
                if( !is_array( $x ) || !in_array( $x[0], array( T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ), TRUE ) )
                    $t[] = $x;
            foreach( $t as $i => $x )
            {
                if( !is_array( $x ) || !in_array( $x[0], array( T_STRING, T_NAME_FULLY_QUALIFIED ), TRUE ) )
                    continue;
                $name = strtolower( ltrim( $x[1], '\\' ) );
                $before = $t[$i - 1] ?? null;
                $before = is_array( $before ) ? $before[0] : $before;
                $after = $t[$i + 1] ?? null;
                if( $after === '(' && isset( $functions[$name] ) && !in_array( $before, array( T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON, T_FUNCTION, T_NEW ), TRUE ) )
                    $out[$functions[$name]][$p] = TRUE;
                elseif( isset( $classes[$name] ) && ( in_array( $before, array( T_NEW, T_INSTANCEOF, T_EXTENDS, T_IMPLEMENTS ), TRUE ) || ( is_array( $after ) && $after[0] === T_DOUBLE_COLON ) ) )
                    $out[$classes[$name]][$p] = TRUE;
            }
            // the driver of a PDO database is in a text
            if( isset( $out['pdo'][$p] ) && strpos( $code, 'sqlite:' ) !== FALSE )
                $out['pdo_sqlite'][$p] = TRUE;
        }
        ksort( $out );
        return array_map( 'array_keys', $out );
    }

    /** @return array Python module => files that import it (without the modules of Python itself) */
    public static function python( string $root ): array
    {
        $out = array();
        foreach( self::files( $root, '.py' ) as $p )
            if( preg_match_all( '/^\s*(?:import\s+(.+)|from\s+([\w.]+)\s+import\b)/m', (string)file_get_contents( $root . '/' . $p ), $m, PREG_SET_ORDER ) )
                foreach( $m as $x )
                    foreach( isset( $x[2] ) ? array( $x[2] ) : explode( ',', $x[1] ) as $name )
                    {
                        $name = (string)preg_replace( '/[\s.#].*$/s', '', trim( $name ) );
                        if( $name !== '' && !in_array( $name, self::PYTHON_OWN, TRUE ) )
                            $out[$name][$p] = TRUE;
                    }
        ksort( $out );
        return array_map( 'array_keys', $out );
    }

    /** the tables as Markdown; more than $max files: only their folders */
    public static function markdown( string $root, int $max = 40 ): string
    {
        $o = "### PHP extension → files\n\n| Extension | Files |\n|---|---|\n";
        foreach( self::php( $root ) as $e => $files )
        {
            if( count( $files ) > $max )
            {
                $n = array();
                foreach( $files as $f )
                    $n['`' . implode( '/', array_slice( explode( '/', dirname( $f ) ), 0, 2 ) ) . '/`'] = TRUE;
                ksort( $n );
                $o .= '| `' . $e . '` | many: ' . implode( ', ', array_keys( $n ) ) . " |\n";
            }
            else
                $o .= '| `' . $e . '` | ' . implode( ', ', array_map( function( $f ) { return '`' . $f . '`'; }, $files ) ) . " |\n";
        }
        $o .= "\n### Python module → files\n\n| Module | Files |\n|---|---|\n";
        foreach( self::python( $root ) as $m => $files )
            $o .= '| `' . $m . '` | ' . implode( ', ', array_map( function( $f ) { return '`' . $f . '`'; }, $files ) ) . " |\n";
        return $o;
    }

    /** the file with the new tables between the marks */
    public static function replaced( string $text, string $tables ): string
    {
        $a = strpos( $text, self::BEGIN );
        $b = strpos( $text, self::END );
        if( $a === FALSE || $b === FALSE )
            throw new RuntimeException( 'the marks are missing' );
        return substr( $text, 0, $a + strlen( self::BEGIN ) ) . "\n\n" . $tables . "\n" . substr( $text, $b );
    }
}

if( realpath( (string)( $_SERVER['SCRIPT_FILENAME'] ?? '' ) ) === __FILE__ )
{
    if( PanosphpDependencies::missing() !== array() )
    {
        fwrite( STDERR, 'not loaded in this PHP, so not seen in the code: ' . implode( ', ', PanosphpDependencies::missing() ) . " - run it in the docker image\n" );
        if( ( $argv[1] ?? '' ) === 'write' )
            exit( 1 );
    }
    $root = dirname( __DIR__, 3 );
    if( ( $argv[1] ?? '' ) === 'write' )
        file_put_contents( $root . '/READMEdependencies.md', PanosphpDependencies::replaced( (string)file_get_contents( $root . '/READMEdependencies.md' ), PanosphpDependencies::markdown( $root ) ) );
    else
        echo PanosphpDependencies::markdown( isset( $argv[1] ) ? rtrim( $argv[1], '/' ) : $root );
}
