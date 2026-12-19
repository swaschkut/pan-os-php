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
 * JsonLogic ( jsonlogic.com ): a rule as data - {"operator": [arguments]} - evaluated against data.
 *
 * The check language of pan-os-php type=config-validation, and the form of the best practice checks of Strata Cloud
 * Manager ( lib/resources/scm/scm-bp-checks.json, "logic_expression" ): every operator those checks use is here.
 *
 *   JsonLogic::apply( array( '>=' => array( array( 'var' => 'value' ), 12 ) ), array( 'value' => '14' ) )   // TRUE
 *
 * Values of a configuration are text: "60" and 60 are equal, and are compared as numbers by < <= > >=.
 * An operator that is not known is an error ( JsonLogicException ) - never silently true or false.
 */
class JsonLogicException extends Exception
{
}

class JsonLogic
{
    /** every operator apply() knows */
    const OPERATORS = array( 'var', 'missing', 'missing_some', 'if', '?:', '==', '===', '!=', '!==', '!', '!!', 'and', 'or', '>', '>=', '<', '<=', 'max', 'min', '+', '-', '*', '/', '%',
        'in', 'notin', 'anyin', 'contains', 'not_contains', 'like', 'cat', 'substr', 'len', 'merge', 'some', 'all', 'none', 'map', 'filter' );

    /** a rule is {"<operator>": ...} - one key; everything else is a value */
    public static function isLogic( $v )
    {
        return is_array($v) && count($v) == 1 && is_string(key($v)) && !self::isList($v);
    }

    private static function isList( $v )
    {
        return is_array($v) && ( $v === array() || array_keys($v) === range(0, count($v) - 1) );
    }

    /** JsonLogic: false, null, 0, "", [] are false - "0" is true */
    public static function truthy( $v )
    {
        if( is_array($v) )
            return count($v) > 0;
        if( is_string($v) )
            return $v !== '';
        return (bool)$v;
    }

    private static function isNumber( $v )
    {
        return is_int($v) || is_float($v) || ( is_string($v) && is_numeric(trim($v)) );
    }

    /** "60" == 60, "yes" == "yes", true == true; lists / objects: the same content */
    public static function looseEquals( $a, $b )
    {
        if( is_array($a) || is_array($b) )
            return is_array($a) && is_array($b) && json_encode($a) === json_encode($b);
        if( $a === null || $b === null )
            return $a === $b;
        if( is_bool($a) || is_bool($b) )
            return is_bool($a) && is_bool($b) ? $a === $b : self::truthy($a) === self::truthy($b);
        if( self::isNumber($a) && self::isNumber($b) )
            return (float)$a == (float)$b;
        return (string)$a === (string)$b;
    }

    private static function number( $v, $op )
    {
        if( !self::isNumber($v) )
            throw new JsonLogicException( "'" . $op . "' needs numbers, got " . json_encode($v) );
        return (float)$v;
    }

    /** value of a dotted path in the data; null when it is not there */
    public static function get( $data, $path )
    {
        if( $path === '' || $path === null )
            return $data;
        foreach( explode( '.', (string)$path ) as $p )
        {
            if( !is_array($data) || !array_key_exists($p, $data) )
                return null;
            $data = $data[$p];
        }
        return $data;
    }

    private static function containsValue( $haystack, $needle )
    {
        if( is_array($haystack) )
        {
            foreach( $haystack as $x )
                if( self::looseEquals( $x, $needle ) )
                    return TRUE;
            return FALSE;
        }
        if( $haystack === null || is_array($needle) || $needle === null )
            return FALSE;
        return (string)$needle === '' ? TRUE : strpos( (string)$haystack, (string)$needle ) !== FALSE;
    }

    /**
     * @param mixed $logic a rule, or a value
     * @param mixed $data
     * @return mixed
     * @throws JsonLogicException
     */
    public static function apply( $logic, $data = array() )
    {
        if( self::isList($logic) )
        {
            $out = array();
            foreach( $logic as $x )
                $out[] = self::apply( $x, $data );
            return $out;
        }
        if( !self::isLogic($logic) )
            return $logic;

        $op = key($logic);
        $args = $logic[$op];
        if( !self::isList($args) )
            $args = array( $args );

        // operators that do not evaluate all their arguments first
        switch( $op )
        {
            case 'if':
            case '?:':
                for( $i = 0; $i + 1 < count($args); $i += 2 )
                    if( self::truthy( self::apply( $args[$i], $data ) ) )
                        return self::apply( $args[$i + 1], $data );
                return count($args) % 2 == 1 ? self::apply( $args[count($args) - 1], $data ) : null;
            case 'and':
                $v = TRUE;
                foreach( $args as $a )
                {
                    $v = self::apply( $a, $data );
                    if( !self::truthy($v) )
                        return $v;
                }
                return $v;
            case 'or':
                $v = FALSE;
                foreach( $args as $a )
                {
                    $v = self::apply( $a, $data );
                    if( self::truthy($v) )
                        return $v;
                }
                return $v;
            case 'some':
            case 'all':
            case 'none':
            case 'map':
            case 'filter':
                $list = self::apply( $args[0] ?? array(), $data );
                $test = $args[1] ?? TRUE;
                if( !is_array($list) )
                    $list = $list === null ? array() : array( $list );
                if( $op == 'map' )
                    return array_map( function( $x ) use ( $test ) { return self::apply( $test, $x ); }, array_values($list) );
                if( $op == 'filter' )
                    return array_values( array_filter( $list, function( $x ) use ( $test ) { return self::truthy( self::apply( $test, $x ) ); } ) );
                $hits = 0;
                foreach( $list as $x )
                    $hits += self::truthy( self::apply( $test, $x ) ) ? 1 : 0;
                // JsonLogic: "all" of an empty list is false
                return $op == 'some' ? $hits > 0 : ( $op == 'none' ? $hits == 0 : ( count($list) > 0 && $hits == count($list) ) );
        }

        $v = array();
        foreach( $args as $a )
            $v[] = self::apply( $a, $data );
        $a = $v[0] ?? null;
        $b = $v[1] ?? null;

        switch( $op )
        {
            case 'var':
                $r = self::get( $data, $a );
                return $r === null && array_key_exists(1, $v) ? $b : $r;
            case 'missing':
                $keys = count($v) == 1 && is_array($a) ? $a : $v;
                return array_values( array_filter( $keys, function( $k ) use ( $data ) { $x = self::get( $data, $k ); return $x === null || $x === ''; } ) );
            case 'missing_some':
                $miss = self::apply( array( 'missing' => is_array($b) ? $b : array() ), $data );
                return count( is_array($b) ? $b : array() ) - count($miss) >= (int)$a ? array() : $miss;
            case '==':
                return self::looseEquals( $a, $b );
            case '!=':
                return !self::looseEquals( $a, $b );
            case '===':
                return $a === $b;
            case '!==':
                return $a !== $b;
            case '!':
                return !self::truthy($a);
            case '!!':
                return self::truthy($a);
            case '>':
                return self::number($a, $op) > self::number($b, $op);
            case '>=':
                return self::number($a, $op) >= self::number($b, $op);
            case '<':
            case '<=':
                // three arguments: between ( a < b < c )
                $ok = $op == '<' ? self::number($a, $op) < self::number($b, $op) : self::number($a, $op) <= self::number($b, $op);
                if( $ok && array_key_exists(2, $v) )
                    $ok = $op == '<' ? self::number($b, $op) < self::number($v[2], $op) : self::number($b, $op) <= self::number($v[2], $op);
                return $ok;
            case 'max':
            case 'min':
                $n = array_map( function( $x ) use ( $op ) { return self::number($x, $op); }, count($v) == 1 && is_array($a) ? $a : $v );
                return count($n) == 0 ? null : ( $op == 'max' ? max($n) : min($n) );
            case '+':
                return array_sum( array_map( function( $x ) use ( $op ) { return self::number($x, $op); }, $v ) );
            case '*':
                return array_product( array_map( function( $x ) use ( $op ) { return self::number($x, $op); }, $v ) );
            case '-':
                return count($v) == 1 ? -self::number($a, $op) : self::number($a, $op) - self::number($b, $op);
            case '/':
                if( self::number($b, $op) == 0.0 )
                    throw new JsonLogicException( "division by zero" );
                return self::number($a, $op) / self::number($b, $op);
            case '%':
                if( (int)self::number($b, $op) == 0 )
                    throw new JsonLogicException( "division by zero" );
                return (int)self::number($a, $op) % (int)self::number($b, $op);
            case 'in':
                // {"in": [needle, list or text]}
                return self::containsValue( $b, $a );
            case 'notin':
                return !self::containsValue( $b, $a );
            case 'contains':
                // {"contains": [list or text, needle]} - the variable first ( as Strata Cloud Manager writes it )
                return self::containsValue( $a, $b );
            case 'not_contains':
                return !self::containsValue( $a, $b );
            case 'anyin':
                foreach( is_array($a) ? $a : array( $a ) as $x )
                    if( self::containsValue( $b, $x ) )
                        return TRUE;
                return FALSE;
            case 'like':
                // text against a pattern: * = any text, ? = one character; not case sensitive
                if( $a === null || is_array($a) || is_array($b) )
                    return FALSE;
                return (bool)preg_match( '/^' . str_replace( array( '\*', '\?' ), array( '.*', '.' ), preg_quote( (string)$b, '/' ) ) . '$/is', (string)$a );
            case 'cat':
                return implode( '', array_map( function( $x ) { return is_array($x) ? json_encode($x) : (string)$x; }, $v ) );
            case 'substr':
                return array_key_exists(2, $v) ? substr( (string)$a, (int)$b, (int)$v[2] ) : substr( (string)$a, (int)$b );
            case 'len':
                return is_array($a) ? count($a) : ( $a === null ? 0 : strlen( (string)$a ) );
            case 'merge':
                $out = array();
                foreach( $v as $x )
                    $out = array_merge( $out, is_array($x) ? array_values($x) : array( $x ) );
                return $out;
        }
        throw new JsonLogicException( "operator '" . $op . "' is not known" );
    }

    /** the operators a rule uses ( to check a rule set before it runs ) */
    public static function operatorsOf( $logic, array &$found = array() )
    {
        if( self::isLogic($logic) )
        {
            $found[key($logic)] = TRUE;
            self::operatorsOf( $logic[key($logic)], $found );
        }
        elseif( is_array($logic) )
            foreach( $logic as $x )
                self::operatorsOf( $x, $found );
        return array_keys($found);
    }
}
