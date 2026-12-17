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
 * PANW data source: the training credits estimator of Palo Alto Networks (www.paloaltonetworks.com, the public page
 * "Training Credits Estimator"). The page holds its values in a script of the page (an object literal: the learning
 * subscription, the instructor-led courses with days and credits, the certification vouchers per tier) and estimates
 * the price as credits x the price of a credit. Cached: data/training.json - one row per item; the calculator: seats
 * per item -> credits, the price (USD) as the page estimates it.
 */
class PanwDataTrainingCredits extends PanwDataSource
{
    const HOST = 'www.paloaltonetworks.com';
    const URL = 'https://www.paloaltonetworks.com/resources/tools/training-credits-estimator';
    const CERT_URL = 'https://www.paloaltonetworks.com/services/education/certification';
    const KINDS = array( 'subscription' => 'Learning subscription', 'course' => 'Instructor-led training', 'certification' => 'Certification voucher' );

    public function id(): string
    {
        return 'training-credits';
    }

    public function title(): string
    {
        return 'Credits estimator - Training';
    }

    public function group(): string
    {
        return 'Credits estimators';
    }

    public function label(): string
    {
        return 'Training';
    }

    public function description(): string
    {
        return 'The training credits estimator of Palo Alto Networks: the learning subscription, the instructor-led courses (days, credits) '
            . 'and the certification vouchers - and its calculation: seats per item -> training credits and their estimated price.';
    }

    public function hosts(): array
    {
        return array( self::HOST );
    }

    public function columns(): array
    {
        return array( 'kind' => 'Kind', 'id' => 'ID', 'name' => 'Name', 'category' => 'Category', 'days' => 'Days', 'credits' => 'Credits per seat',
            'usd' => 'Estimated USD per seat', 'url' => 'Page' );
    }

    public function filters(): array
    {
        return array(
            'kind' => array( 'label' => 'Kind', 'kind' => 'choice', 'choices' => array_values( self::KINDS ) ),
            'category' => array( 'label' => 'Category', 'kind' => 'text' ),
            'q' => array( 'label' => 'Search (e.g. EDU-210, XSIAM, Architect)', 'kind' => 'text' ),
        );
    }

    public function update( string $dir, callable $fetch, array $opt, callable $log, ?array $old ): array
    {
        $url = (string)( $opt['start'][0] ?? self::URL );
        $d = self::parse( $fetch( $url ) );
        $warnings = array();
        if( $d['usd_per_credit'] === null )
            $warnings[] = 'the price of a credit was not found on the page - no estimated price';
        $this->writeData( $dir, 'training', array( 'url' => self::URL, 'fetched' => time() ) + $d );
        $log( count( $d['items'] ) . ' items' );
        return array( 'rows' => count( $d['items'] ), 'warnings' => $warnings );
    }

    /**
     * the values of the page: array( 'items' => list of array( id, kind, code, name, category, family, tier, days,
     * credits, url ), 'usd_per_credit' ). RuntimeException when the script of the page is not found / not read.
     */
    public static function parse( string $html ): array
    {
        $p = strpos( $html, 'function estimatorApp' );
        if( $p === FALSE )
            throw new RuntimeException( self::URL . ': the script of the estimator was not found (the page may have changed)' );
        $end = strpos( $html, '</script>', $p );
        $js = substr( $html, $p, $end === FALSE ? null : $end - $p );
        $get = function( string $name ) use ( $js ) {
            if( !preg_match( '/\b' . preg_quote( $name, '/' ) . '\s*:\s*/', $js, $m, PREG_OFFSET_CAPTURE ) )
                throw new RuntimeException( self::URL . ': ' . $name . ' was not found in the script (the page may have changed)' );
            $pos = $m[0][1] + strlen( $m[0][0] );
            try
            {
                return PanwJsLiteral::parse( $js, $pos );
            }
            catch( InvalidArgumentException $e )
            {
                throw new RuntimeException( self::URL . ': ' . $name . ' - ' . $e->getMessage() . ' (the page may have changed)' );
            }
        };
        $https = function( $u ): string { return is_string( $u ) && preg_match( '#^https://[^\s"<>]+$#', $u ) ? $u : ''; };
        $items = array();
        $sub = $get( 'learningSubscription' );
        if( !is_array( $sub ) || !is_numeric( $sub['credits'] ?? null ) )
            throw new RuntimeException( self::URL . ': learningSubscription has no credits (the page may have changed)' );
        $items[] = array( 'id' => 'learning-subscription', 'kind' => 'subscription', 'code' => '', 'name' => (string)( $sub['name'] ?? 'Learning Subscription' ),
            'category' => '', 'family' => '', 'tier' => '', 'days' => '', 'credits' => $sub['credits'] + 0, 'url' => self::URL );
        foreach( (array)$get( 'courses' ) as $c )
        {
            if( !is_array( $c ) || !is_numeric( $c['credits'] ?? null ) || !is_string( $c['id'] ?? null ) )
                throw new RuntimeException( self::URL . ': a course without id / credits (the page may have changed)' );
            $items[] = array( 'id' => $c['id'], 'kind' => 'course', 'code' => (string)( $c['code'] ?? '' ), 'name' => trim( (string)( $c['code'] ?? '' ) . ' ' . (string)( $c['name'] ?? '' ) ),
                'category' => (string)( $c['category'] ?? '' ), 'family' => (string)( $c['family'] ?? '' ), 'tier' => '',
                'days' => is_numeric( $c['duration'] ?? null ) ? $c['duration'] + 0 : '', 'credits' => $c['credits'] + 0, 'url' => $https( $c['link'] ?? null ) );
        }
        foreach( (array)$get( 'certificationTiers' ) as $t )
        {
            if( !is_array( $t ) || !is_numeric( $t['cost'] ?? null ) )
                throw new RuntimeException( self::URL . ': a certification tier without cost (the page may have changed)' );
            foreach( (array)( $t['certs'] ?? array() ) as $c )
                if( is_array( $c ) && is_string( $c['id'] ?? null ) )
                    $items[] = array( 'id' => $c['id'], 'kind' => 'certification', 'code' => '', 'name' => (string)( $c['name'] ?? '' ) . ' (' . (string)( $t['tier'] ?? '' ) . ')',
                        'category' => (string)( $c['category'] ?? $c['family'] ?? '' ), 'family' => (string)( $c['family'] ?? '' ), 'tier' => (string)( $t['tier'] ?? '' ),
                        'days' => '', 'credits' => $t['cost'] + 0, 'url' => $https( $c['link'] ?? null ) ?: self::CERT_URL );
        }
        $ids = array_column( $items, 'id' );
        if( count( $ids ) !== count( array_unique( $ids ) ) || count( $items ) < 3 )
            throw new RuntimeException( self::URL . ': the items have no unique ids (the page may have changed)' );
        // the estimated price: credits x a number (estimatedUsd of the page)
        $usd = null;
        if( preg_match( '/estimatedUsd\s*:\s*this\.calculateTotalCredits\(\)\s*\*\s*(\d+(?:\.\d+)?)/', $js, $m ) )
            $usd = $m[1] + 0;
        return array( 'items' => $items, 'usd_per_credit' => $usd );
    }

    private function data( string $dir ): array
    {
        $d = $this->readData( $dir, 'training' );
        if( !is_array( $d['items'] ?? null ) )
            throw new RuntimeException( 'training-credits: no data - type=panw-data source=training-credits update' );
        return $d;
    }

    public function allRows( string $dir ): array
    {
        $d = $this->readData( $dir, 'training' );
        $usd = is_numeric( $d['usd_per_credit'] ?? null ) ? (float)$d['usd_per_credit'] : null;
        $rows = array();
        foreach( (array)( $d['items'] ?? array() ) as $i )
            if( is_array( $i ) )
                $rows[] = array( 'kind' => self::KINDS[$i['kind']] ?? (string)$i['kind'], 'id' => (string)$i['id'], 'name' => (string)$i['name'],
                    'category' => (string)$i['category'], 'days' => (string)$i['days'], 'credits' => $i['credits'],
                    'usd' => $usd === null ? '' : round( (float)$i['credits'] * $usd, 2 ), 'url' => (string)$i['url'] );
        return $rows;
    }

    public function calcForm( ?string $dir ): array
    {
        $choices = array();
        if( $dir !== null )
        {
            $d = $this->readData( $dir, 'training' );
            foreach( (array)( $d['items'] ?? array() ) as $i )
                if( is_array( $i ) )
                    $choices[] = array( 'value' => (string)$i['id'], 'label' => (string)$i['name'] . ' - ' . ( $i['credits'] + 0 ) . ' credits'
                        . ( $i['days'] !== '' ? ', ' . $i['days'] . ' days' : '' ),
                        'group' => self::KINDS[$i['kind']] ?? (string)$i['kind'] );
        }
        return array( 'seats' => array( 'label' => 'Seats per item', 'kind' => 'counts', 'choices' => $choices, 'default' => array(), 'max' => 100000,
            'help' => 'command line: seats=<id>:<seats>,… (the IDs of the table, e.g. learning-subscription:5,c1:2)' ) );
    }

    public function calculate( string $dir, array $in ): array
    {
        $d = $this->data( $dir );
        $usd = is_numeric( $d['usd_per_credit'] ?? null ) ? (float)$d['usd_per_credit'] : null;
        $byId = array();
        foreach( $d['items'] as $i )
            $byId[$i['id']] = $i;
        $rows = array();
        $total = 0.0;
        $kinds = array();
        // in the order of the page (subscription, courses, certifications)
        foreach( $d['items'] as $i )
        {
            $n = (int)( $in['seats'][$i['id']] ?? 0 );
            if( $n <= 0 )
                continue;
            $credits = $n * (float)$i['credits'];
            $total += $credits;
            $kinds[$i['kind']] = TRUE;
            $rows[] = array( 'kind' => self::KINDS[$i['kind']] ?? $i['kind'], 'item' => $i['name'], 'seats' => $n, 'per_seat' => $i['credits'],
                'credits' => round( $credits, 2 ), 'usd' => $usd === null ? '' : round( $credits * $usd, 2 ) );
        }
        $rows[] = array( 'kind' => '', 'item' => 'Total', 'seats' => array_sum( array_column( $rows, 'seats' ) ), 'per_seat' => '', 'credits' => round( $total, 2 ),
            'usd' => $usd === null ? '' : round( $total * $usd, 2 ) );
        $warn = array();
        if( $total == 0 )
            $warn[] = 'no seats: seats=<id>:<seats> (e.g. learning-subscription:5)';
        return array(
            'title' => 'Training credits',
            'columns' => array( 'kind' => 'Kind', 'item' => 'Item', 'seats' => 'Seats', 'per_seat' => 'Credits per seat', 'credits' => 'Credits', 'usd' => 'Estimated USD' ),
            'rows' => $rows,
            'summary' => array_values( array_filter( array(
                array( 'label' => 'Training credits', 'value' => rtrim( rtrim( number_format( $total, 2, '.', '' ), '0' ), '.' ) ),
                $usd === null ? null : array( 'label' => 'Estimated price (USD, ' . $usd . ' per credit as the page)', 'value' => '$' . number_format( $total * $usd, 2, '.', ',' ) ),
                isset( $kinds['subscription'] ) && isset( $kinds['course'] ) ? array( 'label' => 'Strategy', 'value' => 'hybrid: learning subscription and instructor-led training' ) : null,
            ) ) ),
            'warnings' => $warn,
        );
    }
}

/**
 * a JavaScript object / array literal of a page read as PHP data (the values of a page held in a script): objects
 * (keys: names or strings), arrays, strings ('…', "…", `…` without ${}), numbers, true / false / null / undefined,
 * comments, a comma at the end of a list. Nothing is run. Anything else: InvalidArgumentException.
 */
class PanwJsLiteral
{
    const MAX_DEPTH = 40;

    /** the value at $pos of $js; $pos: after it */
    public static function parse( string $js, int &$pos, int $depth = 0 )
    {
        if( $depth > self::MAX_DEPTH )
            throw new InvalidArgumentException( 'nested too deep' );
        self::space( $js, $pos );
        $ch = $js[$pos] ?? '';
        if( $ch === '{' )
        {
            $pos++;
            $out = array();
            while( TRUE )
            {
                self::space( $js, $pos );
                if( ( $js[$pos] ?? '' ) === '}' )
                {
                    $pos++;
                    return $out;
                }
                $c = $js[$pos] ?? '';
                if( $c === '"' || $c === "'" )
                    $key = self::str( $js, $pos );
                elseif( preg_match( '/\G[A-Za-z_$][A-Za-z0-9_$]*|\G\d+/', $js, $m, 0, $pos ) )
                {
                    $key = $m[0];
                    $pos += strlen( $m[0] );
                }
                else
                    throw new InvalidArgumentException( 'no key at ' . $pos );
                self::space( $js, $pos );
                if( ( $js[$pos] ?? '' ) !== ':' )
                    throw new InvalidArgumentException( 'no ":" after ' . $key );
                $pos++;
                $out[$key] = self::parse( $js, $pos, $depth + 1 );
                self::space( $js, $pos );
                if( ( $js[$pos] ?? '' ) === ',' )
                    $pos++;
                elseif( ( $js[$pos] ?? '' ) !== '}' )
                    throw new InvalidArgumentException( 'no "," or "}" at ' . $pos );
            }
        }
        if( $ch === '[' )
        {
            $pos++;
            $out = array();
            while( TRUE )
            {
                self::space( $js, $pos );
                if( ( $js[$pos] ?? '' ) === ']' )
                {
                    $pos++;
                    return $out;
                }
                $out[] = self::parse( $js, $pos, $depth + 1 );
                self::space( $js, $pos );
                if( ( $js[$pos] ?? '' ) === ',' )
                    $pos++;
                elseif( ( $js[$pos] ?? '' ) !== ']' )
                    throw new InvalidArgumentException( 'no "," or "]" at ' . $pos );
            }
        }
        if( $ch === '"' || $ch === "'" || $ch === '`' )
            return self::str( $js, $pos );
        if( preg_match( '/\G-?(\d+\.?\d*|\.\d+)([eE][-+]?\d+)?/', $js, $m, 0, $pos ) )
        {
            $pos += strlen( $m[0] );
            return $m[0] + 0;
        }
        foreach( array( 'true' => TRUE, 'false' => FALSE, 'null' => null, 'undefined' => null ) as $w => $v )
            if( substr( $js, $pos, strlen( $w ) ) === $w && !preg_match( '/[A-Za-z0-9_$]/', $js[$pos + strlen( $w )] ?? '' ) )
            {
                $pos += strlen( $w );
                return $v;
            }
        throw new InvalidArgumentException( 'no value at ' . $pos . ' ("' . substr( $js, $pos, 20 ) . '")' );
    }

    private static function space( string $js, int &$pos ): void
    {
        while( preg_match( '#\G(\s+|//[^\n]*|/\*.*?\*/)#s', $js, $m, 0, $pos ) && $m[0] !== '' )
            $pos += strlen( $m[0] );
    }

    private static function str( string $js, int &$pos ): string
    {
        $q = $js[$pos];
        $pos++;
        $out = '';
        $n = strlen( $js );
        while( $pos < $n )
        {
            $c = $js[$pos];
            if( $c === $q )
            {
                $pos++;
                return $out;
            }
            if( $q === '`' && $c === '$' && ( $js[$pos + 1] ?? '' ) === '{' )
                throw new InvalidArgumentException( 'a template string with ${} at ' . $pos );
            if( $c === '\\' )
            {
                $e = $js[$pos + 1] ?? '';
                $pos += 2;
                if( $e === 'n' ) $out .= "\n";
                elseif( $e === 't' ) $out .= "\t";
                elseif( $e === 'r' ) $out .= "\r";
                elseif( $e === 'u' && preg_match( '/\G[0-9A-Fa-f]{4}/', $js, $m, 0, $pos ) )
                {
                    $out .= mb_chr( hexdec( $m[0] ), 'UTF-8' );
                    $pos += 4;
                }
                elseif( $e === "\n" ) {}
                else $out .= $e;
                continue;
            }
            if( $c === "\n" && $q !== '`' )
                throw new InvalidArgumentException( 'a line break in a string at ' . $pos );
            $out .= $c;
            $pos++;
        }
        throw new InvalidArgumentException( 'a string without end' );
    }
}
