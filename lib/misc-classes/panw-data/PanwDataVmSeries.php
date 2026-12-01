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


require_once __DIR__ . '/PanwDataEolSoftware.php';
require_once __DIR__ . '/PanwDataEolHardware.php';

/**
 * PANW data source: the VM-Series models (PA-VM) of Palo Alto Networks - the fixed vCPU models (VM-50 … VM-1000-HV) with
 * capacity (docs: VM-Series Models), system requirements (docs: VM-Series System Requirements) and the end of sale /
 * end of life of the fixed models (End-of-Life Summary, "VM-Series Models"). Values are taken from the tables as they
 * are; what does not fit a column of its own is listed under "Details" (header: value).
 * Cached: data/vm-series.json.
 */
class PanwDataVmSeries extends PanwDataSource
{
    const DOCS = 'docs.paloaltonetworks.com';
    const WWW = 'www.paloaltonetworks.com';
    const MODELS = 'https://docs.paloaltonetworks.com/content/techdocs/en_US/vm-series/activation-and-onboarding/vm-series-models.html';
    const REQUIREMENTS = 'https://docs.paloaltonetworks.com/content/techdocs/en_US/vm-series/activation-and-onboarding/vm-series-models/vm-series-system-requirements.html';
    const MODEL_RE = '/^VM-\d{2,4}(?:-HV)?\b/';

    public function id(): string
    {
        return 'vm-series';
    }

    public function title(): string
    {
        return 'Hardware - PA-VM (VM-Series)';
    }

    public function group(): string
    {
        return 'Hardware';
    }

    public function label(): string
    {
        return 'PA-VM (VM-Series)';
    }

    public function description(): string
    {
        return 'The fixed vCPU models of the VM-Series firewall (PA-VM): vCPUs, memory, disk, sessions, hypervisors and capacity from the '
            . 'VM-Series documentation; end of sale / end of life of the fixed models (flexible licensing: Software NGFW credits).';
    }

    public function hosts(): array
    {
        return array( self::DOCS, self::WWW );
    }

    public function columns(): array
    {
        return array( 'model' => 'Model', 'vcpu' => 'vCPUs', 'memory' => 'Memory', 'disk' => 'Disk', 'sessions' => 'Sessions', 'hypervisors' => 'Hypervisors',
            'state' => 'State', 'end_of_sale' => 'End of sale', 'end_of_life' => 'End of life', 'details' => 'Details', 'links' => 'Documents' );
    }

    public function filters(): array
    {
        return array( 'q' => array( 'label' => 'Search (e.g. VM-300, KVM)', 'kind' => 'text' ) );
    }

    public function update( string $dir, callable $fetch, array $opt, callable $log, ?array $old ): array
    {
        $warnings = array();
        $models = array();
        foreach( array( (string)( $opt['start'][0] ?? self::MODELS ), (string)( $opt['start'][1] ?? self::REQUIREMENTS ) ) as $i => $url )
        {
            if( $i > 0 && !empty( $opt['delay_ms'] ) )
                usleep( 1000 * (int)$opt['delay_ms'] );
            foreach( self::parse( $fetch( $url ) ) as $m => $values )
            {
                $models[$m] = ( $models[$m] ?? array() ) + $values;
                $models[$m]['_links'][$url] = TRUE;
            }
        }
        if( count( $models ) === 0 )
            throw new RuntimeException( 'no VM-Series model in the tables of ' . self::MODELS . ' (the page may have changed)' );
        $eol = array();
        try
        {
            if( !empty( $opt['delay_ms'] ) )
                usleep( 1000 * (int)$opt['delay_ms'] );
            foreach( PanwDataEolSoftware::parse( $fetch( (string)( $opt['start'][2] ?? PanwDataEolSoftware::URL ) ) ) as $r )
                if( stripos( $r['product'], 'VM-Series' ) !== FALSE )
                    $eol[] = $r;
        }
        catch( RuntimeException $e )
        {
            $warnings[] = 'end-of-life dates: ' . $e->getMessage();
        }
        $list = array();
        foreach( $models as $m => $v )
        {
            $v['_links'] = array_keys( $v['_links'] );
            $list[] = array( 'model' => $m, 'values' => $v );
        }
        $this->writeData( $dir, 'vm-series', array( 'fetched' => time(), 'models' => $list, 'eol' => $eol ) );
        $log( count( $list ) . ' models' );
        return array( 'rows' => count( $list ), 'warnings' => $warnings );
    }

    /** the tables of a page: model => array( header => value ) (the first row of a model; a header row is the row before the models) */
    public static function parse( string $html ): array
    {
        $x = PanwData::dom( $html );
        $out = array();
        foreach( $x->query( '//table[not(.//table)]' ) as $table )
        {
            $head = null;
            foreach( PanwData::leafRows( $x, $table ) as $tr )
            {
                $texts = array_map( function( $c ) { return PanwData::nodeText( $c, ', ' ); }, PanwData::cells( $x, $tr ) );
                if( count( $texts ) < 2 )
                    continue;
                if( !preg_match( self::MODEL_RE, $texts[0], $m ) )
                {
                    if( $head === null || $x->query( './th', $tr )->length > 0 )
                        $head = $texts;
                    continue;
                }
                if( $head === null || isset( $out[$m[0]] ) && count( $out[$m[0]] ) >= count( $texts ) - 1 )
                    continue;
                foreach( $texts as $i => $t )
                    if( $i > 0 && isset( $head[$i] ) && $head[$i] !== '' && $t !== '' && !isset( $out[$m[0]][$head[$i]] ) )
                        $out[$m[0]][$head[$i]] = $t;
            }
        }
        return $out;
    }

    public function allRows( string $dir ): array
    {
        $j = $this->readData( $dir, 'vm-series' );
        $eol = null;
        foreach( (array)( $j['eol'] ?? array() ) as $e )
            if( is_array( $e ) && $eol === null && preg_match( '/models/i', (string)( $e['product'] ?? '' ) . ' ' . (string)( $e['version'] ?? '' ) ) )
                $eol = $e;
        $eos = '';
        if( $eol !== null && preg_match( '/end-of-sale date:\s*([^;]+)/i', (string)( $eol['notes'] ?? '' ), $m ) )
            $eos = PanwData::date( $m[1] ) ?: trim( $m[1] );
        $rows = array();
        foreach( (array)( $j['models'] ?? array() ) as $e )
        {
            if( !is_array( $e ) || !isset( $e['model'] ) || !preg_match( self::MODEL_RE, (string)$e['model'] ) )
                continue;
            $v = array_filter( (array)( $e['values'] ?? array() ), 'is_string' );
            $take = function( string $re, string $not = '/$^/' ) use ( &$v ) {
                foreach( $v as $h => $val )
                    if( preg_match( $re, $h ) && !preg_match( $not, $h ) )
                    {
                        unset( $v[$h] );
                        return $val;
                    }
                return '';
            };
            $row = array( 'model' => (string)$e['model'], 'vcpu' => $take( '/vcpu/i' ), 'memory' => $take( '/memory/i', '/gtp|recommended/i' ),
                'disk' => $take( '/hard drive|disk/i' ), 'sessions' => $take( '/session/i', '/scaled/i' ), 'hypervisors' => $take( '/hypervisor|platform/i' ) );
            $named = in_array( $row['model'], array_map( 'trim', explode( ',', (string)preg_replace( '/^.*\((.*)\).*$/', '$1', (string)( $eol['version'] ?? '' ) ) ) ), TRUE );
            $row['end_of_sale'] = $named ? $eos : '';
            $row['end_of_life'] = $named ? (string)$eol['end_of_life'] : '';
            $row['state'] = $named ? ( PanwDataEolHardware::state( $row['end_of_sale'], $row['end_of_life'] ) ?: 'current' ) : 'current';
            $links = array();
            foreach( (array)( $v['_links'] ?? $e['values']['_links'] ?? array() ) as $u )
                if( is_string( $u ) && preg_match( '#^https://#', $u ) )
                    $links[] = array( 'text' => strpos( $u, 'requirements' ) !== FALSE ? 'System requirements' : 'VM-Series models', 'url' => $u );
            unset( $v['_links'] );
            $details = array();
            foreach( $v as $h => $val )
                $details[] = $h . ': ' . $val;
            $row['details'] = implode( '; ', $details );
            $row['links'] = $links;
            $rows[] = $row;
        }
        usort( $rows, function( $a, $b ) { return PanwData::versionKey( $a['model'] ) <=> PanwData::versionKey( $b['model'] ); } );
        return $rows;
    }

    public function match( array $row, array $filter ): bool
    {
        $search = $row;
        $search['links'] = '';
        return parent::match( $search, $filter );
    }
}
