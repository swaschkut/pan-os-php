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
 * PANW data source: the Software NGFW credits estimator of Palo Alto Networks (www.paloaltonetworks.com, the public page
 * "Software NGFW Credits Estimator"). The page calculates in the browser with a public JSON file of values
 * (pricing-config.json: vCPU tiers, subscriptions, management, support, incentive discounts of the VM-Series; SKU tiers,
 * traffic tiers, security services, egress of Cloud NGFW for AWS / Azure). That file is the cache (data/pricing.json);
 * the table shows its values, the calculator (calcForm / calculate) does what the page does:
 *  - VM-Series (and the AI Runtime Security firewall: the VM-Series credits + its uplift): instances x vCPUs x the
 *    multiplier of the vCPU tier; subscriptions and management as a share of it, the incentive discount of the
 *    subscriptions, support as a share of the product credits, FedRAMP uplift (VM-Series only)
 *  - Cloud NGFW for AWS / Azure: the cost per month (USD), the Software NGFW credits (VM Flex, with support) and the
 *    Cloud NGFW credits (legacy) of resources, SKU tier, availability zones, traffic, security services, management and
 *    (AWS) egress NAT
 * Not yet: AI Runtime Security (API intercept / red teaming) of the page.
 */
class PanwDataNgfwCredits extends PanwDataSource
{
    const HOST = 'www.paloaltonetworks.com';
    const URL = 'https://www.paloaltonetworks.com/resources/tools/swfw-credits-estimator';
    const CONFIG_URL = 'https://www.paloaltonetworks.com/content/dam/pan/en_US/includes/igw/ngfw-for-aws-azure/js/pricing-config.json';
    /** what the page uses of the file (the rest is not kept) */
    const KEEP = array(
        'vmseries' => array( 'vcpu_tiers', 'subscriptions', 'management', 'support', 'incentive_discounts', 'dependencies', 'iot_group',
            'vcpu_presets', 'standard_bundle', 'bundles', 'airs_uplift_multiplier', 'fedramp_uplift_rate' ),
        'aws' => array( 'tiers', 'additional_az', 'traffic', 'subscriptions', 'management', 'egress', 'support' ),
        'azure' => array( 'tiers', 'traffic', 'subscriptions', 'management', 'support' ),
    );
    const PRODUCTS = array( 'vmseries' => 'VM-Series', 'airs-firewall' => 'AI Runtime Security firewall (VM-Series + uplift)',
        'cngfw-aws' => 'Cloud NGFW for AWS', 'cngfw-azure' => 'Cloud NGFW for Azure' );
    const VM = array( 'vmseries', 'airs-firewall' );
    const CLOUD = array( 'cngfw-aws', 'cngfw-azure' );
    /** traffic of the page: GB per month -> credits per hour of a year */
    const TRAFFIC_CREDIT_FACTOR = 12 / 365 / 24;

    public function id(): string
    {
        return 'ngfw-credits';
    }

    public function title(): string
    {
        return 'Credits estimator - Software NGFW';
    }

    public function group(): string
    {
        return 'Credits estimators';
    }

    public function label(): string
    {
        return 'Software NGFW';
    }

    public function description(): string
    {
        return 'The values of the Software NGFW credits estimator of Palo Alto Networks (VM-Series, AI Runtime Security firewall, '
            . 'Cloud NGFW for AWS / Azure) and its calculation: the credits a deployment needs. An estimate as the page shows it, no offer.';
    }

    public function hosts(): array
    {
        return array( self::HOST );
    }

    public function columns(): array
    {
        return array( 'product' => 'Product', 'kind' => 'Kind', 'id' => 'ID', 'item' => 'Item', 'value' => 'Value', 'detail' => 'Detail', 'url' => 'Page' );
    }

    public function filters(): array
    {
        return array(
            'product' => array( 'label' => 'Product', 'kind' => 'choice', 'choices' => array( 'VM-Series', 'Cloud NGFW for AWS', 'Cloud NGFW for Azure' ) ),
            'kind' => array( 'label' => 'Kind', 'kind' => 'choice', 'choices' => array( 'vCPU tier', 'subscription', 'management', 'support',
                'incentive discount', 'uplift', 'SKU tier', 'additional AZ', 'traffic', 'egress', 'bundle' ) ),
            'q' => array( 'label' => 'Search (e.g. DNS, Premium, eu-central-1)', 'kind' => 'text' ),
        );
    }

    public function update( string $dir, callable $fetch, array $opt, callable $log, ?array $old ): array
    {
        $url = (string)( $opt['start'][0] ?? self::CONFIG_URL );
        $j = json_decode( $fetch( $url ), TRUE );
        if( !is_array( $j ) )
            throw new RuntimeException( $url . ': no JSON (the page may have changed)' );
        $keep = self::check( $j, $url );
        $keep['version'] = is_scalar( $j['version'] ?? null ) ? (string)$j['version'] : '';
        $keep['hours_per_month'] = is_numeric( $j['hours_per_month'] ?? null ) ? (float)$j['hours_per_month'] : 730;
        $this->writeData( $dir, 'pricing', array( 'url' => self::URL, 'config' => self::CONFIG_URL, 'fetched' => time(), 'pricing' => $keep ) );
        $rows = count( $this->rowsOf( $keep ) );
        $log( $rows . ' values (file version ' . $keep['version'] . ')' );
        return array( 'rows' => $rows, 'versions' => array( array( 'version' => 'pricing ' . $keep['version'] ) ), 'warnings' => array() );
    }

    /** the parts of the file the calculation needs - checked (a missing part: RuntimeException, the cache stays) */
    public static function check( array $j, string $url ): array
    {
        $keep = array();
        foreach( self::KEEP as $part => $keys )
            foreach( $keys as $k )
            {
                if( !array_key_exists( $k, (array)( $j[$part] ?? array() ) ) )
                {
                    // optional: what the page treats as optional
                    if( in_array( $k, array( 'dependencies', 'iot_group', 'vcpu_presets', 'standard_bundle', 'bundles', 'airs_uplift_multiplier', 'fedramp_uplift_rate', 'additional_az', 'egress' ), TRUE ) )
                        continue;
                    throw new RuntimeException( $url . ': ' . $part . '.' . $k . ' is missing (the page may have changed)' );
                }
                $keep[$part][$k] = $j[$part][$k];
            }
        foreach( array( 'vcpu_tiers', 'subscriptions', 'management', 'support', 'incentive_discounts' ) as $k )
            if( !is_array( $keep['vmseries'][$k] ) || $keep['vmseries'][$k] === array() || !isset( $keep['vmseries'][$k][0] ) )
                throw new RuntimeException( $url . ': vmseries.' . $k . ' is no list (the page may have changed)' );
        foreach( array( 'aws', 'azure' ) as $c )
            foreach( $keep[$c]['tiers'] as $id => $t )
                if( !is_numeric( $t['hourly_rate'] ?? null ) || !is_numeric( $t['credits_per_hour'] ?? null ) || !is_numeric( $t['sw_credits_no_support'] ?? null ) )
                    throw new RuntimeException( $url . ': ' . $c . '.tiers.' . $id . ' has no rates (the page may have changed)' );
        if( !isset( $keep['aws']['traffic']['tiers'][0] ) || !is_numeric( $keep['azure']['traffic']['rate'] ?? null ) )
            throw new RuntimeException( $url . ': the traffic rates are missing (the page may have changed)' );
        return $keep;
    }

    private function pricing( string $dir ): array
    {
        $d = $this->readData( $dir, 'pricing' );
        if( !is_array( $d['pricing'] ?? null ) )
            throw new RuntimeException( 'ngfw-credits: no data - type=panw-data source=ngfw-credits update' );
        return $d['pricing'];
    }

    public function allRows( string $dir ): array
    {
        $d = $this->readData( $dir, 'pricing' );
        return is_array( $d['pricing'] ?? null ) ? $this->rowsOf( $d['pricing'] ) : array();
    }

    private static function pct( $v ): string
    {
        return rtrim( rtrim( number_format( (float)$v * 100, 2, '.', '' ), '0' ), '.' ) . ' %';
    }

    private static function num( $v, int $dec = 4 ): string
    {
        return rtrim( rtrim( number_format( (float)$v, $dec, '.', '' ), '0' ), '.' );
    }

    /** the values of the file as rows: product, kind, id, item, value, detail */
    private function rowsOf( array $p ): array
    {
        $rows = array();
        $add = function( string $product, string $kind, string $id, string $item, string $value, string $detail = '' ) use ( &$rows ) {
            $rows[] = array( 'product' => $product, 'kind' => $kind, 'id' => $id, 'item' => $item, 'value' => $value, 'detail' => $detail, 'url' => self::URL );
        };
        $vm = $p['vmseries'];
        foreach( $vm['vcpu_tiers'] as $t )
            $add( 'VM-Series', 'vCPU tier', (string)$t['id'], (string)$t['label'], self::num( $t['multiplier'] ) . ' credits per vCPU',
                'vCPUs ' . (int)$t['min'] . ' - ' . ( $t['max'] === null ? 'any' : (int)$t['max'] ) );
        foreach( $vm['subscriptions'] as $s )
            $add( 'VM-Series', 'subscription', (string)$s['id'], (string)$s['label'], self::pct( $s['rate'] ) . ' of the firewall credits',
                trim( ( !empty( $s['default_checked'] ) ? 'standard' : '' ) . ( !empty( $s['hidden'] ) ? ' not offered' : '' ) ) );
        foreach( $vm['management'] as $m )
            $add( 'VM-Series', 'management', (string)$m['id'], (string)$m['label'], self::pct( $m['rate'] ) . ' of the firewall credits' );
        foreach( $vm['support'] as $s )
            $add( 'VM-Series', 'support', (string)$s['id'], (string)$s['label'], self::pct( $s['rate'] ) . ' of the product credits',
                (array)( $s['unavailable_products'] ?? array() ) === array() ? '' : 'not for ' . implode( ', ', (array)$s['unavailable_products'] ) );
        foreach( $vm['incentive_discounts'] as $d )
            $add( 'VM-Series', 'incentive discount', 'from ' . self::pct( $d['threshold_pct'] ), 'subscriptions >= ' . self::pct( $d['threshold_pct'] ) . ' of the firewall credits',
                self::pct( $d['discount'] ) . ' off the subscription credits' );
        if( isset( $vm['airs_uplift_multiplier'] ) )
            $add( 'VM-Series', 'uplift', 'airs-firewall', 'AI Runtime Security firewall', 'x ' . self::num( $vm['airs_uplift_multiplier'] ) . ' of all credits' );
        if( isset( $vm['fedramp_uplift_rate'] ) )
            $add( 'VM-Series', 'uplift', 'fedramp', 'FedRAMP', self::pct( $vm['fedramp_uplift_rate'] ) . ' on subscriptions + management' );
        foreach( (array)( $vm['bundles'] ?? array() ) as $b )
            if( is_array( $b ) )
                $add( 'VM-Series', 'bundle', (string)( $b['id'] ?? '' ), (string)( $b['label'] ?? '' ), implode( ', ', (array)( $b['subscriptions'] ?? array() ) ), (string)( $b['desc'] ?? '' ) );
        foreach( array( 'aws' => 'Cloud NGFW for AWS', 'azure' => 'Cloud NGFW for Azure' ) as $c => $product )
        {
            $x = $p[$c];
            foreach( $x['tiers'] as $id => $t )
                $add( $product, 'SKU tier', (string)$id, (string)( $t['label'] ?? $id ), '$' . self::num( $t['hourly_rate'] ) . ' per hour and resource',
                    self::num( $t['sw_credits_no_support'], 2 ) . ' Software NGFW credits, ' . self::num( $t['credits_per_hour'], 2 ) . ' Cloud NGFW credits per resource' );
            foreach( (array)( $x['additional_az'] ?? array() ) as $id => $t )
                $add( $product, 'additional AZ', (string)$id, (string)( $t['label'] ?? $id ), '$' . self::num( $t['hourly_rate'] ) . ' per hour and resource',
                    self::num( $t['sw_credits_no_support'], 2 ) . ' Software NGFW credits, ' . self::num( $t['credits_per_hour'], 2 ) . ' Cloud NGFW credits per resource' );
            $traffic = isset( $x['traffic']['tiers'] ) ? $x['traffic']['tiers'] : array( $x['traffic'] );
            foreach( $traffic as $i => $t )
                $add( $product, 'traffic', 'traffic-' . ( $i + 1 ), (string)( $t['label'] ?? '' ), '$' . self::num( $t['rate'] ) . ' per GB',
                    self::num( $t['sw_credits_no_support'] ?? 0 ) . ' Software NGFW credits, ' . self::num( $t['credits'] ?? 0 ) . ' Cloud NGFW credits per GB and month / 730 h' );
            foreach( $x['subscriptions'] as $id => $s )
                $add( $product, 'subscription', (string)$id, (string)( $s['label'] ?? $id ), self::pct( $s['percentage'] ?? 0 ) . ' of the deployment',
                    trim( ( !empty( $s['default_checked'] ) ? 'standard' : '' ) . ( !empty( $s['auto_enables'] ) ? ' needs ' . $s['auto_enables'] : '' ) ) );
            foreach( $x['management'] as $id => $m )
                $add( $product, 'management', (string)$id, (string)( $m['label'] ?? $id ), self::pct( $m['percentage'] ?? 0 ) . ' of the deployment', 'one of them' );
            foreach( $x['support'] as $s )
                $add( $product, 'support', (string)$s['id'], (string)$s['label'], self::pct( $s['rate'] ) . ' of the Software NGFW credits' );
            foreach( (array)( $x['egress'] ?? array() ) as $id => $e )
                $add( $product, 'egress', (string)$id, (string)( $e['label'] ?? $id ), '$' . self::num( $e['rate'] ?? 0 ) . ( $id === 'eip' ? ' per hour and EIP' : ' per GB' ),
                    self::num( $e['credits'] ?? 0 ) . ' Cloud NGFW credits' );
        }
        return $rows;
    }

    public function calcForm( ?string $dir ): array
    {
        $p = null;
        if( $dir !== null )
        {
            $d = $this->readData( $dir, 'pricing' );
            $p = is_array( $d['pricing'] ?? null ) ? $d['pricing'] : null;
        }
        $ch = function( string $value, string $label, string $group = '', array $for = array() ) {
            $c = array( 'value' => $value, 'label' => $label );
            if( $group !== '' )
                $c['group'] = $group;
            if( $for !== array() )
                $c['for'] = $for;
            return $c;
        };
        $products = array();
        foreach( self::PRODUCTS as $k => $l )
            $products[] = $ch( $k, $l );
        $subs = $mgmt = $support = $sku = $regions = array();
        if( $p !== null )
        {
            foreach( $p['vmseries']['subscriptions'] as $s )
                if( empty( $s['hidden'] ) )
                    $subs[] = $ch( (string)$s['id'], (string)$s['label'], 'VM-Series', self::VM );
            foreach( array( 'aws' => 'cngfw-aws', 'azure' => 'cngfw-azure' ) as $c => $prod )
                foreach( $p[$c]['subscriptions'] as $id => $s )
                    $subs[] = $ch( (string)$id, (string)( $s['label'] ?? $id ), self::PRODUCTS[$prod], array( $prod ) );
            foreach( $p['vmseries']['management'] as $m )
                if( empty( $m['hidden'] ) )
                    $mgmt[] = $ch( (string)$m['id'], (string)$m['label'], 'VM-Series', self::VM );
            foreach( array( 'aws' => 'cngfw-aws', 'azure' => 'cngfw-azure' ) as $c => $prod )
                foreach( $p[$c]['management'] as $id => $m )
                    $mgmt[] = $ch( (string)$id, (string)( $m['label'] ?? $id ), self::PRODUCTS[$prod] . ' (one)', array( $prod ) );
            $seen = array();
            foreach( array( $p['vmseries']['support'], $p['aws']['support'], $p['azure']['support'] ) as $list )
                foreach( $list as $s )
                    if( !isset( $seen[$s['id']] ) )
                    {
                        $seen[$s['id']] = TRUE;
                        $support[] = $ch( (string)$s['id'], (string)$s['label'] . ' (' . self::pct( $s['rate'] ) . ')' );
                    }
            foreach( array( 'aws' => 'cngfw-aws', 'azure' => 'cngfw-azure' ) as $c => $prod )
                foreach( $p[$c]['tiers'] as $id => $t )
                    $sku[] = $ch( (string)$id, (string)( $t['label'] ?? $id ) . ' ($' . self::num( $t['hourly_rate'] ) . '/h)', self::PRODUCTS[$prod], array( $prod ) );
            foreach( (array)( $p['aws']['egress'] ?? array() ) as $id => $e )
                if( $id !== 'eip' )
                    $regions[] = $ch( (string)$id, (string)$id . ' - ' . (string)( $e['label'] ?? '' ), '', array( 'cngfw-aws' ) );
        }
        $vm = array( 'product' => self::VM );
        $cloud = array( 'product' => self::CLOUD );
        return array(
            'product' => array( 'label' => 'Product', 'kind' => 'choice', 'choices' => $products, 'default' => 'vmseries' ),
            'instances' => array( 'label' => 'Firewalls (instances)', 'kind' => 'number', 'default' => 1, 'min' => 0, 'max' => 100000, 'for' => $vm ),
            'vcpus' => array( 'label' => 'vCPUs per firewall', 'kind' => 'number', 'default' => 4, 'min' => 0, 'max' => 1024, 'for' => $vm ),
            'resources' => array( 'label' => 'NGFW resources', 'kind' => 'number', 'default' => 1, 'min' => 0, 'max' => 100000, 'for' => $cloud ),
            'sku' => array( 'label' => 'SKU tier', 'kind' => 'choice', 'choices' => $sku, 'default' => 'base', 'for' => $cloud ),
            'az' => array( 'label' => 'Availability zones', 'kind' => 'number', 'default' => 3, 'min' => 1, 'max' => 20, 'for' => array( 'product' => array( 'cngfw-aws' ) ),
                'help' => 'more than 3: each further zone is charged' ),
            'traffic' => array( 'label' => 'Traffic (GB per month)', 'kind' => 'number', 'default' => 0, 'min' => 0, 'for' => $cloud ),
            'subscriptions' => array( 'label' => 'Security services / subscriptions', 'kind' => 'multi', 'choices' => $subs, 'default' => array() ),
            'management' => array( 'label' => 'Management', 'kind' => 'multi', 'choices' => $mgmt, 'default' => array() ),
            'support' => array( 'label' => 'Support', 'kind' => 'choice', 'choices' => $support, 'default' => 'premium' ),
            'fedramp' => array( 'label' => 'FedRAMP', 'kind' => 'bool', 'default' => FALSE, 'for' => array( 'product' => array( 'vmseries' ) ) ),
            'egress_region' => array( 'label' => 'Egress NAT: region', 'kind' => 'choice', 'choices' => $regions, 'default' => '', 'for' => array( 'product' => array( 'cngfw-aws' ) ) ),
            'egress_traffic' => array( 'label' => 'Egress NAT: traffic (GB per month)', 'kind' => 'number', 'default' => 0, 'min' => 0, 'for' => array( 'product' => array( 'cngfw-aws' ) ) ),
            'eips' => array( 'label' => 'Egress NAT: managed EIPs', 'kind' => 'number', 'default' => 0, 'min' => 0, 'max' => 10000, 'for' => array( 'product' => array( 'cngfw-aws' ) ),
                'help' => '0: own IP addresses (BYOIP)' ),
        );
    }

    /** Math.round of the page (half up) */
    private static function round( float $v ): int
    {
        return (int)floor( $v + 0.5 );
    }

    private static function r2( float $v ): float
    {
        return round( $v, 2 );
    }

    public function calculate( string $dir, array $in ): array
    {
        $p = $this->pricing( $dir );
        $product = $in['product'];
        if( !isset( self::PRODUCTS[$product] ) )
            throw new InvalidArgumentException( 'product: ' . implode( ', ', array_keys( self::PRODUCTS ) ) );
        // a choice of another product: an error, not silently left out
        $form = $this->calcForm( $dir );
        foreach( array( 'subscriptions', 'management' ) as $k )
            foreach( $in[$k] as $v )
            {
                $ok = FALSE;
                foreach( $form[$k]['choices'] as $c )
                    if( $c['value'] === $v && in_array( $product, $c['for'], TRUE ) )
                        $ok = TRUE;
                if( !$ok )
                    throw new InvalidArgumentException( $k . ': ' . $v . ' is not offered for ' . self::PRODUCTS[$product] );
            }
        return in_array( $product, self::VM, TRUE ) ? $this->vmSeries( $p, $in ) : $this->cloudNgfw( $p, $in );
    }

    /** the dependencies of the subscriptions / management (resolveVmDependencies of the page) - array( subs, mgmt, warnings ) */
    public static function vmDependencies( array $vm, array $subs, array $mgmt ): array
    {
        $deps = (array)( $vm['dependencies'] ?? array() );
        $mgmtIds = array_map( function( $m ) { return (string)$m['id']; }, $vm['management'] );
        $warn = array();
        $before = array_merge( $subs, $mgmt );
        $subs = array_values( array_diff( $subs, (array)( $deps['always_disabled'] ?? array() ) ) );
        foreach( (array)( $deps['auto_enables'] ?? array() ) as $key => $targets )
            if( in_array( $key, $subs, TRUE ) || in_array( $key, $mgmt, TRUE ) )
                foreach( (array)$targets as $t )
                {
                    if( in_array( $t, $mgmtIds, TRUE ) )
                    {
                        if( !in_array( $t, $mgmt, TRUE ) )
                            $mgmt[] = $t;
                    }
                    elseif( !in_array( $t, $subs, TRUE ) )
                        $subs[] = $t;
                }
        $removes = (array)( $deps['removes'] ?? array() );
        foreach( array_merge( array_reverse( $subs ), array_reverse( $mgmt ) ) as $key )
            if( isset( $removes[$key] ) && ( in_array( $key, $subs, TRUE ) || in_array( $key, $mgmt, TRUE ) ) )
                foreach( (array)$removes[$key] as $r )
                {
                    $subs = array_values( array_diff( $subs, array( $r ) ) );
                    $mgmt = array_values( array_diff( $mgmt, array( $r ) ) );
                }
        foreach( (array)( $deps['requires'] ?? array() ) as $key => $reqs )
            if( ( in_array( $key, $subs, TRUE ) || in_array( $key, $mgmt, TRUE ) ) && count( array_diff( (array)$reqs, $subs, $mgmt ) ) > 0 )
            {
                $subs = array_values( array_diff( $subs, array( $key ) ) );
                $mgmt = array_values( array_diff( $mgmt, array( $key ) ) );
            }
        $after = array_merge( $subs, $mgmt );
        if( ( $x = array_diff( $before, $after ) ) !== array() )
            $warn[] = 'left out (another choice includes / replaces it): ' . implode( ', ', $x );
        if( ( $x = array_diff( $after, $before ) ) !== array() )
            $warn[] = 'added (needed by a choice): ' . implode( ', ', $x );
        return array( $subs, $mgmt, $warn );
    }

    /** VM-Series / AI Runtime Security firewall (calculateVmSeries of the page) */
    private function vmSeries( array $p, array $in ): array
    {
        $vm = $p['vmseries'];
        $airs = $in['product'] === 'airs-firewall';
        list( $subIds, $mgmtIds, $warn ) = self::vmDependencies( $vm, $in['subscriptions'], $in['management'] );
        $instances = (int)$in['instances'];
        $vcpus = (int)$in['vcpus'];
        $tier = null;
        foreach( $vm['vcpu_tiers'] as $t )
            if( $vcpus >= $t['min'] && ( $t['max'] === null || $vcpus <= $t['max'] ) )
            {
                $tier = $t;
                break;
            }
        $mult = $tier !== null ? (float)$tier['multiplier'] : 3.5;
        $uplift = $airs ? (float)( $vm['airs_uplift_multiplier'] ?? 1 ) : 1.0;
        $fw = $instances * $vcpus * $mult * $uplift;
        $rows = array( array( 'item' => 'Firewall', 'basis' => $instances . ' x ' . $vcpus . ' vCPUs x ' . self::num( $mult ) . ' (' . ( $tier['label'] ?? 'tier' ) . ')'
            . ( $airs ? ' x ' . self::num( $uplift ) . ' (AI Runtime Security uplift)' : '' ), 'credits' => self::r2( $fw ) ) );
        $gross = 0.0;
        $subRate = 0.0;
        foreach( $subIds as $id )
            foreach( $vm['subscriptions'] as $s )
                if( $s['id'] === $id )
                {
                    $subRate += (float)$s['rate'];
                    $gross += $fw * (float)$s['rate'];
                    $rows[] = array( 'item' => 'Subscription: ' . $s['label'], 'basis' => self::pct( $s['rate'] ) . ' of the firewall credits', 'credits' => self::r2( $fw * (float)$s['rate'] ) );
                }
        $discountRate = 0.0;
        $discount = 0.0;
        if( $fw > 0 && $gross > 0 )
            foreach( array_reverse( $vm['incentive_discounts'] ) as $d )
                if( $subRate >= (float)$d['threshold_pct'] - 1e-9 )
                {
                    $discountRate = (float)$d['discount'];
                    $discount = $gross * $discountRate;
                    break;
                }
        $subCredits = $gross - $discount;
        if( $discount > 0 )
            $rows[] = array( 'item' => 'Incentive discount', 'basis' => self::pct( $discountRate ) . ' of the subscriptions (they are ' . self::pct( $subRate ) . ' of the firewall credits)',
                'credits' => -self::r2( $discount ) );
        $mgmtRate = 0.0;
        foreach( $mgmtIds as $id )
            foreach( $vm['management'] as $m )
                if( $m['id'] === $id )
                {
                    $mgmtRate += (float)$m['rate'];
                    $rows[] = array( 'item' => 'Management: ' . $m['label'], 'basis' => self::pct( $m['rate'] ) . ' of the firewall credits', 'credits' => self::r2( $fw * (float)$m['rate'] ) );
                }
        $mgmtCredits = $fw * $mgmtRate;
        $productCredits = $fw + $subCredits + $mgmtCredits;
        $sup = $vm['support'][0];
        foreach( $vm['support'] as $s )
            if( $s['id'] === $in['support'] )
                $sup = $s;
        if( $sup['id'] !== $in['support'] )
            $warn[] = 'support ' . $in['support'] . ' is not offered for the VM-Series - ' . $sup['label'] . ' used';
        if( $airs && array_intersect( array( 'airs', 'airs_firewall' ), (array)( $sup['unavailable_products'] ?? array() ) ) !== array() )
            throw new InvalidArgumentException( 'support: ' . $sup['label'] . ' is not offered for the AI Runtime Security firewall' );
        $supportCredits = $productCredits * (float)$sup['rate'];
        $rows[] = array( 'item' => 'Support: ' . $sup['label'], 'basis' => self::pct( $sup['rate'] ) . ' of the product credits (' . self::num( $productCredits, 2 ) . ')',
            'credits' => self::r2( $supportCredits ) );
        $fed = $in['fedramp'] && !$airs;
        if( $in['fedramp'] && $airs )
            $warn[] = 'FedRAMP: not for the AI Runtime Security firewall (its uplift is included) - left out';
        $fedRate = (float)( $vm['fedramp_uplift_rate'] ?? 0 );
        $fedUplift = $fed ? ( $gross + $mgmtCredits ) * $fedRate : 0.0;
        if( $fed )
        {
            if( $discount > 0 )
                $rows[] = array( 'item' => 'FedRAMP: no incentive discount', 'basis' => 'the subscriptions count without the discount', 'credits' => self::r2( $discount ) );
            $rows[] = array( 'item' => 'FedRAMP uplift', 'basis' => self::pct( $fedRate ) . ' of subscriptions (without discount) + management', 'credits' => self::r2( $fedUplift ) );
        }
        $total = $fed ? $fw + $gross * ( 1 + $fedRate ) + $mgmtCredits * ( 1 + $fedRate ) + $supportCredits : $productCredits + $supportCredits;
        $rows[] = array( 'item' => 'Total', 'basis' => '', 'credits' => self::r2( $total ) );
        if( $instances === 0 || $vcpus === 0 )
            $warn[] = 'no firewall: instances and vCPUs are needed';
        return array(
            'title' => self::PRODUCTS[$in['product']] . ': ' . $instances . ' x ' . $vcpus . ' vCPUs',
            'columns' => array( 'item' => 'Item', 'basis' => 'Basis', 'credits' => 'Credits' ),
            'rows' => $rows,
            'summary' => array(
                array( 'label' => 'Credits', 'value' => self::num( $total, 2 ) ),
                array( 'label' => 'Firewall credits', 'value' => self::num( $fw, 2 ) ),
                array( 'label' => 'Subscriptions', 'value' => self::num( $fed ? $gross : $subCredits, 2 ) . ( $discount > 0 && !$fed ? ' (incentive discount ' . self::pct( $discountRate ) . ')' : '' ) ),
                array( 'label' => 'Management', 'value' => self::num( $mgmtCredits, 2 ) ),
                array( 'label' => 'Support', 'value' => self::num( $supportCredits, 2 ) ),
            ),
            'warnings' => $warn,
        );
    }

    /** credits of the traffic (GB per month) over the tiers (limit_gb: up to; the last without) */
    private static function tiered( array $tiers, float $gb, string $field ): float
    {
        $out = 0.0;
        $rest = $gb;
        $prev = 0.0;
        foreach( $tiers as $t )
        {
            $limit = !empty( $t['limit_gb'] ) ? (float)$t['limit_gb'] : INF;
            $part = min( $rest, $limit - $prev );
            if( $part > 0 && !empty( $t[$field] ) )
            {
                $out += $part * (float)$t[$field];
                $rest -= $part;
            }
            $prev = $limit;
            if( $rest <= 0 )
                break;
        }
        return $out;
    }

    /** Cloud NGFW for AWS / Azure (calculate, calculateAws/AzureCloudCredits, calculateAws/AzureSwCredits of the page) */
    private function cloudNgfw( array $p, array $in ): array
    {
        $aws = $in['product'] === 'cngfw-aws';
        $c = $p[$aws ? 'aws' : 'azure'];
        $warn = array();
        if( !isset( $c['tiers'][$in['sku']] ) )
            throw new InvalidArgumentException( 'sku: ' . implode( ', ', array_keys( $c['tiers'] ) ) . ' for ' . self::PRODUCTS[$in['product']] );
        $tier = $c['tiers'][$in['sku']];
        $subs = $in['subscriptions'];
        $mgmt = $in['management'];
        // a service that needs a management (Enterprise DLP: Panorama) - as the page
        foreach( $subs as $s )
            if( !empty( $c['subscriptions'][$s]['auto_enables'] ) && $mgmt === array() && isset( $c['management'][$c['subscriptions'][$s]['auto_enables']] ) )
            {
                $mgmt[] = (string)$c['subscriptions'][$s]['auto_enables'];
                $warn[] = 'added (needed by ' . $s . '): ' . $c['subscriptions'][$s]['auto_enables'];
            }
        if( count( $mgmt ) > 1 )
            throw new InvalidArgumentException( 'management: only one for Cloud NGFW (' . implode( ', ', $mgmt ) . ')' );
        $subPct = 0.0;
        foreach( $subs as $s )
            $subPct += (float)( $c['subscriptions'][$s]['percentage'] ?? 0 );
        $mgmtPct = $mgmt === array() ? 0.0 : (float)( $c['management'][$mgmt[0]]['percentage'] ?? 0 );
        $sup = null;
        foreach( $c['support'] as $s )
            if( $s['id'] === $in['support'] )
                $sup = $s;
        if( $sup === null )
        {
            $sup = $c['support'][0];
            $warn[] = 'support ' . $in['support'] . ' is not offered for ' . self::PRODUCTS[$in['product']] . ' - ' . $sup['label'] . ' used';
        }
        $res = (int)$in['resources'];
        $az = $aws ? (int)$in['az'] : 3;
        $extraAz = $aws && $az > 3 && isset( $c['additional_az'][$in['sku']] ) ? $c['additional_az'][$in['sku']] : null;
        if( $aws && $az > 3 && $extraAz === null )
            $warn[] = 'no price for further availability zones of tier ' . $in['sku'];
        $gb = (float)$in['traffic'];
        $hours = (float)( $p['hours_per_month'] ?? 730 );
        $mult = 1 + $subPct + $mgmtPct;
        $trafficTiers = $aws ? $c['traffic']['tiers'] : array( $c['traffic'] );
        // egress NAT (AWS)
        $region = $aws ? (string)$in['egress_region'] : '';
        $egressGb = $aws ? (float)$in['egress_traffic'] : 0.0;
        $eips = $aws ? (int)$in['eips'] : 0;
        if( $egressGb > 0 && $region === '' )
            $warn[] = 'egress traffic without a region - left out';
        $eg = $region !== '' ? (array)( $c['egress'][$region] ?? array() ) : array();
        $eip = (array)( $c['egress']['eip'] ?? array() );
        // cash per month
        $hourly = $res * (float)$tier['hourly_rate'] + ( $extraAz !== null ? $res * ( $az - 3 ) * (float)$extraAz['hourly_rate'] : 0.0 );
        $deployMonth = $hourly * $mult * $hours;
        if( $aws )
            $trafficMonth = self::tiered( $trafficTiers, $gb, 'rate' ) * $mult;
        else
            $trafficMonth = $gb * (float)$c['traffic']['rate'] * $mult;
        $egressMonth = $egressGb > 0 && $eg !== array() ? $egressGb * (float)$eg['rate'] : 0.0;
        $eipMonth = $eips > 0 ? $eips * (float)( $eip['rate'] ?? 0.01 ) * $hours : 0.0;
        $deployMonth += $eipMonth;
        $trafficMonth += $egressMonth;
        // credits: Cloud NGFW (legacy) and Software NGFW (VM Flex, with support)
        $credits = function( string $deployField, string $trafficField, bool $sw ) use ( $c, $tier, $extraAz, $res, $az, $gb, $trafficTiers, $aws, $subPct, $mgmtPct, $egressGb, $eg, $eips, $eip, $sup ) {
            $baseDeploy = $res * (float)$tier[$deployField];
            $baseAz = $extraAz !== null ? ( $az - 3 ) * (float)$extraAz[$deployField] * $res : 0.0;
            $baseTraffic = self::tiered( $trafficTiers, $gb, $trafficField ) * self::TRAFFIC_CREDIT_FACTOR;
            // the page converts egress / EIPs of the software credits with the ratio of the first traffic tier
            $ratio = $sw && $aws && !empty( $c['traffic']['tiers'][0]['credits'] ) ? (float)$c['traffic']['tiers'][0]['sw_credits_no_support'] / (float)$c['traffic']['tiers'][0]['credits'] : 1.0;
            $baseEgress = $aws && $egressGb > 0 && !empty( $eg['credits'] ) ? $egressGb * (float)$eg['credits'] * $ratio * self::TRAFFIC_CREDIT_FACTOR : 0.0;
            $eipCredits = $aws && $eips > 0 && !empty( $eip['credits'] ) ? self::round( $eips * (float)$eip['credits'] * $ratio ) : 0;
            $noSub = $baseDeploy + $baseAz + $baseTraffic;
            $out = array(
                'deployment' => self::round( $baseDeploy ), 'az' => self::round( $baseAz ), 'traffic' => self::round( $baseTraffic ),
                'egress' => self::round( $baseEgress ), 'eip' => $eipCredits,
                'services' => $subPct > 0 ? self::round( $noSub * $subPct ) : 0, 'management' => $mgmtPct > 0 ? self::round( $noSub * $mgmtPct ) : 0,
            );
            $out['product'] = array_sum( $out );
            $out['support'] = $sw ? self::round( ( $noSub * ( 1 + $subPct + $mgmtPct ) + $baseEgress + $eipCredits ) * (float)$sup['rate'] ) : 0;
            $out['total'] = $out['product'] + $out['support'];
            return $out;
        };
        $sw = $credits( 'sw_credits_no_support', 'sw_credits_no_support', TRUE );
        $legacy = $credits( 'credits_per_hour', 'credits', FALSE );
        $lines = array( 'deployment' => 'Deployment: ' . $res . ' x ' . ( $tier['label'] ?? $in['sku'] ), 'az' => 'Further availability zones: ' . max( 0, $az - 3 ),
            'traffic' => 'Traffic: ' . self::num( $gb, 2 ) . ' GB per month', 'egress' => 'Egress NAT: ' . self::num( $egressGb, 2 ) . ' GB per month' . ( $region !== '' ? ' (' . $region . ')' : '' ),
            'eip' => 'Egress NAT: ' . $eips . ' managed EIPs', 'services' => 'Security services (' . self::pct( $subPct ) . ')' . ( $subs ? ': ' . implode( ', ', $subs ) : '' ),
            'management' => 'Management (' . self::pct( $mgmtPct ) . ')' . ( $mgmt ? ': ' . $mgmt[0] : '' ), 'support' => 'Support: ' . $sup['label'] . ' (' . self::pct( $sup['rate'] ) . ', Software NGFW credits only)',
            'total' => 'Total' );
        $rows = array();
        foreach( $lines as $k => $label )
        {
            if( !$aws && in_array( $k, array( 'az', 'egress', 'eip' ), TRUE ) )
                continue;
            if( in_array( $k, array( 'az', 'egress', 'eip' ), TRUE ) && $sw[$k] === 0 && $legacy[$k] === 0 )
                continue;
            $rows[] = array( 'item' => $label, 'sw' => $sw[$k], 'legacy' => $legacy[$k] );
        }
        if( $res === 0 )
            $warn[] = 'no NGFW resource: the number of resources is needed';
        return array(
            'title' => self::PRODUCTS[$in['product']] . ': ' . $res . ' x ' . ( $tier['label'] ?? $in['sku'] ),
            'columns' => array( 'item' => 'Item', 'sw' => 'Software NGFW credits (VM Flex)', 'legacy' => 'Cloud NGFW credits (legacy)' ),
            'rows' => $rows,
            'summary' => array(
                array( 'label' => 'Software NGFW credits (VM Flex, with support)', 'value' => (string)$sw['total'] ),
                array( 'label' => 'Cloud NGFW credits (legacy)', 'value' => (string)$legacy['total'] ),
                array( 'label' => 'Cost per month (USD, pay as you go)', 'value' => '$' . number_format( $deployMonth + $trafficMonth, 2, '.', ',' )
                    . ' (deployment $' . number_format( $deployMonth, 2, '.', ',' ) . ', traffic $' . number_format( $trafficMonth, 2, '.', ',' ) . ')' ),
                array( 'label' => 'Cost per year (USD)', 'value' => '$' . number_format( ( $deployMonth + $trafficMonth ) * 12, 2, '.', ',' ) ),
            ),
            'warnings' => $warn,
        );
    }
}
