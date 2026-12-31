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


// <editor-fold desc=" ***** Variable filters (type=variable) and the variable filters of address / zone / service ***** " defaultstate="collapsed" >

RQuery::$defaultFilters['variable']['name']['operators']['eq'] = array(
    'Function' => function( VariableRQueryContext $context ) {
        return $context->object->name() === $context->value;
    },
    'arg' => TRUE,
    'help' => 'returns TRUE if the name of the variable is the argument (with the $: (name eq $srv-web))',
);
RQuery::$defaultFilters['variable']['name']['operators']['contains'] = array(
    'Function' => function( VariableRQueryContext $context ) {
        return strpos( $context->object->name(), (string)$context->value ) !== FALSE;
    },
    'arg' => TRUE,
);
RQuery::$defaultFilters['variable']['name']['operators']['regex'] = array(
    'Function' => function( VariableRQueryContext $context ) {
        $r = @preg_match( (string)$context->value, $context->object->name() );
        if( $r === FALSE )
            derr( "regular expression error on '" . $context->value . "'" );
        return $r === 1;
    },
    'arg' => TRUE,
);
RQuery::$defaultFilters['variable']['type']['operators']['eq'] = array(
    'Function' => function( VariableRQueryContext $context ) {
        return $context->object->type() === strtolower( (string)$context->value );
    },
    'arg' => TRUE,
    'help' => 'ip-netmask, ip-range, ip-wildcard, fqdn, zone, port, as-number, …',
);
RQuery::$defaultFilters['variable']['value']['operators']['eq'] = array(
    'Function' => function( VariableRQueryContext $context ) {
        return $context->object->value() === (string)$context->value;
    },
    'arg' => TRUE,
);
RQuery::$defaultFilters['variable']['value']['operators']['contains'] = array(
    'Function' => function( VariableRQueryContext $context ) {
        return strpos( $context->object->value(), (string)$context->value ) !== FALSE;
    },
    'arg' => TRUE,
);
RQuery::$defaultFilters['variable']['location']['operators']['is'] = array(
    'Function' => function( VariableRQueryContext $context ) {
        $l = $context->object->location();
        return is_object( $l ) && $l->name() === (string)$context->value;
    },
    'arg' => TRUE,
    'help' => 'the folder / snippet / device (template / template stack) of the definition',
);
RQuery::$defaultFilters['variable']['object']['operators']['is.unused'] = array(
    'Function' => function( VariableRQueryContext $context ) {
        return $context->object->countReferences() === 0;
    },
    'arg' => FALSE,
    'help' => 'defined, but nothing that this definition serves uses the name (rules, groups, address objects, NAT, network, …)',
);
RQuery::$defaultFilters['variable']['refcount']['operators']['>,<,=,!'] = array(
    'eval' => function( $object, &$nestedQueries, $value, $operator ) {
        return RQuery::compare( $object->countReferences(), $operator, $value );
    },
    'arg' => TRUE,
);
RQuery::$defaultFilters['variable']['object']['operators']['is.serving.no.device'] = array(
    'Function' => function( VariableRQueryContext $context ) {
        return count( VariableUses::devicesServedBy( $context->object ) ) === 0;
    },
    'arg' => FALSE,
    'help' => 'no firewall / deployment takes its value from this definition (another one is nearer, or no device below; a Prisma Access deployment that is not set up does not count)',
);

// address / zone / service: the placeholder of a "$…" used in a rule or group, an address object with a variable as value
foreach( array( 'address' => 'AddressRQueryContext', 'zone' => 'ZoneRQueryContext', 'service' => 'ServiceRQueryContext' ) as $_t => $_c )
{
    RQuery::$defaultFilters[$_t]['object']['operators']['is.variable'] = array(
        'Function' => function( RQueryContext $context ) {
            return VariableUses::of( $context->object ) !== null;
        },
        'arg' => FALSE,
        'help' => 'a variable ($name) - the placeholder of a rule / group, or an address object with a variable as value',
    );
    RQuery::$defaultFilters[$_t]['object']['operators']['is.variable.undefined'] = array(
        'Function' => function( RQueryContext $context ) {
            return VariableUses::isUndefined( $context->object );
        },
        'arg' => FALSE,
        'help' => 'a variable no definition serves where it is used (no folder / device of its place defines it)',
    );
    RQuery::$defaultFilters[$_t]['object']['operators']['is.variable.missing.on.device'] = array(
        'Function' => function( RQueryContext $context ) {
            $u = VariableUses::of( $context->object );
            return $u !== null && count( $u['missing'] ) > 0;
        },
        'arg' => FALSE,
        'help' => 'a variable that at least one firewall / deployment of its place gets no value for',
    );
    RQuery::$defaultFilters[$_t]['object']['operators']['is.variable.unattached'] = array(
        'Function' => function( RQueryContext $context ) {
            $u = VariableUses::of( $context->object );
            return $u !== null && $u['unattached'];
        },
        'arg' => FALSE,
        'help' => 'a variable used in a snippet attached to no folder / device (no firewall gets a value)',
    );
}
unset( $_t, $_c );

// </editor-fold>
