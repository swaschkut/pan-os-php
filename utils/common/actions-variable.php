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
 * type=variable: the definitions of the variables (SCM folder / snippet / device) - what uses them and which
 * firewalls take their value from them (VariableUses, DeviceVariables::effective). The values are set / removed by
 * type=device actions=variable-set / variable-remove.
 */

VariableCallContext::$supportedActions['display'] = array(
    'name' => 'display',
    'MainFunction' => function( VariableCallContext $context ) {
        $v = $context->object;
        $where = VariableUses::placeLabel( $v->location() );
        PH::print_stdout( $context->padding . "* Variable '" . $v->name() . "' [" . $v->type() . "] = " . $v->value()
            . ( $v->description() !== '' ? "   desc: '" . $v->description() . "'" : '' ) . "   (" . ( $where !== FALSE ? $where : '-' ) . ")" );

        $refs = $v->getReferences();
        PH::print_stdout( $context->padding . "  used: " . count( $refs ) );
        foreach( $refs as $ref )
            PH::print_stdout( $context->padding . "   - " . VariableUses::referenceLabel( $ref ) );
        $devices = VariableUses::devicesServedBy( $v );
        PH::print_stdout( $context->padding . "  value of the firewalls / deployments: " . ( count( $devices ) ? implode( ', ', $devices ) : '-' ) );

        $j = &PH::$JSON_TMP['sub']['object'][$v->name()];
        $j['name'] = $v->name();
        $j['type'] = $v->type();
        $j['value'] = $v->value();
        $j['description'] = $v->description();
        $j['location'] = $where;
        $j['used'] = array_map( array( 'VariableUses', 'referenceLabel' ), array_values( $refs ) );
        $j['devices'] = $devices;
        unset( $j );
    },
);

VariableCallContext::$supportedActions['displayreferences'] = array(
    'name' => 'displayReferences',
    'MainFunction' => function( VariableCallContext $context ) {
        $v = $context->object;
        PH::print_stdout( $context->padding . "* Displaying referencers for Variable '" . $v->name() . "'" );
        foreach( $v->getReferences() as $ref )
            PH::print_stdout( $context->padding . "  - " . VariableUses::referenceLabel( $ref ) );
    },
);
