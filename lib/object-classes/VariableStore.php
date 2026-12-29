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
 * The variables defined at one place (SCM folder / snippet / device; Panorama template / template stack / firewall
 * override) - read from its <variable>. Only the own definitions: which value a firewall gets is
 * DeviceVariables::effective(), what uses a name is VariableUses.
 */
class VariableStore
{
    /** the folder / snippet / device (template / template stack / firewall) */
    public $owner = null;
    /** @var DOMElement|null the element that holds <variable> */
    public $holder = null;
    /** @var Variable[] name => Variable */
    protected $_all = array();

    public function __construct( $owner, ?DOMElement $holder = null )
    {
        $this->owner = $owner;
        $this->load_from_holder( $holder );
    }

    public function load_from_holder( ?DOMElement $holder ): void
    {
        $this->holder = $holder;
        $this->_all = array();
        $root = $holder !== null ? DH::findFirstElement( 'variable', $holder ) : FALSE;
        if( $root === FALSE )
            return;
        foreach( $root->childNodes as $entry )
        {
            if( !$entry instanceof DOMElement || $entry->nodeName !== 'entry' )
                continue;
            $name = $entry->getAttribute( 'name' );
            if( $name === '' || isset( $this->_all[$name] ) )
                continue;
            $this->_all[$name] = new Variable( $name, $this, $entry );
        }
    }

    /** a definition of this place only (a variable is not inherited object by object: DeviceVariables::effective) */
    public function find( $name, $ref = null, $nested = FALSE ): ?Variable
    {
        $v = $this->_all[$name] ?? null;
        if( $v !== null && $ref !== null )
            $v->addReference( $ref );
        return $v;
    }

    /** @return Variable[] */
    public function getAll(): array
    {
        return array_values( $this->_all );
    }

    /** @return Variable[] */
    public function all(): array
    {
        return $this->getAll();
    }

    public function count(): int
    {
        return count( $this->_all );
    }

    public function name(): string
    {
        return 'variables';
    }

    /** e.g. "BuckbeakConf: / Container:All / VariableStore:variables" */
    public function toString(): string
    {
        $o = is_object( $this->owner ) && method_exists( $this->owner, 'toString' ) ? $this->owner->toString() : '';
        return ( $o !== '' ? $o . ' / ' : '' ) . 'VariableStore:variables';
    }
}
