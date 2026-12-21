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
 * A variable of SCM (folder / snippet / device) or Panorama (template / template stack / firewall override) - its
 * definition at one place, as PAN-OS keeps it:
 *   <variable><entry name="$x"><type><ip-netmask>10.0.0.1/24</ip-netmask></type><description>…</description></entry></variable>
 * Referenced by what uses its name (rules, groups, address objects with the variable as value - VariableUses binds
 * them once the configuration is loaded). Values / overrides are written by DeviceVariables (type=device
 * actions=variable-set / variable-remove); this object is the view of one definition.
 */
class Variable
{
    use ReferenceableObject;
    use PathableName;

    /** @var VariableStore|null */
    public $owner = null;
    /** @var DOMElement|null the <entry> of the definition */
    public $xmlroot = null;

    protected $type = '';
    protected $value = '';
    protected $description = '';

    public function __construct( string $name, $owner, ?DOMElement $xml = null )
    {
        $this->name = $name;
        $this->owner = $owner;
        if( $xml !== null )
            $this->load_from_domxml( $xml );
    }

    public function load_from_domxml( DOMElement $xml ): void
    {
        $this->xmlroot = $xml;
        $type = DH::findFirstElement( 'type', $xml );
        $value = $type !== FALSE ? DH::firstChildElement( $type ) : FALSE;
        $this->type = $value !== FALSE ? $value->nodeName : '';
        $this->value = $value !== FALSE ? trim( $value->textContent ) : '';
        $desc = DH::findFirstElement( 'description', $xml );
        $this->description = $desc !== FALSE ? $desc->textContent : '';
    }

    /** ip-netmask, ip-range, fqdn, zone, port, as-number, … (the element name PAN-OS / SCM use) */
    public function type(): string
    {
        return $this->type;
    }

    public function value(): string
    {
        return $this->value;
    }

    public function description(): string
    {
        return $this->description;
    }

    /** the folder / snippet / device (Panorama: template / template stack / firewall) of the definition */
    public function location()
    {
        return is_object( $this->owner ) ? $this->owner->owner : null;
    }

    public function isTmp(): bool
    {
        return FALSE;
    }
}
