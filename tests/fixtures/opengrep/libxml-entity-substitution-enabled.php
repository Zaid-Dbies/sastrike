<?php

function grades($xml)
{
    // ruleid: sastrike.laravel.xxe.libxml-entity-substitution-enabled
    $grades = simplexml_load_string($xml, 'SimpleXMLElement', LIBXML_NOENT);

    return $grades !== false;
}

function gradesStrict($xml)
{
    if (str_contains($xml, '<!DOCTYPE') || str_contains($xml, '<!ENTITY')) {
        return false;
    }

    // ok: sastrike.laravel.xxe.libxml-entity-substitution-enabled
    $grades = simplexml_load_string($xml);

    return $grades !== false;
}
