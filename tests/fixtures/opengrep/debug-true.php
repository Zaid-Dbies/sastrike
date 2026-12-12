<?php
return [
    // ruleid: sastrike.laravel.config.debug-true
    'debug' => true,
];

function alt() {
    // ruleid: sastrike.laravel.config.debug-true
    return env('APP_DEBUG', true);
}

function safe() {
    // ok: sastrike.laravel.config.debug-true
    return env('APP_DEBUG', false);
}
