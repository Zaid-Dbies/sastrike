<?php
class VerifyCsrfToken extends Middleware
{
    // ruleid: sastrike.laravel.csrf.except-route
    protected $except = [
        'webhooks/*',
    ];
}

class Other extends Middleware
{
    // ok: sastrike.laravel.csrf.except-route
    protected $except = [];
}
