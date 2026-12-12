<?php

use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Middleware;

return Application::configure(basePath: dirname(__DIR__))
    ->withMiddleware(function (Middleware $middleware): void {
        // ruleid: sastrike.laravel.csrf.validate-csrf-tokens-except
        $middleware->validateCsrfTokens(except: [
            'profile/delete-account',
        ]);
    })->create();

// ok: sastrike.laravel.csrf.validate-csrf-tokens-except
// $middleware->validateCsrfTokens(except: []);
