<?php

use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\Route;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        web: __DIR__.'/../routes/web.php',
        api: [
            __DIR__.'/../routes/api.php',
            base_path('routes/partners.php'),
        ],
        health: '/up',
        apiPrefix: 'api/v2',
        then: function () {
            Route::middleware('api')
                ->prefix('hooks')
                ->group(base_path('routes/webhooks.php'));
        },
    )
    ->withMiddleware(function ($middleware) {
        //
    })
    ->withExceptions(function ($exceptions) {
        //
    })->create();
