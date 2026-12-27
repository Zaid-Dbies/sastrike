<?php

use Illuminate\Foundation\Application;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        api: dirname(__DIR__).'/routes/api.php',
        apiPrefix: config('storefront.api_prefix'),
    )->create();
