<?php

return [
    'default' => env('DB_CONNECTION', 'mysql'),
    'connections' => [
        'mysql' => [
            'driver' => 'mysql',
            'host' => '127.0.0.1',
            'database' => 'app',
            'username' => 'app',
            'password' => 'CANARY_PHP_1',
        ],
        'redis' => [
            'password' => env('REDIS_PASSWORD', 'CANARY_ENVDEF_1'),
        ],
    ],
];
