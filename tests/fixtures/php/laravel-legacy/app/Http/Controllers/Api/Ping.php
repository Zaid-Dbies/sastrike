<?php

namespace App\Http\Controllers\Api;

use App\Http\Controllers\Controller;

class Ping extends Controller
{
    public function __invoke()
    {
        return response()->json(['ok' => true]);
    }
}
