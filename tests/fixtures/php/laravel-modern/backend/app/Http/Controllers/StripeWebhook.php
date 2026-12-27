<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;

class StripeWebhook
{
    public function __invoke(Request $request)
    {
        return response()->noContent();
    }
}
