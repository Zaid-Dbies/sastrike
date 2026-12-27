<?php

use App\Http\Controllers\StripeWebhook;
use Illuminate\Support\Facades\Route;

Route::post('/stripe', StripeWebhook::class);
