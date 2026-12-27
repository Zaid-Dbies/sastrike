<?php

use App\Http\Controllers\PartnerController;
use Illuminate\Support\Facades\Route;

Route::get('/partners/{partner}', [PartnerController::class, 'show']);
