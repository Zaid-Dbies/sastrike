<?php

use App\Http\Controllers\PostController;
use Illuminate\Support\Facades\Route;

Route::middleware('auth:sanctum')->group(function () {
    Route::get('/posts', [PostController::class, 'index']);
    Route::post('/posts', [PostController::class, 'store']);
});

// Decoy: no auth middleware but a read-only route — should NOT trigger unauthenticated-mutating-route.
Route::get('/api/status', function () {
    return response()->json(['ok' => true]);
});
