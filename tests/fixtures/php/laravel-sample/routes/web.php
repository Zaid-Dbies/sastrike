<?php

use App\Http\Controllers\PostController;
use App\Http\Controllers\Admin\DashboardController;
use Illuminate\Support\Facades\Route;

Route::get('/', function () {
    return view('welcome');
});

Route::middleware(['auth'])->group(function () {
    Route::resource('posts', PostController::class);
    Route::get('/posts/{post}/preview', [PostController::class, 'preview'])->name('posts.preview');
});

Route::prefix('admin')->middleware(['auth', 'admin'])->name('admin.')->group(function () {
    Route::get('/dashboard', [DashboardController::class, 'index'])->name('dashboard');
    Route::delete('/posts/{post}', [PostController::class, 'destroy'])->name('posts.destroy');
});

// Intentionally unauthenticated mutating admin route (decoy for the unauthenticated-mutating-route rule).
Route::post('/admin/reindex', [DashboardController::class, 'reindex']);
