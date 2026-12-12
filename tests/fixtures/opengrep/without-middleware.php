<?php
// ruleid: sastrike.laravel.authz.without-middleware
Route::get('/admin/report', [ReportController::class, 'show'])->withoutMiddleware(['auth']);

// ok: sastrike.laravel.authz.without-middleware
Route::get('/admin/report', [ReportController::class, 'show'])->middleware(['auth']);
