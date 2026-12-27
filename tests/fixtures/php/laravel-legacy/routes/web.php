<?php

Route::get('/reports', 'ReportController@index');
Route::get('/account', 'AccountController@show');
Route::get('/account/edit', 'AccountController@edit');
Route::get('/account/export', 'AccountController@export');

Route::namespace('Admin')->prefix('staff')->group(function () {
    Route::get('/reports', 'ReportController@index');
});

Route::group(['prefix' => 'admin', 'middleware' => ['auth', 'can:admin'], 'namespace' => 'Admin'], function () {
    Route::get('/reports', 'ReportController@index');
});

Route::post('/account/update', ['uses' => 'AccountController@update', 'middleware' => 'auth', 'as' => 'account.update']);

Route::get('/billing', 'BillingController@index');
Route::get('/status', 'StatusController@index');
Route::get('/invoices', 'InvoiceController@index');

Route::post('/session/login', 'SessionController@login');
Route::post('/session/register', 'SessionController@register');
Route::get('/session/profile', 'SessionController@profile');
Route::post('/session/logout', 'SessionController@logout');

Route::post('/admin/login', 'SessionController@login');
Route::post('/admin/register', 'SessionController@register');
