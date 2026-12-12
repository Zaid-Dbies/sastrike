<?php

function info($request)
{
    // ruleid: sastrike.laravel.debug-leak.dump-functions-in-app-code
    dd([
        'request' => $request->all(),
        'app_key' => config('app.key'),
    ]);
}

function show($id)
{
    // ok: sastrike.laravel.debug-leak.dump-functions-in-app-code
    return response()->json(['id' => $id]);
}
