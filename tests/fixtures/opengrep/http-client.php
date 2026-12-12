<?php
$url = $request->input('url');
// ruleid: sastrike.laravel.ssrf.http-client
$response = Http::get($url);

// ok: sastrike.laravel.ssrf.http-client
$response = Http::get('https://api.internal.example.com/status');
