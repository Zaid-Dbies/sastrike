<?php
$id = $request->input('id');
// ruleid: sastrike.laravel.sqli.raw-query
DB::table('users')->whereRaw("id = $id")->get();

$name = $request->get('name');
// ruleid: sastrike.laravel.sqli.raw-query
DB::statement('update users set name = ' . $name);

// ok: sastrike.laravel.sqli.raw-query
$safe = DB::table('users')->where('id', $request->input('id'))->get();
