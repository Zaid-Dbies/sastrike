<?php
// ruleid: sastrike.laravel.mass-assignment.create-with-all
$user = User::create($request->all());

// ok: sastrike.laravel.mass-assignment.create-with-all
$user = User::create($request->validated());
