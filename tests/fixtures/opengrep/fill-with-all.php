<?php
// ruleid: sastrike.laravel.mass-assignment.fill-with-all
$user->fill($request->all());

// ok: sastrike.laravel.mass-assignment.fill-with-all
$user->fill($request->validated());
