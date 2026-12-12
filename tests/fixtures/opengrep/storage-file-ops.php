<?php
$f = $request->input('file');
// ruleid: sastrike.laravel.path-traversal.storage-file-ops
$contents = Storage::get('docs/' . $f);

$name = $request->get('name');
// ruleid: sastrike.laravel.path-traversal.storage-file-ops
include $name;

// ok: sastrike.laravel.path-traversal.storage-file-ops
$contents = Storage::get('docs/readme.txt');
