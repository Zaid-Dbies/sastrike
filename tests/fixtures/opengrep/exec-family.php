<?php
$file = $request->input('file');
// ruleid: sastrike.laravel.command-injection.exec-family
exec('convert ' . $file . ' out.png');

$file2 = $request->input('file');
// ok: sastrike.laravel.command-injection.exec-family
exec('convert ' . escapeshellarg($file2) . ' out.png');
