<?php
$data = $request->cookie('session_backup');
// ruleid: sastrike.laravel.deserialization.unserialize-tainted
$obj = unserialize($data);

// ok: sastrike.laravel.deserialization.unserialize-tainted
$obj = unserialize('a:0:{}');
