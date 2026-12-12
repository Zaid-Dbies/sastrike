<?php
$next = $request->input('next');
// ruleid: sastrike.laravel.open-redirect.redirect-to
return redirect()->to($next);

// ok: sastrike.laravel.open-redirect.redirect-to
return redirect()->to('/dashboard');
