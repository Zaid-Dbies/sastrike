<?php

namespace App\Http\Controllers\Admin;

use App\Http\Controllers\Controller;
use Illuminate\Http\Request;

class DashboardController extends Controller
{
    public function index()
    {
        return view('admin.dashboard');
    }

    public function reindex(Request $request)
    {
        $cmd = $request->input('target');
        // Command injection sink: shell_exec on user-controlled input, reached via an
        // unauthenticated mutating admin route (routes/web.php POST /admin/reindex).
        shell_exec('reindex --target=' . $cmd);
        return response()->json(['ok' => true]);
    }
}
