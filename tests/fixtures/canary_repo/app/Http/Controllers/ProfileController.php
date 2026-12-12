<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class ProfileController extends Controller
{
    public function show(Request $request, $id)
    {
        $rows = DB::select("SELECT * FROM users WHERE id = " . $request->input('id'));
        return view('profile', ['user' => $rows[0] ?? null]);
    }
}
