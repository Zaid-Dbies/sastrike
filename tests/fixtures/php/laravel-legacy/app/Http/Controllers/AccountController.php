<?php

namespace App\Http\Controllers;

class AccountController extends Controller
{
    public function __construct()
    {
        $this->middleware('auth')->only('edit');
        $this->middleware('verified')->except(['show', 'edit']);
    }

    public function show()
    {
        return view('account.show');
    }

    public function edit()
    {
        return view('account.edit');
    }

    public function export()
    {
        return response()->json([]);
    }

    public function update()
    {
        return redirect('/account');
    }
}
