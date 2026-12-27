<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;

class OrderController
{
    public function index()
    {
        return response()->json([]);
    }

    public function store(Request $request)
    {
        return redirect('/');
    }

    public function import(Request $request)
    {
        return response()->json(['imported' => count($request->input('orders', []))]);
    }
}
