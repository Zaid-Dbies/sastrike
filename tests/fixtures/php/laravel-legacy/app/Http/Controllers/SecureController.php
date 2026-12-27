<?php

namespace App\Http\Controllers;

class SecureController extends Controller
{
    public function __construct()
    {
        $this->middleware('auth');
    }
}
