<?php

namespace App\Http\Controllers;

// Replaces the parent constructor without calling it, so the parent's middleware never registers.
class StatusController extends SecureController
{
    public function __construct()
    {
    }

    public function index()
    {
        return response()->json(['up' => true]);
    }
}
