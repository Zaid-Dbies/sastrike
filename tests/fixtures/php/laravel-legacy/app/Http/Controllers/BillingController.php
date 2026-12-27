<?php

namespace App\Http\Controllers;

// No constructor of its own: the parent's runs, so its middleware applies here too.
class BillingController extends SecureController
{
    public function index()
    {
        return view('billing.index');
    }
}
