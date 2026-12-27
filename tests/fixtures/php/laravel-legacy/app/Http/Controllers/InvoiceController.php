<?php

namespace App\Http\Controllers;

class InvoiceController extends SecureController
{
    public function __construct()
    {
        parent::__construct();
        $this->middleware('verified');
    }

    public function index()
    {
        return view('invoices.index');
    }
}
