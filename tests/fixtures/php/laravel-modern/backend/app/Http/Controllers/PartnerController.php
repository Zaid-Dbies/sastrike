<?php

namespace App\Http\Controllers;

class PartnerController
{
    public function show($partner)
    {
        return response()->json(['id' => $partner]);
    }
}
