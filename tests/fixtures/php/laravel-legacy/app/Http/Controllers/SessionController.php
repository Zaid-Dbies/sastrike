<?php

namespace App\Http\Controllers;

class SessionController extends Controller
{
    public function __construct()
    {
        // The older form: the methods are named in an options array, not by ->only()/->except().
        $this->middleware('auth', ['except' => ['login', 'register']]);
        $this->middleware('verified', ['only' => 'profile']);
    }

    public function login()
    {
        return view('session.login');
    }

    public function register()
    {
        return view('session.register');
    }

    public function profile()
    {
        return view('session.profile');
    }

    public function logout()
    {
        return redirect('/');
    }
}
