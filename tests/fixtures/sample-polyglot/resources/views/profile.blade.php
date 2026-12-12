@extends('layouts.app')

@section('content')
<div class="profile">
    <h1>{{ $user->name }}</h1>
    <p>Bio:</p>
    {{-- Intentionally unescaped output: XSS-prone (fixture only). --}}
    <div class="bio">{!! $user->bio !!}</div>

    <p>Escaped email: {{ $user->email }}</p>
</div>
@endsection
