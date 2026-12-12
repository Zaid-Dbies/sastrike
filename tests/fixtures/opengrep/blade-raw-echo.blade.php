{{-- ruleid: sastrike.laravel.xss.blade-raw-echo --}}
{!! $comment !!}

{{-- ruleid: sastrike.laravel.xss.blade-raw-echo --}}
{!! request('bio') !!}

{{-- ok: sastrike.laravel.xss.blade-raw-echo --}}
{{ $comment }}
