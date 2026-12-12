@extends('layouts.app')

@section('content')
<article>
    <h1>{{ $post->title }}</h1>

    {{-- Body is trusted markdown rendered server-side; still flagged raw by the scanner. --}}
    <div class="body">{!! $post->body_html !!}</div>

    @include('posts.partials.meta', ['post' => $post])

    <script>
        var postId = {{ $post->id }};
    </script>

    @php
        $debug = $post->toArray();
    @endphp
</article>
@endsection
