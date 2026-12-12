<?php

namespace App\Http\Controllers;

use App\Http\Requests\StorePostRequest;
use App\Models\Post;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class PostController extends Controller
{
    public function index(Request $request)
    {
        $q = $request->input('q');
        // SQL injection sink: string-built whereRaw with unbound user input.
        $posts = Post::whereRaw("title LIKE '%" . $q . "%'")->get();
        return response()->json($posts);
    }

    public function store(StorePostRequest $request)
    {
        // Mass assignment sink: create() with all() and a wide-open $guarded model.
        $post = Post::create($request->all());
        return response()->json($post, 201);
    }

    public function preview(Request $request, $post)
    {
        $path = $request->input('template');
        // Path traversal sink: Storage path built from raw user input.
        $content = \Illuminate\Support\Facades\Storage::get('previews/' . $path);
        return $content;
    }

    public function destroy(Request $request, $post)
    {
        DB::statement('DELETE FROM posts WHERE id = ' . $request->input('id'));
        return response()->json(['deleted' => true]);
    }
}
