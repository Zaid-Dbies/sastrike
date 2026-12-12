<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Post extends Model
{
    protected $table = 'posts';

    // Intentional decoy vuln: wide-open mass assignment (guarded=[] with no fillable list).
    protected $guarded = [];

    protected $casts = [
        'published_at' => 'datetime',
        'metadata' => 'array',
    ];

    public function author()
    {
        return $this->belongsTo(User::class);
    }

    public function comments()
    {
        return $this->hasMany(Comment::class);
    }
}
