<?php
class Post extends Model
{
    // ruleid: sastrike.laravel.mass-assignment.guarded-or-fillable-wildcard
    protected $guarded = [];
}

class Comment extends Model
{
    // ok: sastrike.laravel.mass-assignment.guarded-or-fillable-wildcard
    protected $fillable = ['body'];
}
