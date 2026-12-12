<?php

class DocumentController
{
    public function upload(Request $request, Course $course)
    {
        $request->validate(['title' => ['required', 'string', 'max:255']]);

        $file = $request->file('document');
        $filename = $file->getClientOriginalName();
        // ruleid: sastrike.laravel.file-upload.unvalidated-store
        $file->move(public_path('uploads'), $filename);
    }

    public function uploadWithValidation(UploadDocumentRequest $request, Course $course)
    {
        $file = $request->file('document');
        // ok: sastrike.laravel.file-upload.unvalidated-store
        $storedPath = $file->store('documents/'.$course->id, 'local');
    }
}
