<?php

function exportCsv($request)
{
    try {
        $courseId = $request->input('course_id');
        $rows = DB::table('grades')->where('course_id', $courseId)->get();

        return response()->json($rows);
    } catch (\Throwable $e) {
        // ruleid: sastrike.laravel.info-leak.exception-message-in-response
        return response()->json([
            'error' => $e->getMessage(),
        ], 500);
    }
}

function exportCsvSafe($request)
{
    try {
        $courseId = $request->input('course_id');
        $rows = DB::table('grades')->where('course_id', $courseId)->get();

        return response()->json($rows);
    } catch (\Throwable $e) {
        report($e);
        // ok: sastrike.laravel.info-leak.exception-message-in-response
        return response()->json(['error' => 'Unable to export grades.'], 500);
    }
}
