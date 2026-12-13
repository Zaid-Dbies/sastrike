<?php
// The PHP tools worker: runs inside the tools container and does the jobs Sastrike leaves in a shared
// folder (see src/sastrike/engine/php/spool.py for the file layout).
//
//     php worker.php <shared folder> <tools|composer>
//
// One job at a time. When started as root (the Compose setup), every job runs as a separate
// low-privilege user that cannot touch this process or the job queue, and after each job every
// remaining process is killed and the scratch space is emptied, so nothing a scanned project runs
// can stay behind for the next scan. Started as an ordinary user (tests), jobs run as that user.

declare(strict_types=1);

const JOB_UID = 10002;        // the user jobs run as
const OWNER_UID = 10001;      // Sastrike's user: owns the queue and, between jobs, the job folders
const LINK_DIR = '/run/sastrike';
const MAX_OUTPUT_BYTES = 1048576;
const PLAIN = '/^[A-Za-z0-9][A-Za-z0-9._-]*$/';

$root = rtrim($argv[1] ?? '', '/');
$role = $argv[2] ?? 'tools';
if ($root === '' || !is_dir($root)) {
    fwrite(STDERR, "worker: shared folder not found: {$root}\n");
    exit(2);
}
$spool = "{$root}/spool";
$jobs = "{$spool}/jobs";
$work = "{$root}/t";
$asRoot = posix_geteuid() === 0;
$linkDir = getenv('SASTRIKE_WORKER_LINKS') ?: LINK_DIR;

pcntl_async_signals(true);
$stopping = false;
foreach ([SIGTERM, SIGINT] as $sig) {
    pcntl_signal($sig, function () use (&$stopping): void {
        $stopping = true;
    });
}

function sh(array $argv): int
{
    $proc = proc_open($argv, [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
    return is_resource($proc) ? proc_close($proc) : -1;
}

function beat(string $spool): void
{
    @touch("{$spool}/alive");
}

function killEverythingElse(bool $asRoot): void
{
    if ($asRoot) {
        posix_kill(-1, SIGKILL);  // every process but this one
        while (pcntl_waitpid(-1, $status, WNOHANG) > 0) {
        }
    }
}

function emptyScratch(bool $asRoot): void
{
    if ($asRoot) {
        sh(['find', '/tmp', '-mindepth', '1', '-delete']);
        @mkdir('/tmp/home', 0777);
        @chmod('/tmp/home', 0777);
    }
}

/** Run one command; returns [exit code, stdout, stderr, timed out, cancelled]. */
function runCommand(array $argv, ?string $cwd, array $env, int $timeout, string $spool, string $base, bool $asRoot, ?string $cancelFile): array
{
    global $stopping;
    if ($asRoot) {
        $argv = array_merge(
            ['setpriv', '--reuid', (string) JOB_UID, '--regid', (string) JOB_UID, '--clear-groups', '--no-new-privs'],
            $argv
        );
    }
    $outFile = "{$base}.out";
    $errFile = "{$base}.err";
    $proc = @proc_open($argv, [0 => ['file', '/dev/null', 'r'], 1 => ['file', $outFile, 'w'], 2 => ['file', $errFile, 'w']], $pipes, $cwd, $env);
    if (!is_resource($proc)) {
        @unlink($outFile);
        @unlink($errFile);
        return [-1, '', 'could not start: ' . implode(' ', $argv), false, false];
    }
    $deadline = microtime(true) + $timeout;
    $timedOut = false;
    $cancelled = false;
    $code = -1;
    while (true) {
        $status = proc_get_status($proc);
        if (!$status['running']) {
            $code = $status['signaled'] ? 128 + (int) $status['termsig'] : (int) $status['exitcode'];
            break;
        }
        if ($cancelFile !== null && file_exists($cancelFile)) {
            $cancelled = true;
        } elseif (microtime(true) >= $deadline) {
            $timedOut = true;
        } elseif ($stopping) {
            $cancelled = true;
        }
        if ($timedOut || $cancelled) {
            if ($asRoot) {
                posix_kill(-1, SIGKILL);
            } else {
                proc_terminate($proc, SIGKILL);
            }
            $code = 137;
            break;
        }
        beat($spool);
        usleep(100000);
    }
    proc_close($proc);
    killEverythingElse($asRoot);
    $out = (string) @file_get_contents($outFile, false, null, 0, MAX_OUTPUT_BYTES);
    $err = (string) @file_get_contents($errFile, false, null, 0, MAX_OUTPUT_BYTES);
    @unlink($outFile);
    @unlink($errFile);
    return [$code, $out, $err, $timedOut, $cancelled];
}

function baseEnv(): array
{
    return [
        'PATH' => getenv('PATH') ?: '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
        'HOME' => '/tmp/home',
        'TMPDIR' => '/tmp',
        'COMPOSER_HOME' => '/tmp/home/.composer',
        'COMPOSER_CACHE_DIR' => '/dev/null',
        'COMPOSER_NO_INTERACTION' => '1',
    ];
}

function writeJson(string $path, array $data): void
{
    $tmp = "{$path}.tmp";
    file_put_contents($tmp, json_encode($data, JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_SLASHES));
    rename($tmp, $path);
}

function setLinks(string $linkDir, string $jobDir, array $links): bool
{
    foreach (['target', 'out', 'work'] as $name) {
        $link = "{$linkDir}/{$name}";
        if (is_link($link) || file_exists($link)) {
            @unlink($link);
        }
        if (!array_key_exists($name, $links)) {
            continue;
        }
        $sub = $links[$name];
        if (!is_string($sub) || !preg_match(PLAIN, $sub) || str_contains($sub, '..')) {
            return false;
        }
        $dest = "{$jobDir}/{$sub}";
        if (is_link($dest) || !is_dir($dest) || !@symlink($dest, $link)) {
            return false;
        }
    }
    return true;
}

// ------------------------------------------------------------------------------------- start up
@mkdir($spool, 0700, true);
@mkdir($jobs, 0700, true);
@mkdir($work, 0711, true);
if ($asRoot) {
    @mkdir($linkDir, 0755, true);
    // Leftovers from a run that was cut short.
    sh(['find', $jobs, '-mindepth', '1', '-delete']);
    sh(['find', $work, '-mindepth', '1', '-delete']);
    foreach ([$spool, $jobs, $work] as $dir) {
        @chown($dir, OWNER_UID);
        @chgrp($dir, OWNER_UID);
    }
    @chmod($spool, 0700);
    @chmod($jobs, 0700);
    @chmod($work, 0711);
}
emptyScratch($asRoot);

$probes = $role === 'composer'
    ? [['composer', '--version']]
    : [['psalm', '--version'], ['phpstan', '--version'], ['progpilot', '--version'], ['php', '-r', 'echo PHP_VERSION;']];
$versions = [];
foreach ($probes as $probe) {
    [$code, $out, $err] = runCommand($probe, '/', baseEnv(), 30, $spool, "{$spool}/probe", $asRoot, null);
    $text = trim($out !== '' ? $out : $err);
    if ($text !== '') {
        $versions[implode(' ', $probe)] = strtok($text, "\n");
    }
    emptyScratch($asRoot);
}
writeJson("{$spool}/versions.json", $versions);
if ($asRoot) {
    @chown("{$spool}/versions.json", OWNER_UID);
}
fwrite(STDERR, "worker: {$role} ready, watching {$jobs}\n");

// ------------------------------------------------------------------------------------ the loop
while (!$stopping) {
    beat($spool);
    $queued = glob("{$jobs}/*.json") ?: [];
    $queued = array_values(array_filter($queued, fn (string $p): bool => !str_ends_with($p, '.result.json')));
    if ($queued === []) {
        usleep(100000);
        continue;
    }
    usort($queued, fn (string $a, string $b): int => (filemtime($a) ?: 0) <=> (filemtime($b) ?: 0));
    $jobPath = $queued[0];
    $running = substr($jobPath, 0, -5) . '.run';
    if (!@rename($jobPath, $running)) {
        continue;
    }
    $job = json_decode((string) @file_get_contents($running), true);
    $id = is_array($job) ? ($job['id'] ?? '') : '';
    $base = "{$jobs}/{$id}";
    $fail = function (string $why) use ($base, $running, $asRoot): void {
        writeJson("{$base}.result.json", ['exit_code' => -1, 'stdout' => '', 'stderr' => $why, 'timed_out' => false]);
        if ($asRoot) {
            @chown("{$base}.result.json", OWNER_UID);
        }
        @unlink($running);
    };
    if (!is_string($id) || !preg_match(PLAIN, $id) || str_contains($id, '..') || basename($running) !== "{$id}.run") {
        @unlink($running);
        continue;
    }
    $jobDir = "{$work}/{$id}";
    $argv = $job['argv'] ?? null;
    $cwd = $job['cwd'] ?? null;
    if (!is_array($argv) || $argv === [] || array_filter($argv, fn ($a): bool => !is_string($a)) !== []
        || is_link($jobDir) || !is_dir($jobDir)
        || !in_array($cwd, [null, '/target', '/out', '/work'], true)) {
        $fail('the job was not understood by the PHP tools container');
        continue;
    }
    if (!setLinks($linkDir, $jobDir, is_array($job['links'] ?? null) ? $job['links'] : [])) {
        $fail('the job named a folder the PHP tools container does not accept');
        continue;
    }
    $env = baseEnv();
    foreach ((is_array($job['env'] ?? null) ? $job['env'] : []) as $key => $value) {
        if (is_string($key) && is_string($value) && preg_match('/^[A-Za-z_][A-Za-z0-9_]*$/', $key)) {
            $env[$key] = $value;
        }
    }
    if ($asRoot) {
        sh(['chown', '-hR', JOB_UID . ':' . JOB_UID, $jobDir]);
    }
    $timeout = max(1, (int) ($job['timeout_s'] ?? 1800));
    [$code, $out, $err, $timedOut, $cancelled] = runCommand(
        array_values($argv), $cwd === null ? '/opt/php-index' : "{$linkDir}" . $cwd, $env, $timeout, $spool, $base, $asRoot, "{$base}.cancel"
    );
    emptyScratch($asRoot);
    if ($asRoot) {
        // Hand the folder back to Sastrike, readable and removable whatever the job did to it.
        sh(['chown', '-hR', OWNER_UID . ':' . OWNER_UID, $jobDir]);
        sh(['chmod', '-R', 'u+rwX', $jobDir]);
    }
    if ($cancelled) {
        sh(['rm', '-rf', $jobDir]);
        @unlink("{$base}.cancel");
    } else {
        writeJson("{$base}.result.json", ['exit_code' => $code, 'stdout' => $out, 'stderr' => $err, 'timed_out' => $timedOut]);
        if ($asRoot) {
            @chown("{$base}.result.json", OWNER_UID);
        }
    }
    @unlink($running);
}
