<?php
declare(strict_types=1);

namespace PFrame;

require dirname(__DIR__, 2) . '/src/PFrame.php';

// Data zapisu odpowiada zamykanemu dniowi w EventsMaintenanceTest.
function date(string $format, ?int $timestamp = null): string {
    return $format === 'Ymd' && $timestamp === null ? '20261020' : \date($format, $timestamp);
}

function pauseWriter(string $point): void {
    global $argv;
    static $paused = false;
    if (!$paused && $argv[2] === $point) {
        $paused = true;
        echo "paused\n";
        $read = [STDIN];
        $write = $except = null;
        if (stream_select($read, $write, $except, 5) !== 1 || fgets(STDIN) !== "resume\n") {
            exit(2);
        }
    }
}

function fopen(string $path, string $mode) {
    global $argv;
    static $opened = 0;
    if ($mode !== 'ab') {
        return \fopen($path, $mode);
    }
    ++$opened;
    if ($argv[2] === 'root' && $opened === 1) {
        Events::maintain('20261021');
    } elseif ($argv[2] === 'other' && $opened === 1) {
        touch($path);
        chmod($path, 0600);
    } elseif ($argv[2] === 'link' && $opened === 1) {
        touch($path . '.target');
        chmod($path . '.target', 0600);
        symlink($path . '.target', $path);
    }
    $handle = \fopen($path, $mode);
    if ($argv[2] === 'reused' && $opened <= 2) {
        Events::maintain('20261021');
    }
    if ($handle !== false) {
        pauseWriter('opened');
    }
    return $handle;
}

// Role są symulowane w procesie testowym, również bez rozszerzenia POSIX.
function function_exists(string $name): bool {
    return $name === 'posix_geteuid' || \function_exists($name);
}

function posix_geteuid(): int {
    return in_array($GLOBALS['argv'][2], ['root', 'other', 'link'], true) ? 0 : 33;
}

function lstat(string $path): array|false {
    $stat = \lstat($path);
    if ($stat !== false) {
        $stat['uid'] = $GLOBALS['argv'][2] === 'other' ? 33 : 0;
    }
    return $stat;
}

function fstat($handle): array|false {
    $stat = \fstat($handle);
    if ($stat !== false && $GLOBALS['argv'][2] === 'reused' && $stat['nlink'] === 0) {
        $stat['ino'] = 1;
    }
    return $stat;
}

function fwrite($handle, string $data): int|false {
    pauseWriter('writing');
    return \fwrite($handle, $data);
}

function flock($handle, int $operation, ?int &$busy = null): bool {
    if ($operation === LOCK_EX && str_ends_with(stream_get_meta_data($handle)['uri'], '.pframe-source.tmp')) {
        // Daj znać dopiero, gdy rzeczywista blokada piszącego zatrzyma archiwizację.
        if (\flock($handle, LOCK_EX | LOCK_NB, $busy)) {
            return true;
        }
        if ($busy === 1) {
            echo "waiting\n";
        }
    }
    return \flock($handle, $operation, $busy);
}

umask(0022);
Events::configure(['enabled' => true, 'dir' => $argv[1]]);
if ($argv[2] === 'archive') {
    echo Events::maintain('20261021'), "\n";
} else {
    Events::startRun('worker:rotation');
    Events::record('entity', 'updated', ['n' => 3]);
}
