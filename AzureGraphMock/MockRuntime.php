<?php

declare(strict_types=1);

namespace axenox\Microsoft365Connector\AzureGraphMock;

use RuntimeException;

/**
 * Stores private mock state in a dedicated directory with serialized writes across PHP workers.
 */
final class MockRuntime
{
    private const MAX_GRAPH_LOG_BYTES = 1048576;

    /**
     * Stores the canonical path verified by open().
     */
    private function __construct(private string $directory)
    {
    }

    /**
     * Checks that the dedicated directory and known roots are valid and do not overlap.
     *
     * @param string[] $webroots
     */
    public static function open(string $directory, array $webroots): ?self
    {
        if (!preg_match('~\A(?:[a-z]:[/\\\\]|/(?!/))~i', $directory)) {
            return null;
        }
        $resolved = realpath($directory);
        if ($resolved === false || !is_dir($resolved) || !is_writable($resolved)
            || (DIRECTORY_SEPARATOR !== '\\' && (fileperms($resolved) & 0077) !== 0)
        ) {
            return null;
        }

        $path = self::normalizePath($resolved);
        foreach ($webroots as $root) {
            $root = $root === '' ? false : realpath($root);
            if ($root === false) {
                return null;
            }
            $root = self::normalizePath($root);
            if (str_starts_with($path, $root) || str_starts_with($root, $path)) {
                return null;
            }
        }
        return new self($resolved);
    }

    /**
     * Normalizes separators and case for directory-boundary comparisons.
     */
    private static function normalizePath(string $path): string
    {
        if (DIRECTORY_SEPARATOR === '\\') {
            $path = mb_strtolower(str_replace('\\', '/', $path));
        }
        return rtrim($path, '/') . '/';
    }

    /**
     * Initializes the private fixture and returns the persistent mock-only client secret.
     */
    public function getClientSecret(): string
    {
        return $this->withLock(function (): string {
            if ($this->read('fixture.json') === null) {
                $fixture = file_get_contents(__DIR__ . '/fixture.json');
                if ($fixture === false) {
                    throw new RuntimeException('Cannot read the bundled mock fixture.');
                }
                $this->write('fixture.json', $fixture);
            }
            $secret = $this->read('client-secret.txt');
            if ($secret === null) {
                $secret = 'mock-' . bin2hex(random_bytes(16));
                $this->write('client-secret.txt', $secret . PHP_EOL);
            }
            $secret = rtrim($secret, "\r\n");
            if (!preg_match('/\Amock-[a-f0-9]{32}\z/', $secret)) {
                throw new RuntimeException('Invalid mock client secret file.');
            }
            return $secret;
        });
    }

    /**
     * Serializes a complete read-modify-write or initialization operation.
     */
    public function withLock(callable $operation): mixed
    {
        $mask = umask(0077);
        try {
            $lock = fopen($this->getFilePath('runtime.lock'), 'c+b');
        } finally {
            umask($mask);
        }
        if ($lock === false) {
            throw new RuntimeException('Cannot open the mock runtime lock.');
        }
        try {
            if (!flock($lock, LOCK_EX)) {
                throw new RuntimeException('Cannot lock mock runtime files.');
            }
            return $operation();
        } finally {
            fclose($lock);
        }
    }

    /**
     * Reads a mock runtime file, or returns null if not initialized.
     */
    public function read(string $name): ?string
    {
        $path = $this->getFilePath($name);
        if (!is_file($path)) {
            return null;
        }
        $contents = file_get_contents($path);
        if ($contents === false) {
            throw new RuntimeException('Cannot read mock runtime file: ' . $name);
        }
        return $contents;
    }

    /**
     * Atomically replaces a runtime file. Call under the runtime lock.
     */
    public function write(string $name, string $contents): void
    {
        $path = $this->getFilePath($name);
        $temporary = $this->directory . '/.write-' . bin2hex(random_bytes(16));
        $mask = umask(0077);
        try {
            $stream = fopen($temporary, 'xb');
        } finally {
            umask($mask);
        }
        if ($stream === false) {
            throw new RuntimeException('Cannot create temporary mock runtime file.');
        }
        try {
            try {
                if (fwrite($stream, $contents) !== strlen($contents) || !fflush($stream)) {
                    throw new RuntimeException('Cannot write mock runtime file: ' . $name);
                }
            } finally {
                fclose($stream);
            }
            if (!rename($temporary, $path)) {
                throw new RuntimeException('Cannot replace mock runtime file: ' . $name);
            }
        } finally {
            if (is_file($temporary)) {
                unlink($temporary);
            }
        }
    }

    /**
     * Starts a new Graph diagnostic log when the current log would exceed its size limit.
     */
    public function appendGraphLog(string $entry): void
    {
        $this->withLock(function () use ($entry): void {
            $path = $this->getFilePath('graph.ndjson');
            $size = is_file($path) ? filesize($path) : 0;
            if ($size === false || strlen($entry) > self::MAX_GRAPH_LOG_BYTES) {
                throw new RuntimeException('Cannot measure mock Graph log.');
            }
            if ($size === 0 || $size + strlen($entry) > self::MAX_GRAPH_LOG_BYTES) {
                $this->write('graph.ndjson', $entry);
            } elseif (file_put_contents($path, $entry, FILE_APPEND) !== strlen($entry)) {
                throw new RuntimeException('Cannot append to the mock Graph log.');
            }
        });
    }

    /**
     * Rejects indirect or unexpectedly shared runtime files.
     */
    private function getFilePath(string $name): string
    {
        $path = $this->directory . '/' . $name;
        clearstatcache(true, $path);
        if (is_link($path) || (file_exists($path) && (!is_file($path)
            || self::normalizePath((string) realpath($path)) !== self::normalizePath($path)
            || (DIRECTORY_SEPARATOR !== '\\' && ((fileperms($path) & 0077) !== 0 || stat($path)['nlink'] !== 1))))
        ) {
            throw new RuntimeException('Unsafe mock runtime file: ' . $name);
        }
        return $path;
    }
}
