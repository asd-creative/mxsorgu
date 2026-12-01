<?php
/* mxsorgu core: load this file to get all functions and the Dns class. */
declare(strict_types=1);

namespace {
    $GLOBALS['MXSORGU_CFG'] = $GLOBALS['MXSORGU_CFG'] ?? [
        'resolvers'        => [],   // e.g. ['127.0.0.1']; empty = servers from /etc/resolv.conf
        'dns_timeout'      => 2.5,  // seconds
        'spamhaus_dqs_key' => '',   // optional free Spamhaus DQS key
        'cache_dir'        => '',   // empty = system temp dir
    ];

    /** Read a setting. Override with mxsorgu_configure(). */
    function cfg(string $key, $default = null)
    {
        return $GLOBALS['MXSORGU_CFG'][$key] ?? $default;
    }

    /** Change settings, e.g. mxsorgu_configure(['resolvers' => ['127.0.0.1']]). */
    function mxsorgu_configure(array $settings): void
    {
        $GLOBALS['MXSORGU_CFG'] = array_merge($GLOBALS['MXSORGU_CFG'], $settings);
    }

    function mxsorgu_cache_dir(): string
    {
        $d = (string) cfg('cache_dir') ?: sys_get_temp_dir() . '/mxsorgu-cache';
        if (!is_dir($d)) {
            @mkdir($d, 0700, true);
        }
        return $d;
    }

    function cache_get(string $key, int $ttl)
    {
        $f = mxsorgu_cache_dir() . '/' . sha1($key) . '.json';
        if (is_file($f) && filemtime($f) > time() - $ttl) {
            $v = json_decode((string) @file_get_contents($f), true);
            return $v === null ? null : $v;
        }
        return null;
    }

    function cache_set(string $key, $value): void
    {
        @file_put_contents(mxsorgu_cache_dir() . '/' . sha1($key) . '.json', json_encode($value), LOCK_EX);
    }

    /** Normalise user input to a lower-case ASCII domain name, or null if it is not one. */
    function norm_domain(string $s): ?string
    {
        $s = strtolower(trim($s));
        $s = preg_replace('#^[a-z]+://#', '', $s);
        $s = preg_replace('#[/?\#].*$#', '', $s);
        $s = preg_replace('#^[^@]*@#', '', $s);
        $s = rtrim($s, '.');
        if (function_exists('idn_to_ascii') && preg_match('/[^\x00-\x7f]/', $s)) {
            $s = (string) idn_to_ascii($s, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46);
        }
        if (strlen($s) > 253 || !preg_match('/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/', $s)) {
            return null;
        }
        return $s;
    }
}

namespace {
    require __DIR__ . '/dns.php';
    require __DIR__ . '/dnsbl.php';
    require __DIR__ . '/mail.php';
}
