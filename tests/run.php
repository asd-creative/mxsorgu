<?php
/* Offline tests: parsers and pure helpers only (no network). Run: php tests/run.php */
declare(strict_types=1);
require __DIR__ . '/../src/bootstrap.php';

$fail = 0;
function t(string $name, bool $ok): void
{
    global $fail;
    echo ($ok ? "ok   " : "FAIL ") . $name . "\n";
    if (!$ok) { $fail++; }
}

t('norm_domain strips scheme/path', norm_domain('https://Example.COM/path?x=1') === 'example.com');
t('norm_domain strips mailbox', norm_domain('user@example.org') === 'example.org');
t('norm_domain rejects garbage', norm_domain('not a domain') === null);
t('norm_domain rejects single label', norm_domain('localhost') === null);
t('org_domain keeps registrable domain', org_domain('mail.example.com') === 'example.com');
t('Dns::ptrName ipv4', Dns::ptrName('1.2.3.4') === '4.3.2.1.in-addr.arpa');
$d = dmarc_parse('v=DMARC1; p=reject; rua=mailto:a@example.com; pct=50');
t('dmarc_parse policy', ($d['p'] ?? null) === 'reject');
t('dmarc_parse pct', ($d['pct'] ?? null) === '50');
$k = dkim_key_info('v=DKIM1; k=rsa; p=');
t('dkim_key_info empty key = revoked', !empty($k['revoked']));
$src = file_get_contents(__DIR__ . '/../src/mail.php') . file_get_contents(__DIR__ . '/../src/dnsbl.php');
t('no Turkish characters left in messages', !preg_match('/[çğıöşüÇĞİÖŞÜ]/u', $src));
t('no Turkish words left in messages', !preg_match('/\b(Politika|Listenin|sorgu|reddetti|kodu|kontrol edebilirsiniz|Liste sorgumuzu)\b/u', $src));

exit($fail ? 1 : 0);
