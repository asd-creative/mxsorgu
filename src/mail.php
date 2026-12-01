<?php
/* E-mail health checks: MX, SPF, DKIM, DMARC and extra records. Each check returns a score plus a plain-language explanation. */
declare(strict_types=1);

function issue(string $lv, string $title, ?string $detail = null, ?string $what = null, ?string $fix = null): array
{
    return array_filter(['lv' => $lv, 't' => $title, 'd' => $detail, 'what' => $what, 'fix' => $fix], fn ($v) => $v !== null);
}

/* Roughly find the organisational domain (for DMARC when a subdomain was given) */
function org_domain(string $d): string
{
    $p = explode('.', $d);
    $n = count($p);
    if ($n <= 2) {
        return $d;
    }
    $sl = $p[$n - 2] . '.' . $p[$n - 1];
    $two = ['com.tr', 'net.tr', 'org.tr', 'gov.tr', 'edu.tr', 'web.tr', 'gen.tr', 'av.tr', 'dr.tr', 'bel.tr', 'tsk.tr', 'k12.tr', 'info.tr', 'biz.tr', 'name.tr', 'tv.tr', 'bbs.tr', 'tel.tr', 'pol.tr', 'kep.tr',
        'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'co.jp', 'com.br', 'co.za', 'com.cy', 'co.de'];
    return in_array($sl, $two, true) ? implode('.', array_slice($p, -3)) : $sl;
}

function txt_records(array $res): array
{
    return Dns::only($res, 'TXT');
}

/* ================= MX ================= */

function mx_provider(string $host): ?string
{
    $map = [
        'google.com' => 'Google (Gmail / Workspace)', 'googlemail.com' => 'Google (Gmail / Workspace)',
        'protection.outlook.com' => 'Microsoft 365', 'outlook.com' => 'Microsoft 365',
        'yandex.net' => 'Yandex 360', 'yandex.ru' => 'Yandex 360', 'zoho.com' => 'Zoho Mail', 'zoho.eu' => 'Zoho Mail',
        'icloud.com' => 'iCloud', 'protonmail.ch' => 'Proton Mail', 'mimecast.com' => 'Mimecast', 'pphosted.com' => 'Proofpoint',
        'messagelabs.com' => 'Broadcom Email Security', 'barracudanetworks.com' => 'Barracuda', 'mailgun.org' => 'Mailgun',
        'secureserver.net' => 'GoDaddy', 'mx.cloudflare.net' => 'Cloudflare Email Routing', 'ovh.net' => 'OVH', 'ionos.de' => 'IONOS',
        'hostinger.com' => 'Hostinger', 'emailsrvr.com' => 'Rackspace',
    ];
    foreach ($map as $suffix => $name) {
        if ($host === $suffix || str_ends_with($host, '.' . $suffix)) {
            return $name;
        }
    }
    return null;
}

function mx_check(string $domain): array
{
    $dns = dns();
    [$mxr, $ar] = $dns->resolveMany([[$domain, 'MX'], [$domain, 'A']]);
    $issues = [];
    $records = Dns::only($mxr, 'MX');
    usort($records, fn ($a, $b) => $a['pri'] <=> $b['pri']);

    if ($mxr['rcode'] === 'NXDOMAIN') {
        return ['points' => 0, 'max' => 25, 'exists' => false, 'records' => [], 'issues' => [issue('bad', 'This domain was not found in DNS', null,
            'The domain is not registered or its name servers are not answering.', 'Make sure the domain is spelled correctly and check its registration status with a WHOIS lookup.')]];
    }
    if (in_array($mxr['rcode'], ['TIMEOUT', 'SERVFAIL', 'REFUSED', 'ERROR'], true)) {
        return ['points' => null, 'max' => 25, 'records' => [], 'issues' => [issue('warn', 'MX records could not be queried', 'DNS response: ' . $mxr['rcode'],
            'The domain\'s name servers did not answer in time.', 'Try again in a few minutes. If the problem persists, check your name server settings.')]];
    }

    // Null MX (RFC 7505): "0 ." -> the domain does not accept mail
    if (count($records) === 1 && ($records[0]['host'] === '' || $records[0]['host'] === '.')) {
        return ['points' => 25, 'max' => 25, 'nullMx' => true, 'records' => [], 'issues' => [issue('info', 'This domain does not accept mail', 'Null MX record (RFC 7505)',
            'The domain owner has deliberately declared that no mail is expected at this domain.', null)]];
    }

    if (!$records) {
        $a = Dns::only($ar, 'A');
        $issues[] = issue('bad', 'No MX record', $a ? 'Senders may try delivering mail directly to ' . $a[0] . '' : null,
            'An MX record says which server mail for this domain is delivered to. Without one, mail cannot reach you.',
            'Add the MX records provided by your mail host to your DNS zone. With cPanel it is usually "mail.yourdomain" or the domain itself.');
        return ['points' => 0, 'max' => 25, 'records' => [], 'issues' => $issues];
    }

    $records = array_slice($records, 0, 10);
    $q = [];
    foreach ($records as $r) {
        $q[] = [$r['host'], 'A'];
        $q[] = [$r['host'], 'AAAA'];
    }
    $hr = $dns->resolveMany($q);
    $ips = [];
    $cnameHosts = [];
    foreach ($records as $k => &$r) {
        $a = $hr[$k * 2];
        $r['ips'] = Dns::only($a, 'A');
        $r['ips6'] = Dns::only($hr[$k * 2 + 1], 'AAAA');
        if (Dns::only($a, 'CNAME')) {
            $cnameHosts[] = $r['host'];
        }
        $r['provider'] = mx_provider($r['host']);
        foreach ($r['ips'] as $ip) {
            $ips[$ip] = true;
        }
    }
    unset($r);

    // Reverse DNS (PTR) and forward confirmation
    $ipList = array_slice(array_keys($ips), 0, 10);
    $ptr = [];
    if ($ipList) {
        $pr = $dns->resolveMany(array_map(fn ($ip) => [Dns::ptrName($ip), 'PTR'], $ipList));
        $fwdQ = [];
        foreach ($ipList as $k => $ip) {
            $names = Dns::only($pr[$k], 'PTR');
            $ptr[$ip] = ['name' => $names[0] ?? null, 'fcrdns' => null];
            if ($names) {
                $fwdQ[] = [$ip, $names[0]];
            }
        }
        if ($fwdQ) {
            $fr = $dns->resolveMany(array_map(fn ($x) => [$x[1], 'A'], $fwdQ));
            foreach ($fwdQ as $k => [$ip]) {
                $ptr[$ip]['fcrdns'] = in_array($ip, Dns::only($fr[$k], 'A'), true);
            }
        }
    }
    foreach ($records as &$r) {
        $r['ptr'] = array_map(fn ($ip) => ['ip' => $ip] + ($ptr[$ip] ?? ['name' => null, 'fcrdns' => null]), $r['ips']);
    }
    unset($r);

    $points = 15;
    $unresolved = array_values(array_filter($records, fn ($r) => !$r['ips'] && !$r['ips6']));
    if (count($unresolved) === count($records)) {
        $points = 0;
        $issues[] = issue('bad', 'None of the MX hosts has an IP address', implode(', ', array_column($unresolved, 'host')),
            'The MX record points to a host name, but that name has no IP address. Incoming mail cannot be delivered.',
            'Add an A record for the MX host name or point the MX record at the correct server.');
    } elseif ($unresolved) {
        $points = 10;
        $issues[] = issue('warn', 'Some MX hosts have no IP address', implode(', ', array_column($unresolved, 'host')),
            'Delivery attempts to these hosts fail and can cause delays.', 'Remove or fix the MX records that do not resolve.');
    }
    foreach ($records as $r) {
        if (filter_var(rtrim($r['host'], '.'), FILTER_VALIDATE_IP)) {
            $points = min($points, 8);
            $issues[] = issue('bad', 'The MX record contains an IP address', $r['host'],
                'An MX record must point to a host name; an IP address violates the standard and many servers ignore the record.',
                'Create an A record such as "mail.yourdomain" for the server and use that name in the MX record.');
        }
    }
    if ($cnameHosts) {
        $issues[] = issue('warn', 'An MX host points to a CNAME record', implode(', ', $cnameHosts),
            'By the standard an MX target must be a name with a direct A/AAAA record. Most servers deliver anyway, but some may refuse.',
            'Use the real host name that has an A record instead of a CNAME in the MX record.');
    }
    if (count($records) === 1 && !$records[0]['provider']) {
        $issues[] = issue('info', 'Only one MX host', null,
            'While a server is down, sending servers queue the mail and retry, so mail is normally not lost.', null);
    }

    // PTR score (10)
    $ptrPoints = 10;
    $big = array_filter($records, fn ($r) => $r['provider'] !== null);
    if (!$big && $ipList) {
        $okCount = count(array_filter($ptr, fn ($p) => $p['name'] && $p['fcrdns']));
        $noPtr = array_keys(array_filter($ptr, fn ($p) => !$p['name']));
        $mismatch = array_keys(array_filter($ptr, fn ($p) => $p['name'] && !$p['fcrdns']));
        $ptrPoints = (int) round(10 * $okCount / count($ptr));
        if ($noPtr) {
            $issues[] = issue('warn', 'Server without a reverse DNS (PTR) record', implode(', ', $noPtr),
                'A sending server whose IP address does not resolve to a name is one of the most common reasons for spam filters to reject mail.',
                'Ask for the PTR record from whoever owns the IP address (your hosting or internet provider), not from your domain panel. The name should match the name the server uses when sending mail (e.g. mail.yourdomain).');
        }
        if ($mismatch) {
            $issues[] = issue('info', 'The PTR name could not be verified in the forward direction', implode(', ', $mismatch),
                'The name in the PTR record does not resolve back to the same IP address (FCrDNS). Some filters lower the score for this.',
                'Add an A record for the PTR name that points to the same IP address.');
        }
    }

    if (!array_filter($issues, fn ($i) => in_array($i['lv'], ['bad', 'warn'], true))) {
        $prov = array_values(array_unique(array_filter(array_column($records, 'provider'))));
        array_unshift($issues, issue('ok', 'MX records work correctly', $prov ? 'Service: ' . implode(', ', $prov) : count($records) . ' hosts'));
    }

    return [
        'points' => $points + $ptrPoints, 'max' => 25, 'records' => $records,
        'ips' => $ipList, 'provider' => array_values(array_unique(array_filter(array_column($records, 'provider')))),
        'issues' => $issues,
    ];
}

/* ================= SPF ================= */

function spf_pick(array $txts): array
{
    return array_values(array_filter($txts, fn ($t) => preg_match('/^v=spf1(\s|$)/i', trim($t))));
}

function spf_check(string $domain): array
{
    $dns = dns();
    $issues = [];
    $root = $dns->resolve($domain, 'TXT');
    if (in_array($root['rcode'], ['TIMEOUT', 'SERVFAIL', 'REFUSED', 'ERROR'], true)) {
        return ['points' => null, 'max' => 20, 'issues' => [issue('warn', 'SPF record could not be queried', 'DNS response: ' . $root['rcode'])]];
    }
    $recs = spf_pick(txt_records($root));
    if (!$recs) {
        return ['points' => 0, 'max' => 20, 'record' => null, 'ips' => [], 'issues' => [issue('bad', 'No SPF record', null,
            'SPF declares which servers may send mail for your domain. Without it, forged mail is easily sent in your name, and Gmail and Outlook send unauthenticated mail to spam.',
            'Add a TXT record that starts with "v=spf1" to your DNS zone.')]];
    }
    if (count($recs) > 1) {
        $issues[] = issue('bad', 'More than one SPF record', count($recs) . ' records',
            'A domain can have only one SPF record. With several, receiving servers treat SPF as invalid (PermError).',
            'Merge the records into a single "v=spf1 … ~all" record and delete the others.');
    }
    $record = trim($recs[0]);

    // Tree: resolve include/redirect targets level by level
    $lookups = 0;
    $void = [];
    $tree = [];
    $visited = [$domain => true];
    $queue = [[$domain, $record, 0, null]];
    $nodes = [];
    $level = [[$domain, $record, 0]];
    $guard = 0;
    while ($level && $guard++ < 8) {
        $next = [];
        foreach ($level as [$dom, $rec, $depth]) {
            $terms = preg_split('/\s+/', trim(preg_replace('/^v=spf1/i', '', $rec)));
            $node = ['domain' => $dom, 'depth' => $depth, 'record' => $rec, 'lookups' => 0, 'children' => []];
            foreach ($terms as $term) {
                if ($term === '') {
                    continue;
                }
                $t = ltrim($term, '+-~?');
                $mech = strtolower(preg_split('/[:=\/]/', $t)[0]);
                if (in_array($mech, ['include', 'a', 'mx', 'ptr', 'exists', 'redirect'], true)) {
                    $node['lookups']++;
                    $lookups++;
                }
                if (($mech === 'include' || $mech === 'redirect') && preg_match('/^(?:include:|redirect=)(.+)$/i', $t, $m)) {
                    $target = strtolower($m[1]);
                    if (strpos($target, '%') !== false) {
                        continue;   // macro: cannot be resolved
                    }
                    $node['children'][] = $target;
                    if (!isset($visited[$target]) && count($visited) < 40) {
                        $visited[$target] = true;
                        $next[] = [$target, $depth + 1];
                    }
                }
            }
            $nodes[$dom] = $node;
        }
        if (!$next) {
            break;
        }
        $res = $dns->resolveMany(array_map(fn ($n) => [$n[0], 'TXT'], $next));
        $level = [];
        foreach ($next as $k => [$dom, $depth]) {
            $sp = spf_pick(txt_records($res[$k]));
            if (!$sp) {
                $void[] = $dom;
                $nodes[$dom] = ['domain' => $dom, 'depth' => $depth, 'record' => null, 'lookups' => 0, 'children' => []];
                continue;
            }
            $level[] = [$dom, trim($sp[0]), $depth];
        }
    }

    // Terms of the root record
    $terms = preg_split('/\s+/', trim(preg_replace('/^v=spf1/i', '', $record)));
    $all = null;
    $hasRedirect = false;
    $ips = [];
    $parsed = [];
    foreach ($terms as $term) {
        if ($term === '') {
            continue;
        }
        $q = in_array($term[0], ['+', '-', '~', '?'], true) ? $term[0] : '+';
        $t = ltrim($term, '+-~?');
        $mech = strtolower(preg_split('/[:=\/]/', $t)[0]);
        $parsed[] = ['q' => $q, 'mech' => $mech, 'term' => $term];
        if ($mech === 'all') {
            $all = $q;
        }
        if ($mech === 'redirect') {
            $hasRedirect = true;
        }
        if ($mech === 'ip4' && preg_match('#^ip4:([\d.]+)(?:/(\d+))?$#i', $t, $m) && (!isset($m[2]) || $m[2] === '32') && count($ips) < 3) {
            $ips[] = $m[1];
        }
        if ($mech === 'ptr') {
            $issues[] = issue('warn', 'The "ptr" mechanism is used', null,
                'ptr is slow and unreliable, so the standard recommends against it; some receivers ignore it.', 'Use ip4/ip6 or include instead of ptr.');
        }
    }

    $points = 20;
    if ($lookups > 10) {
        $points = 6;
        $issues[] = issue('bad', 'DNS lookup limit exceeded: ' . $lookups . ' / 10', null,
            'SPF can be evaluated with at most 10 DNS lookups. Past that the record is invalid (PermError) and SPF behaves as if it did not exist.',
            'Remove includes you do not use and write fixed-IP servers with ip4:. If needed use an "SPF flattening" service.');
    } elseif ($lookups >= 8) {
        $issues[] = issue('warn', 'Close to the DNS lookup limit: ' . $lookups . ' / 10', null,
            'Adding one more service could push you over the limit.', 'Clean up unused includes before adding a new sending service.');
    }
    if ($void) {
        $points = min($points, 8);
        $issues[] = issue('bad', 'Include without an SPF record', implode(', ', $void),
            'No SPF record was found for a domain referenced by include. Receiving servers then treat SPF as invalid.',
            'Remove this include or find out your provider\'s current SPF domain.');
    }
    if (count($recs) > 1) {
        $points = min($points, 4);
    }
    if ($all === '+') {
        $points = min($points, 2);
        $issues[] = issue('bad', '"+all" allows everyone', null,
            'This setting lets every server on the internet send mail in your name; SPF protection is gone completely.',
            'Change "+all" at the end of the record to "~all" or "-all".');
    } elseif ($all === '?') {
        $points = min($points, 12);
        $issues[] = issue('warn', '"?all" leaves the rule neutral', null,
            'For servers not on the list it says "neither pass nor fail"; forged mail is not blocked.', 'Change the trailing "?all" to "~all".');
    } elseif ($all === null && !$hasRedirect) {
        $points = min($points, 14);
        $issues[] = issue('warn', 'The record does not end with "all"', null,
            'No rule is defined for servers not on the list; receivers treat this like "?all".', 'Add "~all" to the end of the record.');
    } elseif ($all === '~') {
        $points = min($points, 19);
    }
    if (strlen($record) > 450) {
        $issues[] = issue('info', 'SPF record is very long (' . strlen($record) . ' characters)', null,
            'Long records are split by some DNS panels when saved, which can cause errors.', null);
    }
    if (!array_filter($issues, fn ($i) => in_array($i['lv'], ['bad', 'warn'], true))) {
        array_unshift($issues, issue('ok', 'SPF record is valid', $lookups . ' / 10 DNS lookups' . ($all === '-' ? ', strict policy (-all)' : ($all === '~' ? ', soft policy (~all)' : ''))));
    }

    return ['points' => $points, 'max' => 20, 'record' => $record, 'all' => $all, 'lookups' => $lookups, 'terms' => $parsed,
        'tree' => array_values($nodes), 'ips' => $ips, 'issues' => $issues];
}

/* ================= DMARC ================= */

function dmarc_parse(string $rec): array
{
    $tags = [];
    foreach (explode(';', $rec) as $part) {
        $kv = explode('=', trim($part), 2);
        if (count($kv) === 2 && $kv[0] !== '') {
            $tags[strtolower(trim($kv[0]))] = trim($kv[1]);
        }
    }
    return $tags;
}

function dmarc_check(string $domain): array
{
    $dns = dns();
    $org = org_domain($domain);
    $q = [['_dmarc.' . $domain, 'TXT']];
    if ($org !== $domain) {
        $q[] = ['_dmarc.' . $org, 'TXT'];
    }
    $res = $dns->resolveMany($q);
    if (in_array($res[0]['rcode'], ['TIMEOUT', 'SERVFAIL', 'REFUSED', 'ERROR'], true)) {
        return ['points' => null, 'max' => 20, 'issues' => [issue('warn', 'DMARC record could not be queried', 'DNS response: ' . $res[0]['rcode'])]];
    }
    $pick = fn ($r) => array_values(array_filter(txt_records($r), fn ($t) => preg_match('/^v=DMARC1\s*(;|$)/i', trim($t))));
    $recs = $pick($res[0]);
    $inherited = false;
    if (!$recs && isset($res[1])) {
        $recs = $pick($res[1]);
        $inherited = (bool) $recs;
    }
    if (!$recs) {
        return ['points' => 0, 'max' => 20, 'record' => null, 'issues' => [issue('bad', 'No DMARC record', null,
            'DMARC says what to do with mail that fails SPF or DKIM and sends you reports. Since 2024 Gmail and Yahoo require a DMARC record from domains that send bulk mail.',
            'Add a TXT record named "_dmarc". To begin with "v=DMARC1; p=none; rua=mailto:dmarc@yourdomain" is enough; tighten the policy after watching the reports for a few weeks.')]];
    }
    $issues = [];
    if (count($recs) > 1) {
        $issues[] = issue('bad', 'More than one DMARC record', null,
            'When there are several records, receivers do not apply DMARC at all.', 'Merge the records into one.');
    }
    $rec = trim($recs[0]);
    $tags = dmarc_parse($rec);
    $p = strtolower($tags['p'] ?? '');
    $effective = $inherited && isset($tags['sp']) ? strtolower($tags['sp']) : $p;
    $points = 20;

    if (!in_array($p, ['none', 'quarantine', 'reject'], true)) {
        $points = 3;
        $issues[] = issue('bad', 'Policy (p=) is missing or invalid', null,
            'The "p=" tag is required in a DMARC record; without it the record is invalid.', 'Kayda "p=none", "p=quarantine" ya da "p=reject" ekleyin.');
    } elseif ($effective === 'none') {
        $points = 10;
        $issues[] = issue('warn', 'Policy is monitoring only (p=none)', null,
            'Forged mail is still delivered; DMARC is only collecting reports for now. A good first step, but it should not stay that way.',
            'Once the reports show that only your own mail passes, move to "p=quarantine" and then "p=reject".');
    } elseif ($effective === 'quarantine') {
        $points = 17;
    }
    if (isset($tags['pct']) && (int) $tags['pct'] < 100 && $effective !== 'none') {
        $points -= 2;
        $issues[] = issue('info', 'Policy applies to only ' . (int) $tags['pct'] . '% of messages', null,
            'The pct tag is meant for a gradual rollout.', 'Remove the pct tag when the rollout is done (default is 100%).');
    }
    if (empty($tags['rua'])) {
        $points = max(0, $points - 1);
        $issues[] = issue('warn', 'No report address (rua) defined', null,
            'Without reports you cannot see who is sending mail in your name.', 'Kayda "rua=mailto:dmarc@alanadiniz" ekleyin.');
    }
    if ($inherited) {
        $issues[] = issue('info', 'The parent domain\'s record is valid', '_dmarc.' . $org,
            'This subdomain has no DMARC record of its own; the parent domain\'s policy applies' . (isset($tags['sp']) ? ' (sp=' . $tags['sp'] . ')' : '') . '.', null);
    }
    if (!array_filter($issues, fn ($i) => in_array($i['lv'], ['bad', 'warn'], true))) {
        array_unshift($issues, issue('ok', 'DMARC protection is active', 'Policy: ' . $effective));
    }
    return ['points' => max(0, $points), 'max' => 20, 'record' => $rec, 'tags' => $tags, 'policy' => $effective, 'inherited' => $inherited ? $org : null, 'issues' => $issues];
}

/* ================= DKIM ================= */

const DKIM_SELECTORS = ['default', 'dkim', 'mail', 'selector1', 'selector2', 'google', 'k1', 'k2', 'k3', 's1', 's2', 'smtp', 'mx',
    'key1', 'key2', 'dk', 'dkim1', 'zoho', 'zmail', 'protonmail', 'protonmail2', 'protonmail3', 'mandrill', 'mailjet', 'everlytickey1',
    'everlytickey2', 'fm1', 'fm2', 'fm3', 'hs1', 'hs2', 'zendesk1', 'zendesk2', 'cm', 'sig1', 'mailru', 'turbo-smtp', 'sendinblue', 'mxvault', 'yandex'];

function dkim_key_info(string $rec): array
{
    $tags = dmarc_parse($rec);
    $k = strtolower($tags['k'] ?? 'rsa');
    $p = preg_replace('/\s+/', '', $tags['p'] ?? '');
    if ($p === '') {
        return ['k' => $k, 'bits' => null, 'revoked' => true];
    }
    if ($k === 'ed25519') {
        return ['k' => $k, 'bits' => 256, 'revoked' => false];
    }
    $bits = null;
    if (function_exists('openssl_pkey_get_public')) {
        $pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split($p, 64, "\n") . "-----END PUBLIC KEY-----\n";
        $key = @openssl_pkey_get_public($pem);
        if ($key) {
            $bits = openssl_pkey_get_details($key)['bits'] ?? null;
        }
    }
    if ($bits === null) {
        $len = strlen((string) base64_decode($p, true));
        $bits = $len > 400 ? 4096 : ($len > 250 ? 2048 : ($len > 130 ? 1024 : 512));
    }
    return ['k' => $k, 'bits' => $bits, 'revoked' => false];
}

function dkim_check(string $domain, ?string $selector = null): array
{
    $sels = $selector ? [$selector] : DKIM_SELECTORS;
    $res = dns()->resolveMany(array_map(fn ($s) => [$s . '._domainkey.' . $domain, 'TXT'], $sels));
    $found = [];
    foreach ($sels as $k => $s) {
        $txt = txt_records($res[$k]);
        $rec = null;
        foreach ($txt as $t) {
            if (preg_match('/(^|;)\s*(v=DKIM1|p=)/i', $t)) {
                $rec = $t;
                break;
            }
        }
        if ($rec === null) {
            continue;
        }
        $cname = Dns::only($res[$k], 'CNAME');
        $found[] = ['selector' => $s, 'record' => $rec, 'via' => $cname[0] ?? null] + dkim_key_info($rec);
    }
    $issues = [];
    if (!$found) {
        if ($selector) {
            $issues[] = issue('bad', '"' . $selector . '" selector has no DKIM key', null,
                'No DKIM key has been published under this selector name.', 'Check the selector name in the "DKIM-Signature: … s=" field in the header of a message you sent.');
            return ['points' => 0, 'max' => 15, 'found' => [], 'checked' => count($sels), 'issues' => $issues];
        }
        $issues[] = issue('warn', 'No DKIM key found on the common selectors', count($sels) . ' selectors tried',
            'DKIM signs your mail digitally. Your key may be published under a different selector name; in that case there is no problem.',
            'Try your own selector (it appears as "s=" in the header of a message you sent). In cPanel you can turn DKIM on under "Email Deliverability".');
        return ['points' => 4, 'max' => 15, 'found' => [], 'checked' => count($sels), 'issues' => $issues];
    }
    $points = 15;
    foreach ($found as $f) {
        if ($f['revoked']) {
            $issues[] = issue('info', '"' . $f['selector'] . '" key has been revoked', 'p= is empty',
                'An empty key means this selector is no longer in use.', null);
        } elseif ($f['bits'] !== null && $f['bits'] < 1024) {
            $points = min($points, 6);
            $issues[] = issue('bad', '"' . $f['selector'] . '" key is too short (' . $f['bits'] . ' bit)', null,
                'Keys shorter than 1024 bits can be broken and many receivers ignore them.', 'Generate a new key of at least 2048 bits.');
        } elseif ($f['bits'] !== null && $f['bits'] < 2048) {
            $points = min($points, 13);
            $issues[] = issue('info', '"' . $f['selector'] . '" key is 1024 bits', null,
                'Still accepted, but 2048 bits is recommended.', 'If your provider supports it, upgrade the key to 2048 bits.');
        }
    }
    $active = array_filter($found, fn ($f) => !$f['revoked']);
    if (!$active) {
        $points = 4;
    }
    if (!array_filter($issues, fn ($i) => in_array($i['lv'], ['bad', 'warn'], true))) {
        array_unshift($issues, issue('ok', 'A DKIM key is published', implode(', ', array_map(fn ($f) => $f['selector'] . ($f['bits'] ? ' · ' . $f['bits'] . ' bit' : ''), array_values($active)))));
    }
    return ['points' => $points, 'max' => 15, 'found' => $found, 'checked' => count($sels), 'issues' => $issues];
}

/* ================= Extra records ================= */

function extra_check(string $domain): array
{
    $res = dns()->resolveMany([['_mta-sts.' . $domain, 'TXT'], ['_smtp._tls.' . $domain, 'TXT'], ['default._bimi.' . $domain, 'TXT']]);
    $find = fn ($r, $re) => array_values(array_filter(txt_records($r), fn ($t) => preg_match($re, trim($t))))[0] ?? null;
    return ['items' => [
        ['id' => 'mtasts', 'name' => 'MTA-STS', 'record' => $find($res[0], '/^v=STSv1/i'), 'desc' => 'Requires incoming mail to be delivered over an encrypted (TLS) connection.'],
        ['id' => 'tlsrpt', 'name' => 'TLS-RPT', 'record' => $find($res[1], '/^v=TLSRPTv1/i'), 'desc' => 'Reports encrypted-delivery problems to you.'],
        ['id' => 'bimi', 'name' => 'BIMI', 'record' => $find($res[2], '/^v=BIMI1/i'), 'desc' => 'Lets your logo show in inboxes such as Gmail (requires DMARC p=quarantine or reject).'],
    ]];
}
