<?php
/* Blocklist (DNSBL / URIBL) check.
   For every list two test addresses are queried as well (127.0.0.2 must be listed, 127.0.0.1 must be clean);
   if a list has shut down, lists everything or refuses our query, the result is never reported as "clean". */
declare(strict_types=1);

function dnsbl_lists(): array
{
    $dqs = trim((string) cfg('spamhaus_dqs_key', ''));
    $zen = $dqs !== '' ? "$dqs.zen.dq.spamhaus.net" : 'zen.spamhaus.org';
    $dbl = $dqs !== '' ? "$dqs.dbl.dq.spamhaus.net" : 'dbl.spamhaus.org';

    // tier: 1 critical (used by the large filters), 2 medium, 3 low impact
    $ip = [
        ['spamhaus', 'Spamhaus ZEN', $zen, 1, 'https://check.spamhaus.org/', 'zen', true],
        ['barracuda', 'Barracuda', 'b.barracudacentral.org', 1, 'https://www.barracudacentral.org/rbl/removal-request', null, false],
        ['spamcop', 'SpamCop', 'bl.spamcop.net', 1, 'https://www.spamcop.net/bl.shtml', null, false],
        ['mailspike', 'Mailspike', 'bl.mailspike.net', 2, 'https://mailspike.org/iplookup.html', null, false],
        ['psbl', 'PSBL', 'psbl.surriel.com', 2, 'https://psbl.org/', null, false],
        ['spamrats', 'SpamRATS', 'all.spamrats.com', 2, 'https://www.spamrats.com/lookup.php', 'rats', false],
        ['senderscore', 'Sender Score', 'bl.score.senderscore.com', 2, 'https://senderscore.org/', null, false],
        ['truncate', 'GBUdb Truncate', 'truncate.gbudb.net', 2, 'https://www.gbudb.com/truncate/', null, false],
        ['nixspam', 'NiX Spam', 'ix.dnsbl.manitu.net', 2, 'https://www.dnsbl.manitu.net/', null, false],
        ['interserver', 'InterServer', 'rbl.interserver.net', 2, 'https://rbl.interserver.net/', null, false],
        ['blocklistde', 'blocklist.de', 'bl.blocklist.de', 2, 'https://www.blocklist.de/en/delistform.html', null, false],
        ['dronebl', 'DroneBL', 'dnsbl.dronebl.org', 2, 'https://dronebl.org/lookup', null, false],
        ['sem', 'Spam Eating Monkey', 'bl.spameatingmonkey.net', 2, 'https://spameatingmonkey.com/', null, false],
        ['nordspam', 'Nordspam', 'bl.nordspam.com', 2, 'https://www.nordspam.com/', null, false],
        ['uce1', 'UCEPROTECT 1. seviye', 'dnsbl-1.uceprotect.net', 3, 'https://www.uceprotect.net/en/rblcheck.php', null, false],
        ['uce2', 'UCEPROTECT 2. seviye', 'dnsbl-2.uceprotect.net', 3, 'https://www.uceprotect.net/en/rblcheck.php', null, false],
        ['uce3', 'UCEPROTECT 3. seviye', 'dnsbl-3.uceprotect.net', 3, 'https://www.uceprotect.net/en/rblcheck.php', null, false],
        ['backscatterer', 'Backscatterer', 'ips.backscatterer.org', 3, 'https://www.backscatterer.org/', null, false],
        ['justspam', 'JustSpam', 'dnsbl.justspam.org', 3, 'http://www.justspam.org/', null, false],
        ['spfbl', 'SPFBL', 'dnsbl.spfbl.net', 3, 'https://spfbl.net/en/delist/', 'spfbl', false],
        ['s5h', 's5h.net', 'all.s5h.net', 3, null, null, false],
    ];
    $dom = [
        ['dbl', 'Spamhaus DBL', $dbl, 1, 'https://check.spamhaus.org/', 'dbl', false],
        ['surbl', 'SURBL', 'multi.surbl.org', 1, 'https://www.surbl.org/surbl-analysis', 'surbl', false],
        ['uribl', 'URIBL', 'multi.uribl.com', 1, 'https://admin.uribl.com/', 'uribl', false],
        ['semuri', 'SEM URI', 'uribl.spameatingmonkey.net', 2, 'https://spameatingmonkey.com/', null, false],
        ['nordspamdbl', 'Nordspam DBL', 'dbl.nordspam.com', 2, 'https://www.nordspam.com/', null, false],
    ];
    $f = fn ($r, $kind) => ['id' => $r[0], 'name' => $r[1], 'zone' => $r[2], 'tier' => $r[3], 'delist' => $r[4], 'codes' => $r[5], 'v6' => $r[6], 'kind' => $kind];
    return [
        'ip' => array_map(fn ($r) => $f($r, 'ip'), $ip),
        'domain' => array_map(fn ($r) => $f($r, 'domain'), $dom),
    ];
}

/* Interpret a response code: ['listed'|'error'|'pbl'|'grey', description] or null (not a meaningful listing) */
function dnsbl_interpret(array $list, string $ip): array
{
    if (strpos($ip, '127.') !== 0) {
        return ['error', 'Unexpected response from the list (' . $ip . ')'];
    }
    $last = (int) substr($ip, strrpos($ip, '.') + 1);
    // 127.255.255.x = the list refused the query (Spamhaus and some others)
    if (strpos($ip, '127.255.255.') === 0) {
        if (in_array($list['codes'], ['zen', 'dbl'], true)) {
            $why = [
                252 => 'Spamhaus: list name is invalid',
                254 => 'Spamhaus does not answer queries that come from public (open) DNS resolvers',
                255 => 'Spamhaus: query limit exceeded',
            ];
            return ['error', $why[$last] ?? 'Spamhaus refused the query'];
        }
        return ['error', 'The list refused our query (rate limit)'];
    }
    switch ($list['codes']) {
        case 'zen':
            if ($last === 2) return ['listed', 'SBL: verified spam source'];
            if ($last === 3) return ['listed', 'CSS: low-reputation bulk sender'];
            if ($last >= 4 && $last <= 7) return ['listed', 'XBL: traffic from an infected or hijacked device'];
            if ($last === 9) return ['listed', 'DROP: hijacked or malicious network block'];
            if ($last === 10 || $last === 11) return ['pbl', 'PBL: end-user (home/mobile) IP address'];
            return ['listed', 'Code ' . $ip];
        case 'dbl':
            $m = [2 => 'Spam domain', 4 => 'Phishing domain', 5 => 'Malware domain', 6 => 'Botnet command-and-control domain',
                102 => 'Abused legitimate domain (spam)', 103 => 'Abused redirector domain', 104 => 'Abused legitimate domain (phishing)',
                105 => 'Abused legitimate domain (malware)', 106 => 'Abused legitimate domain (botnet)'];
            if (strpos($ip, '127.0.1.') === 0) {
                if ($last === 255) return ['error', 'Spamhaus DBL does not support this type of query'];
                return ['listed', $m[$last] ?? 'Spamhaus DBL code ' . $ip];
            }
            return ['error', 'Unexpected DBL response (' . $ip . ')'];
        case 'uribl':
            if ($last === 1) return ['error', 'The URIBL refused our query (rate limit)'];
            $w = [];
            if ($last & 2) $w[] = 'blocklist';
            if ($last & 8) $w[] = 'red list';
            if ($w) return ['listed', 'URIBL: ' . implode(', ', $w)];
            if ($last & 4) return ['grey', 'URIBL grey list: domain commonly seen in bulk mail'];
            return ['listed', 'Code ' . $ip];
        case 'surbl':
            $w = [];
            if ($last & 8) $w[] = 'oltalama';
            if ($last & 16) $w[] = 'malware';
            if ($last & 64) $w[] = 'spam / abuse';
            if ($last & 128) $w[] = 'compromised site';
            if ($last === 1) return ['error', 'SURBL refused our query'];
            return ['listed', 'SURBL: ' . ($w ? implode(', ', $w) : 'code ' . $ip)];
        case 'spfbl':
            if ($last === 2) return ['listed', 'SPFBL: bad reputation'];
            if ($last === 3) return ['listed', 'SPFBL: suspicious reputation'];
            if ($last === 4) return ['grey', 'SPFBL: IP that is neither an end user nor a known mail server'];
            return ['listed', 'Code ' . $ip];
        case 'rats':
            $m = [36 => 'Dynamic IP (end user)', 37 => 'No reverse DNS (PTR) record', 38 => 'Spam sending', 43 => 'Authenticated spam (compromised account)'];
            return [$last === 36 || $last === 37 ? 'grey' : 'listed', 'SpamRATS: ' . ($m[$last] ?? 'code ' . $ip)];
    }
    if ($last === 1 && $list['kind'] === 'ip') {
        return ['error', 'The list refused our query'];
    }
    return ['listed', 'Code ' . $ip];
}

/* Is this a special response meaning the list refused our query? (Spamhaus 127.255.255.x, URIBL/SURBL 127.0.0.1) */
function dnsbl_is_refusal(array $list, string $ip): bool
{
    if (strpos($ip, '127.255.255.') === 0) {
        return true;
    }
    return $ip === '127.0.0.1' && in_array($list['codes'], ['uribl', 'surbl'], true);
}

/**
 * @param string[] $ips    IPv4/IPv6 addresses (at most 6)
 * @param string[] $domains domain names (at most 2)
 */
function dnsbl_check(array $ips, array $domains): array
{
    $lists = dnsbl_lists();
    $q = [];
    $meta = [];
    $add = function (string $name, string $type, array $m) use (&$q, &$meta) {
        $q[] = [$name, $type];
        $meta[] = $m;
    };

    // List health tests (cached for 30 minutes)
    $probeKey = 'probe:' . sha1(json_encode([$lists, cfg('resolvers')]));
    $probes = cache_get($probeKey, 1800);
    $needProbe = $probes === null;
    if ($needProbe) {
        foreach ($lists['ip'] as $l) {
            $add('2.0.0.127.' . $l['zone'], 'A', ['probe', $l['id'], 'pos']);
            $add('1.0.0.127.' . $l['zone'], 'A', ['probe', $l['id'], 'neg']);
        }
        $posTest = ['dbl' => 'dbltest.com', 'surbl' => 'surbl-org-permanent-test-point.com', 'uribl' => 'test.uribl.com'];
        foreach ($lists['domain'] as $l) {
            $add(($posTest[$l['id']] ?? 'test') . '.' . $l['zone'], 'A', ['probe', $l['id'], 'pos']);
            $add('invalid.' . $l['zone'], 'A', ['probe', $l['id'], 'neg']);
        }
    }
    foreach ($ips as $ip) {
        $rev = Dns::reverseName($ip);
        $v6 = strpos($ip, ':') !== false;
        foreach ($lists['ip'] as $l) {
            if ($v6 && !$l['v6']) {
                continue;
            }
            $add($rev . '.' . $l['zone'], 'A', ['ip', $ip, $l['id']]);
        }
    }
    foreach ($domains as $d) {
        foreach ($lists['domain'] as $l) {
            $add($d . '.' . $l['zone'], 'A', ['domain', $d, $l['id']]);
        }
    }

    $t0 = microtime(true);
    $res = dns()->resolveMany($q);

    if ($needProbe) {
        $probes = [];
        foreach ($meta as $i => $m) {
            if ($m[0] !== 'probe') {
                continue;
            }
            $a = Dns::only($res[$i], 'A');
            $rc = $res[$i]['rcode'];
            $probes[$m[1]][$m[2]] = ['rcode' => $rc, 'a' => $a];
        }
        cache_set($probeKey, $probes);
    }

    $byId = [];
    foreach (array_merge($lists['ip'], $lists['domain']) as $l) {
        $byId[$l['id']] = $l;
    }
    $health = [];
    foreach ($byId as $id => $l) {
        $p = $probes[$id] ?? null;
        $neg = $p['neg'] ?? null;
        $pos = $p['pos'] ?? null;
        $state = 'ok';
        if ($neg && $neg['a']) {
            $state = dnsbl_is_refusal($l, $neg['a'][0]) ? 'refused' : 'wildcard';
        } elseif ($pos && in_array($pos['rcode'], ['TIMEOUT', 'SERVFAIL', 'REFUSED'], true)) {
            $state = 'down';
        } elseif ($pos && $pos['a']) {
            if (dnsbl_is_refusal($l, $pos['a'][0])) {
                $state = 'refused';
            }
        } elseif ($l['kind'] === 'ip' && $pos && !$pos['a']) {
            $state = 'noprobe';
        }
        $health[$id] = $state;
    }

    $targets = [];
    $txtQ = [];
    $skipped = [];
    foreach ($health as $id => $h) {
        // If a critical list (e.g. Spamhaus) refuses the query we say so explicitly; the others are dropped from the result
        if (in_array($h, ['down', 'noprobe', 'wildcard'], true) || ($h === 'refused' && $byId[$id]['tier'] > 1)) {
            $skipped[$id] = $byId[$id]['name'];
        }
    }
    foreach ($meta as $i => $m) {
        if ($m[0] === 'probe') {
            continue;
        }
        [$kind, $target, $id] = $m;
        if (isset($skipped[$id])) {
            continue;
        }
        $l = $byId[$id];
        $r = $res[$i];
        $a = Dns::only($r, 'A');
        $row = ['id' => $id, 'name' => $l['name'], 'tier' => $l['tier'], 'delist' => $l['delist'], 'status' => 'clean', 'note' => null];
        $h = $health[$id];
        if ($a) {
            [$st, $why] = dnsbl_interpret($l, $a[0]);
            if ($st === 'listed' && $h === 'wildcard') {
                $row['status'] = 'error';
                $row['note'] = 'The list reports every address as listed; it may have been shut down';
            } else {
                $row['status'] = $st;
                $row['note'] = $why;
                if ($st === 'listed' || $st === 'pbl' || $st === 'grey') {
                    $txtQ[] = [$q[$i][0], 'TXT', $kind, $target, $id];
                }
            }
        } elseif (in_array($r['rcode'], ['TIMEOUT', 'SERVFAIL', 'REFUSED', 'ERROR'], true)) {
            $row['status'] = 'error';
            $row['note'] = $r['rcode'] === 'TIMEOUT' ? 'The list did not answer in time' : 'The list did not answer';
        } elseif ($h === 'refused') {
            $row['status'] = 'error';
            $row['note'] = $l['id'] === 'spamhaus' || $l['id'] === 'dbl'
                ? 'Spamhaus does not answer queries that come from this server\'s DNS resolver'
                : 'The list refuses our queries';
        } elseif ($h === 'down' || $h === 'noprobe') {
            $row['status'] = 'unknown';
            $row['note'] = 'The list did not answer for the test address; the result could not be verified';
        }
        $targets[$kind . ':' . $target][] = $row;
    }

    // Description text (TXT) for listed entries
    if ($txtQ) {
        $tr = dns()->resolveMany(array_map(fn ($t) => [$t[0], $t[1]], $txtQ));
        foreach ($txtQ as $j => [, , $kind, $target, $id]) {
            $txt = Dns::only($tr[$j], 'TXT');
            if ($txt) {
                foreach ($targets[$kind . ':' . $target] as &$row) {
                    if ($row['id'] === $id) {
                        $row['txt'] = mb_substr(implode(' ', $txt), 0, 300);
                    }
                }
                unset($row);
            }
        }
    }

    $out = [];
    foreach ($targets as $key => $rows) {
        [$kind, $target] = explode(':', $key, 2) + [1 => ''];
        usort($rows, fn ($x, $y) => [$x['tier'], $x['name']] <=> [$y['tier'], $y['name']]);
        $sum = ['listed' => 0, 'critical' => 0, 'pbl' => 0, 'grey' => 0, 'clean' => 0, 'error' => 0, 'unknown' => 0];
        foreach ($rows as $row) {
            $sum[$row['status']] = ($sum[$row['status']] ?? 0) + 1;
            if ($row['status'] === 'listed' && $row['tier'] === 1) {
                $sum['critical']++;
            }
        }
        $out[] = ['kind' => $kind, 'target' => $target, 'summary' => $sum, 'lists' => $rows];
    }
    return [
        'targets' => $out,
        'ms' => (int) round((microtime(true) - $t0) * 1000),
        'resolver' => dns()->serverList(),
        'listCount' => ['ip' => count($lists['ip']), 'domain' => count($lists['domain'])],
        'skipped' => array_values($skipped),
    ];
}

/* Blocklist score (out of 20) and issue items */
function dnsbl_assess(array $bl): array
{
    $points = 20;
    $issues = [];
    $crit = $mid = $low = $pbl = $grey = $err = 0;
    $critNames = [];
    foreach ($bl['targets'] as $t) {
        foreach ($t['lists'] as $l) {
            if ($l['status'] === 'listed') {
                if ($l['tier'] === 1) {
                    $crit++;
                    $critNames[] = $l['name'] . ' (' . $t['target'] . ')';
                } elseif ($l['tier'] === 2) {
                    $mid++;
                } else {
                    $low++;
                }
            } elseif ($l['status'] === 'pbl') {
                $pbl++;
            } elseif ($l['status'] === 'grey') {
                $grey++;
            } elseif ($l['status'] === 'error' && $l['tier'] === 1) {
                $err++;
            }
        }
    }
    if ($crit) {
        $points = 0;
        $issues[] = issue('bad', 'You are listed on a major blocklist', implode(', ', array_slice($critNames, 0, 4)),
            'Gmail, Outlook and most corporate spam filters use these lists; your mail may be rejected or sent to spam.',
            'Find the cause first: a hijacked mailbox on the server, an infected device or unauthorised bulk sending are the most common reasons. Once fixed, request removal through the list\'s delisting link.');
    } elseif ($mid) {
        $points = 12;
        $issues[] = issue('warn', 'Listed on ' . $mid . ' medium-impact lists', null,
            'On their own these lists do not make large providers block mail, but some corporate filters use them in scoring.',
            'Follow the steps on the list\'s removal page; most lists drop an address by themselves once the problem has stopped.');
    } elseif ($low) {
        $points = 18;
        $issues[] = issue('info', 'You are listed only on low-impact lists', null,
            'Lists such as UCEPROTECT usually list a whole provider block and the large mail providers do not use them.',
            'Usually no action is needed. Do not pay for "fast removal" offers.');
    }
    if ($pbl) {
        $issues[] = issue('warn', 'Flagged as an end-user (home/mobile) IP address', null,
            'This IP address is not considered suitable for sending mail directly. If a server was set up on a home connection, its mail will be rejected.',
            'Send mail through your provider\'s SMTP server (port 587, authenticated) or get a static IP.');
    }
    if ($grey) {
        $issues[] = issue('info', 'Listed on ' . $grey . ' grey list(s)', null,
            'Grey lists only mark targets that are often seen in bulk mail. They are a hint, not a block.',
            'Usually no action is needed. Check that SPF, DKIM and DMARC are in place.');
    }
    if ($err) {
        $issues[] = issue('info', $err . ' major list(s) could not be queried', null,
            'We could not verify the result of these lists and did not count them as "clean".',
            'You can check them on each list\'s own website.');
    }
    if (!$crit && !$mid && !$low && !$pbl && !$grey) {
        $issues[] = issue('ok', 'You are not listed on any blocklist');
    }
    return ['points' => $points, 'max' => 20, 'issues' => $issues];
}
