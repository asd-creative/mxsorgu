<?php
/* Parallel DNS client: all queries are sent at once from the same UDP socket and answers are collected as they arrive.
   So 25 blocklists plus test queries finish in about a second instead of waiting one by one. */
declare(strict_types=1);

final class Dns
{
    private const TYPES = ['A' => 1, 'NS' => 2, 'CNAME' => 5, 'SOA' => 6, 'PTR' => 12, 'MX' => 15, 'TXT' => 16, 'AAAA' => 28];
    private const RCODES = [0 => 'NOERROR', 1 => 'FORMERR', 2 => 'SERVFAIL', 3 => 'NXDOMAIN', 4 => 'NOTIMP', 5 => 'REFUSED'];

    /** @var array<int, array{0:string,1:int}> */
    private array $servers;
    private float $timeout;
    public int $sent = 0;

    public function __construct(?array $servers = null, float $timeout = 2.5)
    {
        $list = $servers ?: self::systemServers();
        $this->servers = [];
        foreach ($list as $s) {
            $this->servers[] = self::splitServer((string) $s);
        }
        if (!$this->servers) {
            $this->servers[] = ['127.0.0.1', 53];
        }
        $this->timeout = $timeout;
    }

    public static function systemServers(): array
    {
        $out = [];
        foreach ((array) @file('/etc/resolv.conf', FILE_IGNORE_NEW_LINES) as $line) {
            if (preg_match('/^\s*nameserver\s+(\S+)/', (string) $line, $m) && filter_var($m[1], FILTER_VALIDATE_IP)) {
                $out[] = $m[1];
            }
        }
        return $out;
    }

    public function serverList(): array
    {
        return array_map(fn ($s) => $s[0], $this->servers);
    }

    private static function splitServer(string $s): array
    {
        if (preg_match('/^\[(.+)\]:(\d+)$/', $s, $m)) {
            return [$m[1], (int) $m[2]];
        }
        if (substr_count($s, ':') === 1) {
            [$h, $p] = explode(':', $s);
            return [$h, (int) $p];
        }
        return [$s, 53];
    }

    public function resolve(string $name, string $type): array
    {
        return $this->resolveMany([[$name, $type]])[0];
    }

    /**
     * @param array<int, array{0:string,1:string}> $queries [name, type] pairs
     * @return array<int, array{rcode:string, answers:array}>
     */
    public function resolveMany(array $queries): array
    {
        $results = [];
        $pending = array_keys($queries);
        foreach ($this->servers as $server) {
            if (!$pending) {
                break;
            }
            foreach (array_chunk($pending, 150) as $chunk) {
                $sub = [];
                foreach ($chunk as $i) {
                    $sub[$i] = $queries[$i];
                }
                foreach ($this->udpBatch($server, $sub) as $i => $r) {
                    $results[$i] = $r;
                }
            }
            $pending = array_values(array_filter($pending, fn ($i) => !isset($results[$i]) || $results[$i]['rcode'] === 'TIMEOUT' || $results[$i]['rcode'] === 'ERROR'));
        }
        foreach ($queries as $i => $q) {
            if (!isset($results[$i])) {
                $results[$i] = ['rcode' => 'TIMEOUT', 'answers' => []];
            }
        }
        ksort($results);
        return $results;
    }

    private function udpBatch(array $server, array $queries): array
    {
        [$host, $port] = $server;
        $addr = filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) ? "[$host]" : $host;
        $sock = @stream_socket_client("udp://$addr:$port", $errno, $errstr, 2.0);
        if (!$sock) {
            return $this->fallback($queries);
        }
        stream_set_blocking($sock, false);

        $byId = [];
        $packets = [];
        $results = [];
        foreach ($queries as $i => [$name, $type]) {
            $tnum = self::TYPES[strtoupper($type)] ?? null;
            $pkt = $tnum ? $this->buildQuery($name, $tnum, $id) : null;
            if ($pkt === null) {
                $results[$i] = ['rcode' => 'ERROR', 'answers' => []];
                continue;
            }
            while (isset($byId[$id])) {
                $pkt = $this->buildQuery($name, $tnum, $id);
            }
            $byId[$id] = $i;
            $packets[$i] = $pkt;
            @fwrite($sock, $pkt);
            $this->sent++;
        }

        $start = microtime(true);
        $resent = false;
        $truncated = [];
        while (count($byId) > 0) {
            $elapsed = microtime(true) - $start;
            if ($elapsed >= $this->timeout) {
                break;
            }
            if (!$resent && $elapsed >= $this->timeout * 0.45) {
                foreach ($byId as $i) {
                    @fwrite($sock, $packets[$i]);
                }
                $resent = true;
            }
            $wait = min($this->timeout - $elapsed, $resent ? $this->timeout : $this->timeout * 0.45 - $elapsed);
            $r = [$sock];
            $w = $e = null;
            $n = @stream_select($r, $w, $e, 0, max(1000, (int) ($wait * 1e6)));
            if ($n === false) {
                break;
            }
            if ($n === 0) {
                continue;
            }
            while (($msg = @stream_socket_recvfrom($sock, 65535)) !== false && $msg !== '') {
                if (strlen($msg) < 12) {
                    continue;
                }
                $id = unpack('n', substr($msg, 0, 2))[1];
                if (!isset($byId[$id])) {
                    continue;
                }
                $i = $byId[$id];
                $flags = unpack('n', substr($msg, 2, 2))[1];
                if (($flags & 0x0200) !== 0) {
                    $truncated[] = $i;
                } else {
                    $results[$i] = $this->parse($msg);
                }
                unset($byId[$id]);
            }
        }
        fclose($sock);
        foreach ($byId as $i) {
            $results[$i] = ['rcode' => 'TIMEOUT', 'answers' => []];
        }
        foreach ($truncated as $i) {
            $results[$i] = $this->tcpQuery($server, $queries[$i][0], self::TYPES[strtoupper($queries[$i][1])]);
        }
        return $results;
    }

    private function tcpQuery(array $server, string $name, int $type): array
    {
        [$host, $port] = $server;
        $addr = filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) ? "[$host]" : $host;
        $s = @stream_socket_client("tcp://$addr:$port", $errno, $errstr, $this->timeout);
        if (!$s) {
            return ['rcode' => 'TIMEOUT', 'answers' => []];
        }
        stream_set_timeout($s, (int) ceil($this->timeout));
        $pkt = $this->buildQuery($name, $type, $id);
        fwrite($s, pack('n', strlen($pkt)) . $pkt);
        $len = fread($s, 2);
        if (strlen((string) $len) !== 2) {
            fclose($s);
            return ['rcode' => 'TIMEOUT', 'answers' => []];
        }
        $need = unpack('n', $len)[1];
        $msg = '';
        while (strlen($msg) < $need && !feof($s)) {
            $chunk = fread($s, $need - strlen($msg));
            if ($chunk === false || $chunk === '') {
                break;
            }
            $msg .= $chunk;
        }
        fclose($s);
        return strlen($msg) >= 12 ? $this->parse($msg) : ['rcode' => 'TIMEOUT', 'answers' => []];
    }

    private function buildQuery(string $name, int $type, ?int &$id): ?string
    {
        $id = random_int(1, 65535);
        $qname = '';
        foreach (explode('.', rtrim($name, '.')) as $label) {
            $len = strlen($label);
            if ($len === 0 || $len > 63) {
                return null;
            }
            $qname .= chr($len) . $label;
        }
        if (strlen($qname) > 254) {
            return null;
        }
        // Header: RD=1, 1 question, 1 additional record (EDNS0, 1232-byte UDP)
        return pack('nnnnnn', $id, 0x0100, 1, 0, 0, 1)
            . $qname . "\0" . pack('nn', $type, 1)
            . "\0" . pack('nnNn', 41, 1232, 0, 0);
    }

    private function parse(string $msg): array
    {
        $h = unpack('nid/nflags/nqd/nan/nns/nar', substr($msg, 0, 12));
        $rcode = self::RCODES[$h['flags'] & 0x0F] ?? 'ERROR';
        $off = 12;
        for ($q = 0; $q < $h['qd']; $q++) {
            if (self::readName($msg, $off) === null) {
                return ['rcode' => 'ERROR', 'answers' => []];
            }
            $off += 4;
        }
        $answers = [];
        for ($a = 0; $a < $h['an']; $a++) {
            $name = self::readName($msg, $off);
            if ($name === null || $off + 10 > strlen($msg)) {
                break;
            }
            $rr = unpack('ntype/nclass/Nttl/nlen', substr($msg, $off, 10));
            $off += 10;
            $rd = $off;
            $off += $rr['len'];
            if ($off > strlen($msg)) {
                break;
            }
            $data = null;
            $tname = array_search($rr['type'], self::TYPES, true) ?: (string) $rr['type'];
            switch ($rr['type']) {
                case 1:
                    $data = $rr['len'] === 4 ? inet_ntop(substr($msg, $rd, 4)) : null;
                    break;
                case 28:
                    $data = $rr['len'] === 16 ? inet_ntop(substr($msg, $rd, 16)) : null;
                    break;
                case 2:
                case 5:
                case 12:
                    $p = $rd;
                    $data = self::readName($msg, $p);
                    break;
                case 15:
                    $pri = unpack('n', substr($msg, $rd, 2))[1];
                    $p = $rd + 2;
                    $data = ['pri' => $pri, 'host' => self::readName($msg, $p)];
                    break;
                case 16:
                    $parts = [];
                    $p = $rd;
                    while ($p < $rd + $rr['len']) {
                        $l = ord($msg[$p]);
                        $parts[] = substr($msg, $p + 1, $l);
                        $p += 1 + $l;
                    }
                    $data = implode('', $parts);
                    break;
                default:
                    $data = null;
            }
            if ($data !== null) {
                $answers[] = ['name' => strtolower((string) $name), 'type' => $tname, 'ttl' => $rr['ttl'], 'data' => $data];
            }
        }
        return ['rcode' => $rcode, 'answers' => $answers];
    }

    private static function readName(string $msg, int &$off): ?string
    {
        $labels = [];
        $jumped = false;
        $p = $off;
        $guard = 0;
        $len = strlen($msg);
        while (true) {
            if ($p >= $len || ++$guard > 128) {
                return null;
            }
            $l = ord($msg[$p]);
            if ($l === 0) {
                $p++;
                break;
            }
            if (($l & 0xC0) === 0xC0) {
                if ($p + 1 >= $len) {
                    return null;
                }
                $ptr = (($l & 0x3F) << 8) | ord($msg[$p + 1]);
                if (!$jumped) {
                    $off = $p + 2;
                }
                $jumped = true;
                $p = $ptr;
                continue;
            }
            $labels[] = substr($msg, $p + 1, $l);
            $p += 1 + $l;
        }
        if (!$jumped) {
            $off = $p;
        }
        return implode('.', $labels);
    }

    /* If the UDP socket cannot be opened, queries one by one with PHP's own resolver (NXDOMAIN cannot be told apart). */
    private function fallback(array $queries): array
    {
        $map = ['A' => DNS_A, 'AAAA' => DNS_AAAA, 'MX' => DNS_MX, 'TXT' => DNS_TXT, 'PTR' => DNS_PTR, 'CNAME' => DNS_CNAME, 'NS' => DNS_NS];
        $out = [];
        foreach ($queries as $i => [$name, $type]) {
            $t = $map[strtoupper($type)] ?? null;
            $recs = $t ? @dns_get_record($name, $t) : false;
            if ($recs === false) {
                $out[$i] = ['rcode' => 'SERVFAIL', 'answers' => []];
                continue;
            }
            $ans = [];
            foreach ($recs as $r) {
                $d = null;
                switch ($r['type']) {
                    case 'A': $d = $r['ip']; break;
                    case 'AAAA': $d = $r['ipv6']; break;
                    case 'MX': $d = ['pri' => $r['pri'], 'host' => $r['target']]; break;
                    case 'TXT': $d = isset($r['entries']) ? implode('', $r['entries']) : $r['txt']; break;
                    case 'PTR': case 'CNAME': case 'NS': $d = $r['target']; break;
                }
                if ($d !== null) {
                    $ans[] = ['name' => strtolower($r['host']), 'type' => $r['type'], 'ttl' => $r['ttl'], 'data' => $d];
                }
            }
            $out[$i] = ['rcode' => $ans ? 'NOERROR' : 'NXDOMAIN', 'answers' => $ans];
        }
        return $out;
    }

    /* Helpers */
    public static function only(array $res, string $type): array
    {
        return array_values(array_map(fn ($a) => $a['data'], array_filter($res['answers'], fn ($a) => $a['type'] === $type)));
    }

    public static function reverseName(string $ip): ?string
    {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return implode('.', array_reverse(explode('.', $ip)));
        }
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            $hex = bin2hex(inet_pton($ip));
            return implode('.', array_reverse(str_split($hex)));
        }
        return null;
    }

    public static function ptrName(string $ip): ?string
    {
        $r = self::reverseName($ip);
        if ($r === null) {
            return null;
        }
        return $r . (strpos($ip, ':') !== false ? '.ip6.arpa' : '.in-addr.arpa');
    }
}

function dns(): Dns
{
    static $d = null;
    if ($d === null) {
        $d = new Dns(cfg('resolvers') ?: null, (float) cfg('dns_timeout', 2.5));
    }
    return $d;
}
