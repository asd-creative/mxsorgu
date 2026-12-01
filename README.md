# mxsorgu

A small, dependency-free PHP library and command-line tool that checks the e-mail health of a domain:

- **MX**: records, null MX, hosts without an address, CNAME targets, reverse DNS (PTR / FCrDNS)
- **SPF**: parsing, include tree, the 10-lookup limit, `+all` / `?all` / missing `all`
- **DKIM**: finds keys on ~40 common selectors (or the selector you give), key length, revoked keys
- **DMARC**: policy, `pct`, report addresses, subdomain inheritance
- **Blocklists**: ~25 DNSBL / URIBL lists, queried in parallel from one UDP socket. A list that is down, lists everything, or refuses your query is reported as "could not be checked", never as "clean".

Every finding has a level (`ok`, `info`, `warn`, `bad`), a plain-language explanation and a suggested fix. Each check returns a score; the CLI adds them up to a total out of 100.

It is the engine behind [mxsorgu.com](https://mxsorgu.com), with the website, the contact form and all site-specific code removed.

## Requirements

PHP 8.1 or newer. No extensions beyond a default PHP build (`intl` is used for internationalised domain names if present).

## Command line

```bash
php bin/mxsorgu example.com
php bin/mxsorgu example.com --json
php bin/mxsorgu example.com --dkim-selector=selector1 --no-blocklist
```

```
MX  (25/25)
  [ OK ] MX records work correctly - Service: Google Workspace
...
Score: 92/100
```

Options: `--json`, `--no-blocklist`, `--dkim-selector=NAME`, `--resolver=IP`.

### Notes on results

- **DKIM "not found" is not "no DKIM".** Only ~40 common selectors are tried. Large providers such as Gmail use selectors that are not on the list. Pass your own with `--dkim-selector=NAME`.
- **Grey lists** (URIBL grey, SPFBL, some SpamRATS codes) are reported as information only, not as a block.

### About blocklists and DNS resolvers

Blocklists are queried through your system resolver (`/etc/resolv.conf`). Spamhaus does **not** answer queries that arrive through big public resolvers such as 8.8.8.8 or 1.1.1.1. In that case the Spamhaus line is shown as "could not be queried", not as clean. For reliable results run a local resolver (for example Unbound) and pass `--resolver=127.0.0.1`, or get a free Spamhaus DQS key and set `spamhaus_dqs_key`. Spamhaus' free access is for low-volume, non-commercial use only.

## As a library

```php
require 'src/bootstrap.php';

mxsorgu_configure(['resolvers' => ['127.0.0.1']]);   // optional

$spf   = spf_check('example.com');     // ['points' => 20, 'max' => 20, 'issues' => [...], ...]
$dmarc = dmarc_check('example.com');
$dkim  = dkim_check('example.com');    // or dkim_check('example.com', 'selector1')
$mx    = mx_check('example.com');

$bl = dnsbl_check(['203.0.113.10'], ['example.com']);
$blAssessment = dnsbl_assess($bl);
```

Settings (`mxsorgu_configure`): `resolvers`, `dns_timeout`, `spamhaus_dqs_key`, `cache_dir`.

The functions are plain global functions; the DNS client is the `Dns` class in `src/dns.php`.

## Tests

```bash
php tests/run.php
```

The tests cover the parsers and helpers and need no network access.

## Status

Extracted from a production site. The messages were translated from Turkish to English for this release, so wording fixes are very welcome. Issues and pull requests are open.

## License

MIT. See `LICENSE`.
