# Quality analysis: will my email end up in the spam folder?

> The detailed reports can be downloaded in a PDF with the emails themselves: see [pdf.md](pdf.md).

Send a message to the special mailbox **`quality`** (any domain: `quality@example.com`).
poubelmail stores it as usual, then analyses it with a large set of checks and gives:

* a **score out of 100** and a grade (A-F) for "any mail server";
* the same for each **provider** (Gmail, iCloud, Outlook.com, Yahoo...), weighted by what that
  provider asks of senders;
* the list of **problems** (severity, explanation, location) and **recommendations**.

The SMTP reply already carries the result, which you will see in your sender's logs:

```
250 2.0.0 OK: queued as 12; quality 79/100 (C): 0 critical, 1 major, 2 minor
```

Mailboxes named `quality`, `quality1`, `quality-gmail`, `quality.news`... are analysed (but not
`qualityteam`). Any message of any mailbox can also be analysed on demand (see the API).

Which checks run depends on the mailbox (see [Sections](#sections-of-checks)):

| mailbox | sections run |
|---|---|
| `quality`, `quality-*` (`quality1`, `quality-gmail`...) | `email` |
| `quality-strict`, `quality-strict-*` | `email` + `external` |
| `quality-exp`, `quality-exp-*` | `email` + `external` + `experimental` |

## Scoring

The score is deliberately severe. It starts at 100, then every finding removes points
(minor: 4, major: 12, critical: 30). The worst severity also caps the score:

| worst finding | maximum score |
|---------------|---------------|
| critical      | 40            |
| 3+ majors     | 64            |
| 1-2 majors    | 79            |

Grades: A >= 95, B >= 85, C >= 70, D >= 50, F below. Informational findings never cost points.

Severities: **critical** (will probably be rejected or junked), **major** (strong spam signal or a
provider requirement), **minor** (weak signal), **info** (good to know).

## What is checked

| Category       | Examples |
|----------------|----------|
| headers        | missing From/Date/Message-ID/Subject/To/MIME-Version, duplicated headers, invalid From or Reply-To, display name spoofing, reserved or free-mail From domain, no-reply sender, Date format/time zone/skew, Message-ID format and domain, subject (caps, punctuation, spam words, fake "Re:", length, emoji), unencoded 8-bit headers, bare LF, over-long lines, HELO name and private IP (from the `Received` header), null envelope sender |
| authentication | DKIM signature structure, algorithm, covered headers, `l=`, expiry, **body hash verified offline** (relaxed and simple), DMARC alignment of DKIM/SPF; with DNS: SPF record (missing, multiple, `+all`, lookups), DMARC policy, DKIM key published/size/test mode, MX of the sender domains, reverse DNS of the sending IP |
| structure      | no body, HTML only (no text part), text/HTML mismatch, part order, MIME defects, charsets, 7bit/8bit, base64 ASCII text, 998-character lines, nesting depth |
| content        | spelling and language (see below), malformed HTML, missing DOCTYPE/title, scripts/iframes/forms/`javascript:`/meta refresh/event handlers/external CSS/`<base>`, hidden text, image-only messages, images without alt, `data:` and relative image URLs, missing `cid:` parts, tracking pixels, link shorteners, IP and non-public hosts, `user@host` links, deceptive link text, punycode, spam wording, capitals, exclamation marks |
| attachments    | executables (by extension and by `MZ` signature), double extensions, macro documents, HTML/SVG, archives, wrong content type, empty files, attachment-only messages |
| size           | message size, HTML over 100 KB (Gmail clipping), per-provider limits |
| authenticity   | *(experimental section)* DKIM decryption (`dkim.decrypt`), fake-mail detection: brand impersonation, look-alike domains, phishing links and wording, forged sender addresses, phishing-kit attachments |
| unsubscribe    | for bulk mail: `List-Unsubscribe`, RFC 8058 one-click (`List-Unsubscribe-Post`), https URL, DKIM coverage of those headers; `unsubscribe.link`: a real unsubscribe link in the body |

poubelmail works **offline** by default: the DNS checks are skipped (and a single `info`
finding says so). Enable them with `--quality-dns` (or `?dns=1`) after
`pip install 'poubelmail[quality-dns]'`. With Docker the image already contains dnspython:
`docker run -e POUBELMAIL_QUALITY_DNS=true ...` (the container needs to reach a DNS resolver).
A mailbox can also turn it on alone (`dns` in its quality settings, `?dns=1` per request).

## Sections of checks

Every check belongs to one section:

* **`email`**: the message itself: headers, MIME structure, HTML, text, links, attachments, size,
  unsubscribe. Everything the sender controls by writing the message.
* **`external`**: what *another* server adds or publishes afterwards, which the sender cannot
  see in the message he wrote: the DKIM signature (`auth.dkim`, `auth.alignment`), the `Received`
  hop (`headers.transport`) and every DNS check (`dns.*`: SPF, DMARC, DKIM keys, MX, PTR).
* **`experimental`**: heuristics and deep checks that are not proven. Today: the fake-mail detector and the DKIM decryption below.

A check is declared in a section with `@check("my.check", category="x", section="external")`
(default: `email`). `GET /api/quality/plugins` lists the section of every check, the sections
and the presets of the `quality*` mailboxes. A user can pick its own sections with the `sections`
setting (`["email", "external"]`; `null` restores the default of its mailbox name); the reports
list the checks that did not run in `checks_disabled`. A message analysed on demand without a
user (`POST /api/quality/analyze`) runs every section.

### Experimental: the fake-mail detector

"If I had to build my own detector of fake e-mail": the `experimental` section looks for the
signs that a message pretends to be somebody else. Each sign has a weight; `fake.verdict` adds
them up into a *fakeness* (0-100): `>= 60` is `fake.verdict.likely_fake` (critical), `>= 30`
`fake.verdict.suspicious` (major), `>= 15` `fake.verdict.weak_signs` (info). The detail of the
verdict lists the signs. Heuristics are not proof: expect false positives.

| check | signs |
|---|---|
| `fake.identity` | display name containing another address or claiming a brand (PayPal, Apple, Amazon, banks, La Poste...) sent from a domain that is not the brand's, official-sounding name on a free mailbox, Reply-To on a free mailbox or on another domain |
| `fake.lookalike` | sender or link domain imitating a brand (`paypa1.com`, `rnicrosoft.com`, `paypal-login.com`, `paypal.com.evil.io`), punycode (`xn--`), mixed alphabets in the domain or the display name |
| `fake.links` | link text naming a brand while the link goes elsewhere, login/verify links on throw-away TLDs (`.top`, `.xyz`, `.click`...), `javascript:`/`data:` links, very deep sub-domains |
| `fake.language` | credential requests ("verify your account"), threats and deadlines, scam vocabulary (gift cards, crypto, lottery), the threat + credentials phishing pattern, generic greeting, QR-code lures (English and French) |
| `fake.forgery` | From, envelope and Message-ID domains with nothing in common, message addressed to its own sender from another server, `Sender` of another domain |
| `fake.attachments` | HTML/SVG attachments (fake login pages), archives whose password is in the message |

The brands and their real domains are the `BRANDS` table of
`poubelmail/quality/checks/experimental.py`; a plugin can extend it, or add its own
`experimental` checks.

### Experimental: DKIM decryption (`dkim.decrypt`)

`auth.dkim` reads the signature header and compares the body hash. `dkim.decrypt` does what a
receiving server does, with the public key from DNS:

1. it rebuilds the signed data: the headers listed in `h=` (canonicalized `simple` or `relaxed`,
   taken from the bottom up, repeated names consuming one instance each), then the
   `DKIM-Signature` header with an empty `b=`, and hashes it (SHA-256 or SHA-1);
2. it decodes `b=` and `bh=` and checks their sizes;
3. it fetches `<selector>._domainkey.<domain>` (**needs DNS**: `?dns=1`) and checks the key record;
4. it **decrypts** the signature with the public key (RSA: `signature^e mod n`, PKCS#1 v1.5
   padding and `DigestInfo`; Ed25519: RFC 8032, in pure Python, no extra library) and compares
   the hash found inside with the one it computed;
5. with or without DNS, it checks that the signature **covers** what it should (the three
   ubiquitous omissions - no over-signing, MIME headers, no timestamp - are only informative).

| Code | Severity | Meaning |
|---|---|---|
| `dkim.decrypt.verified` | info | the signature decrypts and its hash is the hash of the signed headers |
| `dkim.decrypt.bad_signature` | critical | it does not: a signed header was modified after signing, another key signed, or the signer hashed other data (the detail says which) |
| `dkim.decrypt.signature_size` | critical | the signature has not the size of the published key (rotated or wrong selector) |
| `dkim.decrypt.undecodable` | critical | `b=` / `bh=` are not valid base64 or have the wrong size |
| `dkim.decrypt.key_missing`, `key_revoked`, `key_invalid`, `key_lookup_failed` | critical / critical / critical / minor | no key, empty `p=`, key that cannot be read, DNS failure |
| `dkim.decrypt.key_type_mismatch`, `hash_not_allowed`, `service_not_email`, `key_version`, `strict_identity` | critical / critical / critical / major / critical | the key record forbids this signature (`k=`, `h=`, `s=`, `v=`, `t=s`) |
| `dkim.decrypt.key_unavailable` | info | no DNS: the signature was not decrypted |
| `dkim.decrypt.identity_outside_domain` | critical | `i=` is not in `d=` |
| `dkim.decrypt.not_oversigned` | info | From, To, Subject or Date signed once: a second copy can be added after signing (list them twice in `h=`) |
| `dkim.decrypt.mime_unsigned` | info | `Content-Type` / `Content-Transfer-Encoding` not signed |
| `dkim.decrypt.identity_headers_unsigned` | minor | `Reply-To`, `Sender`, `Cc`, `In-Reply-To` or `References` present but not signed |
| `dkim.decrypt.unsubscribe_unsigned` | major | `List-Unsubscribe` / `List-Unsubscribe-Post` present but not signed (RFC 8058) |
| `dkim.decrypt.no_timestamp` | info | no `t=` |

The canonicalization and the RSA and Ed25519 verification are tested against messages signed by
dkimpy (an independent implementation). The tests need `dkimpy`, `pynacl` and `cryptography`
(in the `dev` extra); the check itself needs nothing but the optional dnspython for the key.

### Unsubscribe link in the body

For bulk and marketing mail, `unsubscribe.link` checks that the body contains an actual unsubscribe
link (the `List-Unsubscribe` header is checked by `unsubscribe.bulk`). A link counts when its text
or its address says so (`unsubscribe`, `opt-out`, `manage preferences`, `désabonner`,
`abbestellen`...), in the HTML part or in the plain-text part (on the line of, or under, a line that
mentions it); `mailto:` links are accepted. Transactional mail is not checked.

| code | meaning |
|---|---|
| `unsubscribe.link.missing` | no unsubscribe link at all (major) |
| `unsubscribe.link.not_a_link` | the body talks about unsubscribing, but there is nothing to click (major) |
| `unsubscribe.link.placeholder` | an unreplaced template variable (`{{unsubscribe_url}}`, `*\|UNSUB\|*`, `%unsub%`...) or an empty link (`#`, `javascript:void(0)`) (major) |
| `unsubscribe.link.missing_in_text` / `missing_in_html` | only one of the two parts has the link (minor) |
| `unsubscribe.link.insecure` | the link is `http://` (minor) |
| `unsubscribe.link.host_mismatch` | the body and the `List-Unsubscribe` header use different domains (minor) |

### Spelling and language

`content.spelling` spell-checks the subject and the text, `content.language` compares the
language of the message with the one it declares. The **language is detected from the message**
(stop words and letters typical of each language, per paragraph, so a French mail with an English
footer is fine); `Content-Language` and `<html lang>` are only hints.

| code | meaning |
|---|---|
| `content.spelling.errors` | possible mistakes, with suggestions (minor; major from 5 different mistakes, or 3 making up 4 % of the words) |
| `content.spelling.subject` | a mistake in the subject (major) |
| `content.spelling.language_unsupported` | the language is not one of the spell-checked ones (info) |
| `content.spelling.language_unknown` | text too unclear to be recognised (info) |
| `content.spelling.unavailable` | pyspellchecker is not installed (info) |
| `content.language.mismatch` | the declared language is not the one detected (minor) |

Acronyms, capitalised names in the middle of a sentence, codes, URLs, addresses, the sender's name
and the words of the sender and link domains are never reported; English words are tolerated in
French or German text (`newsletter`, `email`). German and Dutch compounds are accepted when they are
made of known words. Dictionaries are those of
[pyspellchecker](https://pypi.org/project/pyspellchecker/) (`pip install 'poubelmail[spelling]'`,
pure Python, no system package): very good for `fr`, `en` and `de`, rougher for the other
languages (`es`, `it`, `nl`, `pt`: expect false positives).

**The spell-checked languages are a deployment parameter**: `--spell-languages fr,en,de` /
`POUBELMAIL_SPELL_LANGUAGES` (default `fr,en,de`). poubelmail refuses to start when a language has
no installed dictionary. `GET /api/quality/plugins` reports `spelling.available`, `languages` and
`installed`. With Docker the languages are a **build argument**; the image only contains their
dictionaries and checks them by default:

```
docker build --build-arg SPELL_LANGUAGES=fr,en,es -t poubelmail .
docker run -e POUBELMAIL_SPELL_LANGUAGES=fr,en ...     # any subset of the built-in ones
```

`python -m poubelmail.quality.spelling fr,en` deletes the other dictionaries of an installation
(this is what the Dockerfile runs). The spelling checks are in the `email` section, so every
`quality*` mailbox runs them; disable them for one user with `disabled_checks: ["content.spelling"]`.

### Transactional or bulk?

Bulk and marketing mail must offer a one-click unsubscribe, transactional mail need not. The type
is guessed (a `List-Id`, `List-Unsubscribe` or bulk `Precedence` header, or an unsubscribe link in
the body means bulk) and can be forced with `?type=bulk` or `?type=transactional`.
The report says how the message was treated.

## API

| Request | Result |
|---------|--------|
| `GET /api/quality/id/<id>` | the message, with the full report under `quality` (any message of a `quality` mailbox) |
| `GET /api/quality` | the listing of the quality mailbox, each message with a `quality` summary (`score`, `grade`, `counts`, score per provider, `lowest_score`) |
| `GET /api/boxes/<box>/id/<id>/quality` | the report of any stored message |
| `POST /api/quality/analyze` | analyse the raw message sent as the body, without SMTP. Query: `mail_from`, `rcpt` (repeatable) |
| `GET /api/quality/plugins` | the registered checks and provider profiles |

Query parameters of the report endpoints:

* `provider=gmail,icloud` (or repeated): only these providers;
* `type=auto|transactional|bulk`;
* `dns=1|0`: SPF/DMARC/DKIM key/MX/PTR checks (default: `--quality-dns`);
* `min_severity=info|minor|major|critical`: hide the findings below (the score is unchanged);
* `?quality=1` on a listing adds the summaries to any mailbox.

```json
{
  "score": 79, "grade": "C", "verdict": "fair: there is a real risk of landing in the spam folder",
  "mail_type": "transactional", "dns": false, "lowest_score": 79,
  "counts": {"info": 4, "minor": 2, "major": 1, "critical": 0},
  "findings": [
    {"code": "auth.dkim.missing", "severity": "major", "category": "authentication",
     "title": "The message is not signed with DKIM", "detail": "...", "recommendation": "...",
     "location": "", "provider": null}
  ],
  "recommendations": [{"code": "auth.dkim.missing", "severity": "major", "text": "..."}],
  "recipient_providers": ["gmail"],
  "providers": {
    "gmail": {"title": "Gmail / Google Workspace", "score": 79, "grade": "C", "verdict": "...",
              "counts": {}, "findings": [], "recommendations": [], "guidelines": ["..."],
              "docs_url": "https://support.google.com/a/answer/81126"}
  },
  "checks_run": 31, "checks_failed": {}
}
```

`recipient_providers` lists the providers whose domains match a recipient of the message.

### Python client

```python
from poubelmail_client import PoubelmailClient

client = PoubelmailClient()
(message,) = client.wait_for_messages("quality", timeout=5)
report = message.quality                       # QualityReport
report.assert_score(85)                        # AssertionError listing the problems
report.assert_score(85, provider="gmail")
print(report.providers["icloud"].recommendations)

client.quality_report("alice", 3, provider="yahoo", mail_type="bulk")
client.analyze_quality(email_message, mail_from="bounce@my-domain.com")   # without sending
```

## Per-user settings

Every user (mailbox) has quality settings, applied to the analysis of the mail it receives (the
SMTP reply, the message detail, the listing and `/api/quality/analyze?user=<name>`). They are
edited from the **Users** dialog of the web UI or through the API; they are validated against the
registered checks and providers (a typo is a `400`). Query-string options
(`?type=`, `?provider=`, `?dns=`, `?min_severity=`) always win over them.

| Key | Meaning |
|---|---|
| `disabled_checks` | check ids that do not run (`content.links`, wildcards allowed: `headers.*`) |
| `ignored_codes` | finding codes (or wildcards) removed from the reports |
| `severity_overrides` | `{code-or-wildcard: severity}`; the most specific pattern wins |
| `mail_type` | default `auto` / `transactional` / `bulk` |
| `providers` | providers scored by default (empty: all) |
| `min_severity` | default minimal severity of the listed findings |
| `dns` | force the DNS checks on/off (`null`: follow `--quality-dns`) |
| `sections` | sections of checks that run (`email`, `external`, `experimental`); `null`: the default of the mailbox name |

```
POST  /api/users                   {"name": "quality-gmail", "max_size": "2M", "quality": {...}}
GET   /api/users[/<name>]          every option of the users
PUT   /api/users/<name>            create or replace (settings kept when "quality" is absent)
PATCH /api/users/<name>            change only the given options (404 if the user is unknown)
GET   /api/users/<name>/quality
PUT   /api/users/<name>/quality    replace the settings        PATCH: merge (null resets a key)
```

```python
client.create_user("quality-gmail", max_size="2M",
                   quality={"providers": ["gmail"], "disabled_checks": ["content.links"]})
client.set_user_quality("quality-gmail", {"severity_overrides": {"auth.dkim.*": "minor"}}, merge=True)
```

Reports list the checks skipped for the user in `checks_disabled`.

### ARC: forwarded mail (`arc.chain`, `arc.forwarding`)

Apple asks for ARC headers on forwarded mail
([Postmaster information for iCloud Mail](https://support.apple.com/102322)); both checks are
in the `external` section (they read what forwarding servers add).

- `arc.chain` reads the `ARC-Authentication-Results`, `ARC-Message-Signature` and `ARC-Seal`
  headers (RFC 8617). Always: complete sets numbered `i=1..N` without gap (max 50), no
  duplicate (`arc.chain.incomplete`, `.duplicate`, `.gap`, `.invalid_instance`: critical),
  the required tags and the allowed algorithms (`rsa-sha256`, `ed25519-sha256`), the `cv=`
  chain status (`none` for the first hop, `pass` or `fail` after; `arc.chain.failed` is critical:
  a hop already found the chain broken), what the message signature covers (From, no ARC
  header) and the body hash of the last hop (`arc.chain.body_hash_mismatch`). With DNS it
  **decrypts** the last `ARC-Message-Signature` and every `ARC-Seal` with the public key of
  their domain, using the same cryptography as `dkim.decrypt`: `arc.chain.bad_signature`
  (critical), `.key_missing` (major), `.key_lookup_failed` (minor), `.key_invalid` (critical),
  or `arc.chain.verified` (info) with the domains of the hops.
- `arc.forwarding` reports `arc.forwarded.no_arc` (minor) for a message with `Resent-*` or
  `X-Forwarded-*` headers and no ARC seal. The iCloud provider makes it major, and critical for
  bulk mail (forwarding with ARC is one of the prerequisites of the Apple page).

### Result of every check

Besides the findings, a report lists **every registered check** in `checks`, with a
`status`: `success` (no finding, or only `info` ones), `fail` (at least one `minor` or worse
finding, after the ignored codes and severity overrides of the user), `error` (the check
crashed, see `error`) or `skipped` (disabled by the settings or by the section). Each entry
has `id`, `category`, `section`, `description`, `passed`, the highest `severity` and the
`codes` of its findings; `checks_summary` counts the statuses. The PDF export prints this
list with a ✓ / ✗ marker.

### Lifetime of a user

A mailbox created by an incoming mail has no user record and disappears when it is empty. A user
written **through the API** (`POST`/`PUT`/`PATCH` on `/api/users…`) is removed, with its size limit
and settings, as soon as it has received messages and none is left (deleted, cleared or purged by
the retention rules). A user written **from the web UI** (requests carrying the header
`X-Poubelmail-Source: web`) is kept for good; its messages are purged like any other. The last
writer decides, and `origin` (`web` / `api`) is shown in the user. Users of databases created by
an older version are treated as web users.

## Plugins: add a provider or a check

Providers and checks are plugins. Load them from a module with `--quality-plugin my_module`
(repeatable; env `POUBELMAIL_QUALITY_PLUGINS`, space separated), or declare them as entry points
in the groups `poubelmail.quality.providers` and `poubelmail.quality.checks` of an installed
package.

### A provider

A provider does not decide *what* is checked; it decides **how much a finding matters** to that
service, what to advise, and may add checks of its own.

```python
from poubelmail.quality import Provider, Severity, register_provider


@register_provider
class Orange(Provider):
    name = "orange"                          # ?provider=orange
    title = "Orange / Wanadoo"
    domains = ("orange.fr", "wanadoo.fr")    # to tell which cards match the recipients
    docs_url = "https://..."
    guidelines = ("Publish reverse DNS for your sending IPs.",)
    max_message_size = 20 * 1024 * 1024      # optional
    # finding code (or fnmatch pattern) -> severity, for every message
    severity_overrides = {"dns.ptr.*": Severity.MAJOR}
    # same, for bulk mail only
    bulk_severity_overrides = {"unsubscribe.missing_header": Severity.CRITICAL}
    recommendation_overrides = {"dns.ptr.missing": "Ask your host for a PTR record."}
    ignored = ("headers.from.no_reply",)     # findings that do not matter there

    def checks(self, ctx):                   # optional: findings only this provider has
        yield from super().checks(ctx)       # keeps the max_message_size check
        if ctx.is_bulk and not ctx.header("Feedback-ID"):
            yield self.finding("feedback_id", Severity.MINOR, "Feedback-ID is missing")
```

The finding codes are listed in the `code` field of the reports (and in the sources of
`poubelmail/quality/checks`).

### A check

```python
from poubelmail.quality import Finding, Severity, check


@check("custom.footer", category="content", description="The footer names the company")
def footer(ctx):                             # ctx: poubelmail.quality.MailContext
    if "ACME" not in ctx.visible_text:
        yield Finding(
            "custom.footer.missing", Severity.MINOR, "The footer does not name the company",
            recommendation="Add the legal name of the company to the footer.",
        )
```

`MailContext` offers the raw message, the headers (`ctx.header(name)`, `ctx.header_lines(name)`),
the addresses, the text and HTML bodies, the parsed HTML (`ctx.html_doc`), the envelope
(`ctx.mail_from`, `ctx.rcpt_tos`), `ctx.is_bulk` and `ctx.dns` (a resolver or `None`).
A check that raises is reported in `checks_failed`; it never breaks the analysis.

### From Python

```python
from poubelmail.quality import analyze

report = analyze(raw_bytes, mail_from="bounce@x.org", rcpt_tos=["a@gmail.com"], mail_type="bulk")
print(report.score, [f.code for f in report.findings], report.providers["gmail"].score)
```

## Sources of the provider profiles

* Gmail: <https://support.google.com/a/answer/81126>
* Apple iCloud Mail: <https://support.apple.com/102322>
* Outlook.com: <https://support.microsoft.com/en-us/outlook/fix-ndr-error-550-5-7-515-in-outlook-com>
* Yahoo / AOL: <https://senders.yahooinc.com/best-practices>

Providers change their rules: the profiles are plain class attributes, easy to adjust. The
profile weights are a judgement based on those documents, not a guarantee of delivery.
