# PDF export

> A mailbox can also email this PDF back to the sender of every message it receives: see [reply.md](reply.md).

Download one email, or a selection of emails, as a single PDF. The PDF holds everything
poubelmail knows about each message:

- the summary (from, to, date, mailbox, size, SMTP envelope) and the quality score;
- **Headers**: every header, decoded;
- **Text part** and **HTML part** (the HTML source);
- **Attachments**: name, type, size and SHA-256, plus a preview of images (PNG, JPEG, GIF)
  and of text files (the first 32 KB);
- **Quality report**: the generic report and one detailed report per provider (score, grade,
  findings with their details and recommendations, provider guidelines), computed with the
  settings of the mailbox exactly like the `/quality` endpoint. It ends with the complete list
  of the checks, each with a marker: ✓ SUCCESS, ✗ FAIL, ✗ ERROR (the check crashed) or
  SKIPPED (disabled by the settings or by the section of the mailbox), with the codes of its
  findings. A check fails when it reports at least one `minor` or worse finding; `info`
  remarks count as success. Fonts without the ✓ / ✗ glyphs show the words only;
- **Raw message**: the RFC 5322 source, cut after 256 KB (`raw_limit`); the `.eml` download
  always has the full message.

With several messages the PDF starts with a summary page (links to each message, quality
grades); every message is a chapter, and the PDF outline (bookmarks) lets you jump to it.
Rejected SMTP records have no content: they only show their envelope and the SMTP reply.

## Installation

The export needs `reportlab`: `pip install 'poubelmail[pdf]'`. The Docker image has it, with
the DejaVu fonts. Without it the endpoints answer `501`.

Fonts: DejaVu (Latin, Greek, Cyrillic...) is used when installed (`POUBELMAIL_PDF_FONT_DIR`
adds a directory to look into), otherwise the Vera font bundled with reportlab (Latin). A
character the font does not have (CJK, emoji) is printed as `?`.

## Web interface

- In the message list, tick the messages (or *select all*) and press **PDF (n)**: one PDF with
  the selected messages, in the order of the list. With no selection the button says
  **PDF (all)** and exports the whole list.
- The **Download PDF** button of an opened message exports that message alone.

## REST API

| Request | Result |
|---|---|
| `GET /api/boxes/<box>/id/<id>/pdf` | the PDF of one message |
| `GET /api/boxes/<box>/pdf?ids=3,1,2` | one PDF with these messages, in this order |
| `GET /api/boxes/<box>/pdf` | one PDF with all the messages of the box |

`ids` may also be repeated (`id=1&id=2`). Without `ids`, the filters of the list view apply
(`q`, `from`, `to`, `subject`, `kind`, `since`, `since_id`, `limit`, `order`). The short forms
`/api/<box>/pdf` and `/api/<box>/id/<id>/pdf` work too. `pdf` becomes a reserved
word: a message whose subject is exactly `pdf` can no longer be fetched by subject (use its id).

Options:

| Parameter | Meaning |
|---|---|
| `sections` | comma separated parts to include: `headers,text,html,attachments,quality,raw` (default: all) |
| `raw_limit` | characters of raw message printed (default 262144, `0`: no limit) |
| `title` | title of the PDF (summary page, footer) |
| `inline=1` | open in the browser instead of downloading |
| `type`, `provider`, `dns`, `min_severity` | same meaning as for the quality report |

At most 200 messages per PDF. Errors: `400` (bad parameter or too many messages), `404`
(unknown message), `501` (reportlab missing).

```bash
curl -o mails.pdf 'http://127.0.0.1:9080/api/boxes/alice/pdf?ids=3,1&sections=headers,quality'
```

## Python client

```python
client = PoubelmailClient()
pdf = client.get_pdf("alice", [3, 1])               # bytes
pdf = client.get_pdf("alice", client.list_messages("alice"), sections=["text", "quality"])
pdf = client.get_pdf("alice")                       # the whole mailbox
open("mails.pdf", "wb").write(pdf)
```

## From Python (server side)

`poubelmail.pdfexport.build_pdf(entries, options=PdfOptions(...))` formats `PdfEntry(detail,
quality, attachments)` objects, where `detail` comes from `web.detail_dict` and `quality`
from `QualityReport.to_dict()`.
