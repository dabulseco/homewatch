# Security

HomeWatch runs on people's home networks, so a security problem in it matters. Please report anything you find **privately**, not in a public issue.

## How to report

Use GitHub's private vulnerability reporting: open the **Security** tab of this repository and choose **Report a vulnerability**. Only the maintainer sees the report.

Please include:

- which tool is affected (for example `inventory`, `identify`, `router_check`, `watch`, `dashboard`, or the tests);
- the steps to reproduce it;
- what an attacker, or a careless user, could do with it.

## What HomeWatch assumes

HomeWatch treats **every device on your network as possibly hostile**, including your router. That is the situation the book describes: a cheap streaming box, or a router with altered settings, sitting inside the home. So HomeWatch assumes a device may answer its questions with anything at all, and is built so that a device cannot use its answers to:

- send your computer to an address you did not choose (redirects are refused, or followed only within the same device; no proxy is used for anything inside your home);
- stop a scan or hold it up (a malformed answer is skipped, and a slow one is abandoned);
- put hidden control characters on your screen or in your saved reports (every name and title is cleaned);
- plant a formula in the spreadsheet file, a script in the dashboard page, or a link or picture in a saved report (the characters that would make one are disarmed);
- make the computer that serves the dashboard run out of memory (only a few visitors are answered at a time);
- end the report early in what the optional AI helper reads (every copy of the marker lines is removed, however it is hidden).

A way around any of these is a security problem, and counts below.

## What counts

- HomeWatch sending anything to a device or address that the documentation in `docs/WHAT_HOMEWATCH_SENDS.md` doesn't describe.
- HomeWatch reaching any address outside a private home network (10.x.x.x, 172.16–31.x.x, 192.168.x.x), or scanning a network larger than its safety limit (1,024 addresses).
- HomeWatch changing anything on a device. Every tool is meant to be read-only.
- HomeWatch mishandling file paths or input so that it reads or writes outside its own `data` folder.
- Results files exposing more about a home network than the reader expects.
- A device, by what it answers, making HomeWatch contact any address other than that device, crash, hang, or show or save text that is not what it appears to be.
- The served dashboard (`dashboard --serve`) answering a request that did not come from a browser on your home network asking for that computer by its own address or name.
- Anything in a pull request that runs code on a contributor's or maintainer's machine.

## What doesn't count

- Findings that HomeWatch *reports* about your own devices (for example an open port 5555). Those are the tool doing its job. See the book for what to do about them.
- The behavior of the optional third-party package `mac-vendor-lookup`. Report that to its own maintainers.

## Verifying your copy

There are two checks. The first is quick; the second is the one that guards against a copy altered on purpose.

**1. Is my copy complete and undamaged?** `SHA256SUMS` lists a checksum (a fingerprint) for every file. From the HomeWatch folder, on Mac, Windows or Linux:

```
python3 tools/checksums.py
```

It prints `OK`, or names each file that differs. (On Mac and Linux, `shasum -a 256 -c SHA256SUMS` does the same job.)

**2. Is this the copy the author published?** The first check uses a list that travels *with* the copy, so someone who altered the files could alter the list too. For that, each release has one checksum for its whole download file, published in two separate places: on the release's page in this repository, and in the book and on the book's website. Work out the checksum of the file you downloaded and compare it with the one in the book:

```
shasum -a 256 homewatch-X.Y.Z.zip                  # Mac and Linux
certutil -hashfile homewatch-X.Y.Z.zip SHA256      # Windows
```

If the two differ by even one character, do not run that copy.

Only this repository and the book's own website are official sources of HomeWatch. Copies elsewhere may have been altered.

## What happens next

You'll get a reply within a week. Fixes go into `main` with credit to you, unless you'd rather stay anonymous. Please give a fix a reasonable chance to ship before publishing details.
