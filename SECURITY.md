# Security

HomeWatch runs on people's home networks, so a security problem in it matters. Please report anything you find **privately**, not in a public issue.

## How to report

Use GitHub's private vulnerability reporting: open the **Security** tab of this repository and choose **Report a vulnerability**. Only the maintainer sees the report.

Please include:

- which tool is affected (`inventory`, `identify`, `port_audit`, `common`, or the tests);
- the steps to reproduce it;
- what an attacker, or a careless user, could do with it.

## What counts

- HomeWatch sending anything to a device or address that the documentation in `docs/WHAT_HOMEWATCH_SENDS.md` doesn't describe.
- HomeWatch reaching any address outside a private home network (10.x.x.x, 172.16–31.x.x, 192.168.x.x), or scanning a network larger than its safety limit (1,024 addresses).
- HomeWatch changing anything on a device. Every tool is meant to be read-only.
- HomeWatch mishandling file paths or input so that it reads or writes outside its own `data` folder.
- Results files exposing more about a home network than the reader expects.
- Anything in a pull request that runs code on a contributor's or maintainer's machine.

## What doesn't count

- Findings that HomeWatch *reports* about your own devices (for example an open port 5555). Those are the tool doing its job. See the book for what to do about them.
- The behaviour of the optional third-party package `mac-vendor-lookup`. Report that to its own maintainers.

## Verifying your copy

Each release lists a SHA-256 checksum for every file in `SHA256SUMS`. Before running a copy you downloaded from anywhere other than this repository, check it:

```
shasum -a 256 -c SHA256SUMS        # Mac and Linux
```

On Windows, `certutil -hashfile <file> SHA256` prints a checksum to compare by eye.

Only this repository and the book's own website are official sources of HomeWatch. Copies elsewhere may have been altered.

## What happens next

You'll get a reply within a week. Fixes go into `main` with credit to you, unless you'd rather stay anonymous. Please give a fix a reasonable chance to ship before publishing details.
