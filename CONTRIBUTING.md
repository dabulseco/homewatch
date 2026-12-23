# Contributing to HomeWatch

Thank you for helping. HomeWatch is companion code for the book *Your Home Is a Network Now*, written for readers who are curious but not programmers. Every change should keep it that way.

## The house rules

1. **Read-only on devices.** HomeWatch looks and reports. It never logs in, guesses passwords, exploits anything or changes a setting on a device. The single exception is `defend.py`, which can add a site to the owner's own Pi-hole block list, using Pi-hole's own command, after a typed YES. Do not add others without discussion.
2. **Your own network only.** Keep the safety rules in `homewatch/common.py`: private addresses only, a size limit, and the permission question.
3. **Standard library only.** No required third-party packages. An optional package must be optional, and HomeWatch must work without it.
4. **Plain English.** Every function gets a comment explaining what it does and why, for a reader who has never programmed. Messages printed on screen should make sense to a non-specialist.
5. **Small and readable.** A clear twenty lines beat a clever five.
6. **Keep the network table true.** If a change adds, removes or alters anything HomeWatch sends, update `docs/WHAT_HOMEWATCH_SENDS.md` in the same pull request.
7. **Tests.** Add or update a test in `tests/` for every change. Tests must never touch a real network.
8. **Never trust what a device says.** Anything read from the network (a name, a page title, a reply packet, a redirect) may have been written by a hostile device. Pass text through `common.clean_text` where it is read; fetch web addresses only with `common.open_web_address`, never `urlopen`; and make sure a malformed answer is skipped, not fatal. `tests/test_hardening.py` shows how to test this with a pretend device.

## Before you open a pull request

```
python3 -m unittest discover tests -v
```

The last line must say `OK`.

## Never commit your `data` folder

It describes your home network. The `.gitignore` file excludes it, but please double-check before every commit.

## Security problems

Please don't open a public issue. See `SECURITY.md`.

## Making a release (maintainer)

1. Update `CHANGELOG.md` and run the tests.
2. Regenerate the checksums from the repository folder (the automatic tests fail if this is forgotten):

   ```
   python3 tools/checksums.py --write
   ```

3. Commit, then tag the release (for example `v0.3.1`) on GitHub.
4. Attach the release's download file to the release, and publish that file's SHA-256 checksum in two places: on the release page, and in the book and on its website (see "Verifying your copy" in `SECURITY.md`).
