# Contributing to Hearthwatch

Thank you for looking. Hearthwatch is small and looked after in spare time, so here is how to help in a way
that gets somewhere.

## Found a bug?

Open an issue and include:

- which tool (`check_repo`, `scan` or `keys`) and the exact command you ran
- what it said, and what you expected instead
- your Linux distribution, Python version (`python3 --version`) and git version (`git --version`)

**Do not paste secrets.** Shorten or replace any key, token, path or package name you would not want public.

**If the bug lets Hearthwatch be tricked** (it says GREEN, NO or complete when it should not), please do not
open a public issue. Report it privately instead: see [SECURITY.md](SECURITY.md).

## Want to send a fix or a new rule?

Small, focused changes are welcome: a bug fix, a new detection rule, a clearer message, a doc fix.

1. Open an issue first for anything larger than a small fix, so we can agree on the shape before you spend time.
2. Keep to the standard library. No new dependencies.
3. Add a test that fails without your change and passes with it. A new rule needs one test it should catch
   and one honest example it should not.
4. Run the tests: `python3 -m unittest discover -s tests`
5. Keep the promises in the README: Hearthwatch only reads and reports, never runs the code it checks, and
   says UNKNOWN or INCOMPLETE rather than guess.

Every change is read and tested before it is merged. That can take a while, and some changes will be declined
to keep the tool small. Thank you for your patience.

## Code of conduct

Be kind and assume good faith. Harassment or personal attacks lead to removal from the project's spaces.
