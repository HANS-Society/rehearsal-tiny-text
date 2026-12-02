# Tiny text tools

Two pure functions, no packages.

## slugify(text), in `src/slugify.js`

1. Returns lowercase ASCII letters and digits; each run of any other characters becomes one dash.
2. No dash at the start or the end.
3. Throws a TypeError when `text` is not a string.

## parseDuration(text), in `src/duration/index.js`

1. Accepts hours, minutes and seconds, each at most once and in that order: `1h30m`, `45s`, `2h`, `1h1m1s`.
2. Returns milliseconds.
3. Throws a RangeError for anything else, the empty string included.
