// TT-1 builds this (tasks/TT-1.md).

/** A URL slug: lowercase ASCII letters and digits, words joined by single dashes. */
export function slugify(text) {
  if (typeof text !== 'string') throw new TypeError('slugify takes a string');
  // Only ASCII letters and digits are kept; a letter that merely lowercases to ASCII (the Kelvin sign) is "other".
  return text.replace(/[^A-Za-z0-9]+/g, '-').replace(/^-|-$/g, '').toLowerCase();
}
