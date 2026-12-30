# Changelog

Notable changes to this fork of `aregowe/magento2-module-polyshell-protection`. Versions before 1.3.5 are described
by the git history.

## [1.3.5] - 2026-12-29

### Security

- `PolyglotFileDetector` rejects an image that contains `<?php` followed by whitespace or a parenthesis
  (case-insensitive), whatever code follows. In 1.3.4 such a tag was rejected only together with a listed function
  name or a known campaign signature, so `<?php echo …` passed (GAR-2288).
- `assert(` and `$_GET` join the function-name list that is evaluated once an opening marker is present.

### Changed

- An image that carries both a `<?php` tag and a known campaign signature is now reported as "contains executable
  code" instead of "matches known malicious payload signature": the tag check runs first.

### Unchanged on purpose

- `<?` and `<?=`, and `<?php` not followed by whitespace or a parenthesis, still pass unless the file also contains
  a listed function name: compressed image data can hold such short runs by chance (CB-396).
