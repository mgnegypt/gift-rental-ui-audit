# Gift Rental Deep Public Audit

A GitHub Actions + Playwright audit for an unauthenticated, read-only inspection of a public website.

## Run
1. Copy this folder's contents into the root of a GitHub repository.
2. Open Actions → Deep public website audit → Run workflow.
3. Keep the default URL and page limit, or change them.
4. Download the `gift-rental-deep-audit` artifact after the run.

## What it captures
- Mobile and desktop screenshots and page snapshots.
- Internal same-origin links discovered from the initial page.
- Visible text, buttons, inputs, images, language and direction.
- Network request/response metadata.
- Same-origin GET JSON/text responses and publicly served static assets (JS, CSS, images, fonts, SVG).

## Safety limits
- No login, authentication bypass, hidden/admin routes, or credential collection.
- No POST/PUT/PATCH/DELETE requests initiated by the crawler.
- Does not click transaction or account-action buttons.
- Does not save cookies or request headers. Sensitive JSON fields and sensitive URL query values are redacted.
- The crawler only follows same-origin links discovered in the page and skips obvious transaction/logout/admin paths.

This is a public frontend reconnaissance artifact, not a source-code recovery tool. Minified bundles may remain minified, and data only available behind authentication or privileged access will not be collected.
