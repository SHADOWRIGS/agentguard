# Landing page

Static single-page site for Marshall X (`index.html` + `mark.svg`, no build step, no external
assets), in English and Russian. The gate demo mirrors the rules of `policies/POL-IAM-007.yaml`
in the browser: when that policy changes, update `decide()` in the page. The status labels in the "Product"
section must match the real state of the code.

## Open locally
Open `landing/index.html` in a browser.

## Shared brand
Colours, type and terms come from `brand/`. `tests/test_brand.py` fails when the copies here drift.

## Before publishing
0. **Console link.** Set `CONFIG.consoleUrl` to a sample console (`tools/console_demo.py` builds one).
   While it is empty the links to it are hidden.
1. **Lead capture.** Set `CONFIG.formEndpoint` in `index.html` to a form backend URL
   (Formspree, Basin, or a Google Apps Script web app). While it is empty the form is
   hidden and the page says that pilot requests are not open yet.
2. **Payment.** The pricing block is informational; there is no checkout. Add a payment
   link once sales open.
3. **Approval.** Nothing is published or promoted without BOSS approval.

## Hosting options
- **Vercel:** import the repo, set Root Directory to `landing`, no build command.
- **GitHub Pages:** requires a public repo or a paid plan for private repos;
  deploy the `landing/` folder via a Pages workflow.
- **Netlify / Cloudflare Pages:** drag-and-drop the `landing/` folder.

## Measuring demand
Submissions include `tier` and `utm_source` / `utm_medium` / `utm_campaign`, so each test post should link with its own UTM tags,
e.g. `?utm_source=reddit&utm_campaign=test1`.
