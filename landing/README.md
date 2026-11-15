# Landing page

Static single-page landing (`index.html`, no build step, no external assets) for demand validation.

## Open locally
Open `landing/index.html` in a browser.

## Before publishing
1. **Lead capture.** Set `CONFIG.formEndpoint` in `index.html` to a form backend URL
   (Formspree, Basin, or a Google Apps Script web app). While it is empty the form runs
   in test mode and stores submissions only in the visitor's browser (`localStorage`).
2. **Payment.** Pricing buttons are a stub: they preselect the plan in the form.
   Replace with a checkout link (GetCourse / Stripe Payment Link) once sales open.
3. **Approval.** Nothing is published or promoted without BOSS approval.

## Hosting options
- **Vercel:** import the repo, set Root Directory to `landing`, no build command.
- **GitHub Pages:** requires a public repo or a paid plan for private repos;
  deploy the `landing/` folder via a Pages workflow.
- **Netlify / Cloudflare Pages:** drag-and-drop the `landing/` folder.

## Measuring demand
Submissions include `tier`, the pricing button clicked (`cta`) and `utm_source` /
`utm_medium` / `utm_campaign`, so each test post should link with its own UTM tags,
e.g. `?utm_source=reddit&utm_campaign=test1`.
