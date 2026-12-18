# Page transitions in the web UI: whirl and fan (draft, parked)

Owner, 2026-12-17: "is it possible to make page transitions on the ui do a cool fast whirl/dissolve on the text and then fan out of the swirl into the new page" and "Save the whirl-and-fan plans, and when the new theme arrives from Kaleb, we'll give it a whirl."

Status: **parked until Kaleb's theme arrives** (see [web-home.md](web-home.md)). Nothing here is a requirement; before any code, a requirement in [api.md](../../spec/api.md) (or a decision record if it should be optional) and a word with the UI owner (Joshua, `ui-dev` work).

## Where it hooks in

The `/ui/` page never navigates: `showTab()` in `internal/api/ui/app.js` hides one `#tab-*` section and shows another. That one function is the place for the effect, and since nothing is rebuilt, form values and scroll positions survive.

## The effect (about 400 ms in all)

1. **Whirl out (~180 ms).** The visible blocks of the current tab (headings, paragraphs, cards, table rows; not single characters) rotate toward the page centre while they scale down, blur and fade, each a few ms after the last, so they spiral in.
2. **Swap.** At the centre the old tab is hidden and the new one shown.
3. **Fan out (~220 ms).** The new tab's blocks start at the centre, scaled down and rotated, and spin out to their places in the same staggered order; blocks left and right of the centre turn in opposite directions, so it opens like a fan.
4. **The page title** (`#ptitle`) alone is split into per-letter spans for a real letter dissolve, then restored as plain text.

## Constraints

- **Blocks, not letters, in the body.** Splitting body text into letters breaks inputs, tables and screen readers, and is slow on big tabs (logs).
- **CSP.** The API sends `style-src 'self'`, so no inline `style` attributes in markup; the Web Animations API (`element.animate`) from `app.js` is allowed and needs no CSP change. Keyframe classes can live in the theme's style sheet.
- **Reduced motion.** Under `prefers-reduced-motion: reduce` it becomes a plain short fade or nothing.
- **Never blocks a click.** A click during the animation cancels it (`Animation.finish()`) and goes straight to the new tab; the hash and `aria-current` update at once, not after the animation.
- **Only visible blocks** (inside the viewport) animate; the rest swap instantly.
- **webbs** is multi-page (server-rendered), so the full effect is harder there; cross-document view transitions (`@view-transition { navigation: auto; }`) give a cross-fade or morph. Main `/ui/` first.

## Plan when the theme lands

1. Apply Kaleb's theme; pick the block selector from its markup (cards, section heads).
2. Prototype in `app.js` and the theme CSS on `dmzd-uidemo`, not committed; the owner tries it.
3. If kept: the requirement, a test that the reduced-motion path does no transform and that `showTab` state is set before the animation ends, then commit.
