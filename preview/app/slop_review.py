"""AI-slop review: how much of this upload looks like unreviewed generated code.

"AI slop" here is a measurable, evidence-based judgment, not a vibe: shipped
placeholder text, code an assistant left half-written ("rest of the logic
goes here"), fake users and lorem ipsum in production paths, placeholder
credentials, empty error handlers, debug logging left everywhere, imports
nobody uses, files that are mostly restated comments, emoji sprinkled through
logic, and the same long line copy-pasted again and again.

Each signal carries weighted points and file:line evidence. The score blends
the points against the size of the codebase::

    score = round(100 * points / (points + 0.35 * lines_of_code + 25))

so a big, clean codebase scores near zero, a small placeholder-riddled one
scores high, and two different uploads honestly get two different numbers.
The score is computed fresh from the files every time - nothing is seeded,
cached from other projects, or hardcoded.

Signals are also returned as findings (category ``ai-slop``) so the pipeline
can attribute them like any other finding.
"""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

import local_engine

_JS_EXTS = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}
_CODE_EXTS = _JS_EXTS | {".py", ".php", ".rb", ".java", ".go", ".cs", ".vue", ".svelte",
              ".html", ".htm", ".css", ".scss", ".less", ".astro", ".ejs", ".hbs",
              ".twig", ".cshtml", ".razor", ".erb"}

_EMOJI = re.compile(
    "[\U0001F000-\U0001FAFF\u2600-\u27BF\u2300-\u23FF\u2B00-\u2BFF\uFE0F]"
)

# (regex, signal type, points per hit, hit cap, severity, title, detail, remediation)
_TEXT_SIGNALS = [
    (r"(?i)lorem ipsum", "lorem-ipsum", 8, 2, "low",
     "Placeholder lorem ipsum text shipped in code",
     "Filler text where real content belongs is a hallmark of generated-and-never-reviewed code.",
     "Replace placeholder copy with the real content, or remove the placeholder entirely."),
    (r"(?i)\bas an ai\b|\blanguage model\b|i (?:cannot|can't|am unable to) (?:provide|help)|certainly!?\s*[\"']",
     "ai-self-reference", 10, 2, "medium",
     "Assistant self-reference left in the code",
     "Text that talks about being an AI assistant was pasted into the product and never cleaned up.",
     "Rewrite the text as product copy meant for your users."),
    (r"(?i)(?:rest of (?:the )?(?:code|logic|implementation|function)|implementation omitted|"
     r"left as an exercise|for brevity|in a real (?:app|application)[^.\n]{0,40}would|"
     r"similarly (?:for|to) the (?:rest|other))",
     "omitted-implementation", 8, 2, "medium",
     "Implementation left unwritten in the shipped code",
     "The code says - in so many words - that a chunk of the feature was never written.",
     "Write the missing logic, or remove the stub so the gap is visible in your tracker, not in production."),
    (r"(?i)YOUR_[A-Z0-9_]+_HERE|your[-_ ]?(?:api[-_ ]?key|secret|token|password)[-_ ]?here|sk-your[-_]|replace[-_ ]?me[-_ ]?with",
     "placeholder-credential", 6, 3, "medium",
     "Placeholder credential left in the code",
     "A stand-in value where a real secret belongs: at best the feature fails, at worst it ships authenticating as nobody.",
     "Load real credentials from the environment and delete the placeholder."),
    (r"(?i)\bjohn\.doe\b|\bjane\.doe\b|@example\.com\b|\btest user\b|\bdummy user\b",
     "example-identity", 3, 3, "low",
     "Example identity used in non-test code",
     "Fake users baked into shipped code paths usually mean sample data was never replaced with real accounts.",
     "Move example identities into tests/fixtures, and seed production paths with real data only."),
    (r"(?i)\b(?:mock|fake|dummy|sample)(?:Data|Users|Posts|Items|Records|Response)?\s*[:=]\s*[\[{]",
     "mock-data", 3, 3, "low",
     "Mock/fake data built in shipped code",
     "Handmade stand-in data in the product is demo code that survived into the release.",
     "Serve real data from your backend; keep mocks in tests only."),
    (r"(?i)picsum\.photos|placehold\.co|dummyimage\.com|via\.placeholder|placekitten\.com",
     "placeholder-images", 4, 3, "low",
     "Placeholder image service in shipped code",
     "Stock stand-in images in the product look unfinished because they are.",
     "Host the real images with the app and reference them directly."),
    (r"\bdebugger\s*;", "debugger-statement", 5, 2, "low",
     "debugger statement left in shipped code",
     "A stray debugger; pauses execution when devtools are open - a leftover from debugging that never got cleaned up.",
     "Remove the debugger statement (and the debug session that created it)."),
    (r"\balert\s*\(", "alert-leftover", 3, 3, "low",
     "alert() call left in shipped code",
     "alert() popups are demo/debug scaffolding that end users should never see.",
     "Replace alerts with proper in-app notifications, or remove them."),
    (r"catch\s*(?:\([^)]*\))?\s*\{\s*(?://[^\n]*)?\s*\}",
     "empty-catch", 3, 4, "low",
     "Empty error handler swallows failures",
     "An empty catch hides every failure it covers - the classic generated-code shortcut that turns bugs into mysteries.",
     "Handle the error: log it with context, fall back visibly, or rethrow."),
    (r"(?i)(?:res\.(?:json|send)|return\s|respond\w*\s*\()\s*\{[^;\n]{0,90}\b(?:success|ok)\s*:\s*true\b",
     "hardcoded-success-stub", 4, 2, "low",
     "Hardcoded success response looks like a stub endpoint",
     "Returning a fixed { success: true } without doing the work is a common generated placeholder - fine for a health check, a bug everywhere else.",
     "Implement the endpoint, or delete it until it is real."),
    (r"(?i)api\.example\.com|your[-_]?api[-_]?(?:url|endpoint|host)|https?://localhost:\d+",
     "example-endpoint-url", 3, 3, "low",
     "Example/localhost endpoint baked into shipped code",
     "Placeholder or developer-machine URLs in product code point users at infrastructure that does not exist (or worse, at the developer's laptop).",
     "Load endpoint URLs from configuration/environment; ship only production defaults."),
    (r"(?i)\bcoming soon\b|\bunder construction\b|\blaunching soon\b",
     "coming-soon-page", 4, 2, "low",
     "'Coming soon' placeholder shipped to users",
     "Placeholder pages are generated filler that never got replaced with the real content.",
     "Ship the real page, or remove the placeholder route."),
    (r"(?i)(?:setTimeout|setInterval)\s*\([^;\n]{0,90}\b(?:simulate|simulated|fake|pretend)\b|\b(?:simulate|simulated|fake|pretend)\b[^;\n]{0,60}(?:delay|loading|request|response|latency)",
     "simulated-async", 4, 2, "low",
     "Simulated delays/fake async behaviour in shipped code",
     "Timers standing in for real work make the product feel broken exactly where it should be instant (or honest).",
     "Do the real work asynchronously, or show an honest loading state tied to actual progress."),
    (r"(?i)i'?m just an ai|as a language model|i cannot (?:assist|comply|fulfill|help with)|i'?m unable to (?:provide|assist|help|comply)",
     "ai-disclaimer-phrase", 8, 2, "medium",
     "AI disclaimer/refusal text left in the product",
     "Assistant refusal or identity text inside the product tells users the copy was pasted from a chat and never edited.",
     "Rewrite the text for your users; keep assistant artefacts out of shipped copy."),
]

# Wave 13: fifty additional designer-grade interface signals.
_TEXT_SIGNALS += [
    ('bg-clip-text[^\\"\']{0,40}text-transparent|text-transparent[^\\"\']{0,40}bg-clip-text', 'gradient-text-headings', 6, 3, 'medium', 'Gradient-clipped headline text', 'Rainbow-gradient headline letters are the most reliable tell of a generated landing page; real brands almost never do this.', 'Set headlines in a solid brand colour; reserve gradients for small decorative accents.'),
    ('(?:from|via|to)-(?:purple|violet|indigo|fuchsia)-\\d{3}[^\\"\']{0,80}(?:to|via|from)-(?:purple|violet|indigo|fuchsia|blue|pink)-\\d{3}', 'purple-gradient-panels', 5, 3, 'medium', 'Purple-to-blue gradient panel', 'The purple-blue gradient wash behind everything is template wallpaper, not a designed brand surface.', 'Pick a solid background or a restrained single-hue gradient tied to your palette.'),
    ('backdrop-blur[^\\"\']{0,60}bg-white/\\d+|bg-white/\\d+[^\\"\']{0,60}backdrop-blur', 'glassmorphism-cards', 4, 3, 'low', 'Glassmorphism blur cards everywhere', 'Frosted-glass cards (backdrop-blur over translucent white) pasted on every surface read as demo UI, not product.', 'Use blur sparingly for overlays (modals, sticky headers), solid surfaces elsewhere.'),
    ('text-center', 'centered-everything', 1, 6, 'low', 'Everything is centred', 'Centred text on every block removes hierarchy; left-aligned reading rhythm is what real products use for body copy.', 'Centre only hero headlines and short blocks; left-align body copy and lists.'),
    ('rounded-full[^\\"\']{0,30}text-\\[?11px|px-2\\.5[^\\"\']{0,20}rounded-full[^\\"\']{0,20}text-xs', 'pill-badge-flood', 2, 4, 'low', 'Tiny pill badges pasted on everything', "Micro pill badges ('NEW', 'BETA', feature tags) on every card are decoration substituting for information hierarchy.", 'Use badges only where the tag genuinely changes a decision.'),
    ('i\\.pravatar\\.cc|randomuser\\.me|ui-avatars\\.com|randomuser\\.com/api/portraits', 'stock-avatar-placeholders', 5, 2, 'medium', 'Stock placeholder avatars in production', 'pravatar/randomuser faces are sample-data services; shipping them means real user identity was never designed.', 'Use initials avatars or real uploaded photos; never hotlink placeholder face services.'),
    ('(?i)source\\.unsplash\\.com|unsplash\\.com/photos/[^\\"\'\\s]{8,}', 'hotlinked-stock-photos', 4, 3, 'low', 'Hotlinked Unsplash source URLs', 'source.unsplash.com URLs are deprecated demo plumbing; hotlinked stock says the imagery was never curated or licensed properly.', 'Self-host chosen imagery with correct licensing/attribution.'),
    ('(?i)(welcome to|introducing)\\b[^<]{0,60}(revolution|supercharg|unleash|elevate|transform your)|supercharge your|unleash the power', 'generic-hero-copy', 6, 2, 'medium', "Buzzword hero copy ('supercharge', 'unleash')", "'Supercharge/unleash/elevate' hero copy is the generated-marketing dialect; it says nothing a competitor could not also say.", "Write the literal outcome for the literal user ('Invoice clients in 2 clicks')."),
    ('<h[1-3][^>]*>[^<]{2,60}!', 'exclamation-headings', 2, 4, 'low', 'Headings ending in exclamation marks', 'Exclamation-mark headings are hype typography; shipped product copy rarely shouts, generated copy always does.', 'Drop the exclamation marks; let the words carry the energy.'),
    ('shadow-(?:purple|violet|indigo|fuchsia|pink)-\\d+|drop-shadow-\\[0_0_[^\\]]*(?:purple|violet|pink|cyan)', 'neon-glow-shadows', 4, 3, 'medium', 'Coloured neon glow shadows', 'Purple/cyan glow shadows baked on buttons and cards are gaming-peripheral aesthetics, pasted onto serious products.', 'Use neutral, soft shadows for elevation; colour belongs to brand accents, not glows.'),
    ('bg-(?:gray|slate|zinc|neutral|stone)-9\\d\\d', 'dark-everything-panels', 2, 4, 'low', 'Flat near-black panels as the whole theme', "Walls of gray-900 with no tonal discipline read as 'dark mode demo'; designed dark UIs layer surfaces deliberately.", 'Build a surface ramp (2-4 elevations) and text opacity scale instead of one flat black.'),
    ('text-(?:gray|slate|zinc|neutral|stone)-(?:400|500)\\s+text-(?:xs|sm)\\b|text-(?:xs|sm)\\b[^\\"\']{0,30}text-(?:gray|slate|zinc|neutral|stone)-(?:400|500)', 'low-contrast-small-text', 3, 4, 'medium', 'Low-contrast small grey text', 'Small gray-400/500 body text routinely fails WCAG contrast; designers pick it from a thumbnail, not a measurement.', 'Body text needs 4.5:1 contrast; bump grey one step darker or increase size/weight.'),
    ('text-\\[10px\\]|text-\\[11px\\]|font-size:\\s*1[01]px', 'micro-type-sizes', 3, 4, 'medium', '10-11px micro type in the interface', '11px text is below comfortable reading size for body/labels; generated UIs drift to it because templates default small.', 'Keep UI text >=12px, body >=14px; use weight/colour for hierarchy instead.'),
    ('\\b(?:mt|mb|ml|mr|pt|pb|pl|pr|p|m|gap)-\\[(?:1[13579]|2[13579]|3[13579]|7|9|11|13|15|17|19|21|23)px\\]', 'odd-arbitrary-spacing', 2, 4, 'low', 'Odd arbitrary spacing values (13px, 21px...)', 'Hand-tweaked odd pixel spacing (mt-[13px]) is eyeball-fiddling; designed systems snap to a 4/8px scale.', 'Snap spacing to your scale (4/8/12/16/24...); arbitrary values only for true one-offs.'),
    ('-(?:mt|mb|ml|mr)-\\d|margin-top:\\s*-|margin-left:\\s*-', 'negative-margin-hacks', 2, 4, 'medium', 'Negative margins holding the layout together', 'Negative margins compensate for flow problems upstream; they break the moment content above changes height.', 'Fix the flow (gap/flex/grid) instead of pulling elements back with negative margins.'),
    ('\\babsolute\\b[^\\"\']{0,30}\\b(top|left|right|bottom)-\\d', 'absolute-position-sprawl', 2, 5, 'medium', 'Absolute positioning doing layout work', 'Absolutely-positioned blocks ignore document flow; generated layouts lean on them and collapse on real content lengths.', 'Lay out with flex/grid; reserve absolute for badges/overlays/anchors.'),
    ('\\bfloat-(left|right)\\b', 'float-layout', 4, 2, 'low', 'Float-based layout (pre-flexbox technique)', 'float: left/right layouts are a decade out of date and break with variable content height.', 'Replace floats with flex/grid.'),
    ('<button[^>]*>\\s*<(?:svg|img|i\\s)\\b(?:(?!aria-label).)*?</button>', 'icon-buttons-no-label', 5, 3, 'medium', 'Icon-only buttons without an accessible name', 'Buttons containing only an icon and no aria-label are invisible to screen readers and tooltip-less to everyone else.', 'Add aria-label (and a tooltip) to every icon-only button.'),
    ('<h[1-6][^>]*>(?:(?!</h).)*?(?:[\\u2600-\\u26FF\\u2700-\\u27BF\\uD83C-\\uDBFF])', 'emoji-in-headings-ui', 4, 3, 'low', 'Emoji inside headings', 'Emoji as heading decoration is social-post typography; product headings carry meaning in words (and screen readers announce emoji literally).', 'Remove emoji from headings; use icon font/SVG if a glyph is truly needed.'),
    ('border-dashed', 'dashed-border-everything', 2, 4, 'low', 'Dashed borders on cards and dropzones everywhere', "Dashed borders became the default 'upload here' costume; on every card they signal template assembly, not decisions.", 'Use dashed borders only for genuine drop targets.'),
    ('tracking-widest|letter-spacing:\\s*(?:0\\.[2-9]|\\d)em', 'eyebrow-letter-spacing-flood', 2, 4, 'low', 'Tracking-widest eyebrows on every section', "The wide-tracked uppercase eyebrow ('OUR FEATURES', 'GET STARTED') is the most copied generated-layout ornament in existence.", 'Use eyebrows sparingly (one per page) or drop them; hierarchy can come from size/weight.'),
    ('font-(?:black|extrabold|900)', 'black-weight-headlines', 1, 5, 'low', 'Black/900 weight headlines everywhere', 'font-black on every heading flattens hierarchy: when everything screams, nothing is emphasised.', 'Differentiate with size and space; black weight for the one headline that matters.'),
    ('<em>[^<]{1,30}</em>|italic[^\\"\']{0,20}font-(?:serif|playfair)', 'italic-serif-accent-words', 2, 4, 'low', 'Italic serif accent word in every headline', 'The single italic serif word inside a sans headline is a landed-page cliché of the current template generation.', 'Pick a type voice and commit; italic accents lose meaning when every headline has one.'),
    ('grid-cols-2[^\\"\']{0,60}(?:hero|headline)|hero[^\\"\']{0,60}grid-cols-2', 'split-hero-cliche', 3, 2, 'low', 'Two-column split hero (copy left, image right)', 'The copy-left/mockup-right split hero is the default generated landing skeleton; it fits every product and therefore describes none.', 'Lead with the product itself (live UI/screenshot) or a full-bleed statement.'),
    ('★★★★★|★★★★☆|text-amber-400[^\\"\']{0,20}★', 'gold-star-testimonials', 3, 3, 'low', 'Gold ★★★★★ testimonial blocks', 'Literal gold star strings in testimonials are the placeholder every template ships and few products earn honestly.', 'Show real ratings with counts/sources, or drop the star row.'),
    ('grayscale[^\\"\']{0,30}opacity-(?:40|50|60)|opacity-(?:40|50|60)[^\\"\']{0,30}grayscale', 'greyed-logo-cloud', 2, 2, 'low', 'Greyed-out logo cloud strip', 'The opacity-50 grayscale logo marquee is checklist furniture; with unknown/fake logos it becomes a trust liability.', 'Show only real customer logos, at readable opacity, with permission.'),
    ('(?i)most popular|best value|recommended for you', 'pricing-popular-badge', 3, 2, 'low', "'Most popular' badge on the middle pricing tier", "The forced 'MOST POPULAR' ribbon on the middle tier is pricing-page theatre; users read it as manipulation instantly.", 'Let the middle tier win on features/limits, not on a badge.'),
    ('get started\\s*(?:→|->|&rarr;)|learn more\\s*(?:→|->|&rarr;)|start free\\s*(?:→|->)', 'arrow-cta-buttons', 2, 4, 'low', 'Arrow-suffixed CTA labels (Started →)', "Arrow-glued CTAs ('Get started →') are template wallpaper; real products vary verbs and say what happens next.", "Write the outcome: 'Create your first invoice'."),
    ('(?i)scroll (down|to explore)|scroll indicator|animate-bounce[^\\"\']{0,30}scroll', 'scroll-hint-cliche', 3, 2, 'low', 'Scroll-hint mouse/arrow animations', 'Bouncing scroll hints solve a problem touch devices do not have; they mark the page as a template demo.', 'Delete scroll hints; keep content reachable by scrolling, which everyone already knows.'),
    ('animate-\\[marquee|animate-marquee|marquee', 'marquee-logo-strip', 3, 2, 'low', 'Marquee logo strip', "Infinite logo marquees are motion for motion's sake and annoy/vertigo a slice of users; static rows read faster.", 'Use a static logo row (respect prefers-reduced-motion if you keep motion).'),
    ('(?i)\\bbento\\b', 'bento-grid-layout', 3, 2, 'low', "'Bento grid' feature layout", "Bento grids are this generation's default features section; used without a real information architecture they are boxes in search of content.", 'Order features by user value in one readable column/stack; grid only when items are truly peer-sized.'),
    ('shadow-\\[\\d+px_\\d+px_0|box-shadow:\\s*\\d+px \\d+px 0', 'hard-offset-shadows', 2, 3, 'low', 'Hard offset block shadows (neo-brutalist costume)', '4px-4px-0 solid offset shadows are a costume style copied from award-site imitations; on office/productivity tools they fight the content.', 'Either commit to brutalism as a brand system or use soft elevation.'),
    ('text-\\[[\\d.]+vw\\]|font-size:\\s*[\\d.]+vw', 'vw-fluid-type-misuse', 3, 3, 'medium', 'Viewport-width font sizing', 'vw-based font sizes make headlines balloon on wide monitors and cramp on phones; fluid type needs clamp() bounds designers rarely add.', 'Use clamp(min, preferred, max) for fluid type with sane bounds.'),
    ('leading-none', 'leading-none-headings', 1, 4, 'low', 'leading-none on multiline text', 'leading-none (line-height 1) on wrapping headings clips descenders and cramps two-line titles; it is copied from single-line hero CSS.', 'Use leading-tight/snug for headings; reserve none for single-line display text.'),
    ('\\btruncate\\b', 'truncate-everywhere', 2, 4, 'medium', 'truncate (ellipsis) hiding content by default', 'Blanket truncate classes cut user content with no way to read the rest; generated UIs truncate because fixed heights are easier than real layouts.', 'Truncate only where a details view exists; otherwise wrap.'),
    ('hover:scale-(?:105|110|125)', 'hover-scale-only-feedback', 2, 4, 'low', 'Hover scale as the only interaction feedback', "Scaling elements 105% on hover is the generated default 'interactivity'; without transitions tied to state it reads as a toy.", 'Give hover a semantic change (colour, underline, elevation) sized for sight, not just a zoom.'),
    ('transition-all', 'transition-all-everything', 1, 5, 'low', 'transition-all on everything', 'transition-all animates every property including layout properties; it costs paint time and produces mushy motion.', 'Transition specific properties (colors, opacity, transform) with durations from your motion scale.'),
    ('animate-(?:bounce|pulse|ping|spin)', 'perpetual-decorative-motion', 2, 4, 'low', 'Perpetual bounce/pulse/spin decoration', 'Endlessly bouncing/pulsing elements are attention theft; only loaders should spin, and only while actually loading.', 'Motion should communicate state; remove decorative loops (or gate behind prefers-reduced-motion).'),
    ('z-\\[999[^\\]]*\\]|z-(?:50|40)\\\\b', 'z-index-war', 2, 4, 'medium', 'z-index arms race (z-50/z-[999])', 'z-50 and z-[9999] sprinkled everywhere means stacking contexts were never designed; the next modal always needs z-[10000].', 'Define a z scale (dropdown, sticky, modal, toast, tooltip) and use tokens.'),
    ('fixed[^\\"\']{0,40}top-0', 'fixed-header-without-offset', 2, 3, 'medium', 'Fixed top bars without scroll offset planning', 'Fixed headers pasted over content bury the first heading under the bar on anchor jumps; generated layouts rarely add scroll-padding.', 'Add scroll-padding-top for anchors and verify hero clearance on the fixed bar.'),
    ('<div[^>]*cursor-pointer', 'clickable-divs-no-role', 4, 3, 'high', 'Clickable divs acting as buttons', 'divs with cursor-pointer are mouse-only buttons: no keyboard focus, no role, no Enter/Space handling — keyboard users are locked out.', 'Use a real <button> (or role=button + tabIndex + key handlers) for anything clickable.'),
    ('rounded-(?:3xl|\\[2rem\\]|\\[1\\.75rem\\])', 'oversized-radius-everything', 1, 5, 'low', 'Oversized border radius on everything', 'rounded-3xl/2rem on every card, input and button inflates the UI into bubbles; radius should follow a scale tied to element size.', 'Use a radius scale (sm/md/lg/full) matched to component size.'),
    ('uppercase[^\\"\']{0,50}tracking-(?:wide|widest)[^\\"\']{0,40}text-xs|text-xs[^\\"\']{0,40}uppercase[^\\"\']{0,50}tracking-', 'eyebrow-label-cliche', 2, 4, 'low', 'Uppercase tracked-out micro-labels as section ornaments', "The tiny uppercase tracked label above every section is the current template generation's section divider of choice.", 'Let the heading itself carry hierarchy; reserve eyebrow labels for genuine categorisation.'),
    ('drop-shadow-2xl|shadow-2xl', 'max-shadow-everything', 2, 4, 'low', 'Shadow-2xl on every surface', 'Maximum-strength shadows on cards, buttons and images flatten depth language; elevation stops meaning anything.', 'Use 2-3 shadow steps tied to elevation tiers.'),
    ('rounded-full[^\\"\']{0,40}blur-(?:2xl|3xl)|blur-(?:2xl|3xl)[^\\"\']{0,40}rounded-full', 'decorative-blur-blobs', 3, 3, 'medium', 'Blurred colour blobs behind content', "Giant blurred gradient blobs floating behind heroes are this era's screensaver; they cost paint, hurt text contrast, and date instantly.", 'Remove decorative blobs; if ambience is needed, use a subtle static gradient or image.'),
    ('p-px[^\\"\']{0,40}bg-gradient|bg-gradient[^\\"\']{0,40}p-px', 'gradient-border-trick', 3, 3, 'medium', '1px gradient-border wrapper trick', 'Wrapping cards in 1px gradient padding to fake gradient borders is a copied snippet, not a border system; it breaks with radius/shadow changes.', 'Design real borders (solid or tokenised) instead of gradient-padding hacks.'),
    ('animate-spin(?!.*load)', 'spinner-decor-everywhere', 2, 3, 'low', 'Spinning loaders as decoration', 'animate-spin icons used as logos/ornaments make every page look permanently loading.', 'Spinners only for real async states, with text alternatives.'),
    ('<input[^>]*placeholder\\s*=', 'placeholder-as-label', 3, 4, 'medium', 'Placeholder text acting as the input label', 'Placeholder-only fields lose their label the moment the user types and fail low-vision users; generated forms do this by default.', 'Always render a visible <label>; placeholder is a hint, never a label.'),
    ('(?:outline-none|focus:outline-none)(?!.*\\bring\\b)', 'focus-outline-removed', 4, 2, 'high', 'Focus outlines removed without a replacement', 'outline-none with no ring replacement deletes the keyboard focus indicator — keyboard users navigate blind.', 'Replace removed outlines with a visible focus ring (never remove without replacement).'),
    ('opacity-0[^\\"\']{0,40}group-hover:opacity-100|group-hover:opacity-100[^\\"\']{0,40}opacity-0', 'hover-only-actions', 4, 3, 'medium', 'Actions revealed only on hover', 'Controls hidden until hover (opacity-0 -> group-hover) are unreachable on touch and invisible to keyboard users.', 'Keep primary actions visible; hover may enhance, never gate, discoverability.'),
]

_TODO = re.compile(r"\b(?:TODO|FIXME|XXX)\b")
_CONSOLE_LOG = re.compile(r"console\.log\s*\(")
_RESTATING_COMMENT = re.compile(r"(?i)^\s*(?://|#)\s*(?:import|define|declare|initialize|create|set up)\b[^\n]{0,50}$")
_EMPTY_CATCH_LENS = None  # empty-catch also exists as a lens check; kept here for scoring


def _sig(stype: str, points: int, rel: str, line_no: int, severity: str,
         title: str, detail: str, remediation: str, lines: list[str] | None = None) -> dict:
    snippet = ""
    if lines and 1 <= line_no <= len(lines):
        snippet = lines[line_no - 1].strip()[:180]
    return {
        "type": stype, "points": points, "file": rel, "line": line_no,
        "severity": severity, "title": title, "detail": detail,
        "remediation": remediation, "snippet": snippet,
    }


def _is_test_path(rel: str) -> bool:
    return any(part in rel.lower() for part in ("test", "spec", "fixture", "__tests__"))


def _unused_imports(rel: str, text: str, suffix: str) -> list[dict]:
    """Imports whose names never appear again in the file (dead weight)."""
    lines = text.splitlines()
    imports: list[tuple[str, int]] = []  # (local name, line number)
    if suffix == ".py":
        for i, line in enumerate(lines, 1):
            m = re.match(r"\s*import\s+([\w.]+)(?:\s+as\s+(\w+))?", line)
            if m:
                imports.append((m.group(2) or m.group(1).split(".")[0], i))
                continue
            m = re.match(r"\s*from\s+[\w.]+\s+import\s+(.+)$", line)
            if m:
                body = m.group(1).strip().strip("()")
                for part in body.split(","):
                    part = part.strip()
                    if not part or part == "*":
                        continue
                    bits = re.split(r"\s+as\s+", part)
                    imports.append(((bits[1] if len(bits) > 1 else bits[0]).strip(), i))
    elif suffix in _JS_EXTS:
        for i, line in enumerate(lines, 1):
            m = re.search(r"\bimport\s+([A-Za-z_$][\w$]*)\s*(?:,|from\b)", line)
            if m:
                imports.append((m.group(1), i))
            m = re.search(r"\bimport\s*(?:type\s*)?\{([^}]*)\}", line)
            if m:
                for part in m.group(1).split(","):
                    part = part.strip().removeprefix("type ").strip()
                    if not part:
                        continue
                    bits = re.split(r"\s+as\s+", part)
                    imports.append(((bits[1] if len(bits) > 1 else bits[0]).strip(), i))
            m = re.search(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(", line)
            if m:
                imports.append((m.group(1), i))
    if not imports:
        return []
    body_lines = [ln for ln in lines if not re.match(r"\s*(import\b|from\s+[\w.]+\s+import\b|.*=\s*require\s*\()", ln)]
    body = "\n".join(body_lines)
    out: list[dict] = []
    seen: set[str] = set()
    for name, line_no in imports:
        if not name or name in seen:
            continue
        seen.add(name)
        if not re.search(r"\b" + re.escape(name) + r"\b", body):
            out.append(_sig("unused-import", 2, rel, line_no, "low",
                            f"Imported name `{name}` is never used",
                            "Dead imports are leftovers from generated or heavily edited code; they slow review and confuse readers.",
                            "Remove the unused import.", lines=lines))
    return out[:5]  # at most 5 per file (10 points)


def _file_signals(rel: str, text: str, suffix: str) -> list[dict]:
    sigs: list[dict] = []
    lines = text.splitlines()
    test_path = _is_test_path(rel)

    def first_line(pattern: re.Pattern, flags: int = 0) -> int:
        rx = re.compile(pattern, flags) if isinstance(pattern, str) else pattern
        m = rx.search(text)
        return text.count("\n", 0, m.start()) + 1 if m else 1

    for pattern, stype, per, cap, sev, title, detail, fix in _TEXT_SIGNALS:
        if stype in {"example-identity", "example-endpoint-url"} and test_path:
            continue
        hits = len(re.findall(pattern, text))
        if hits:
            sigs.append(_sig(stype, per * min(hits, cap), rel,
                             first_line(pattern), sev, title,
                             f"{detail} ({hits} occurrence(s) in this file.)", fix, lines=lines))

    todos = len(_TODO.findall(text))
    if todos:
        sigs.append(_sig("todo-markers", min(8, todos), rel, first_line(_TODO), "info",
                         f"{todos} TODO/FIXME marker(s) left in shipped code",
                         "Open markers in shipped code are unfinished work the next reader has to rediscover.",
                         "Finish the work or move each marker into your issue tracker with an owner.", lines=lines))

    if suffix in _JS_EXTS:
        logs = len(_CONSOLE_LOG.findall(text))
        if logs > 3:
            sigs.append(_sig("debug-logging", min(8, logs - 3), rel,
                             first_line(_CONSOLE_LOG), "low",
                             f"{logs} debug console.log call(s) left in shipped code",
                             "Debug logging left in production code bloats output and can leak request data into consoles and log drains.",
                             "Remove debug logs, or route them through your logger behind a debug flag.", lines=lines))

    sigs.extend(_unused_imports(rel, text, suffix))

    nonempty = [ln for ln in lines if ln.strip()]
    if len(nonempty) >= 40:
        comments = sum(1 for ln in nonempty
                       if ln.lstrip().startswith(("//", "#", "/*", "*", "<!--")))
        if nonempty and comments / len(nonempty) > 0.45:
            sigs.append(_sig("comment-heavy", 6, rel, 1, "low",
                             "File is mostly comments narrating the code",
                             f"{comments} of {len(nonempty)} lines are comments - generated code often narrates each trivial step instead of saying something useful.",
                             "Delete comments that restate the code; keep only the ones explaining why.", lines=lines))
        restating = sum(1 for ln in lines if _RESTATING_COMMENT.match(ln))
        if restating >= 3:
            sigs.append(_sig("restating-comments", 4, rel, 1, "low",
                             "Comments merely restate the next line of code",
                             "Comments like \"import the libraries\" above an import add noise, not understanding - a common generated-code tell.",
                             "Remove narration comments; let names and structure carry the obvious.", lines=lines))

    run = 0
    best_run = 0
    for ln in lines:
        s = ln.lstrip()
        codey = s.startswith(("//", "#")) and re.search(r"(;|\{|\bfunction\s|\bconst\s|\bvar\s|\breturn\s|=>)", s)
        run = run + 1 if codey else 0
        best_run = max(best_run, run)
    if best_run >= 3:
        sigs.append(_sig("commented-out-code", 6, rel, 1, "low",
                         f"Block of ~{best_run} commented-out code lines",
                         "Dead code kept as comments is generated-code archaeology: it rots, confuses readers, and hides the real logic.",
                         "Delete commented-out code; version control remembers it better than comments do.", lines=lines))

    emoji = len(_EMOJI.findall(text))
    if emoji >= 5:
        sigs.append(_sig("emoji-in-code", min(8, emoji), rel, first_line(_EMOJI), "low",
                         f"{emoji} emoji character(s) inside code or comments",
                         "Emoji scattered through logic and comments read as generated output that was never reviewed for production.",
                         "Move genuine product emoji into user-facing copy only; keep code and comments plain.", lines=lines))

    # ---- whole-interface slop: markup and styles -----------------------
    _MARKUP = {".html", ".htm", ".vue", ".svelte", ".astro", ".ejs", ".hbs",
               ".twig", ".cshtml", ".razor", ".php", ".erb", ".jsx", ".tsx"}
    _CSS = {".css", ".scss", ".less"}
    if suffix in _MARKUP:
        dead_links = len(re.findall(r"href\s*=\s*[\"'](?:#|javascript:|/#)[\"']", text))
        if dead_links:
            sigs.append(_sig("placeholder-links", min(8, 2 * dead_links), rel,
                             first_line(re.compile(r"href\s*=\s*[\"'](?:#|javascript:|/#)[\"']")), "low",
                             f"{dead_links} placeholder link(s) (href='#' / javascript:) shipped in the interface",
                             "Links that go nowhere are generated scaffolding: users click and nothing happens.",
                             "Point each link at its real destination, or render a disabled button/state instead.", lines=lines))
        img_tags = re.findall(r"<img\b[^>]*>", text, re.I)
        no_alt = [t for t in img_tags if "alt=" not in t.lower()]
        if no_alt:
            sigs.append(_sig("images-missing-alt", min(8, 2 * len(no_alt)), rel,
                             first_line(re.compile(r"<img\b", re.I)), "low",
                             f"{len(no_alt)} image(s) without alt text in the interface",
                             "Images with no alt text break screen readers and the broken-image fallback; it is also the most visible generated-markup tell.",
                             "Give meaningful alt text to content images and alt='' to purely decorative ones.", lines=lines))
        click_divs = len(re.findall(r"<(?:div|span)\b[^>]*\sonclick\s*=", text, re.I))
        if click_divs:
            sigs.append(_sig("clickable-noninteractives", min(9, 3 * click_divs), rel,
                             first_line(re.compile(r"<(?:div|span)\b[^>]*\sonclick\s*=", re.I)), "medium",
                             f"{click_divs} clickable <div>/<span> element(s) in the interface",
                             "A div with onclick is not focusable, has no keyboard support and no screen-reader name - a button exists for this job.",
                             "Use a real <button> (or <a>) with accessible naming; keep divs for layout.", lines=lines))
        handlers = len(re.findall(r"\son(?:click|change|input|submit|keydown|keyup|mouseover|mouseout|focus|blur|load|error)\s*=", text, re.I))
        other_handlers = max(0, handlers - click_divs)
        if other_handlers:
            sigs.append(_sig("inline-event-handlers", min(6, 2 * other_handlers), rel,
                             first_line(re.compile(r"\son(?:click|change|input|submit|keydown|keyup|mouseover|mouseout|focus|blur|load|error)\s*=", re.I)), "low",
                             f"{other_handlers} inline event-handler attribute(s) in markup",
                             "Inline on* handlers cannot be covered by a strict Content-Security-Policy and scatter behaviour through the markup.",
                             "Attach listeners from your scripts (addEventListener) so CSP can forbid inline handlers entirely.", lines=lines))
        _ids = re.findall(r"\bid\s*=\s*[\"']([^\"']+)[\"']", text)
        _dup_ids = [i for i in set(_ids) if _ids.count(i) > 1]
        if _dup_ids:
            sigs.append(_sig("duplicate-element-ids", 4, rel,
                             first_line(re.compile(r"\bid\s*=\s*[\"']" + re.escape(sorted(_dup_ids)[0]) + r"[\"']")), "low",
                             f"Duplicate id attribute(s): {', '.join(sorted(_dup_ids)[:4])}",
                             "Duplicate ids make label association, getElementById and CSS hooks lie about which element they mean.",
                             "Give every element a unique id (loop-generated markup should suffix counters).", lines=lines))
        inline_styles = len(re.findall(r"\bstyle\s*=\s*[\"']", text))
        if inline_styles > 10:
            sigs.append(_sig("inline-style-flood", min(6, 2 + (inline_styles - 10) // 6), rel,
                             first_line(re.compile(r"\bstyle\s*=\s*[\"']")), "low",
                             f"{inline_styles} inline style attributes in one file",
                             "Presentation scattered as style= attributes defeats the stylesheet: theming, responsive rules and dark mode cannot reach it.",
                             "Move shared styling into CSS classes; keep inline styles only for per-instance dynamic values.", lines=lines))
        generic_links = len(re.findall(r">\s*(?:click here|here|read more|more|link)\s*<", text, re.I))
        if generic_links:
            sigs.append(_sig("generic-link-text", min(2, generic_links), rel,
                             first_line(re.compile(r">\s*(?:click here|here|read more|more|link)\s*<", re.I)), "info",
                             f"{generic_links} generic link text(s) ('click here', 'read more')",
                             "Screen-reader users navigate by a list of link texts; 'click here' twenty times says nothing.",
                             "Write link text that names the destination ('Download the 2026 report (PDF)').", lines=lines))
        h1_count = len(re.findall(r"<h1\b", text, re.I))
        if h1_count > 1:
            sigs.append(_sig("multiple-h1", min(8, 3 * (h1_count - 1)), rel,
                             first_line(re.compile(r"<h1\b", re.I)), "low",
                             f"{h1_count} <h1> elements in one page",
                             "Multiple top-level headings flatten the document outline screen readers and search engines rely on — a generated-page tell.",
                             "Keep one <h1> per view; use <h2>/<h3> for subordinate sections.", lines=lines))
        img_tags2 = re.findall(r"<img\b[^>]*>", text, re.I)
        no_dims = [t for t in img_tags2 if "width=" not in t.lower() or "height=" not in t.lower()]
        if len(no_dims) >= 2:
            sigs.append(_sig("images-missing-dimensions", min(8, 2 * len(no_dims)), rel,
                             first_line(re.compile(r"<img\b", re.I)), "low",
                             f"{len(no_dims)} image(s) without width/height attributes",
                             "Images without dimensions make the layout jump as they load (cumulative layout shift) — users see content shift under their cursor.",
                             "Add width and height attributes (or CSS aspect-ratio) matching the intrinsic size.", lines=lines))
        bare_buttons = re.findall(r"<button\b(?![^>]*\btype\s*=)[^>]*>", text, re.I)
        if len(bare_buttons) >= 2:
            sigs.append(_sig("button-missing-type", min(6, len(bare_buttons)), rel,
                             first_line(re.compile(r"<button\b", re.I)), "low",
                             f"{len(bare_buttons)} <button> element(s) without a type attribute",
                             "A button without type defaults to type=submit inside forms, so decorative/back/cancel buttons can submit the form by accident.",
                             'Set type="button" for actions and type="submit" only for the real submit control.', lines=lines))
        bare_svgs = re.findall(r"<svg\b(?![^>]*\b(aria-hidden|aria-label|role\s*=\s*['\"]img))[^>]*>", text, re.I)
        if len(bare_svgs) >= 2:
            sigs.append(_sig("svg-icon-no-name", min(6, 2 * len(bare_svgs)), rel,
                             first_line(re.compile(r"<svg\b", re.I)), "low",
                             f"{len(bare_svgs)} inline <svg> icon(s) with no aria-hidden/label",
                             "Unlabelled inline SVGs are announced as noise (or nothing) by assistive tech; decorative icons should be hidden from it.",
                             'Add aria-hidden="true" to decorative icons, role="img" + <title> to meaningful ones.', lines=lines))
        _depth = 0
        _max_depth = 0
        for _m in re.finditer(r"<(/?)(div|section|main|article|ul|li|span)\b[^>]*>", text, re.I):
            _tag = _m.group(0)
            if _tag.rstrip().endswith("/>"):
                continue
            if _m.group(1):
                _depth = max(0, _depth - 1)
            else:
                _depth += 1
                _max_depth = max(_max_depth, _depth)
        if _max_depth >= 14:
            sigs.append(_sig("deep-div-nesting", min(8, _max_depth - 10), rel,
                             first_line(re.compile(r"<div\b", re.I)), "low",
                             f"Markup nests {_max_depth} container levels deep",
                             "Very deep wrapper nesting (div > div > div …) is generated scaffolding nobody restructured — it makes styling fragile and accessibility trees bloated.",
                             "Flatten wrapper-only containers; style the element that carries content, not its grandparents.", lines=lines))


        inline_styles = len(re.findall(r"\sstyle\s*=", text, re.I))
        if inline_styles >= 8:
            sigs.append(_sig("inline-style-flood", min(8, inline_styles - 4), rel,
                             first_line(re.compile(r"\sstyle\s*=", re.I)), "low",
                             f"{inline_styles} inline style= attributes in one file",
                             "A flood of inline styles cannot be themed, reused or overridden — the signature of markup generated in one pass and never put into a stylesheet.",
                             "Move shared styling into classes in your stylesheet; keep inline styles only for truly one-off dynamic values.", lines=lines))
        tables = len(re.findall(r"<table\b", text, re.I))
        if tables >= 1 and not re.search(r"<th\b", text, re.I) and len(re.findall(r"<td\b", text, re.I)) >= 4:
            sigs.append(_sig("layout-tables", min(8, 2 * tables), rel,
                             first_line(re.compile(r"<table\b", re.I)), "low",
                             f"{tables} layout <table>(s) with no header cells",
                             "Tables built for layout (no <th>) are announced as data grids to screen readers and collapse badly on small screens — a generated-markup tell.",
                             "Use CSS grid/flex for layout; reserve real <table> for tabular data with proper headers.", lines=lines))
        emoji_headings = sum(1 for m in re.finditer(r"<h[1-6]\b[^>]*>(.*?)</h[1-6]>", text, re.I | re.S) if _EMOJI.search(m.group(1)))
        if emoji_headings >= 2:
            sigs.append(_sig("emoji-in-headings", min(8, 3 * emoji_headings), rel,
                             first_line(re.compile(r"<h[1-6]\b", re.I)), "low",
                             f"{emoji_headings} headings decorated with emoji",
                             "Emoji stuffed into headings is a hallmark of generated copy; it also reads unpredictably across screen readers and platforms.",
                             "Keep headings text-only; use a proper icon with an accessible name where decoration is needed.", lines=lines))
        generic_cta = len(re.findall(r"(?i)>\s*(click here|learn more|read more|more info|view more|see more)\s*<", text))
        if generic_cta >= 3:
            sigs.append(_sig("generic-cta-text", min(8, 2 * generic_cta), rel,
                             first_line(re.compile(r"(?i)>\s*(click here|learn more|read more|more info|view more|see more)\s*<")), "low",
                             f"{generic_cta} generic call-to-action labels ('click here', 'learn more'...)",
                             "Generic CTA text tells screen-reader and keyboard users nothing about the destination — links out of context must stand alone.",
                             "Name the destination or action: 'Read the pricing guide', 'Download the API reference'.", lines=lines))


        if re.search(r"<head\b", text, re.I) and not re.search(r"<meta\b[^>]*name\s*=\s*['\"]description['\"]", text, re.I):
            sigs.append(_sig("missing-meta-description", 3, rel,
                             first_line(re.compile(r"<head\b", re.I)), "low",
                             "Page has a <head> but no meta description",
                             "A missing meta description leaves search results and link previews to whatever scraped text comes first — generated pages routinely ship without one, so every share and result snippet is an accident.",
                             "Add a concise, honest <meta name=\"description\"> per page describing its actual content.", lines=lines))
        if re.search(r"<head\b", text, re.I) and not re.search(r"<title\b[^>]*>\s*\S", text, re.I):
            sigs.append(_sig("missing-page-title", 4, rel,
                             first_line(re.compile(r"<head\b", re.I)), "low",
                             "Page has a <head> but no <title> text",
                             "An empty or missing <title> shows as 'Untitled' in tabs, history and search results, and screen readers announce nothing useful — a generated-page tell.",
                             "Give every page a specific <title> naming the page and promise.", lines=lines))
        generic_alts = [a for a in re.findall(r"<img\b[^>]*\balt\s*=\s*['\"]([^'\"]*)['\"]", text, re.I)
                        if a.strip().lower() in {"image", "photo", "picture", "img", "placeholder", "alt text", "image placeholder", "icon"}]
        if len(generic_alts) >= 2:
            sigs.append(_sig("generic-alt-text", min(8, 2 * len(generic_alts)), rel,
                             first_line(re.compile(r"<img\b", re.I)), "low",
                             f"{len(generic_alts)} images carry generic alt text like 'image' or 'photo'",
                             "Alt text of 'image' tells assistive-tech users nothing the tag name didn't; generated markup fills alt attributes with filler instead of describing the picture.",
                             "Describe what the image shows (or mark it decorative with alt=\"\").", lines=lines))
        _blank_noopener = 0
        for _tag in re.findall(r"<a\b[^>]*>", text, re.I):
            if re.search(r"target\s*=\s*['\"]_blank['\"]", _tag, re.I) and not re.search(r"rel\s*=\s*['\"][^'\"]*noopener", _tag, re.I):
                _blank_noopener += 1
        if _blank_noopener >= 2:
            sigs.append(_sig("target-blank-noopener", min(8, 2 * _blank_noopener), rel,
                             first_line(re.compile(r"target\s*=\s*['\"]_blank['\"]", re.I)), "low",
                             f"{_blank_noopener} target=\"_blank\" links without rel=\"noopener\"",
                             "New-tab links without rel=\"noopener\" hand the opened page a window.opener handle back to yours (reverse tabnabbing) and are a generated-markup staple.",
                             "Add rel=\"noopener noreferrer\" to target=\"_blank\" links.", lines=lines))

    if suffix in _CSS:
        important = len(re.findall(r"!important", text))
        if important > 12:
            sigs.append(_sig("important-flood", min(8, 2 + (important - 12) // 8), rel,
                             first_line(re.compile(r"!important")), "low",
                             f"{important} '!important' declarations in one stylesheet",
                             "A !important flood means cascade order was abandoned: every fix fights the last one and nobody can predict the result.",
                             "Fix specificity at the source (selector structure, layers) instead of escalating with !important.", lines=lines))
            tiny_text = len(re.findall(r"font-size\s*:\s*(?:[0-9]|1[0-2])px", text, re.I))
            if tiny_text >= 3:
                sigs.append(_sig("tiny-text-sizes", min(8, tiny_text), rel,
                                 first_line(re.compile(r"font-size\s*:\s*(?:[0-9]|1[0-2])px", re.I)), "low",
                                 f"{tiny_text} text sizes below 13px in one stylesheet",
                                 "Sub-13px text is unreadable for many users and a common generated-stylesheet shortcut; it also fails WCAG target/readability guidance.",
                                 "Keep body text at 14px+ (16px is kinder); reserve small sizes for meta labels only.", lines=lines))

    repeated = Counter(ln.strip() for ln in lines
                       if len(ln.strip()) >= 40 and not ln.strip().startswith(("import ", "from ")))
    dup_lines = [ln for ln, n in repeated.items() if n >= 4]
    if dup_lines:
        sigs.append(_sig("duplicated-lines", min(9, 3 * len(dup_lines)), rel, 1, "low",
                         f"{len(dup_lines)} long line(s) copy-pasted 4+ times in one file",
                         "Repeated copy-pasted blocks are a strong sign of generated filler; each copy is another place for bugs to hide.",
                         "Extract the repeated logic into one function and call it.", lines=lines))

    # ---- structural leftovers: dead, duplicated and stub functions -------
    defined: list[str] = []
    for _m in re.finditer(r"\bfunction\s+([A-Za-z_$][\w$]*)\s*\(", text):
        defined.append(_m.group(1))
    for _m in re.finditer(r"(?m)^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(", text):
        defined.append(_m.group(1))
    for _m in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>", text):
        defined.append(_m.group(1))
    if defined:
        exported_names: set[str] = set()
        for _m in re.finditer(r"module\.exports\s*=\s*\{([^}]*)\}", text, re.S):
            exported_names.update(re.findall(r"[A-Za-z_$][\w$]*", _m.group(1)))
        exported_names.update(re.findall(r"\bexports\.([A-Za-z_$][\w$]*)", text))
        exported_names.update(re.findall(r"\bexport\s+(?:default\s+)?(?:async\s+)?(?:function|const|let|var|class)\s+([A-Za-z_$][\w$]*)", text))
        for _m in re.finditer(r"\bexport\s*\{([^}]*)\}", text, re.S):
            exported_names.update(re.findall(r"[A-Za-z_$][\w$]*", _m.group(1)))
        _all_m = re.search(r"__all__\s*=\s*\[([^\]]*)\]", text, re.S)
        if _all_m:
            exported_names.update(re.findall(r"['\"]([A-Za-z_]\w*)['\"]", _all_m.group(1)))
        dead = []
        for _name in set(defined):
            if _name in exported_names:
                continue
            if len(re.findall(r"\b" + re.escape(_name) + r"\b", text)) <= 1:
                dead.append(_name)
        if suffix == ".py":
            # Decorator-registered handlers (FastAPI/Flask routes, CLI
            # commands) are entry points: the framework calls them, so a
            # single textual use is normal, not dead. Framework modules
            # (views/routes/handlers) are wired cross-file, same story.
            _decorated = set(re.findall(r"(?m)^(?:\s*@[^\n]*\n\s*)+(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(", text))
            dead = [n for n in dead if n not in _decorated]
            if Path(rel).name.lower() in {"views.py", "routes.py", "handlers.py", "controllers.py", "urls.py", "endpoints.py"}:
                dead = []
        if len(dead) >= 2:
            sigs.append(_sig("dead-function-defs", 4, rel, 1, "low",
                             f"{len(dead)} function(s) defined but never called in this file",
                             "Dead functions are generated scaffolding: written, never wired in, and quietly rotting - they still have to be reviewed and maintained.",
                             "Call them or delete them.", lines=lines))
        _dup_names = [n for n, c in Counter(defined).items() if c >= 2]
        if _dup_names:
            _nm = _dup_names[0]
            sigs.append(_sig("duplicate-function-names", 4, rel,
                             first_line(re.compile(r"\bfunction\s+" + re.escape(_nm) + r"\b|\bdef\s+" + re.escape(_nm) + r"\b|(?:const|let|var)\s+" + re.escape(_nm) + r"\b")),
                             "low",
                             f"Function `{_nm}` is defined more than once in this file",
                             "Redefined functions mean one definition silently wins; the others are dead weight that misleads the next reader.",
                             "Remove the duplicate definition and keep a single implementation.", lines=lines))

    stub_bodies = re.findall(r"\bfunction\s*[A-Za-z_$][\w$]*\s*\([^)]*\)\s*\{\s*return\s+(?:null|undefined|\[\]|\{\}|true|false|0)\s*;?\s*\}", text)
    stub_bodies += re.findall(r"(?m)^\s*(?:async\s+)?def\s+[A-Za-z_]\w*\s*\([^)]*\)\s*:\s*\n\s+return\s+(?:None|undefined|\[\]|\{\}|True|False|0)\s*$", text)
    if len(stub_bodies) >= 3:
        sigs.append(_sig("stub-function-flood", 5, rel, 1, "low",
                         f"{len(stub_bodies)} stub function(s) that only return a constant",
                         "A file full of functions returning fixed values is a generated skeleton wearing a finished costume.",
                         "Implement the functions, or delete the stubs until the features are real.", lines=lines))

    generic_hits = len(re.findall(r"\b(?:temp|foo|bar|tmp)\b", text))
    if generic_hits >= 6 and len(lines) >= 20:
        sigs.append(_sig("generic-name-flood", 3, rel, 1, "low",
                         "Placeholder-style variable names (temp/foo/bar/tmp) used throughout",
                         "Throwaway names everywhere are a tell of code that was generated once and never actually read afterwards.",
                         "Rename variables to say what they hold; future readers (and debuggers) will thank you.", lines=lines))

    code_lines = [ln for ln in lines
                  if ln.strip() and not ln.lstrip().startswith(("//", "#", "/*", "*", "<!--"))]
    if len(nonempty) >= 3 and not code_lines:
        sigs.append(_sig("comment-only-file", 4, rel, 1, "low",
                         "File contains comments but no code at all",
                         "A file with only comments is an idea that never became code - or the outline of code nobody wrote.",
                         "Write the code or delete the file.", lines=lines))
    elif 0 < len(nonempty) <= 2:
        sigs.append(_sig("near-empty-file", 2, rel, 1, "info",
                         "Near-empty source file (1-2 lines)",
                         "One-line source files are usually leftover scaffolding from generation or experimentation.",
                         "Fold the content into a real module or delete the file.", lines=lines))

    return sigs


def review(root: str | Path | None) -> dict:
    """Measure AI-slop signals over the source tree at ``root``.

    Returns ``{"available", "files_examined", "lines", "points", "score",
    "signals"}`` where ``score`` is 0-100 (higher = more slop) or ``None``
    when there is nothing to measure.
    """
    if root is None:
        return {"available": False, "files_examined": 0, "lines": 0, "points": 0,
                "score": None, "signals": [], "note": "No source tree is attached to this scan."}
    root = Path(root)
    if not root.is_dir():
        return {"available": False, "files_examined": 0, "lines": 0, "points": 0,
                "score": None, "signals": [], "note": "The uploaded source is not available for a slop review."}
    signals: list[dict] = []
    _audit: dict = {"files": 0, "colors": {}, "palettes": {}, "fonts": {}, "radii": {}}
    total_lines = 0
    files = 0
    for path in local_engine.source_files(root):
        suffix = path.suffix.lower()
        if suffix not in _CODE_EXTS and path.name not in {"Dockerfile", "Makefile"}:
            continue
        text = local_engine.read_text(path)
        if not text:
            continue
        try:
            rel = path.relative_to(root).as_posix()
        except ValueError:
            rel = path.name
        files += 1
        total_lines += len(text.splitlines())
        signals.extend(_file_signals(rel, text, suffix))
        _audit_add(_audit, rel, text, suffix)
    points = sum(s["points"] for s in signals)
    if files == 0 or total_lines == 0:
        score = None
    else:
        # +25 smoothing: a handful of lines should not saturate the meter.
        score = min(100, round(100 * points / (points + 0.35 * total_lines + 25))) if (points + total_lines) else 0
    signals.sort(key=lambda s: -s["points"])
    return {"available": True, "files_examined": files, "lines": total_lines,
            "points": points, "score": score, "signals": signals[:60],
                "design_audit": _audit_finish(_audit)}


# ---------------------------------------------------------------------------
# Wave 13: painter's design-token audit. A designer reviews the whole canvas
# — palette discipline, type families, corner radii — not just individual
# elements. This pass tallies those tokens across the UI files so the report
# can say "14 colours, 3 font families, 6 radii" instead of only counting
# individual slop signals.
_AUDIT_HEX = re.compile(r"#[0-9a-fA-F]{3,8}\b")
_AUDIT_PALETTE = re.compile(r"(?:bg|text|border|ring|from|to|via)-([a-z]+)-(\d{2,3})")
_AUDIT_FONT = re.compile(r'(?:font-family:\s*([^;"]+)|font-\[([^\]]+)\]|font-(sans|serif|mono|display|body))')
_AUDIT_RADIUS = re.compile(r"rounded(?:-([a-z0-9]+|\[[^\]]+\]))?")


def _audit_add(audit: dict, rel: str, text: str, suffix: str) -> None:
    if suffix not in {".html", ".htm", ".jsx", ".tsx", ".vue", ".svelte", ".css", ".scss", ".js", ".ts"}:
        return
    audit["files"] += 1
    for hx in _AUDIT_HEX.findall(text):
        key = hx.lower()
        audit["colors"][key] = audit["colors"].get(key, 0) + 1
    for fam, shade in _AUDIT_PALETTE.findall(text):
        key = f"{fam}-{shade}"
        audit["palettes"][key] = audit["palettes"].get(key, 0) + 1
    for full, bracket, named in _AUDIT_FONT.findall(text):
        key = (full or bracket or named or "").strip().strip("'\"")
        if key:
            audit["fonts"][key] = audit["fonts"].get(key, 0) + 1
    for radius in _AUDIT_RADIUS.findall(text):
        # findall returns the capture ('' for bare rounded); count bare too.
        key = radius or "(base)"
        audit["radii"][key] = audit["radii"].get(key, 0) + 1


def _audit_finish(audit: dict) -> dict:
    def top(mapping: dict, n: int = 8) -> list:
        return [{"token": k, "count": v} for k, v in
                sorted(mapping.items(), key=lambda kv: -kv[1])[:n]]
    return {
        "ui_files": audit["files"],
        "palette_tokens": len(audit["palettes"]),
        "top_palette": top(audit["palettes"]),
        "hex_colors": len(audit["colors"]),
        "top_colors": top(audit["colors"]),
        "font_families": len(audit["fonts"]),
        "fonts": top(audit["fonts"]),
        "radii_kinds": len(audit["radii"]),
        "radii": top(audit["radii"]),
    }


def check_count() -> int:
    """Distinct interface/slop signal types this engine can emit."""
    types = {entry[1] for entry in _TEXT_SIGNALS}
    try:
        source = Path(__file__).read_text(encoding="utf-8", errors="ignore")
        types |= set(re.findall(r'_sig\(\s*"([a-z0-9-]+)"', source))
    except OSError:
        pass
    return len(types)


# Wave 24: emoji-led marketing headings — another generated-draft tell
# for the slop lens (placeholder images already have their own signal).
_TEXT_SIGNALS += [
    (r"<h[12][^>]*>\s*(?:🚀|✨|🔥|💡|🎯|⚡|🌟)", "emoji-led-heading", 6, 2, "low",
     "Emoji-led marketing headings (generated-copy tell)",
     "Headings that open with a rocket/sparkle emoji are a classic untouched generated-draft marker: the copy was produced and pasted without an editorial pass.",
     "Rewrite headings in the product's own voice; keep at most one deliberate emoji where it earns its place."),
]
