# Writing rules for kexdoctor

These rules apply to everything a person reads: tool output, rule texts, the README, the documentation and the website. The readers are system administrators, developers and security engineers. They close the tab at the first sentence that sounds like marketing or like a machine filling space.

## What every text must have

1. **A fact the reader can check.** A command and its real output, a version number, a date, a file path, a quote with a link. If a paragraph has none, cut it or find one.
2. **The date it was checked.** Guidance changes weekly right now. Write "as of 2026-12-06" next to anything that can change, and put `updated` and `verifiedOn` in page front matter.
3. **The source, classified.** Official (the party speaking about its own thing), vendor, expert, or measured by us. Rumors are not sources. When sources disagree, show both and do not pick a side for the reader.
4. **What we do not know.** Say it in one sentence. "No official source has named a broken algorithm" is more useful than three paragraphs of hedging.
5. **An answer first.** A guide opens with the answer to its question in two or three sentences, then shows the evidence and the steps.

## Words we do not use

- About cryptography: "broken", "insecure", "unsafe", "vulnerable", "cracked", "dead" for an algorithm, unless quoting a source in quotation marks. Say what was observed and which source wants it changed.
- "Quantum-safe", "quantum-proof", "military-grade", "future-proof", "bulletproof", "secure by default".
- Filler and sales words: seamless, robust, powerful, comprehensive, cutting-edge, leverage, unlock, elevate, empower, streamline, effortless, game-changing, next-generation, world-class, best-in-class, holistic, landscape, journey, dive in, deep dive, delve, navigate (for anything but a menu), crucial, vital, essential, simply, just, easily, of course, note that, it is important to, in today's world, in conclusion, at the end of the day.
- Openers and closers: "In this guide we will", "Let's", "Whether you are ... or ...", "Wrapping up", "Happy hacking", rhetorical questions, and summaries that repeat the page.
- Fear: no "act now before it is too late", no countdown language except a real date from a source.

## Shape

- Short sentences. One idea each. Active voice. Present tense.
- No em dashes; use a period, a comma or parentheses. No semicolons where a period works.
- No groups of three adjectives or three parallel clauses for rhythm. No "not only ... but also". No "It's not X, it's Y".
- Headings say what the section contains ("Check which key exchange ssh negotiated"), in sentence case. No questions as headings unless the page is a list of questions people ask.
- Lists only for things that are lists. Steps are numbered only when order matters. Tables for anything with two or more attributes per item.
- Commands go in code blocks, one command per line, exactly as they were run. Show the real output, trimmed with `[...]`, never invented output. Hostnames in examples are `example.com`, `server.example.internal` and documentation IP ranges.
- No emoji, no exclamation marks, no bold for emphasis in running text. Bold only for the term being defined or the one warning on a page.
- British or American spelling: American.
- Numbers with units; dates as 2026-12-06 in tables and "December 6, 2026" in prose.

## Honesty about the project

- kexdoctor is new and small. Do not write "trusted by", "widely used", "industry-standard", testimonials, download counts or comparisons that we have not measured.
- Say what a scanner does not look at. Say when a result is a heuristic.
- Other tools exist and some are good. When a reader's problem is better served by ssh-audit, testssl.sh or their vendor's tool, say so and link it.
- The code and documentation are written with AI coding agents and checked by the maintainer; every rule carries a quoted source, and the measurements can be re-run from the repository. Say this plainly where readers ask how the project is made (About page, README), not as a badge.

## Before publishing a page

1. Read it aloud. Delete every sentence that could appear unchanged on another product's site.
2. Run each command again on the stated system. Paste the real output.
3. Open each link. Check that the quote is on the page.
4. Check that the first screen answers the question in the title.
5. Search the text for the words in "Words we do not use".
