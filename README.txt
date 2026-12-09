ESET PROTECT Lucene Translator 0.9.0

INSTALL
Extract the ZIP, then use Load unpacked at chrome://extensions and select xdr.
For an existing installation, replace its folder with this xdr folder, click
Reload in chrome://extensions, then close and reopen the side panel.

OFFLINE TRANSLATION
Write a request and click Translate. Local JavaScript maps search objects,
fields, comparisons, values and Boolean relationships into a filter plan.

The plan is validated and rendered as Lucene. Read the field interpretation
under the result before copying it into ESET. The displayed milliseconds
measure local translation; no response speed is promised for ESET searches.
Nano, model preparation and NLP.js integration have been removed.
No external dependencies, model downloads, telemetry or network permissions.
The extension page CSP blocks outgoing connections. Only sidePanel permission.
No feedback, saved history or question-selection screen.

LOGIN SEARCHES
Try "show login activities for the user X" or "show failed sign-ins
for user X on computer WS-17". Login wording searches the authentication
category, and includes the outcome when specified. Results depend on the
authentication events your integrations send and how they populate user.name.

FIELD CATALOGUE
All 1,237 unique fields from your supplied list are included, in source order.
336 retain types/values from the previous documented catalogue. The other
901 have unconfirmed types: exact values, text comparisons and existence
are available, but numeric/date ranges require known metadata. Their previews
show an unconfirmed-type notice. Supplied names do not prove indexing behavior.
Fields with URI fragments are escaped for Lucene field syntax.
Use an exact field path or its space-separated equivalent when a short alias
is unavailable. There is no claim of a natural-language synonym for every field.
host.name and host.hostname are distinct; "computer" maps to host.name.

GRAMMAR AND EXAMPLES
Combine supported conditions rather than memorizing complete questions:
- Show connections from computer which name contains Win10 to the IP 10.0.0.3
- Show events with process name git.exe on computer WS-17
- Find rules that use net.exe
- Rule name contains PowerShell and Network
- Computer WS-17 and (process git.exe or process net.exe)
- Source IP is one of 10.0.0.1, 10.0.0.2
- Risk score between 40 and 69
- Timestamp between 2026-07-01T00:00:00Z and 2026-07-21T23:59:59Z
- File name ends with .exe
- Process name does not exist
- How many events for rule name equals "Account Discovery - Local [F1100a]"
Comparisons: equals, is not, contains, does not contain, starts with, ends with,
is one of, is not one of, exists, is missing, at least, at most, greater than,
less than, and between. Each comparison is checked against known field types.
AND precedes OR. Parentheses control grouping. Quote multiword values,
Windows paths, URLs containing comparison symbols, and literal AND/OR words.
Bare IP can mean source, destination or host IP: choose a query interpretation
when the surrounding words do not resolve it. Directional "to IP" resolves
as destination.ip; "from IP" resolves as source.ip.
Connections add event.category:"network". This is a category filter, not an
implicit relationship join. Conditions match fields in the same event document.
Default rule-title searches use contains; explicit equals uses full-field match.
Unquoted PowerShell and Network rule-title fragments use tenant-tested casing;
quoted title fragments preserve their case. Other casing is preserved.

MATCHING AND LIMITS
Your successful tenant-tested queries remain available as direct saved matches.
100 analyst searches are built in. See Analyst-Query-Catalogue.md for
copyable prompts, generated filters, and telemetry requirements. The grammar
also handles additional combinations with supported fields.
This is bounded English, not unrestricted language understanding. Unsupported
wording stops with a specific error. Review the interpretation: syntactic
validation cannot prove that the intent was interpreted correctly.
The extension generates a filter; ESET executes it. Existing console filters
and the date picker still apply. For counts, read ESET's Results count.
Grouping, top-N, event sequences, relationship joins, relative-date calculations
and statistical baselines need separate query/console capabilities.
Substring command-line conditions use process.command_line.text based on your
netlogon test. Triggering-argument contains has inconsistent tenant observations
and is blocked generally; specific saved successful observations are retained.
New fields, operators and hunt adaptations still need live tenant verification.

SOURCE AND CHECKS
Runtime: app.mjs -> parser.mjs -> field-map.mjs/catalog.mjs -> query.mjs/engine.mjs.
Field data: tenant-fields.mjs, tenant-fields.txt and documented-fields.mjs.
Existing references: verified.mjs, hunts.mjs, Common-Hunting-Queries.md.
Run from xdr:
 node test.mjs
 node catalog-test.mjs
 node parser-test.mjs
 node hunts-test.mjs
 node ui-test.mjs
Tests cover all field names, escaped paths, types, comparisons, composition,
Boolean precedence, ambiguity, invalid input and a mocked browser UI.
A live Chrome installation and ESET result verification remain workstation checks.
