# pii

Finds personal data in text, in pure Go (`CGO_ENABLED=0`; the one dependency is `golang.org/x/text`, for Unicode normalisation). It looks for:

- e-mail addresses
- phone numbers (E.164, French and North American)
- IBANs
- French (NIR) and US (SSN) social security numbers
- payment card numbers
- IPv4 and IPv6 addresses

It was written for the go-llmflow gateway's PII guardrail, which masks prompts before they reach the model and masks completions before they reach the client. The package itself only reports what it found and where; the caller decides what to do with it.

```go
s := pii.New()                       // every kind; pii.New(pii.IBAN, pii.Card) for some
ms := s.Find(text)                   // []pii.Match{Kind, Start, End}, ordered, no overlap
clean := pii.Mask(text, ms, pii.Placeholder) // "IBAN [IBAN], mail [EMAIL]"
```

## What a match means

A recogniser that has a check digit uses it, so that its match is a value that could exist, not just a string with the right number of digits. Phone numbers, e-mail addresses and US SSNs have none.

| kind | recognised by | checked by |
|---|---|---|
| `iban` | 2 letters, 2 digits, then alphanumerics; single spaces allowed (the printed groups of four) | ISO 13616: the exact length for the country, and mod 97 = 1 after moving the first four characters to the end with A=10 … Z=35 |
| `nir` | sex 1/2/3/4/7/8, year, month, department (2A/2B for Corsica), commune, order number, 2-digit key; spaces allowed | key = 97 − (the 13 digits mod 97), with 2A read as 19 and 2B as 18 (INSEE); month 01–13, 20–42 or 50–99 |
| `card` | 13–19 digits, single spaces or dashes allowed | Luhn (ISO/IEC 7812-1 annex B), plus a known network's prefix and length: Visa, Mastercard, American Express, Discover, JCB, Diners |
| `email` | a practical subset of RFC 5322 addr-spec: a dot-atom local part, LDH domain labels, an alphabetic top-level label | local part ≤ 64 octets and address ≤ 254 (RFC 5321 §4.5.3.1). A `git@host:path` remote is not treated as a mailbox |
| `phone` | E.164 (`+`, at most 15 digits) and the French plan (`0` + 9 digits, `+33` / `0033`, the optional `(0)`), with space, dot or dash separators | format only, since phone numbers have no checksum |
| `nanp` | `(NXX) NXX-XXXX` or `NXX-NXX-XXXX` (dash, dot or space), optionally after `1` or `+1`; not ten digits run together | format only: N is 2–9, and neither the area code nor the exchange is an N11 service code |
| `ssn` | `AAA-GG-SSSS`, or nine digits run together; one dash only is refused (a ZIP+4 code) | never assigned: area 000, 666 and 900–999, group 00, serial 0000 |
| `ipv4` | dotted decimal, not inside a longer dotted run (version numbers, OIDs) | `net/netip` (which rejects octets with leading zeros) |
| `ipv6` | the three text forms of RFC 4291 §2.2, including a trailing IPv4 | `net/netip`; zones are not accepted |

When two candidates overlap, the one that starts first wins, then the longer one, then the checksum-validated kind. There is one exception. A phone number that was shortened to end before a separator (`+10000010` in `+10000010 0100000000`) gives way to any candidate that overlaps it. That way, shortening one value never leaves part of another in clear.

`nanp` and `ssn` (since v0.3.0) are placed last, in what the other kinds leave, so those find exactly what they found without them. Where another kind overlaps an SSN or a NANP number, what it leaves of that value is masked too, so a match of these two kinds may be only part of a value: `+1 212 555 1234 646 555 9999` is a `phone` followed by a `nanp` holding ` 555 9999`. A number written after the last group of an IPv6 address and running on from it (`2001:db8::123-45-6789`) is read as the address, and the rest of it is not masked. `New()` with no argument asks for every kind, these two included: a caller that upgrades and wants only the v0.2 set must list it.

The SSN rules were read in [Wikipedia](https://en.wikipedia.org/wiki/Social_Security_number) (the SSA's own page refused automated fetches), the numbering plan's in [Wikipedia](https://en.wikipedia.org/wiki/North_American_Numbering_Plan).

A candidate that is refused (preceded by a letter or digit, followed by a digit, failing its checksum) does not hide one that overlaps it: the search resumes just after its start. A `nanp` number is less strict: letters after it do not hide it (`212-555-1234x56`), and one that starts with `(` or `+` is found whatever precedes it (`call(212) 555-1234`). Since v0.2.0; v0.1.0 resumed after its end, and `FuzzFind` found numbers left in clear after masking.

A neighbouring character no longer hides a value (security audit of v0.2.1, fixed in v0.2.2): an address after dots (`...john.doe@x.org`), an IPv6 address after a glued label (`IPv6:2001:db8::1`, `host:fe80::1`) or before a closing colon (`2001:db8::1:`), and an IBAN typed in lower case (`fr76 3000 ...`, read as capitals) are found. A start inside a longer number (after a digit or a dot) is still not tried, so that a card or phone number overlapping it is never cut.

`MaxLen` (254 bytes) bounds the length of any match of a built-in kind. A caller masking a stream can hold back the last `MaxLen` bytes, and will then never release the start of a match whose end it has not seen yet.

## Your own patterns and terms

Since v0.4.0 a caller can add patterns to the built-in kinds, or search for a list of terms.

```go
s, err := pii.Compile(pii.Kinds, []pii.Pattern{{Name: "ticket", Expr: `INC-[0-9]{6}`}})
p, err := pii.Phrases([]string{"Project Falcon"}, pii.Fold{Case: true, Diacritics: true, WholeWord: true})
ms, err := s.Scan(text) // or s.Find(text)
```

- `Compile` takes [RE2 syntax](https://github.com/google/re2/wiki/Syntax) as package `regexp` does. Its matches have kind `custom` and carry the pattern's `Name`. Unlike `New`, a nil list of kinds selects no built-in kind.
- `Phrases` finds the terms and nothing else, as kind `phrase`. Terms and text are compared in NFKD, format characters are passed over, and `Fold` adds case, diacritics and whole words (case folding keeps U+0345, the Greek ypogegrammi, apart from iota: `αι` does not find `ᾳ`). Offsets are those of the original text.
- The built-in kinds are found as without the patterns or terms, which mask what is left of each of their values.
- As in package `regexp`, the matches of one pattern do not overlap and the first alternative wins (`Bob|Bobby` matches `Bob` in `Bobby`). Phrases do not fold runs of spaces or line breaks together.
- `Scan` returns `ErrInputTooLarge`, `ErrTooManyMatches` or `ErrTooMuchWork` past a bound. `Find` then returns a single match of kind `refused` over the whole text, so that masking it never lets a value through.

| bound | value |
|---|---|
| `MaxPatterns` | 64 patterns |
| `MaxExprLen` | 1 KiB per expression |
| `MaxNameLen` | 64 bytes per pattern name |
| `MaxProgram` | 10 000 instructions per pattern |
| `MaxInput` | 1 MiB of text |
| `MaxMatches` | 10 000 occurrences |
| `MaxTerms`, `MaxLen` | 1 000 terms of at most 254 bytes |
| `MaxFolded` | 128 KiB of folded terms |
| `MaxWork` | 2^31 instructions × bytes read, per `Scan` |

The last one bounds the time of a search: each pattern reads the text once, and after each match Go's `FindAll` may read on as far as the longest match of the pattern (to the end of the text with `*`, `+` or `{n,}`). A pattern of 20 instructions with a `+` may match about 100 times in 1 MiB. The bound is not a short one: a `Scan` that spends all of it can take tens of seconds of CPU (over 20 were measured on a loaded machine) and takes no context to stop it, so limit concurrency or the size of the text where that matters. A pattern or term that matches the empty string is refused. `MaxLen` does not bound `custom` or `phrase` matches (a term's match may include any number of marks or format characters), so do not stream through a scanner from `Compile` with patterns or from `Phrases`.

## False positives, measured

`testdata/benign.txt` contains no personal data by construction. It is 49 lines of text a model reads and writes every day, chosen to look like the real thing:

- versions, OIDs, dates, timestamps, UUIDs, hashes;
- ISBN, EAN, SIREN and SIRET numbers;
- prices, coordinates, MAC addresses;
- C++ and Rust `::`, an SSH git remote;
- a card number that fails Luhn, a NIR and an IBAN with wrong keys;
- invalid IP addresses.

`TestFalsePositives` fails if any count rises above what was measured when the recognisers were written:

| kind | false positives |
|---|---|
| iban, nir, card, email, ipv4, ipv6 | 0 |
| phone | 1: `ref 0123456789`, a valid French number in every respect except its meaning |
| nanp | 0 |
| ssn | 1: `552100554`, a SIREN number written without spaces |

Neither can be checked. A guardrail that masks phone numbers will also mask 10-digit references starting with 0, and one that masks SSNs will mask most 9-digit references. The `nanp` zero holds for this corpus: ten digits spaced like a number, such as `sizes 200 300 4000`, are masked.

## Security

The input is untrusted (prompts and model output). Every regular expression runs on Go's RE2 engine, in linear time. `FuzzFind` checks on arbitrary input that:

- matches are ordered and within bounds;
- every checksum-validated match re-validates on its own;
- the other kinds find the same with or without `nanp` and `ssn`, and no digit of an SSN or a NANP number is left in clear;
- a second pass over the masked text finds nothing new away from a placeholder.

The last one does not hold on every input: hiding one value can let the other kinds read what stays beside it as a new one (`::0:0100000000`, whose second pass also masks the `::0`).

A `.` or `-` that joins a US number to a value another kind masks does not keep the number in clear (`10.0.0.1-123-45-6789`).

RE2 is not enough on its own. **v0.1.0 was quadratic on long runs of digits**, and should be upgraded:

- the card recogniser tried every end of an unbounded candidate;
- 1 MiB of `1 1 1 …` took 11 min 56 s (measured 2026-10-26, on a loaded machine).

Since v0.2.0 card candidates are bounded at 19 digits. Patterns of bounded length are searched in 512-byte windows, and positions that cannot start a match are skipped. `TestLongRunsStayLinear` checks the growth from 128 KiB to 2 MiB on seventeen adversarial inputs: linear is ×16, and the test fails above ×64.

The tests also run with `GOARCH=386`.

## How it finds, and why it is fast

Each pattern can only match bytes of a small ASCII class, and contains no assertion. So each match lies inside one maximal run of that class, and contains a trigger byte:

| kind | trigger |
|---|---|
| e-mail | `@` |
| IPv6 | `:` |
| E.164 phone | `+` |
| IPv4 | `.` |
| the other numbers | a digit |

`Find` looks for the trigger bytes (`strings.IndexByte`, vectorised in the standard library). It expands each run that holds one, and runs the regexp only on runs at least as long as the shortest match. On prose, that is a handful of short strings instead of nine passes of an automaton over the whole text.

This changes nothing in the results, and two tests check it:

- `TestRunsMatchWholeText` (20,000 generated texts) and `FuzzRunsMatchWholeText` compare with a scan of the whole text;
- `TestMasksAtLeastV010` checks a recorded corpus of what v0.1.0 found: every byte v0.1.0 masked is still masked.

v0.1.0, profiled on the gateway's 2 KB benchmark prompt (`BenchmarkFindPrompt`):

- two thirds of the time went to `regexp` over the whole text, nine times (e-mail and IPv6 a third between them);
- a third went to `runtime.madvise`, for the backtracker's bitmaps sized to the whole text.

## Compared with Microsoft Presidio

`bench/presidiocmp` compares pii with [Presidio](https://github.com/microsoft/presidio), the reference tool in this domain. Presidio is `presidio-analyzer` 2.2.364 with its default spaCy model, `en_core_web_lg`, run through `uv`. The harness is in Go; Python only runs Presidio. It is a separate module, so pii itself depends on `golang.org/x/text` only.

**Detection quality, 2026-10-26** (`presidiocmp --quality-only --details`; quality does not depend on the machine's load).

The corpus is `testdata/labelled.txt`: 24 documents in French and English, with decoys (versions, OIDs, ISBN, SIRET, MAC addresses, a card that fails Luhn, invalid addresses, a git remote). A finding counts when it overlaps a labelled value of its kind:

| kind | pii precision / recall | Presidio precision / recall |
|---|---|---|
| card | 1.00 / 1.00 | 1.00 / 1.00 |
| email | 1.00 / 1.00 | 0.89 / 1.00 (`git@github.com` from a git remote) |
| iban | 1.00 / 1.00 | 1.00 / 1.00 |
| ip (v4 and v6) | 1.00 / 1.00 | 0.82 / 1.00 (a version number, an OID) |
| phone (pii with `nanp`, 2026-12-24) | 0.93 / 0.93 | 0.74 / 0.93 (dates, order numbers, an IP address, the tail of an IBAN) |
| nir | 1.00 / 1.00 | n/a: Presidio has no French recogniser |

Read this with three caveats:
- I wrote the corpus knowing pii's rules, which favours it.
- pii misses phone numbers in national formats other than the French and North American ones (`030 901820`), which Presidio finds. The corpus has no US SSN, so the table says nothing about that kind.
- Presidio misses `+44 7700 900123`.

Both take the reference `0123456789` for a phone number.

**Latency** is measured single-threaded, in interleaved rounds, and only at load ≤ 4 (the harness refuses otherwise). The figures are not in yet: the machine has been above load 80 all morning.

## References

- ISO 13616 (IBAN) and the SWIFT registry lengths: https://en.wikipedia.org/wiki/International_Bank_Account_Number
- NIR structure and key, Corsica: https://fr.wikipedia.org/wiki/Num%C3%A9ro_de_s%C3%A9curit%C3%A9_sociale_en_France
- ISO/IEC 7812-1 annex B (Luhn) and network prefixes: https://en.wikipedia.org/wiki/Luhn_algorithm, https://en.wikipedia.org/wiki/Payment_card_number
- ITU-T E.164: https://en.wikipedia.org/wiki/E.164; the French numbering plan: https://en.wikipedia.org/wiki/Telephone_numbers_in_France
- RFC 5322 §3.2.3, §3.4.1; RFC 5321 §4.5.3.1: https://www.rfc-editor.org/rfc/rfc5322, https://www.rfc-editor.org/rfc/rfc5321
- RFC 4291 §2.2: https://www.rfc-editor.org/rfc/rfc4291

## Licence

See [LICENSE](LICENSE).
